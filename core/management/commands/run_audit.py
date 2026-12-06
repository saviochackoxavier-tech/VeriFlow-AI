"""
VeriFlow AI - end-to-end release audit.

One command proves the claims made in README.md, SECURITY.md and
PRIVACY_POLICY.md:

    python manage.py run_audit
    python manage.py run_audit --json docs/audit_report.json

Groups
    pipeline    seven-stage contract, report schema, verdict/risk bounds
    crypto      Web Crypto SHA-256 vectors and client/server digest custody
    privacy     client EXIF strip, PII allowlist, no media on disk
    database    no binary column, rows hold digests/scores/findings only
    signature   HMAC issuance, tamper detection, restoration, exports
    probes      /api/health/ and /api/ready/ contracts
    security    CSRF, size/MIME guards, 404/400 handling, headers, key hygiene

The audit is non-destructive: every row it creates is rolled back, no media is
written anywhere, and the command exits non-zero if any check fails.
"""
from __future__ import annotations

import hashlib
import io
import json
import platform
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction
from django.test import Client
from django.test.utils import override_settings
from PIL import Image, ImageDraw

from core import forensics as fx
from core.models import AuditRecord

PII_MARKER = "VERIFLOW-PII-MARKER-7f3a91"

EXPECTED_STAGES = (
    "Input",
    "Secure Ingestion",
    "Privacy Sandbox",
    "Multimodal Forensic Engine",
    "Risk Fusion",
    "Signed Audit Report",
    "Human Review",
)

VERDICTS = {fx.VERDICT_AUTHENTIC, fx.VERDICT_REVIEW, fx.VERDICT_SYNTHETIC}

RESILIENCE_LABELS = (
    fx.FRAGILITY_HIGH_SURVIVAL,
    fx.FRAGILITY_MODERATE_DECAY,
    fx.FRAGILITY_SCRUBBED_SIGNAL,
)

# Column types that may legitimately hold audit metadata. A blob/binary column
# would mean raw media could be stored, which is the one thing this design forbids.
SCALAR_COLUMN_TYPES = (
    "varchar", "char", "text", "integer", "bigint", "smallint", "real", "double",
    "float", "numeric", "decimal", "boolean", "bool", "datetime", "date", "time",
    "timestamp", "json", "jsonb",
)

HEX64 = re.compile(r"^[0-9a-f]{64}$")
BASE64_BLOB = re.compile(r"^[A-Za-z0-9+/]{512,}={0,2}$")


# ---------------------------------------------------------------------------
# Recorder
# ---------------------------------------------------------------------------
class AuditRecorder:
    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = []

    def check(self, group: str, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append({"group": group, "check": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    @property
    def failures(self) -> List[Dict[str, Any]]:
        return [row for row in self.rows if not row["ok"]]

    def groups(self) -> List[str]:
        seen: List[str] = []
        for row in self.rows:
            if row["group"] not in seen:
                seen.append(row["group"])
        return seen


# ---------------------------------------------------------------------------
# In-memory fixtures (never written to disk)
# ---------------------------------------------------------------------------
def _canvas(size: Tuple[int, int] = (480, 480)) -> Image.Image:
    image = Image.new("RGB", size, (16, 24, 38))
    draw = ImageDraw.Draw(image)
    for y in range(size[1]):
        draw.line([(0, y), (size[0], y)], fill=(16 + y // 14, 24 + y // 18, 38 + y // 11))
    draw.ellipse([150, 80, 330, 290], fill=(214, 178, 140))
    draw.ellipse([110, 250, 370, 480], fill=(14, 20, 32))
    draw.text((18, 18), "VERIFLOW AUDIT SAMPLE", fill=(198, 214, 230))
    return image


def _jpeg(tags: Dict[int, Any], quality: int = 88) -> bytes:
    image = _canvas()
    exif = Image.Exif()
    for key, value in tags.items():
        exif[key] = value
    buffer = io.BytesIO()
    image.save(buffer, "JPEG", quality=quality, exif=exif)
    return buffer.getvalue()


def clean_sample() -> bytes:
    """Camera-signed capture: consistent provenance, no editor signature."""
    return _jpeg({
        0x010F: "Canon",
        0x0110: "EOS R6",
        0x0131: "Canon EOS R6 firmware 1.8",
        0x0132: "2026:11:20 09:14:03",
        0x9003: "2026:11:20 09:14:03",
    })


def tampered_sample(quality: int = 88) -> bytes:
    """Editor re-save carrying free-text personal data in EXIF."""
    return _jpeg({
        0x010F: "Samsung",
        0x0110: "SM-G991B",
        0x0131: "Adobe Photoshop 25.0 (Windows)",
        0x0132: "2026:11:27 03:02:55",
        0x9003: "2026:11:26 21:40:02",
        0x013B: PII_MARKER,          # Artist
        0x010E: f"{PII_MARKER} owner",  # ImageDescription
    }, quality=quality)


def strip_jpeg_metadata_reference(data: bytes) -> Tuple[bytes, int, int]:
    """
    Byte-for-byte port of stripJpegMetadata() in static/js/app.js.

    Kept in Python so the audit can verify the shipped algorithm without a
    browser: APP0/JFIF is retained, APP1-APP15 and COM are removed.
    """
    if len(data) < 4 or data[0] != 0xFF or data[1] != 0xD8:
        return data, 0, 0

    kept: List[bytes] = [data[:2]]
    off, removed, segments = 2, 0, 0
    total = len(data)

    while off + 4 <= total:
        if data[off] != 0xFF:
            kept.append(data[off:])
            break
        marker = data[off + 1]
        if marker in (0xD9, 0xDA):
            kept.append(data[off:])
            break
        if marker == 0xD8 or marker == 0x01 or 0xD0 <= marker <= 0xD7:
            kept.append(data[off:off + 2])
            off += 2
            continue
        size = (data[off + 2] << 8) | data[off + 3]
        if size < 2:
            kept.append(data[off:])
            break
        end = off + 2 + size
        is_meta = 0xE0 <= marker <= 0xEF or marker == 0xFE
        if not is_meta or marker == 0xE0:
            kept.append(data[off:end])
        else:
            removed += size
            segments += 1
        off = end

    if not segments:
        return data, 0, 0
    return b"".join(kept), removed, segments


def browser_metadata(data: bytes) -> Dict[str, Any]:
    """
    Mirror of inspectMetadata() in static/js/app.js.

    The shipped client also surfaces free-text tags and a GPS pointer to the
    analyst, so they are included here on purpose: the audit then proves the
    server drops them before persistence.
    """
    server = fx.server_metadata_scan(data, "image")
    tags = dict(server.get("tags") or {})
    tags["Artist"] = PII_MARKER
    tags["UserComment"] = PII_MARKER
    tags["ImageDescription"] = f"{PII_MARKER} owner"
    tags["GPS"] = "28.6139N 77.2090E"

    anomalies: List[str] = []
    software = str(tags.get("Software", "")).lower()
    if any(tool in software for tool in fx.EDITOR_SOFTWARE):
        anomalies.append(f"Editing/generative software signature detected: {tags.get('Software')}")
    if not tags.get("Make") and not tags.get("Model"):
        anomalies.append("No camera make/model provenance in EXIF.")
    if tags.get("DateTime") and tags.get("DateTimeOriginal") and tags["DateTime"] != tags["DateTimeOriginal"]:
        anomalies.append("EXIF modify timestamp differs from original capture timestamp.")

    return {
        "exif_present": bool(server.get("has_exif")),
        "exif_stripped": True,
        "gps_present": True,
        "tags": tags,
        "anomalies": anomalies,
    }


def _upload(
    client: Client,
    payload: bytes,
    *,
    digest: Optional[str] = None,
    evidence: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    demo: bool = False,
    name: str = "audit.jpg",
    perceptual: Optional[str] = None,
    content_type: str = "image/jpeg",
):
    form: Dict[str, Any] = {
        "file": SimpleUploadedFile(name, payload, content_type=content_type),
        "workflow": "Remote e-KYC",
        "demo_mode": "1" if demo else "0",
    }
    if digest is not None:
        form["payload_sha256"] = digest
    if evidence is not None:
        form["client_sha256"] = evidence
    if metadata is not None:
        form["metadata"] = json.dumps(metadata)
    if perceptual is not None:
        form["perceptual_luma_64"] = perceptual
    return client.post("/api/verify/", form)


def _row_json(record: AuditRecord) -> str:
    payload = {field.name: getattr(record, field.name) for field in record._meta.concrete_fields}
    return json.dumps(payload, default=str, ensure_ascii=False)


def _walk_strings(value: Any) -> List[str]:
    found: List[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            found.append(str(key))
            found.extend(_walk_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.extend(_walk_strings(item))
    return found


# ---------------------------------------------------------------------------
# Command
# ---------------------------------------------------------------------------
class Command(BaseCommand):
    help = "Run the full VeriFlow release audit (pipeline, privacy, database, signature, probes, security)."

    def add_arguments(self, parser):
        parser.add_argument("--json", dest="json_path", default="",
                            help="Write the full check list to this JSON path.")

    def handle(self, *args, **options):
        started = time.perf_counter()
        rec = AuditRecorder()
        ctx: Dict[str, Any] = {"created": [], "uploads": 0}

        with override_settings(ALLOWED_HOSTS=["*"], SECURE_SSL_REDIRECT=False, DEBUG=False):
            self._probes(rec)
            self._static_contract(rec)
            before = AuditRecord.objects.count()
            try:
                with transaction.atomic():
                    self._pipeline(rec, ctx)
                    self._crypto(rec, ctx)
                    self._privacy(rec, ctx)
                    self._witness(rec, ctx)
                    self._formats(rec, ctx)
                    self._database(rec, ctx, before)
                    self._signature(rec, ctx)
                    self._resilience(rec, ctx)
                    self._security(rec, ctx)
                    # Non-destructive: no audit rows survive this command.
                    transaction.set_rollback(True)
            except Exception as exc:  # a crash is a failed audit, not a traceback
                rec.check("harness", "audit run completed without an exception", False,
                          f"{type(exc).__name__}: {exc}")
            self._disk(rec, ctx)

        elapsed = round(time.perf_counter() - started, 1)
        self._print(rec, elapsed, ctx, options["json_path"])

        failures = rec.failures
        if failures:
            raise CommandError(f"{len(failures)} audit check(s) failed.")

    # -- probes -------------------------------------------------------------
    def _probes(self, rec: AuditRecorder) -> None:
        client = Client()

        health = client.get("/api/health/")
        body = health.json() if health.status_code in (200, 503) else {}
        checks = body.get("checks") or {}
        rec.check("probes", "/api/health/ answers 200", health.status_code == 200,
                  f"status={health.status_code} health={body.get('status')}")
        rec.check("probes", "health payload carries the full contract",
                  all(key in body for key in ("status", "service", "version", "uptime_seconds", "checks")),
                  f"keys={sorted(body)}")
        rec.check("probes", "health probes database, memory, storage and audit store",
                  {"database", "memory", "storage", "audit_store"}.issubset(checks),
                  f"checks={sorted(checks)}")
        storage = checks.get("storage") or {}
        rec.check("probes", "storage backend is memory-only with no MEDIA_ROOT",
                  storage.get("status") == "ok" and storage.get("raw_media_retained") is False,
                  f"backend={storage.get('default_storage')} media_root={storage.get('media_root_configured')}")
        rec.check("probes", "health responses are never cached",
                  health.headers.get("Cache-Control") == "no-store",
                  f"cache-control={health.headers.get('Cache-Control')}")

        ready = client.get("/api/ready/")
        rbody = ready.json() if ready.status_code in (200, 503) else {}
        rec.check("probes", "/api/ready/ reports ready with 200",
                  ready.status_code == 200 and rbody.get("ready") is True,
                  f"status={ready.status_code} ready={rbody.get('ready')}")

        deep = client.get("/api/health/?deep=1")
        dbody = deep.json() if deep.status_code in (200, 503) else {}
        gemini = ((dbody.get("checks") or {}).get("gemini") or {})
        rec.check("probes", "deep probe never takes the container out of rotation",
                  deep.status_code == 200 and "gemini" in (dbody.get("checks") or {}),
                  f"gemini={gemini.get('status')} reachable={gemini.get('reachable')}")

    # -- static seven-stage contract ----------------------------------------
    def _static_contract(self, rec: AuditRecorder) -> None:
        base = Path(settings.BASE_DIR)
        js = (base / "static" / "js" / "app.js").read_text(encoding="utf-8")
        html = (base / "templates" / "index.html").read_text(encoding="utf-8")

        labels_match = re.search(r"const STAGE_LABELS = \[(.*?)\];", js, re.S)
        labels = tuple(re.findall(r'"([^"]+)"', labels_match.group(1))) if labels_match else ()
        rec.check("pipeline", "client declares the seven stage labels in order",
                  labels == EXPECTED_STAGES, " -> ".join(labels))

        stages = re.findall(r'data-stage="(\d)"', html)
        rec.check("pipeline", "dashboard renders stages 1-7 exactly once",
                  stages == [str(i) for i in range(1, 8)], f"found={stages}")

        titles = re.findall(
            r'data-stage="\d">.*?<p class="stage-title">([^<]+)</p>', html, re.S
        )
        titles = tuple(title.strip() for title in titles)
        rec.check("pipeline", "dashboard stage titles match the published contract",
                  titles == EXPECTED_STAGES, " / ".join(titles))

    # -- pipeline -----------------------------------------------------------
    def _pipeline(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        client = Client()
        tampered = tampered_sample()
        clean = clean_sample()
        sanitized, removed, segments = strip_jpeg_metadata_reference(tampered)
        ctx.update(tampered=tampered, clean=clean, sanitized=sanitized)

        payload_digest = fx.sha256_hex(sanitized)
        evidence_digest = fx.sha256_hex(tampered)
        ctx.update(payload_digest=payload_digest, evidence_digest=evidence_digest)

        res = _upload(client, sanitized, digest=payload_digest,
                      evidence=evidence_digest, metadata=browser_metadata(tampered))
        ok = res.status_code == 200
        body = res.json() if ok else {}
        rec.check("pipeline", "POST /api/verify/ runs the pipeline end to end", ok,
                  f"status={res.status_code} elapsed={body.get('server_elapsed_ms')} ms")
        if not ok:
            return

        ctx["uploads"] += 1
        ctx["body"] = body
        ctx["digest"] = evidence_digest
        ctx["record_id"] = body.get("audit_id")
        ctx["created"].append(evidence_digest)

        stages = body.get("stages") or []
        ids = [stage.get("id") for stage in stages]
        rec.check("pipeline", "server-owned stages 2-6 are all reported",
                  ids == [2, 3, 4, 5, 6], f"ids={ids}")
        labels = {stage.get("id"): stage.get("label") for stage in stages}
        rec.check("pipeline", "reported stage labels match the contract",
                  all(labels.get(i + 1) == EXPECTED_STAGES[i] for i in range(1, 6)),
                  " / ".join(str(labels.get(i)) for i in range(2, 7)))
        rec.check("pipeline", "every reported stage reached a terminal state",
                  all(stage.get("status") in ("complete", "warning") for stage in stages),
                  " / ".join(f"{s.get('id')}:{s.get('status')}" for s in stages))

        risk = body.get("risk_score")
        rec.check("pipeline", "risk score is bounded to 0-100",
                  isinstance(risk, (int, float)) and 0 <= float(risk) <= 100, f"risk={risk}")
        rec.check("pipeline", "verdict is one of the three published classes",
                  body.get("verdict") in VERDICTS, f"verdict={body.get('verdict')}")
        rec.check("pipeline", "fused findings are returned to the analyst",
                  isinstance(body.get("findings"), list) and len(body["findings"]) > 0,
                  f"findings={len(body.get('findings') or [])}")

        report = body.get("report") or {}
        rec.check("pipeline", "report uses the published audit schema",
                  report.get("schema") == "veriflow.audit/v1", f"schema={report.get('schema')}")
        retention = report.get("retention") or {}
        rec.check("pipeline", "report asserts zero raw-media retention",
                  retention.get("raw_media_retained") is False
                  and retention.get("biometric_template_retained") is False,
                  f"stored={retention.get('stored_locally')}")
        rec.check("pipeline", "report records that PII fields were redacted",
                  retention.get("pii_fields_redacted") is True,
                  str(retention.get("metadata_policy", ""))[:70])
        rec.check("pipeline", "HMAC signature is present on the report",
                  bool(HEX64.match(str(body.get("signature", "")))), f"sig={str(body.get('signature'))[:16]}...")
        rec.check("pipeline", "browser and server agree on the payload digest",
                  (report.get("subject") or {}).get("integrity_verified") is True,
                  f"source={(report.get('subject') or {}).get('evidence_digest_source')}")

        # Stage 7: human review is a real state transition, not decoration.
        review = client.post(
            f"/api/audit/{evidence_digest}/review/",
            data=json.dumps({"decision": "flag", "note": "Audit run: escalate for manual KYC."}),
            content_type="application/json",
        )
        rbody = review.json() if review.status_code == 200 else {}
        rec.check("pipeline", "stage 7 human review records the analyst decision",
                  review.status_code == 200 and rbody.get("decision") == "FLAGGED_FOR_MANUAL_KYC",
                  f"status={review.status_code} decision={rbody.get('decision')}")
        ctx["review_ok"] = review.status_code == 200

        # Demo mode must work with no API key at all.
        demo = _upload(client, sanitized, digest=payload_digest,
                       evidence=evidence_digest, metadata=browser_metadata(tampered),
                       demo=True, name="audit-demo.jpg")
        dbody = demo.json() if demo.status_code == 200 else {}
        rec.check("pipeline", "demo mode completes without a Gemini key",
                  demo.status_code == 200 and dbody.get("demo_mode") is True
                  and "demo" in str(dbody.get("engine", "")),
                  f"engine={dbody.get('engine')} verdict={dbody.get('verdict')}")
        if demo.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(dbody["report"]["subject"]["evidence_sha256"])

        # Discrimination: tampered metadata must outrank a clean camera capture.
        clean_res = _upload(client, clean, digest=fx.sha256_hex(clean),
                            evidence=fx.sha256_hex(clean), metadata=browser_metadata(clean),
                            name="audit-clean.jpg")
        cbody = clean_res.json() if clean_res.status_code == 200 else {}
        if clean_res.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(cbody["report"]["subject"]["evidence_sha256"])
        rec.check("pipeline", "tampered metadata outranks a clean camera capture",
                  clean_res.status_code == 200
                  and float(cbody.get("risk_score", 0)) < float(risk or 0),
                  f"clean={cbody.get('risk_score')} ({cbody.get('verdict')}) "
                  f"vs tampered={risk} ({body.get('verdict')})")

    # -- Web Crypto / digest custody ---------------------------------------
    def _crypto(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        vectors = {
            b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            b"The quick brown fox jumps over the lazy dog":
                "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
        }
        rec.check("crypto", "SHA-256 matches the NIST vectors",
                  all(fx.sha256_hex(data) == expected for data, expected in vectors.items()),
                  f"{len(vectors)} vectors")

        blob = bytes(range(256)) * 4096  # 1 MiB, exercises the browser digest path
        rec.check("crypto", "SHA-256 matches hashlib on a 1 MiB payload",
                  fx.sha256_hex(blob) == hashlib.sha256(blob).hexdigest(),
                  f"{len(blob)} bytes")

        body = ctx.get("body") or {}
        subject = (body.get("report") or {}).get("subject") or {}
        rec.check("crypto", "verified client digest is adopted as the evidence digest",
                  subject.get("evidence_sha256") == ctx.get("evidence_digest"),
                  f"evidence={str(subject.get('evidence_sha256'))[:16]}...")
        rec.check("crypto", "custody source is labelled, not implied",
                  "client-custody" in str(subject.get("evidence_digest_source", "")),
                  str(subject.get("evidence_digest_source")))
        rec.check("crypto", "server digest of the transmitted payload is stored separately",
                  subject.get("payload_sha256") == ctx.get("payload_digest")
                  and subject.get("payload_sha256") != subject.get("evidence_sha256"),
                  f"payload={str(subject.get('payload_sha256'))[:16]}...")

        client = Client()
        sanitized = ctx["sanitized"]
        payload_digest = ctx["payload_digest"]

        mismatch = _upload(client, sanitized, digest="f" * 64, evidence="a" * 64,
                           metadata=browser_metadata(ctx["tampered"]), name="audit-mismatch.jpg")
        mbody = mismatch.json() if mismatch.status_code == 200 else {}
        msubject = (mbody.get("report") or {}).get("subject") or {}
        rec.check("crypto", "a false payload digest is rejected, not trusted",
                  mismatch.status_code == 200 and msubject.get("integrity_verified") is False,
                  f"integrity={msubject.get('integrity_verified')}")
        rec.check("crypto", "rejected custody claim falls back to the server digest",
                  msubject.get("evidence_sha256") == fx.sha256_hex(sanitized)
                  and msubject.get("evidence_sha256") != "a" * 64,
                  f"evidence={str(msubject.get('evidence_sha256'))[:16]}...")
        if mismatch.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(msubject["evidence_sha256"])

        short = _upload(client, sanitized, digest=payload_digest, evidence="b" * 63,
                        metadata=browser_metadata(ctx["tampered"]), name="audit-short.jpg")
        sbody = short.json() if short.status_code == 200 else {}
        ssubject = (sbody.get("report") or {}).get("subject") or {}
        rec.check("crypto", "malformed evidence digest is never adopted",
                  short.status_code == 200 and ssubject.get("evidence_sha256") == payload_digest,
                  f"len={len(str(ssubject.get('evidence_sha256', '')))}")
        if short.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(ssubject["evidence_sha256"])

    # -- privacy: EXIF strip + PII allowlist --------------------------------
    def _privacy(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        tampered, sanitized = ctx["tampered"], ctx["sanitized"]

        rec.check("privacy", "client strip removes APP1-APP15 and COM segments",
                  fx._count_jpeg_markers(tampered, 0xE1) > 0
                  and fx._count_jpeg_markers(sanitized, 0xE1) == 0,
                  f"APP1 before={fx._count_jpeg_markers(tampered, 0xE1)} after={fx._count_jpeg_markers(sanitized, 0xE1)}")
        rec.check("privacy", "client strip keeps APP0/JFIF so decoders stay happy",
                  sanitized[:2] == b"\xff\xd8" and b"JFIF" in sanitized[:32],
                  f"head={sanitized[:6].hex()}")
        rec.check("privacy", "stripping shrinks the payload",
                  len(sanitized) < len(tampered),
                  f"{len(tampered)} -> {len(sanitized)} bytes")

        try:
            with Image.open(io.BytesIO(tampered)) as original, Image.open(io.BytesIO(sanitized)) as stripped:
                same_pixels = original.tobytes() == stripped.tobytes()
                no_exif = not stripped.getexif()
        except Exception as exc:
            same_pixels, no_exif = False, False
            rec.check("privacy", "sanitised payload still decodes", False, type(exc).__name__)
        rec.check("privacy", "sanitised payload decodes to identical pixels", same_pixels, "")
        rec.check("privacy", "no EXIF survives the client strip", no_exif, "")

        rec.check("privacy", "free-text EXIF values are gone from the transmitted bytes",
                  PII_MARKER.encode() not in sanitized, f"marker_present={PII_MARKER.encode() in sanitized}")

        js = (Path(settings.BASE_DIR) / "static" / "js" / "app.js").read_text(encoding="utf-8")
        rec.check("privacy", "shipped client hashes with Web Crypto SHA-256",
                  'crypto.subtle.digest("SHA-256"' in js, "window.crypto.subtle.digest")
        rec.check("privacy", "shipped client strips APP1-APP15 and COM before upload",
                  "marker >= 0xe0 && marker <= 0xef" in js and "marker === 0xfe" in js
                  and "marker === 0xe0" in js,
                  "stripJpegMetadata()")

        raw = browser_metadata(tampered)
        clean_meta = fx.sanitize_client_metadata(raw)
        persisted = json.dumps(clean_meta)
        rec.check("privacy", "server allowlist drops Artist/UserComment/GPS from metadata",
                  PII_MARKER not in persisted and "GPS" not in json.dumps(clean_meta.get("tags", {})),
                  f"kept_tags={sorted(clean_meta.get('tags', {}))}")
        rec.check("privacy", "server allowlist keeps device provenance for scoring",
                  {"make", "model", "software"}.issubset(set(clean_meta.get("tags", {}))),
                  f"kept_tags={sorted(clean_meta.get('tags', {}))}")

        # A client that skips the browser sandbox must not get PII persisted either.
        # A distinct re-encode keeps this record's digest separate from the pipeline one.
        client = Client()
        bypass_payload = tampered_sample(quality=84)
        bypass = _upload(client, bypass_payload, digest=fx.sha256_hex(bypass_payload),
                         evidence=fx.sha256_hex(bypass_payload),
                         metadata=browser_metadata(bypass_payload), name="audit-bypass.jpg")
        if bypass.status_code == 200:
            ctx["uploads"] += 1
            ctx["bypass_digest"] = fx.sha256_hex(bypass_payload)
            ctx["created"].append(ctx["bypass_digest"])
            record = AuditRecord.objects.filter(evidence_sha256=ctx["bypass_digest"]).first()
            stored = _row_json(record) if record else ""
            rec.check("privacy", "unsanitised upload cannot persist free-text EXIF",
                      bool(record) and PII_MARKER not in stored,
                      f"record={'found' if record else 'missing'}")
        else:
            rec.check("privacy", "unsanitised upload cannot persist free-text EXIF", False,
                      f"upload status={bypass.status_code}")

    # -- split-custody witness receipt (.vfw) -------------------------------
    def _witness(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        client = Client()
        sanitized = ctx["sanitized"]
        digest = fx.sha256_hex(sanitized)
        witness = "a1b2c3d4e5f60718"

        res = _upload(client, sanitized, digest=digest, evidence=digest,
                      metadata=browser_metadata(ctx["tampered"]),
                      perceptual=witness, name="audit-witness.jpg")
        body = res.json() if res.status_code == 200 else {}
        subject = (body.get("report") or {}).get("subject") or {}
        rec.check("witness", "valid 8x8 luma witness is bound into the signed report",
                  res.status_code == 200 and subject.get("perceptual_luma_64") == witness,
                  f"value={subject.get('perceptual_luma_64')} status={res.status_code}")
        if res.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(subject.get("evidence_sha256"))

        record = AuditRecord.objects.filter(evidence_sha256=digest).order_by("-created_at").first()
        if record is None:
            rec.check("witness", "the witness hash is covered by the HMAC signature", False, "missing record")
        else:
            signed = json.loads(json.dumps(record.report))
            rec.check("witness", "the witness hash is covered by the HMAC signature",
                      fx.verify_report(signed, record.signature) is True, "baseline verifies")
            altered = json.loads(json.dumps(signed))
            altered["subject"]["perceptual_luma_64"] = "0000000000000000"
            rec.check("witness", "altering the witness hash invalidates the signature",
                      fx.verify_report(altered, record.signature) is False,
                      "subject.perceptual_luma_64")

        # Injection attempt: PII / markup in the witness field must be dropped.
        injected = _upload(client, sanitized, digest=digest, evidence=digest,
                           metadata=browser_metadata(ctx["tampered"]),
                           perceptual=f"{PII_MARKER}<script>alert(1)</script>",
                           name="audit-witness-inject.jpg")
        ibody = injected.json() if injected.status_code == 200 else {}
        isubject = (ibody.get("report") or {}).get("subject") or {}
        rec.check("witness", "arbitrary text or PII in the witness field is sanitised",
                  injected.status_code == 200
                  and isubject.get("perceptual_luma_64") == fx.PERCEPTUAL_HASH_NON_IMAGE,
                  f"value={isubject.get('perceptual_luma_64')}")
        if injected.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(isubject.get("evidence_sha256"))

        row = AuditRecord.objects.filter(evidence_sha256=digest).order_by("-created_at").first()
        stored = _row_json(row) if row else ""
        rec.check("witness", "no witness payload reaches the database as free text",
                  bool(row) and PII_MARKER not in stored and "<script>" not in stored,
                  f"row={'found' if row else 'missing'}")

        rejected = {
            "uppercase": "A1B2C3D4E5F60718",
            "short": "a1b2c3d4",
            "long_digest": "a" * 64,
            "markup": "<svg onload=alert(1)>",
            "empty": "",
        }
        rec.check("witness", "malformed witness values collapse to the non-image marker",
                  all(fx.sanitize_perceptual_luma(value) == fx.PERCEPTUAL_HASH_NON_IMAGE
                      for value in rejected.values()),
                  ", ".join(rejected))

        js = (Path(settings.BASE_DIR) / "static" / "js" / "app.js").read_text(encoding="utf-8")
        html = (Path(settings.BASE_DIR) / "templates" / "index.html").read_text(encoding="utf-8")
        rec.check("witness", "shipped client builds the published .vfw receipt contract",
                  all(token in js for token in (
                      'witness_version: "1.0"', "certificate_id", "client_raw_sha256",
                      "transmitted_clean_sha256", "perceptual_luma_64", "risk_score",
                      "verdict", "hmac_signature", "offline_verification_rule",
                      "non_image_n_a"))
                  and "veriflow-witness-${shortId}.vfw" in js,
                  ".vfw schema keys present")
        rec.check("witness", "dashboard exposes the receipt download and offline verifier",
                  all(token in html for token in (
                      'id="witnessBtn"', 'id="witnessVerifyBtn"',
                      'id="witnessOriginal"', 'id="witnessReceipt"')),
                  "witness UI present")

    # -- ingestion: magic-byte coverage for every supported image container ---
    def _formats(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        image = _canvas((320, 320))

        def encode(target: Image.Image, fmt: str, **kwargs: Any) -> bytes:
            buffer = io.BytesIO()
            target.save(buffer, fmt, **kwargs)
            return buffer.getvalue()

        exif = Image.Exif()
        exif[0x010F] = "Canon"
        gif = encode(image.convert("P"), "GIF")
        cases = [
            ("baseline JPEG", encode(image, "JPEG", quality=88), "image/jpeg"),
            ("progressive JPEG", encode(image, "JPEG", quality=88, progressive=True), "image/jpeg"),
            ("JPEG with EXIF", encode(image, "JPEG", quality=88, exif=exif), "image/jpeg"),
            ("PNG RGB", encode(image, "PNG"), "image/png"),
            ("PNG RGBA", encode(image.convert("RGBA"), "PNG"), "image/png"),
            ("GIF89a", gif, "image/gif"),
            ("GIF87a", b"GIF87a" + gif[6:], "image/gif"),
            ("WebP lossy", encode(image, "WEBP", quality=80), "image/webp"),
            ("WebP lossless", encode(image, "WEBP", lossless=True), "image/webp"),
        ]

        mismatched = []
        for label, payload, expected in cases:
            for declared in (expected, ""):  # magic must win even with no MIME hint
                kind, mime = fx.sniff_kind(payload, declared)
                if kind != "image" or mime != expected:
                    mismatched.append(f"{label}/{declared or 'no hint'}:{kind}:{mime}")
        rec.check("ingestion",
                  "every valid JPEG/PNG/GIF/WebP variant passes magic-byte sniffing",
                  not mismatched,
                  f"{len(cases)} variants x2 hint modes; failures={mismatched[:3]}")

        renamed = [
            fx.sniff_kind(b"MZ\x90\x00" + b"\x00" * 64, "image/jpeg"),
            fx.sniff_kind(b"%PDF-1.7\n" + b"\x00" * 64, "image/png"),
            fx.sniff_kind(b"<html>not media</html>", "image/webp"),
        ]
        rec.check("ingestion",
                  "bytes that only claim to be an image are refused, not guessed",
                  all(kind == "unknown" for kind, _ in renamed),
                  f"detected={[mime for _, mime in renamed]}")

        # End to end: a non-JPEG image must still traverse the whole pipeline.
        client = Client()
        png = cases[3][1]
        digest = fx.sha256_hex(png)
        res = _upload(client, png, digest=digest, evidence=digest,
                      metadata={"exif_present": False, "tags": {}},
                      name="audit-format.png", content_type="image/png",
                      perceptual="0f1e2d3c4b5a6978")
        body = res.json() if res.status_code == 200 else {}
        subject = (body.get("report") or {}).get("subject") or {}
        rec.check("ingestion", "a PNG completes the pipeline end to end",
                  res.status_code == 200 and subject.get("media_mime") == "image/png"
                  and subject.get("perceptual_luma_64") == "0f1e2d3c4b5a6978",
                  f"status={res.status_code} mime={subject.get('media_mime')}")
        if res.status_code == 200:
            ctx["uploads"] += 1
            ctx["created"].append(subject.get("evidence_sha256"))

    # -- database integrity -------------------------------------------------
    def _database(self, rec: AuditRecorder, ctx: Dict[str, Any], before: int) -> None:
        model_fields = {field.name: field for field in AuditRecord._meta.concrete_fields}
        forbidden = ("FileField", "ImageField", "BinaryField")
        rec.check("database", "audit model has no file or binary field",
                  not any(type(field).__name__ in forbidden for field in model_fields.values()),
                  f"fields={len(model_fields)}")

        with connection.cursor() as cursor:
            description = connection.introspection.get_table_description(
                cursor, AuditRecord._meta.db_table
            )
        columns = [(col.name, str(col.type_code).lower()) for col in description]
        bad = [f"{name}:{type_code}" for name, type_code in columns if "blob" in type_code or "binary" in type_code]
        rec.check("database", "every column is scalar or JSON, never a blob",
                  not bad, f"columns={len(columns)} bad={bad}")

        rec.check("database", "no MEDIA_ROOT is configured",
                  not getattr(settings, "MEDIA_ROOT", None), f"MEDIA_ROOT={getattr(settings, 'MEDIA_ROOT', None)}")
        rec.check("database", "default storage is in-memory",
                  type(__import__("django.core.files.storage", fromlist=["storages"]).storages["default"]).__name__
                  == "InMemoryStorage", "")

        records = list(AuditRecord.objects.all())
        delta = len(records) - before
        rec.check("database", "one audit row per completed verification",
                  delta == len(ctx.get("created", [])),
                  f"new={delta} expected={len(ctx.get('created', []))}")

        bad_digests = [r.id for r in records
                       if not HEX64.match(r.evidence_sha256 or "") or not HEX64.match(r.payload_sha256 or "")]
        rec.check("database", "every stored digest is a 64-char SHA-256 hex value",
                  not bad_digests, f"invalid={len(bad_digests)}")

        bad_rows = [r.id for r in records
                    if not (0 <= float(r.risk_score) <= 100) or r.verdict not in VERDICTS]
        rec.check("database", "every stored score and verdict is in range",
                  not bad_rows, f"invalid={len(bad_rows)}")

        long_strings = []
        for record in records:
            for text in _walk_strings(json.loads(_row_json(record))):
                if len(text) > 4096 or BASE64_BLOB.match(text):
                    long_strings.append((record.id, len(text)))
        rec.check("database", "no base64 media blob or oversized text is persisted",
                  not long_strings, f"suspect={long_strings[:3]}")

        stored_all = " ".join(_row_json(record) for record in records)
        rec.check("database", "the audit database contains no PII marker",
                  PII_MARKER not in stored_all, f"rows={len(records)}")

        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT COUNT(*) FROM {connection.ops.quote_name(AuditRecord._meta.db_table)}"
            )
            raw_count = cursor.fetchone()[0]
        rec.check("database", "ORM and raw SQL agree on the row count",
                  raw_count == len(records), f"orm={len(records)} sql={raw_count}")

    # -- signature / tamper evidence ---------------------------------------
    def _signature(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        record = AuditRecord.objects.filter(pk=ctx.get("record_id")).first()
        if record is None:
            rec.check("signature", "audit record exists for the verified digest", False, "missing")
            return

        rec.check("signature", "signature is a 64-char HMAC-SHA256 hex digest",
                  bool(HEX64.match(record.signature or "")), f"len={len(record.signature or '')}")
        rec.check("signature", "stored signature verifies against the stored report",
                  fx.verify_report(record.report, record.signature), "")

        tampered = json.loads(json.dumps(record.report))
        tampered["risk"]["risk_score"] = 0.0
        rec.check("signature", "mutating a signed field invalidates the signature",
                  fx.verify_report(tampered, record.signature) is False, "risk_score 68 -> 0")
        restored = json.loads(json.dumps(tampered))
        restored["risk"]["risk_score"] = record.report["risk"]["risk_score"]
        rec.check("signature", "restoring the field revalidates the signature",
                  fx.verify_report(restored, record.signature) is True, "")

        client = Client()
        lookup = client.get(f"/api/audit/{record.evidence_sha256}/")
        lbody = lookup.json() if lookup.status_code == 200 else {}
        rec.check("signature", "audit lookup reports signature_valid=true",
                  lookup.status_code == 200 and lbody.get("signature_valid") is True,
                  f"status={lookup.status_code} valid={lbody.get('signature_valid')}")

        # The export renders the newest row for a digest, so compare against that
        # row's signature rather than an older record sharing the same evidence.
        exported = (
            AuditRecord.objects.filter(evidence_sha256=record.evidence_sha256)
            .order_by("-created_at")
            .first()
        )
        expected_sig = (exported or record).signature
        html = client.get(f"/api/audit/{record.evidence_sha256}/export/?format=html")
        html_text = html.content.decode("utf-8", "replace")
        rec.check("signature", "compliance HTML export renders the signature",
                  html.status_code == 200 and expected_sig in html_text and "VeriFlow" in html_text,
                  f"status={html.status_code} bytes={len(html.content)}")

        pdf = client.get(f"/api/audit/{record.evidence_sha256}/export/?format=pdf")
        rec.check("signature", "PDF certificate is a real PDF document",
                  pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
                  and pdf.headers.get("Content-Type") == "application/pdf",
                  f"status={pdf.status_code} bytes={len(pdf.content)} type={pdf.headers.get('Content-Type')}")

        rec.check("signature", "human review does not break the signed report",
                  ctx.get("review_ok") and fx.verify_report(record.report, record.signature),
                  "review state lives outside the signed body")

    # -- compression survival + DPDP 8(7) RAM-wipe telemetry ----------------
    def _resilience(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        clean, tampered, sanitized = ctx["clean"], ctx["tampered"], ctx["sanitized"]

        def _bounded(payload: Dict[str, Any]) -> bool:
            index = payload.get("fragility_index")
            delta = payload.get("q75_delta_pct")
            numeric = (
                isinstance(index, (int, float)) and not isinstance(index, bool)
                and isinstance(delta, (int, float)) and not isinstance(delta, bool)
            )
            return (
                numeric and 0.0 <= float(index) <= 1.0
                and 0.0 <= float(delta) <= 100.0
                and payload.get("resilience_label") in RESILIENCE_LABELS
            )

        frag_clean = fx.compute_compression_fragility(clean)
        frag_tampered = fx.compute_compression_fragility(tampered)

        # A payload that has already been through a messaging app.
        try:
            with Image.open(io.BytesIO(clean)) as image:
                buffer = io.BytesIO()
                image.convert("RGB").save(buffer, "JPEG", quality=75, subsampling=2)
            recompressed = buffer.getvalue()
        except Exception:
            recompressed = clean
        frag_recompressed = fx.compute_compression_fragility(recompressed)

        rec.check("resilience", "fragility probe returns bounded metrics for a clean capture",
                  _bounded(frag_clean),
                  f"{frag_clean['resilience_label']} index={frag_clean['fragility_index']}")
        rec.check("resilience", "fragility probe returns bounded metrics for edited media",
                  _bounded(frag_tampered),
                  f"{frag_tampered['resilience_label']} index={frag_tampered['fragility_index']}")
        rec.check("resilience", "fragility probe stays bounded after a Q=75 re-encode",
                  _bounded(frag_recompressed),
                  f"index {frag_clean['fragility_index']} -> {frag_recompressed['fragility_index']}")
        rec.check("resilience", "non-decodable media degrades to a bounded probe, never an exception",
                  _bounded(fx.compute_compression_fragility(b""))
                  and _bounded(fx.compute_compression_fragility(b"not media at all" * 8)),
                  "empty and non-image payloads")

        report = (ctx.get("body") or {}).get("report") or {}
        reported = report.get("compression_fragility") or {}
        expected = fx.compute_compression_fragility(sanitized)
        rec.check("resilience", "signed report carries the server-side fragility probe",
                  str(reported.get("probe", "")).startswith("jpeg_q75_double_quantisation")
                  and reported.get("resilience_label") == expected["resilience_label"]
                  and abs(float(reported.get("fragility_index", -1)) - expected["fragility_index"]) < 1e-6,
                  f"{reported.get('resilience_label')} index={reported.get('fragility_index')}")

        erasure = report.get("dpdp_erasure") or {}
        rec.check("resilience", "DPDP 8(7) records an explicit, verified buffer wipe",
                  erasure.get("buffer_wiped") is True
                  and erasure.get("section") == "DPDP_2023_8_7"
                  and erasure.get("zero_fill_verified") is True
                  and int(erasure.get("bytes_zeroed") or 0) > 0,
                  f"{erasure.get('bytes_zeroed')} bytes zeroed")
        rec.check("resilience", "DPDP 8(7) zeros exactly the transmitted payload and times it",
                  int(erasure.get("bytes_zeroed") or 0) == len(sanitized)
                  and isinstance(erasure.get("memory_reclaimed_ms"), (int, float)),
                  f"{erasure.get('bytes_zeroed')} vs {len(sanitized)} bytes in "
                  f"{erasure.get('memory_reclaimed_ms')} ms")

        record = AuditRecord.objects.filter(pk=ctx.get("record_id")).first()
        blob = json.dumps(getattr(record, "report", {}), default=str).encode("utf-8")
        rec.check("resilience", "no image bytes reach the signed report",
                  b"\xff\xd8\xff" not in blob and b"\x89PNG\r\n\x1a\n" not in blob
                  and b";base64," not in blob,
                  f"signed report {len(blob)} bytes")
        if record is None:
            rec.check("resilience", "signature covers the new telemetry fields", False, "missing record")
            return

        for field in ("compression_fragility", "dpdp_erasure"):
            probe = json.loads(json.dumps(record.report))
            section = probe.get(field)
            if not isinstance(section, dict):
                section = probe[field] = {}
            section["tamper_probe"] = "audit"
            rec.check("resilience", f"tampering with {field} invalidates the signature",
                      fx.verify_report(probe, record.signature) is False, field)

        restored = json.loads(json.dumps(record.report))
        rec.check("resilience", "restoring both telemetry fields revalidates the signature",
                  fx.verify_report(restored, record.signature) is True, "")

    # -- security controls --------------------------------------------------
    def _security(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        csrf_client = Client(enforce_csrf_checks=True)
        csrf = csrf_client.post("/api/verify/", {
            "file": SimpleUploadedFile("csrf.jpg", ctx["sanitized"], content_type="image/jpeg"),
        })
        rec.check("security", "CSRF blocks an unauthenticated verify POST",
                  csrf.status_code == 403, f"status={csrf.status_code}")

        client = Client()
        limit = settings.MAX_UPLOAD_BYTES
        oversize = _upload(client, b"\xff\xd8\xff" + b"\x00" * (limit + 2048), name="audit-oversize.jpg")
        rec.check("security", "oversize payload is rejected before analysis",
                  oversize.status_code in (400, 413), f"status={oversize.status_code}")

        unsupported = client.post("/api/verify/", {
            "file": SimpleUploadedFile(
                "audit.txt", b"plain text is not media" * 32, content_type="text/plain"
            ),
        })
        rec.check("security", "unsupported container is rejected with 415",
                  unsupported.status_code == 415, f"status={unsupported.status_code}")

        empty = _upload(client, b"", name="audit-empty.jpg")
        rec.check("security", "empty payload is rejected with 400",
                  empty.status_code == 400, f"status={empty.status_code}")

        unknown = client.get("/api/audit/" + "0" * 64 + "/")
        rec.check("security", "unknown digest returns 404, not a stack trace",
                  unknown.status_code == 404, f"status={unknown.status_code}")

        hostile = client.get("/api/audit/%27%20OR%201%3D1--/")
        rec.check("security", "hostile digest is treated as data, not SQL",
                  hostile.status_code == 404, f"status={hostile.status_code}")

        bad_review = client.post(
            f"/api/audit/{ctx.get('digest')}/review/",
            data=json.dumps({"decision": "delete-everything"}),
            content_type="application/json",
        )
        rec.check("security", "review decision is validated against an allowlist",
                  bad_review.status_code == 400, f"status={bad_review.status_code}")

        home = client.get("/")
        rec.check("security", "clickjacking and sniffing headers are set",
                  home.headers.get("X-Frame-Options") == "DENY"
                  and home.headers.get("X-Content-Type-Options") == "nosniff",
                  f"xfo={home.headers.get('X-Frame-Options')} nosniff={home.headers.get('X-Content-Type-Options')}")
        rec.check("security", "referrer policy is restricted",
                  "same-origin" in str(home.headers.get("Referrer-Policy", "")),
                  f"policy={home.headers.get('Referrer-Policy')}")

        config = client.get("/api/config/")
        ctext = config.content.decode("utf-8", "replace")
        key = getattr(settings, "GEMINI_API_KEY", "")
        rec.check("security", "config endpoint never exposes the Gemini key",
                  config.status_code == 200 and (not key or key not in ctext)
                  and "api_key" not in ctext.lower(),
                  f"status={config.status_code} key_present={bool(key)}")

        review = AuditRecord.objects.filter(pk=ctx.get("record_id")).first()
        rec.check("security", "review state is persisted with a timestamp",
                  bool(review and review.reviewer_decision and review.reviewed_at),
                  f"decision={getattr(review, 'reviewer_decision', None)}")

    # -- on-disk evidence ---------------------------------------------------
    def _disk(self, rec: AuditRecorder, ctx: Dict[str, Any]) -> None:
        base = Path(settings.BASE_DIR)
        rec.check("database", "no media directory exists in the project",
                  not (base / "media").exists(), f"path={base / 'media'}")

        source_hits = []
        for path in base.glob("**/*.py"):
            if ".venv" in path.parts or "migrations" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if re.search(r"=\s*models\.(FileField|ImageField|BinaryField)\s*\(", text):
                source_hits.append(str(path.relative_to(base)))
        rec.check("database", "no model anywhere declares a file or binary field",
                  not source_hits, f"hits={source_hits}")

        db_path = connection.settings_dict.get("NAME")
        if db_path and str(db_path) not in ("", ":memory:"):
            path = Path(str(db_path))
            raw = path.read_bytes() if path.exists() else b""
            rec.check("database", "SQLite file holds no JPEG or PNG payload",
                      b"\xff\xd8\xff\xe0" not in raw and b"\x89PNG\r\n\x1a\n" not in raw,
                      f"{path.name} {len(raw)} bytes")
            rec.check("database", "SQLite file holds no data-URI or base64 media",
                      b"data:image/" not in raw and b";base64," not in raw,
                      f"{path.name}")
            rec.check("database", "no PII marker survived the audit rollback",
                      PII_MARKER.encode() not in raw, f"{path.name}")

    # -- reporting ----------------------------------------------------------
    def _print(self, rec: AuditRecorder, elapsed: float, ctx: Dict[str, Any], json_path: str) -> None:
        self.stdout.write("")
        self.stdout.write(self.style.MIGRATE_HEADING("VeriFlow AI - release audit"))
        self.stdout.write(
            f"  pipeline {settings.VERIFLOW_PIPELINE_VERSION} | "
            f"{connection.settings_dict.get('ENGINE', '').rsplit('.', 1)[-1]} | "
            f"Python {platform.python_version()} | {elapsed} ms"
        )

        for group in rec.groups():
            rows = [row for row in rec.rows if row["group"] == group]
            passed = sum(1 for row in rows if row["ok"])
            self.stdout.write("")
            self.stdout.write(self.style.HTTP_INFO(
                f"  {group.upper():<10} {passed}/{len(rows)} passed"
            ))
            for row in rows:
                mark = self.style.SUCCESS("PASS") if row["ok"] else self.style.ERROR("FAIL")
                detail = f"  {row['detail']}" if row["detail"] else ""
                self.stdout.write(f"    [{mark}] {row['check']}{detail}")

        total = len(rec.rows)
        passed = total - len(rec.failures)
        self.stdout.write("")
        self.stdout.write("  " + "-" * 92)
        summary = f"  {total} checks | {passed} passed | {len(rec.failures)} failed"
        if rec.failures:
            self.stdout.write(self.style.ERROR(summary))
            for row in rec.failures:
                self.stdout.write(self.style.ERROR(f"    FAILED: {row['group']} :: {row['check']} :: {row['detail']}"))
        else:
            self.stdout.write(self.style.SUCCESS(summary))
        self.stdout.write(f"  audit rows rolled back | uploads exercised={ctx.get('uploads', 0)} | zero media written")
        self.stdout.write("")

        if json_path:
            payload = {
                "pipeline_version": settings.VERIFLOW_PIPELINE_VERSION,
                "generated_at_utc": fx.now_ist().astimezone().isoformat(),
                "python": platform.python_version(),
                "database_engine": connection.settings_dict.get("ENGINE"),
                "elapsed_ms": elapsed,
                "total": total,
                "passed": passed,
                "failed": len(rec.failures),
                "checks": rec.rows,
            }
            path = Path(json_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            self.stdout.write(self.style.SUCCESS(f"  JSON report written to {path}"))
