"""
VeriFlow AI API views.

ZERO-RETENTION RULE: the uploaded payload is read once into memory with
``request.FILES["file"].read()`` (Django's MemoryFileUploadHandler guarantees no
temp file), analysed, and discarded when the request ends. Nothing is written to
MEDIA_ROOT, never to STATIC, and no FileField exists anywhere in the project.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from . import forensics as fx
from . import health as health_probes
from . import reporting
from .models import AuditRecord

logger = logging.getLogger("veriflow")


def _json_error(message: str, status: int, **extra: Any) -> JsonResponse:
    payload = {"ok": False, "error": message, **extra}
    return JsonResponse(payload, status=status)


@require_GET
def index(request):
    return render(request, "index.html", {
        "workflows": fx.WORKFLOWS,
        "max_upload_mb": round(settings.MAX_UPLOAD_BYTES / (1024 * 1024), 1),
        "pipeline_version": settings.VERIFLOW_PIPELINE_VERSION,
        "model": settings.GEMINI_MODEL,
        "key_present": bool(settings.GEMINI_API_KEY),
    })


@require_GET
def api_config(request):
    """Lets the UI show engine availability without leaking the key."""
    return JsonResponse({
        "ok": True,
        "model": settings.GEMINI_MODEL,
        "gemini_available": bool(settings.GEMINI_API_KEY),
        "demo_mode_supported": True,
        "max_upload_bytes": settings.MAX_UPLOAD_BYTES,
        "accepted_mimes": sorted(fx.ALLOWED_MIMES),
        "pipeline_version": settings.VERIFLOW_PIPELINE_VERSION,
        "audit_key_id": settings.VERIFLOW_AUDIT_KEY_ID,
    })


def _parse_metadata(raw: str) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        logger.info("Client metadata was not valid JSON; continuing without it")
    return {}


@require_POST
def api_verify(request):
    started = time.perf_counter()
    stages = []

    # ---- Stage 1/2: secure ingestion (client MIME already validated) ---------
    upload = request.FILES.get("file")
    if upload is None:
        return _json_error(
            "No media received. Attach a sample to run the forensic pipeline.",
            400,
        )

    # Mutable on purpose: DPDP Act 2023 §8(7) zeroes this buffer in place.
    data = bytearray(upload.read())  # RAM only
    size = len(data)
    if size == 0:
        return _json_error("Empty payload rejected.", 400)
    if size > settings.MAX_UPLOAD_BYTES:
        return _json_error("Payload exceeds the 12 MiB ingestion guard.", 413)

    declared_mime = upload.content_type or ""
    kind, mime = fx.sniff_kind(data, declared_mime)
    if kind == "unknown":
        return _json_error(
            "Unsupported container. Supply an image, video or audio sample.",
            415,
            detected_mime=mime,
        )

    workflow = (request.POST.get("workflow") or fx.WORKFLOWS[0]).strip()
    if workflow not in fx.WORKFLOWS:
        workflow = fx.WORKFLOWS[0]

    demo_requested = (request.POST.get("demo_mode") or "").lower() in ("1", "true", "on", "yes")
    # Allowlist before anything is scored or persisted: free-text EXIF (Artist,
    # UserComment, GPS) must never enter the audit record.
    client_meta = fx.sanitize_client_metadata(_parse_metadata(request.POST.get("metadata") or ""))
    # Witness receipt custody: only a 16-char hex 8x8 luma block hash (or the
    # explicit non-image marker) may enter the signed report.
    perceptual_luma = fx.sanitize_perceptual_luma(request.POST.get("perceptual_luma_64"))

    payload_digest = fx.sha256_hex(data)
    client_payload_digest = (request.POST.get("payload_sha256") or "").strip().lower()
    client_evidence_digest = (request.POST.get("client_sha256") or "").strip().lower()

    # Integrity means: the browser told us the digest of the bytes it transmitted
    # and our own hash of those bytes agrees. Without that proof we never adopt a
    # client-supplied custody digest — a caller must not be able to plant an
    # arbitrary 64-hex value as the canonical evidence identifier.
    integrity_verified = bool(client_payload_digest) and client_payload_digest == payload_digest
    if integrity_verified and len(client_evidence_digest) == 64 and all(
        c in "0123456789abcdef" for c in client_evidence_digest
    ):
        evidence_digest = client_evidence_digest
        evidence_digest_source = "client-custody (browser Web Crypto)"
    else:
        evidence_digest = payload_digest
        evidence_digest_source = "server (payload as received)"

    stages.append({
        "id": 2,
        "label": "Secure Ingestion",
        "status": "complete",
        "detail": f"{kind} · {size:,} bytes held in RAM · MIME {mime}",
    })

    # ---- Stages 3-5: metadata sandbox echo, forensic engine, risk fusion -----
    # analyze_media() is the single shared implementation used by this view and
    # by `manage.py run_benchmarks`, so benchmark numbers describe production.
    analysis = fx.analyze_media(
        data,
        digest=payload_digest,
        kind=kind,
        mime=mime,
        workflow=workflow,
        client_meta=client_meta,
        demo=demo_requested,
    )
    server_meta = analysis["server_meta"]
    metadata_analysis = analysis["metadata_analysis"]
    forensic = analysis["forensic"]
    diagnostic = analysis["forensic_diagnostic"]
    fusion = analysis["fusion"]
    findings = analysis["findings"]
    compression_fragility = analysis["compression_fragility"]

    # DPDP 2023 §8(7): this is the only copy of the media. Zero it, prove the
    # zero-fill, release it and collect BEFORE anything is signed or persisted,
    # so the reclamation timestamp is itself covered by the HMAC signature.
    dpdp_erasure = fx.wipe_media_buffer(data)

    stages.append({
        "id": 3,
        "label": "Privacy Sandbox",
        "status": "complete" if integrity_verified else "warning",
        "detail": (
            f"Browser digest matched · metadata anomaly {metadata_analysis['score']}/100"
            if integrity_verified
            else "Digest mismatch between browser and server payload"
        ),
        "duration_ms": analysis["metadata_ms"],
    })

    if diagnostic.get("fallback"):
        transport_note = f"{diagnostic.get('status')} → heuristic fallback"
    elif diagnostic.get("status") == "live":
        transport_note = f"live · {diagnostic.get('latency_ms')} ms"
    else:
        transport_note = str(diagnostic.get("status") or "unknown")
    stages.append({
        "id": 4,
        "label": "Multimodal Forensic Engine",
        "status": "complete",
        "detail": (
            f"{forensic['engine']} · likelihood {forensic['synthetic_likelihood']}/100 · {transport_note}"
            f" · survival {compression_fragility['resilience_label']}"
        ),
        "duration_ms": analysis["engine_ms"],
    })

    stages.append({
        "id": 5,
        "label": "Risk Fusion",
        "status": "complete",
        "detail": f"Risk {fusion['risk_score']}/100 · ambiguity {fusion['ambiguity_index']}",
        "duration_ms": analysis["fusion_ms"],
    })

    # ---- Stage 6: signed audit report --------------------------------------
    t = time.perf_counter()
    created = fx.now_ist()
    report: Dict[str, Any] = {
        "schema": "veriflow.audit/v1",
        "pipeline_version": settings.VERIFLOW_PIPELINE_VERSION,
        "audit_key_id": settings.VERIFLOW_AUDIT_KEY_ID,
        "issued_at_ist": fx.format_ist(created),
        "issued_at_iso": created.isoformat(),
        "workflow": workflow,
        "subject": {
            "evidence_sha256": evidence_digest,
            "evidence_digest_source": evidence_digest_source,
            "payload_sha256": payload_digest,
            "perceptual_luma_64": perceptual_luma,
            "integrity_verified": integrity_verified,
            "media_kind": kind,
            "media_mime": mime,
            "media_bytes": size,
        },
        "risk": fusion,
        "forensic_engine": {
            "model": forensic.get("model") or (
                settings.GEMINI_MODEL
                if forensic["engine"].startswith("gemini")
                else forensic["engine"]
            ),
            "demo_mode": bool(forensic.get("demo")),
            "transport": diagnostic,
            "summary": forensic.get("summary", ""),
            "confidence": forensic.get("confidence", 0),
            "indicators": forensic.get("indicators", {}),
        },
        "metadata_analysis": {
            "score": metadata_analysis["score"],
            "signals": metadata_analysis["signals"],
            "tags": metadata_analysis["tags"],
        },
        "compression_fragility": compression_fragility,
        "dpdp_erasure": dpdp_erasure,
        "findings": findings,
        "retention": {
            "raw_media_retained": False,
            "biometric_template_retained": False,
            "pii_fields_redacted": True,
            "ram_buffer_wipe": {
                "section": dpdp_erasure["section"],
                "bytes_zeroed": dpdp_erasure["bytes_zeroed"],
                "verified": dpdp_erasure["zero_fill_verified"],
            },
            "stored_locally": ["sha256 digests", "scores", "verdict", "findings", "signature"],
            "metadata_policy": (
                "allowlist: device provenance only (Artist/UserComment/GPS values "
                "are never persisted, even if a client sends them)"
            ),
            "jurisdiction_note": "DPDP Act 2023 aligned: no raw media or biometric identifiers persisted.",
        },
    }
    report["signature"] = fx.sign_report(report)
    stages.append({
        "id": 6,
        "label": "Signed Audit Report",
        "status": "complete",
        "detail": f"HMAC-SHA256 {report['signature'][:16]}… · zero raw media retained",
        "duration_ms": round((time.perf_counter() - t) * 1000, 1),
    })

    record = AuditRecord.objects.create(
        evidence_sha256=evidence_digest,
        payload_sha256=payload_digest,
        integrity_verified=integrity_verified,
        media_kind=kind,
        media_mime=mime,
        media_bytes=size,
        workflow=workflow,
        risk_score=fusion["risk_score"],
        verdict=fusion["verdict"],
        engine=forensic["engine"],
        fusion=fusion,
        evidence={"findings": findings, "summary": forensic.get("summary", ""),
                  "indicators": forensic.get("indicators", {})},
        metadata_summary={"client": client_meta, "server": server_meta,
                          "score": metadata_analysis["score"],
                          "signals": metadata_analysis["signals"]},
        report=report,
        signature=report["signature"],
        pipeline_version=settings.VERIFLOW_PIPELINE_VERSION,
        created_at_ist=report["issued_at_ist"],
    )

    logger.info(
        "verify digest=%s verdict=%s score=%s engine=%s raw_retained=false",
        payload_digest[:12], fusion["verdict"], fusion["risk_score"], forensic["engine"],
    )

    # Explicitly drop the only copy of the media bytes.
    del data, upload

    return JsonResponse({
        "ok": True,
        "audit_id": record.id,
        "audit_url": f"/api/audit/{evidence_digest}/",
        "stages": stages,
        "report": report,
        "findings": findings,
        "verdict": fusion["verdict"],
        "risk_score": fusion["risk_score"],
        "signature": report["signature"],
        "demo_mode": bool(forensic.get("demo")),
        "engine": forensic["engine"],
        "server_elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    })


@require_GET
def api_audit(request, digest: str):
    digest = digest.strip().lower()
    record = (
        AuditRecord.objects.filter(evidence_sha256=digest).order_by("-created_at").first()
        or AuditRecord.objects.filter(payload_sha256=digest).order_by("-created_at").first()
    )
    if record is None:
        return _json_error("No audit record for that digest.", 404, digest=digest)

    signature_valid = fx.verify_report(record.report, record.signature)
    return JsonResponse({
        "ok": True,
        "audit": {
            "id": record.id,
            "evidence_sha256": record.evidence_sha256,
            "payload_sha256": record.payload_sha256,
            "integrity_verified": record.integrity_verified,
            "workflow": record.workflow,
            "media_kind": record.media_kind,
            "media_mime": record.media_mime,
            "media_bytes": record.media_bytes,
            "risk_score": record.risk_score,
            "verdict": record.verdict,
            "engine": record.engine,
            "created_at_ist": record.created_at_ist,
            "reviewer_decision": record.reviewer_decision,
            "reviewer_note": record.reviewer_note,
            "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
        },
        "signature": record.signature,
        "signature_valid": signature_valid,
        "report": record.report,
    })


@require_POST
def api_review(request, digest: str):
    digest = digest.strip().lower()
    record = AuditRecord.objects.filter(evidence_sha256=digest).order_by("-created_at").first()
    if record is None:
        return _json_error("No audit record for that digest.", 404, digest=digest)

    try:
        body = json.loads(request.body or "{}")
    except Exception:
        body = {}

    decision = str(body.get("decision", "")).strip().lower()
    allowed = {"approve": "APPROVED", "flag": "FLAGGED_FOR_MANUAL_KYC", "escalate": "ESCALATED"}
    if decision not in allowed:
        return _json_error("Decision must be one of: approve, flag, escalate.", 400)

    note = str(body.get("note", ""))[:800]
    record.reviewer_decision = allowed[decision]
    record.reviewer_note = note
    record.reviewed_at = timezone.now()
    record.save(update_fields=["reviewer_decision", "reviewer_note", "reviewed_at"])

    logger.info("review digest=%s decision=%s", digest[:12], record.reviewer_decision)
    return JsonResponse({
        "ok": True,
        "digest": record.evidence_sha256,
        "decision": record.reviewer_decision,
        "note": record.reviewer_note,
        "reviewed_at": record.reviewed_at.isoformat(),
        "verdict": record.verdict,
        "risk_score": record.risk_score,
    })


def _find_record(digest: str):
    digest = (digest or "").strip().lower()
    return (
        AuditRecord.objects.filter(evidence_sha256=digest).order_by("-created_at").first()
        or AuditRecord.objects.filter(payload_sha256=digest).order_by("-created_at").first()
    )


@require_GET
def api_audit_export(request, digest: str):
    """
    Export the compliance certificate for an audit record.

    ``?format=html`` (default) returns a standalone, printable document suitable
    for a compliance officer or judge. ``?format=pdf`` streams a PDF generated in
    process without ReportLab/WeasyPrint or a headless browser.

    The signature is re-verified from the stored report on every export; a
    modified record is exported with an explicit INVALID banner rather than being
    silently trusted.
    """
    record = _find_record(digest)
    if record is None:
        return _json_error("No audit record for that digest.", 404, digest=digest)

    signature_valid = fx.verify_report(record.report, record.signature)
    review = reporting.review_summary(record)
    fmt = (request.GET.get("format") or "html").strip().lower()

    if fmt == "pdf":
        pdf = reporting.build_certificate_pdf(record.report, signature_valid, review)
        response = HttpResponse(pdf, content_type="application/pdf")
        response["Content-Length"] = str(len(pdf))
        response["Content-Disposition"] = (
            f'inline; filename="veriflow-certificate-{record.evidence_sha256[:12]}.pdf"'
        )
        logger.info("export pdf digest=%s valid=%s bytes=%d",
                    record.evidence_sha256[:12], signature_valid, len(pdf))
        return response

    if fmt not in ("html", ""):
        return _json_error("Supported export formats: html, pdf.", 400, requested=fmt)

    context = {
        "cert": reporting.render_blocks(record.report, signature_valid, review),
        "audit": record,
    }
    return render(request, "audit_export.html", context)


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


@require_GET
def health(request):
    """
    Liveness probe for container/PaaS orchestrators.

    Returns JSON in every case. 200 = process healthy (possibly degraded, e.g. no
    Gemini key); 503 = structurally unhealthy (database, memory, storage or audit
    store failing) so the instance can be restarted or removed from rotation.
    ``?deep=1`` adds an opt-in Gemini reachability check.
    """
    report = health_probes.collect_health(deep=_truthy(request.GET.get("deep")))
    response = JsonResponse(
        report, status=200 if report["status"] != "unhealthy" else 503
    )
    response["Cache-Control"] = "no-store"
    return response


@require_GET
def readiness(request):
    """Readiness probe: proves DB writability and RAM headroom, else 503."""
    report = health_probes.collect_readiness()
    response = JsonResponse(report, status=200 if report["ready"] else 503)
    response["Cache-Control"] = "no-store"
    return response
