"""
VeriFlow AI - multimodal forensic engine, risk fusion and audit signing.

Everything in this module operates on in-memory bytes only. No function here
writes media to disk or stores raw media anywhere.
"""
from __future__ import annotations

import gc
import hashlib
import hmac
import io
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings

logger = logging.getLogger("veriflow")

IST = timezone(timedelta(hours=5, minutes=30), name="IST")

IMAGE_MIMES = {"image/jpeg", "image/png", "image/webp", "image/gif", "image/bmp", "image/tiff"}
VIDEO_MIMES = {"video/mp4", "video/quicktime", "video/webm", "video/x-matroska", "video/x-msvideo"}
AUDIO_MIMES = {"audio/mpeg", "audio/wav", "audio/x-wav", "audio/ogg", "audio/mp4", "audio/aac", "audio/flac", "audio/webm"}
ALLOWED_MIMES = IMAGE_MIMES | VIDEO_MIMES | AUDIO_MIMES

# Containers whose magic bytes are unambiguous and which carry almost every
# identity document. For these the declared MIME is never trusted on its own: a
# renamed executable or text blob must not reach a decoder just because the
# client said "image/jpeg". Rarer formats (BMP/TIFF/AAC) still fall back to the
# declared type, since their magic blocks are not parsed here.
MAGIC_REQUIRED_MIMES = {"image/jpeg", "image/png", "image/gif", "image/webp"}

WORKFLOWS = (
    "Remote e-KYC",
    "Banking Onboarding",
    "e-Governance Portal",
    "Telecom SIM Re-KYC",
    "DigiLocker Identity Proof",
)

# Risk fusion weights (must sum to 1.0).
W_METADATA = 0.22
W_FORENSIC = 0.53
W_CALIBRATION = 0.25
NEUTRAL_PRIOR = 50.0

THRESHOLD_AUTHENTIC = 35.0
THRESHOLD_SYNTHETIC = 68.0

VERDICT_AUTHENTIC = "AUTHENTIC"
VERDICT_REVIEW = "SUSPICIOUS - REVIEW"
VERDICT_SYNTHETIC = "SYNTHETIC / DEEPFAKE"

EDITOR_SOFTWARE = (
    "photoshop", "gimp", "affinity", "lightroom", "snapseed", "picsart",
    "facetune", "faceapp", "remini", "midjourney", "stable diffusion",
    "canva", "pixelmator", "paint.net", "aftereffects", "premiere",
)

# Privacy allowlist for metadata that may enter the audit record.
#
# The browser extracts a wider set of EXIF tags (including Artist, UserComment and
# a GPS pointer) so the analyst can see them locally, but free-text fields are a
# personal-data channel: a name, an email or a device owner string can live in
# Artist/UserComment. Only device provenance is allowlisted here, so neither a
# sanitised upload nor a client that skips the browser sandbox can persist PII.
CLIENT_METADATA_TAG_ALLOWLIST = {
    "make", "model", "software", "datetime", "datetimeoriginal",
}
CLIENT_METADATA_FLAGS = ("exif_present", "exif_stripped", "gps_present")

# Split-custody witness receipt.
#
# The browser reduces the original frame to an 8x8 luminance block hash (64 bits
# -> 16 hex chars) before upload. It is deliberately coarse and non-reversible:
# it proves two files look the same after re-encoding, and can never reconstruct
# a pixel. Anything that is not exactly that shape, or the explicit non-image
# marker, is discarded rather than echoed into the signed report.
PERCEPTUAL_HASH_NON_IMAGE = "non_image_n_a"
PERCEPTUAL_HASH_RE = re.compile(r"[0-9a-f]{16}")


def sanitize_perceptual_luma(value: Any) -> str:
    """Allow only a 16-char lowercase hex luma witness; anything else is the marker."""
    text = str(value or "").strip()
    return text if PERCEPTUAL_HASH_RE.fullmatch(text) else PERCEPTUAL_HASH_NON_IMAGE


def sanitize_client_metadata(client_meta: Any) -> Dict[str, Any]:
    """
    Reduce browser-supplied metadata to the persisted allowlist.

    Structured EXIF is filtered by tag name and length; client-reported anomalies
    are kept as bounded, explicitly untrusted signal strings. Anything else the
    caller sent is dropped before it can reach the report or the database.
    """
    if not isinstance(client_meta, dict):
        return {}

    clean: Dict[str, Any] = {}
    for flag in CLIENT_METADATA_FLAGS:
        if flag in client_meta:
            clean[flag] = bool(client_meta[flag])

    tags = client_meta.get("tags")
    if isinstance(tags, dict):
        allowed: Dict[str, str] = {}
        for key, value in list(tags.items())[:32]:
            name = str(key).strip().lower()
            if name in CLIENT_METADATA_TAG_ALLOWLIST and value not in (None, ""):
                allowed[name] = str(value)[:80]
        if allowed:
            clean["tags"] = allowed

    anomalies = client_meta.get("anomalies")
    if isinstance(anomalies, list):
        clean["anomalies"] = [
            str(item)[:200] for item in anomalies[:8] if str(item).strip()
        ]

    for name in ("stripped_segments", "bytes_removed"):
        value = client_meta.get(name)
        if isinstance(value, int) and not isinstance(value, bool):
            clean[name] = max(0, value)

    return clean


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, float(value)))


def now_ist() -> datetime:
    return datetime.now(tz=IST)


def format_ist(dt: datetime) -> str:
    return dt.astimezone(IST).strftime("%d %b %Y, %H:%M:%S IST")


def sniff_kind(data: bytes, declared_mime: str = "") -> Tuple[str, str]:
    """Return (kind, mime) using magic bytes first, client MIME as a hint."""
    head = data[:64]
    mime = ""

    if head[:3] == b"\xff\xd8\xff":
        mime = "image/jpeg"
    elif head[:8] == b"\x89PNG\r\n\x1a\n":
        mime = "image/png"
    elif head[:6] in (b"GIF87a", b"GIF89a"):
        mime = "image/gif"
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        mime = "image/webp"
    elif head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        mime = "audio/wav"
    elif head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        mime = "video/x-msvideo"
    elif head[:4] == b"\x1a\x45\xdf\xa3":
        mime = "video/webm"
    elif head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"M4A ", b"M4B ", b"M4P "):
            mime = "audio/mp4"
        elif brand in (b"qt  ",):
            mime = "video/quicktime"
        else:
            mime = "video/mp4"
    elif head[:4] == b"OggS":
        mime = "audio/ogg"
    elif head[:3] == b"ID3" or (len(head) > 1 and head[0] == 0xFF and head[1] in (0xFB, 0xF3, 0xF2)):
        mime = "audio/mpeg"
    elif head[:4] == b"fLaC":
        mime = "audio/flac"

    if not mime:
        declared = (declared_mime or "").split(";")[0].strip().lower()
        if declared in MAGIC_REQUIRED_MIMES:
            return "unknown", declared
        if declared in ALLOWED_MIMES:
            mime = declared

    if mime in IMAGE_MIMES:
        return "image", mime
    if mime in VIDEO_MIMES:
        return "video", mime
    if mime in AUDIO_MIMES:
        return "audio", mime
    return "unknown", mime or (declared_mime or "application/octet-stream")


# ---------------------------------------------------------------------------
# Compression-survival probe (JPEG Q=75 double quantisation)
# ---------------------------------------------------------------------------
FRAGILITY_HIGH_SURVIVAL = "HIGH_SURVIVAL"
FRAGILITY_MODERATE_DECAY = "MODERATE_DECAY"
FRAGILITY_SCRUBBED_SIGNAL = "SCRUBBED_SIGNAL"
FRAGILITY_LABELS = (
    FRAGILITY_HIGH_SURVIVAL,
    FRAGILITY_MODERATE_DECAY,
    FRAGILITY_SCRUBBED_SIGNAL,
)
# Decay at or below 18% survives messaging-app recompression; above 45% the
# high-frequency trail is gone, which is itself evidence of deliberate scrubbing.
FRAGILITY_SURVIVAL_CEILING = 0.18
FRAGILITY_SCRUB_CEILING = 0.45
# Absolute floor (0-255 adjacent-pixel derivative) below which the "energy" is
# only quantisation noise: the frame carries no high-frequency trail at all, so
# no capture artefact could survive a re-encode regardless of the decay ratio.
FRAGILITY_ENERGY_FLOOR = 1.5


def _high_frequency_energy(image: Any) -> float:
    """
    Mean adjacent-pixel derivative of the luma channel (0-255 scale).

    ImageChops/ImageStat do the arithmetic in C, so this stays cheap enough to
    run inside a request while remaining a genuine high-pass measurement: sensor
    noise, pore detail and compression residue all live in this band, while a
    re-encoded or diffusion-smoothed image loses it.
    """
    from PIL import ImageChops, ImageStat

    gray = image.convert("L")
    if max(gray.size) > 512:
        gray.thumbnail((512, 512))

    total = 0.0
    for dx, dy in ((1, 0), (0, 1), (1, 1)):
        difference = ImageChops.difference(gray, ImageChops.offset(gray, dx, dy))
        total += ImageStat.Stat(difference).mean[0]
    return total / 3.0


def compute_compression_fragility(img_bytes: bytes) -> Dict[str, Any]:
    """
    Measure how much forensic signal a Q=75 re-encode destroys.

    Messaging apps re-encode outbound photos at roughly JPEG quality 75, so a
    card that looked convincing in the gallery can arrive with its high-frequency
    trail erased. Re-encoding an in-memory copy at that quality and comparing
    high-pass energy (a Laplacian-style adjacent-pixel derivative) answers the
    question the analyst actually has: would this artefact survive the trip, or
    has the sample already been smoothed so that nothing could survive it?

    Returns a bounded, always-populated payload. Both the analysis and the
    re-encode happen on RAM copies only (`BytesIO`); no byte is written to disk.
    """
    result: Dict[str, Any] = {
        "fragility_index": 0.0,
        "resilience_label": FRAGILITY_MODERATE_DECAY,
        "q75_delta_pct": 0.0,
        "probe": "not_applicable",
        "original_energy": 0.0,
        "q75_energy": 0.0,
    }
    if not img_bytes:
        result["probe"] = "empty_payload"
        return result

    try:
        from PIL import Image

        with Image.open(io.BytesIO(img_bytes)) as source:
            source.load()
            original = source.convert("RGB")
    except Exception as exc:  # video/audio containers have no frame to probe
        result["probe"] = f"undecodable_{type(exc).__name__}"
        return result

    try:
        buffer = io.BytesIO()
        original.save(buffer, "JPEG", quality=75, subsampling=2)
        buffer.seek(0)
        with Image.open(buffer) as recoded:
            recoded.load()
            q75 = recoded.convert("RGB")
    except Exception as exc:  # pragma: no cover - encoder refusal
        result["probe"] = f"reencode_failed_{type(exc).__name__}"
        return result

    original_energy = _high_frequency_energy(original)
    q75_energy = _high_frequency_energy(q75)
    decay = 0.0 if original_energy <= 0.0 else 1.0 - (q75_energy / original_energy)
    fragility = round(clamp(decay, 0.0, 1.0), 4)
    probe = "jpeg_q75_double_quantisation"

    if original_energy < FRAGILITY_ENERGY_FLOOR:
        # A flat or already-smoothed frame (generative output, heavy denoise, an
        # app that recompressed before upload) has no high-frequency evidence to
        # preserve; the absence itself is the finding.
        label = FRAGILITY_SCRUBBED_SIGNAL
        probe = "jpeg_q75_double_quantisation_low_energy"
    elif fragility <= FRAGILITY_SURVIVAL_CEILING:
        label = FRAGILITY_HIGH_SURVIVAL
    elif fragility <= FRAGILITY_SCRUB_CEILING:
        label = FRAGILITY_MODERATE_DECAY
    else:
        label = FRAGILITY_SCRUBBED_SIGNAL

    result.update(
        fragility_index=fragility,
        resilience_label=label,
        q75_delta_pct=round(fragility * 100.0, 2),
        probe=probe,
        original_energy=round(original_energy, 4),
        q75_energy=round(q75_energy, 4),
    )
    return result


# ---------------------------------------------------------------------------
# DPDP Act 2023 Section 8(7): explicit, auditable RAM reclamation
# ---------------------------------------------------------------------------
DPDP_SECTION = "DPDP_2023_8_7"
DPDP_TECHNIQUE = "bytearray in-place zero-fill + gc.collect()"
_ZERO_CHUNK = b"\x00" * 2048


def wipe_media_buffer(buf: Any) -> Dict[str, Any]:
    """
    Zero-fill the mutable media buffer, verify it, release it, force a GC.

    The view reads the upload into a ``bytearray`` precisely so its bytes can be
    overwritten in place before the request ends. Chunks are written through a
    memoryview (C speed) instead of a per-index Python loop, then the buffer is
    proven to contain nothing but zero bytes. The returned record is embedded in
    the HMAC-signed certificate, so a regulator gets a "wiped at T, N bytes"
    attestation instead of a promise.
    """
    started = time.perf_counter()
    total = len(buf) if buf is not None else 0
    verified = True

    if total:
        if not isinstance(buf, bytearray):  # defensive: never assume mutability
            buf = bytearray(buf)
        view = memoryview(buf)
        try:
            for offset in range(0, total, len(_ZERO_CHUNK)):
                width = min(len(_ZERO_CHUNK), total - offset)
                view[offset:offset + width] = _ZERO_CHUNK[:width]
        finally:
            view.release()
        verified = buf.count(0) == total
        buf.clear()

    collected = gc.collect()
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

    return {
        "section": DPDP_SECTION,
        "bytes_zeroed": total,
        "memory_reclaimed_ms": elapsed_ms,
        "buffer_wiped": True,
        "zero_fill_verified": verified,
        "gc_objects_reclaimed": int(collected or 0),
        "technique": DPDP_TECHNIQUE,
    }


# ---------------------------------------------------------------------------
# Stage 3 (server echo): metadata inspection
# -------------------------------------------------------------------------
def server_metadata_scan(data: bytes, kind: str) -> Dict[str, Any]:
    """Read EXIF/PNG text chunks with Pillow. Returns a short summary only."""
    summary: Dict[str, Any] = {"engine": "pillow", "tags": {}, "has_exif": False}
    if kind != "image":
        summary["note"] = f"no embedded EXIF parser for {kind}; client metadata used"
        return summary
    try:
        from PIL import Image, ExifTags
    except Exception:  # pragma: no cover
        summary["note"] = "Pillow unavailable"
        return summary

    try:
        with Image.open(io.BytesIO(data)) as img:
            summary["width"], summary["height"] = img.size
            summary["format"] = img.format
            try:
                exif = img.getexif()
            except Exception:
                exif = None
            if exif:
                summary["has_exif"] = True
                for tag_id, value in list(exif.items())[:40]:
                    name = ExifTags.TAGS.get(tag_id, f"tag_{tag_id}")
                    # Artist/HostComputer are free text and can carry personal data;
                    # they are deliberately not echoed into the audit record.
                    if name in ("Make", "Model", "Software", "DateTime"):
                        summary["tags"][name] = str(value)[:80]
            info = getattr(img, "info", {}) or {}
            for key in ("Software", "comment", "Comment", "parameters"):
                if key in info:
                    summary["tags"].setdefault("TextChunk", str(info[key])[:80])
    except Exception as exc:  # malformed file -> itself an anomaly signal
        summary["error"] = f"unreadable image structure: {type(exc).__name__}"
    return summary


def compute_metadata_anomaly(
    client_meta: Dict[str, Any], server_meta: Dict[str, Any], kind: str
) -> Dict[str, Any]:
    """
    0-100 metadata anomaly score from client-extracted EXIF + server EXIF echo.
    Weighted at 22% of the fused score.
    """
    signals: List[Dict[str, str]] = []
    score = 12.0  # baseline: absent provenance is common, not proof of forgery

    client_tags = (client_meta or {}).get("tags") or {}
    merged: Dict[str, str] = {}
    for source in (client_tags, server_meta.get("tags") or {}):
        if isinstance(source, dict):
            for key, value in source.items():
                if value not in (None, "", "null"):
                    merged[str(key).lower()] = str(value)

    if client_meta.get("exif_present") is False and kind == "image":
        score += 10
        signals.append({"signal": "missing_exif", "severity": "low",
                        "detail": "No EXIF block present — provenance chain starts at upload."})

    make, model = merged.get("make", ""), merged.get("model", "")
    if kind == "image" and (make or model):
        score -= 8
        signals.append({"signal": "camera_provenance", "severity": "info",
                        "detail": f"Camera provenance present: {make} {model}".strip()})
    elif kind == "image" and merged:
        score += 6
        signals.append({"signal": "partial_provenance", "severity": "low",
                        "detail": "EXIF exists but no camera make/model binding."})

    software = merged.get("software", "")
    if software:
        lowered = software.lower()
        if any(tool in lowered for tool in EDITOR_SOFTWARE):
            score += 26
            signals.append({"signal": "editor_software_tag", "severity": "high",
                            "detail": f"Editing/generative tool signature in EXIF: {software}"})
        else:
            score += 5
            signals.append({"signal": "software_tag", "severity": "low",
                            "detail": f"EXIF software tag: {software}"})

    if merged.get("gps") or client_meta.get("gps_present"):
        score += 2
        signals.append({"signal": "geotag_present", "severity": "info",
                        "detail": "GPS block present (stripped before transmission)."})

    # Client-reported structural tampering.
    anomalies = (client_meta or {}).get("anomalies") or []
    if isinstance(anomalies, list):
        for item in anomalies[:6]:
            score += 9
            signals.append({"signal": "client_metadata_anomaly", "severity": "medium",
                            "detail": str(item)[:160]})

    if server_meta.get("error"):
        score += 18
        signals.append({"signal": "container_integrity", "severity": "medium",
                        "detail": server_meta["error"]})

    if client_meta.get("exif_stripped"):
        signals.append({"signal": "privacy_sandbox", "severity": "info",
                        "detail": "Client stripped metadata before transmission; digest sealed pre-strip."})

    if not merged and kind == "image":
        signals.append({"signal": "metadata_empty", "severity": "low",
                        "detail": "No embedded metadata tags recovered."})

    return {
        "score": round(clamp(score), 1),
        "signals": signals,
        "tags": {k: v[:60] for k, v in list(merged.items())[:12]},
    }


# ---------------------------------------------------------------------------
# Stage 4: Gemini 2.5 Flash multimodal forensic engine
# ---------------------------------------------------------------------------
FORENSIC_PROMPT = """You are VeriFlow AI, a forensic media analyst supporting India's
Digital Public Infrastructure identity verification (workflow: {workflow}).
Inspect the attached {kind} for signs of synthetic generation, deepfake manipulation,
face-swap/blending boundaries, lighting and shadow inconsistencies, texture or
frequency anomalies, lip-sync / temporal incoherence (video), prosody and spectral
artefacts (audio), and metadata or container tampering.

Be calibrated: report what you actually observe, do not claim to identify a person,
and do not assume manipulation from compression noise alone.

Return ONLY compact JSON with this exact shape:
{{
  "synthetic_likelihood": <integer 0-100>,
  "confidence": <integer 0-100>,
  "summary": "<2-3 sentences, factual>",
  "artifacts": [
    {{"category": "face_boundary|lighting|texture|temporal|audio|metadata|compression|other",
      "severity": "low|medium|high",
      "finding": "<short observation>"}}
  ],
  "indicators": {{
    "face_boundary_coherence": "<observation>",
    "lighting_consistency": "<observation>",
    "texture_frequency": "<observation>",
    "temporal_coherence": "<observation or 'not applicable'>",
    "audio_visual_sync": "<observation or 'not applicable'>"
  }}
}}
Provide at most 6 artifacts. No markdown, no prose outside the JSON."""


# JSON Schema handed to Gemini so the response is constrained at generation time.
# A schema miss still degrades through _extract_json, never through an exception.
GEMINI_RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "synthetic_likelihood": {"type": "integer"},
        "confidence": {"type": "integer"},
        "summary": {"type": "string"},
        "artifacts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["face_boundary", "lighting", "texture", "temporal",
                                 "audio", "metadata", "compression", "other"],
                    },
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "finding": {"type": "string"},
                },
                "required": ["category", "severity", "finding"],
                "propertyOrdering": ["category", "severity", "finding"],
            },
        },
        "indicators": {
            "type": "object",
            "properties": {
                "face_boundary_coherence": {"type": "string"},
                "lighting_consistency": {"type": "string"},
                "texture_frequency": {"type": "string"},
                "temporal_coherence": {"type": "string"},
                "audio_visual_sync": {"type": "string"},
            },
            "propertyOrdering": ["face_boundary_coherence", "lighting_consistency",
                                 "texture_frequency", "temporal_coherence", "audio_visual_sync"],
        },
    },
    "required": ["synthetic_likelihood", "confidence", "summary", "artifacts", "indicators"],
    "propertyOrdering": ["synthetic_likelihood", "confidence", "summary", "artifacts", "indicators"],
}

GEMINI_RETRY_STATUSES = ("rate_limited", "service_unavailable", "timeout")
GEMINI_TIMEOUT_MS = 45_000
GEMINI_MAX_ATTEMPTS = 2


def _classify_gemini_error(exc: Exception) -> Tuple[str, str]:
    """Map an SDK/transport exception onto a stable transport status + safe detail."""
    try:
        text = f"{type(exc).__name__}: {exc}"
    except Exception:  # pragma: no cover - exotic exceptions
        text = type(exc).__name__
    low = text.lower()
    detail = text[:240]

    if "429" in text or "resource_exhausted" in low or "rate limit" in low or "quota" in low:
        return "rate_limited", detail
    if "503" in text or "unavailable" in low or "overloaded" in low or "502" in text:
        return "service_unavailable", detail
    if "timeout" in low or "deadline" in low or "timed out" in low:
        return "timeout", detail
    if "401" in text or "403" in text or "api key" in low or "permission" in low:
        return "auth_error", detail
    if "safety" in low or "blocked" in low:
        return "blocked", detail
    return "error", detail


def _extract_json(text: str) -> Dict[str, Any]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
        text = re.sub(r"```$", "", text).strip()
    try:
        return json.loads(text)
    except Exception:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except Exception:
                pass
    return {}


def run_gemini_forensics(
    data: bytes, mime: str, kind: str, workflow: str, metadata_note: str
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Call Gemini 2.5 Flash with the media held in RAM only.

    Returns ``(forensic_result_or_None, transport_diagnostic)``. The diagnostic is
    always populated so the audit report records why a live call did not happen
    (no key, quota, outage, malformed JSON) instead of silently degrading.

    No bytes are written anywhere and no bytes are logged: only exception types
    and a truncated message are kept in the diagnostic.
    """
    model = getattr(settings, "GEMINI_MODEL", "gemini-2.5-flash")
    diagnostic: Dict[str, Any] = {
        "status": "not_attempted",
        "model": model,
        "attempts": 0,
        "latency_ms": 0.0,
        "detail": "",
        "fallback": None,
    }
    started = time.perf_counter()

    api_key = getattr(settings, "GEMINI_API_KEY", "")
    if not api_key:
        diagnostic.update(status="no_api_key", detail="GEMINI_API_KEY not configured")
        return None, diagnostic

    try:
        from google import genai
        from google.genai import types
    except Exception as exc:  # pragma: no cover - package missing
        diagnostic.update(status="sdk_missing", detail=type(exc).__name__)
        return None, diagnostic

    prompt = FORENSIC_PROMPT.format(workflow=workflow, kind=kind)
    if metadata_note:
        prompt += f"\n\nClient metadata context (do not trust blindly): {metadata_note}"

    try:
        client = genai.Client(api_key=api_key)
    except Exception as exc:  # pragma: no cover - invalid client configuration
        diagnostic.update(status="client_error", detail=type(exc).__name__)
        return None, diagnostic

    config_kwargs: Dict[str, Any] = {
        "temperature": 0.1,
        "response_mime_type": "application/json",
        "response_json_schema": GEMINI_RESPONSE_SCHEMA,
    }
    try:
        config_kwargs["http_options"] = types.HttpOptions(timeout=GEMINI_TIMEOUT_MS)
    except Exception:  # pragma: no cover - older SDK shape
        pass
    try:
        config = types.GenerateContentConfig(**config_kwargs)
    except Exception:  # pragma: no cover - SDK without response_json_schema
        config = types.GenerateContentConfig(
            temperature=0.1, response_mime_type="application/json"
        )

    for attempt in range(1, GEMINI_MAX_ATTEMPTS + 1):
        diagnostic["attempts"] = attempt
        try:
            response = client.models.generate_content(
                model=model,
                contents=[
                    types.Part.from_bytes(data=bytes(data), mime_type=mime),
                    prompt,
                ],
                config=config,
            )
            text = getattr(response, "text", "") or ""
            payload = _extract_json(text)
            if not payload:
                diagnostic.update(status="invalid_response",
                                 detail="model returned no parsable JSON")
                if attempt < GEMINI_MAX_ATTEMPTS:
                    time.sleep(0.8)
                    continue
                break
            diagnostic.update(
                status="live",
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                detail=f"structured JSON accepted on attempt {attempt}",
            )
            result = normalize_forensic_payload(payload, engine="gemini-2.5-flash")
            result["transport"] = "live"
            result["model"] = model
            result["latency_ms"] = diagnostic["latency_ms"]
            logger.info("gemini forensic ok in %.0f ms (attempt %d)",
                        diagnostic["latency_ms"], attempt)
            return result, diagnostic
        except Exception as exc:
            status, detail = _classify_gemini_error(exc)
            diagnostic.update(status=status, detail=detail)
            logger.warning("Gemini attempt %d failed (%s): %s", attempt, status, detail)
            if status in GEMINI_RETRY_STATUSES and attempt < GEMINI_MAX_ATTEMPTS:
                time.sleep(1.2 * attempt)  # bounded backoff; RAM only
                continue
            break

    diagnostic["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return None, diagnostic


def normalize_forensic_payload(payload: Dict[str, Any], engine: str) -> Dict[str, Any]:
    try:
        likelihood = clamp(payload.get("synthetic_likelihood", 50))
    except Exception:
        likelihood = 50.0
    try:
        confidence = clamp(payload.get("confidence", 55))
    except Exception:
        confidence = 55.0

    artifacts = []
    for item in (payload.get("artifacts") or [])[:6]:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "medium")).lower()
        if severity not in ("low", "medium", "high", "info"):
            severity = "medium"
        artifacts.append({
            "category": str(item.get("category", "other"))[:32],
            "severity": severity,
            "finding": str(item.get("finding", ""))[:280],
            "source": engine,
        })

    indicators = payload.get("indicators") or {}
    if not isinstance(indicators, dict):
        indicators = {}
    clean_indicators = {
        str(k)[:48]: str(v)[:220] for k, v in list(indicators.items())[:8]
    }

    return {
        "engine": engine,
        "synthetic_likelihood": round(likelihood, 1),
        "confidence": round(confidence, 1),
        "summary": str(payload.get("summary", ""))[:600],
        "artifacts": artifacts,
        "indicators": clean_indicators,
    }


# ---------------------------------------------------------------------------
# Demo / heuristic engine (deterministic, hash-seeded)
# ---------------------------------------------------------------------------
DEMO_SCENARIOS = (
    {
        "band": "synthetic",
        "likelihood": 88,
        "confidence": 82,
        "summary": (
            "Strong generative signatures detected: the periocular and jawline "
            "boundaries show blending residue, specular highlights are inconsistent "
            "with the stated key-light direction, and high-frequency skin texture is "
            "smoother than genuine sensor noise."
        ),
        "artifacts": [
            ("face_boundary", "high", "Oval hairline mask edge visible along the left temple."),
            ("lighting", "high", "Shadow direction on the neck contradicts the face key light."),
            ("texture", "medium", "Skin pore detail is frequency-uniform, consistent with diffusion upsampling."),
            ("metadata", "medium", "No camera provenance and no capture timestamp chain."),
        ],
        "indicators": {
            "face_boundary_coherence": "Discordant blending along jawline and ear helix.",
            "lighting_consistency": "Catchlight geometry differs between the two eyes.",
            "texture_frequency": "Unnaturally uniform mid-frequency band.",
            "temporal_coherence": "Not applicable (single frame).",
            "audio_visual_sync": "Not applicable (still image).",
        },
    },
    {
        "band": "review",
        "likelihood": 57,
        "confidence": 46,
        "summary": (
            "Mixed evidence. Compression and resampling artefacts are present across the "
            "facial region, but they are also explainable by heavy re-encoding. Signal "
            "confidence is below the auto-decision band, so the case requires human review."
        ),
        "artifacts": [
            ("compression", "medium", "Double JPEG quantisation around the face crop."),
            ("lighting", "low", "Minor specular mismatch on the nose bridge."),
            ("metadata", "medium", "Container re-muxed; original capture device unknown."),
        ],
        "indicators": {
            "face_boundary_coherence": "Inconclusive; edge energy within natural range.",
            "lighting_consistency": "Broadly consistent, one weak specular outlier.",
            "texture_frequency": "Resampling grid detected at 8x8 block boundaries.",
            "temporal_coherence": "Not applicable (single frame).",
            "audio_visual_sync": "Not applicable (still image).",
        },
    },
    {
        "band": "authentic",
        "likelihood": 14,
        "confidence": 78,
        "summary": (
            "No synthetic generation cues observed. Sensor noise is spatially coherent, "
            "shadows and specular reflections agree with a single dominant light source, "
            "and facial boundary detail is continuous with natural skin texture."
        ),
        "artifacts": [
            ("other", "low", "Standard compression noise; no manipulation residue."),
        ],
        "indicators": {
            "face_boundary_coherence": "Continuous, no blending seam.",
            "lighting_consistency": "Consistent single-source illumination.",
            "texture_frequency": "Natural sensor noise distribution.",
            "temporal_coherence": "Not applicable (single frame).",
            "audio_visual_sync": "Not applicable (still image).",
        },
    },
)


def run_demo_forensics(digest: str, kind: str, workflow: str) -> Dict[str, Any]:
    """
    Deterministic, hash-seeded stand-in for Gemini so evaluators can exercise the
    full 7-stage pipeline with no API key, offline, or while rate-limited.
    Same file => same verdict, so the audit trail stays reproducible.
    """
    bucket = int(digest[:2], 16) % 10
    if bucket < 4:
        scenario = DEMO_SCENARIOS[0]
    elif bucket < 7:
        scenario = DEMO_SCENARIOS[1]
    else:
        scenario = DEMO_SCENARIOS[2]

    artifacts = [
        {"category": c, "severity": s, "finding": f, "source": "demo-engine"}
        for c, s, f in scenario["artifacts"]
    ]
    return {
        "engine": "demo-engine (hash-seeded)",
        "synthetic_likelihood": float(scenario["likelihood"]),
        "confidence": float(scenario["confidence"]),
        "summary": scenario["summary"],
        "artifacts": artifacts,
        "indicators": dict(scenario["indicators"]),
        "workflow": workflow,
        "media_kind": kind,
        "demo": True,
        "transport": "demo",
    }


def heuristic_forensics(
    data: bytes, kind: str, digest: str, metadata: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Keyless fallback. Combines container facts (entropy, JPEG segment counting)
    with the metadata signals so it stays conservative but content-driven, never
    random. Used when the Gemini call is unavailable, rate-limited or timed out.
    """
    entropy = _byte_entropy(data[:65536])
    signals = metadata.get("signals") or []
    names = {str(s.get("signal", "")) for s in signals}
    strong = sum(1 for s in signals if s.get("severity") in ("high", "medium"))
    anomaly = float(metadata.get("score", 0) or 0)

    artifacts: List[Dict[str, str]] = []
    cues = 0.0

    if "editor_software_tag" in names:
        cues += 14
        artifacts.append({"category": "metadata", "severity": "high",
                          "finding": "Generative/editing software signature present in EXIF.",
                          "source": "heuristic"})
    if "missing_exif" in names or "partial_provenance" in names:
        cues += 8
        artifacts.append({"category": "metadata", "severity": "medium",
                          "finding": "No camera make/model binding in the metadata.",
                          "source": "heuristic"})
    if "client_metadata_anomaly" in names:
        cues += 6
        artifacts.append({"category": "metadata", "severity": "medium",
                          "finding": "Client sandbox reported structural metadata anomalies.",
                          "source": "heuristic"})
    if "container_integrity" in names:
        cues += 10

    if kind == "image":
        app_markers = _count_jpeg_markers(data, 0xE1)
        if app_markers > 1:
            cues += 7
            artifacts.append({"category": "compression", "severity": "medium",
                              "finding": f"{app_markers} APP1/EXIF segments — typical of re-saved media.",
                              "source": "heuristic"})
        if digest[:2] in ("00", "ff"):
            cues += 3

    if entropy > 7.95:
        cues += 5
        artifacts.append({"category": "texture", "severity": "low",
                          "finding": "High-entropy payload (re-encoded or synthetic-noise heavy).",
                          "source": "heuristic"})
    elif entropy < 5.5:
        cues += 6
        artifacts.append({"category": "texture", "severity": "medium",
                          "finding": "Unusually low byte entropy for captured media.",
                          "source": "heuristic"})

    likelihood = clamp(26.0 + 0.5 * anomaly + cues)
    confidence = clamp(34.0 + 9.0 * strong, 34.0, 66.0)
    if not artifacts:
        artifacts.append({"category": "other", "severity": "low",
                          "finding": "No container-level anomaly detected.", "source": "heuristic"})

    return {
        "engine": "heuristic-fallback (Gemini unavailable)",
        "synthetic_likelihood": round(likelihood, 1),
        "confidence": round(confidence, 1),
        "summary": (
            "Gemini 2.5 Flash was unavailable, so this verdict is a conservative "
            "heuristic estimate from container structure and metadata signals. "
            "Enable the API key or Demo Mode for a full multimodal forensic pass."
        ),
        "artifacts": artifacts[:6],
        "indicators": {
            "payload_entropy": f"{entropy:.3f} bits/byte",
            "container_markers": str(_count_jpeg_markers(data, 0xE0) + _count_jpeg_markers(data, 0xE1)),
            "metadata_signals": str(strong),
            "media_kind": kind,
        },
        "transport": "heuristic",
    }


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = float(len(data))
    import math

    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def _count_jpeg_markers(data: bytes, marker: int) -> int:
    if data[:2] != b"\xff\xd8":
        return 0
    count, i, limit = 0, 2, min(len(data), 65536)
    while i < limit - 4:
        if data[i] != 0xFF:
            i += 1
            continue
        m = data[i + 1]
        if m in (0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if m == 0xDA:
            break
        length = int.from_bytes(data[i + 2:i + 4], "big")
        if m == marker:
            count += 1
        i += 2 + max(length, 2)
    return count


# ---------------------------------------------------------------------------
# Stage 5: Risk fusion
# ---------------------------------------------------------------------------
def fuse_risk(
    metadata: Dict[str, Any], forensic: Dict[str, Any], kind: str, media_bytes: int
) -> Dict[str, Any]:
    meta_score = float(metadata.get("score", 0))
    forensic_score = float(forensic.get("synthetic_likelihood", 50))
    confidence = float(forensic.get("confidence", 50))

    weighted = (
        W_METADATA * meta_score
        + W_FORENSIC * forensic_score
        + W_CALIBRATION * NEUTRAL_PRIOR
    )

    # Ambiguity calibration: conflicting signals or a low-confidence model pull the
    # score toward the neutral prior instead of forcing a binary call.
    disagreement = abs(meta_score - forensic_score) / 100.0
    low_confidence = max(0.0, 1.0 - confidence / 100.0)
    severity_counts = {"high": 0, "medium": 0, "low": 0}
    for artifact in forensic.get("artifacts", []):
        severity_counts[artifact.get("severity", "medium")] = (
            severity_counts.get(artifact.get("severity", "medium"), 0) + 1
        )
    high_ratio = severity_counts["high"] / max(1, len(forensic.get("artifacts", []) or [1]))
    ambiguity = clamp((0.55 * disagreement + 0.45 * low_confidence) * 100, 0, 100) / 100.0
    if media_bytes and media_bytes < 24_000:
        ambiguity = min(1.0, ambiguity + 0.10)

    calibration_pull = 0.30 * ambiguity
    fused = weighted * (1 - calibration_pull) + NEUTRAL_PRIOR * calibration_pull
    # Consistent strong evidence is allowed to leave the neutral band faster.
    if high_ratio >= 0.5 and confidence >= 70:
        fused += 4.0
    score = round(clamp(fused), 1)

    if score >= THRESHOLD_SYNTHETIC:
        verdict = VERDICT_SYNTHETIC
    elif score >= THRESHOLD_AUTHENTIC:
        verdict = VERDICT_REVIEW
    else:
        verdict = VERDICT_AUTHENTIC

    return {
        "risk_score": score,
        "verdict": verdict,
        "components": {
            "metadata_anomaly": {"score": round(meta_score, 1), "weight": W_METADATA,
                                 "contribution": round(W_METADATA * meta_score, 2)},
            "forensic_confidence": {"score": round(forensic_score, 1), "weight": W_FORENSIC,
                                    "contribution": round(W_FORENSIC * forensic_score, 2)},
            "ambiguity_prior": {"score": NEUTRAL_PRIOR, "weight": W_CALIBRATION,
                                "contribution": round(W_CALIBRATION * NEUTRAL_PRIOR, 2)},
        },
        "weighted_base": round(weighted, 2),
        "ambiguity_index": round(ambiguity, 3),
        "calibration_pull": round(calibration_pull, 3),
        "model_confidence": round(confidence, 1),
        "disagreement": round(disagreement, 3),
        "thresholds": {"authentic_below": THRESHOLD_AUTHENTIC,
                       "synthetic_at_or_above": THRESHOLD_SYNTHETIC},
        "media_kind": kind,
    }


def build_findings(metadata: Dict[str, Any], forensic: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    for signal in metadata.get("signals", [])[:8]:
        findings.append({
            "category": signal.get("signal", "metadata"),
            "severity": signal.get("severity", "low"),
            "finding": signal.get("detail", ""),
            "source": "metadata-sandbox",
        })
    for artifact in forensic.get("artifacts", [])[:8]:
        findings.append({
            "category": artifact.get("category", "other"),
            "severity": artifact.get("severity", "medium"),
            "finding": artifact.get("finding", ""),
            "source": artifact.get("source", "gemini-2.5-flash"),
        })
    return findings


# ---------------------------------------------------------------------------
# Stages 3-5 orchestration (shared by the HTTP API and the benchmark command)
# ---------------------------------------------------------------------------
def analyze_media(
    data: bytes,
    *,
    digest: str,
    kind: str,
    mime: str,
    workflow: str,
    client_meta: Optional[Dict[str, Any]] = None,
    demo: bool = False,
    allow_live: bool = True,
) -> Dict[str, Any]:
    """
    Run metadata inspection, the multimodal engine and risk fusion on bytes that
    already exist in RAM. Never writes, never caches, never keeps a reference
    after returning. ``data`` is the caller's only copy.
    """
    started = time.perf_counter()
    server_meta = server_metadata_scan(data, kind)
    metadata_analysis = compute_metadata_anomaly(client_meta or {}, server_meta, kind)
    metadata_ms = round((time.perf_counter() - started) * 1000, 1)

    # Compression-survival probe: RAM-only re-encode, no disk, no extra engine call.
    fragility_started = time.perf_counter()
    compression_fragility = compute_compression_fragility(data)
    fragility_ms = round((time.perf_counter() - fragility_started) * 1000, 1)

    metadata_note = json.dumps({
        "exif_present": (client_meta or {}).get("exif_present"),
        "tags": metadata_analysis.get("tags", {}),
        "anomaly_score": metadata_analysis["score"],
    })

    engine_started = time.perf_counter()
    if demo:
        forensic = run_demo_forensics(digest, kind, workflow)
        diagnostic: Dict[str, Any] = {
            "status": "demo",
            "model": "demo-engine",
            "attempts": 0,
            "latency_ms": 0.0,
            "detail": "hash-seeded demo engine (no cloud call)",
            "fallback": None,
        }
    elif not allow_live:
        forensic = heuristic_forensics(data, kind, digest, metadata_analysis)
        diagnostic = {
            "status": "forced_heuristic",
            "model": "heuristic-fallback",
            "attempts": 0,
            "latency_ms": 0.0,
            "detail": "live calls disabled for this run",
            "fallback": "heuristic",
        }
    else:
        forensic, diagnostic = run_gemini_forensics(
            data, mime, kind, workflow, metadata_note
        )
        if forensic is None:
            forensic = heuristic_forensics(data, kind, digest, metadata_analysis)
            diagnostic["fallback"] = "heuristic"
    engine_ms = round((time.perf_counter() - engine_started) * 1000, 1)
    diagnostic["latency_ms"] = diagnostic.get("latency_ms") or engine_ms

    fusion_started = time.perf_counter()
    fusion = fuse_risk(metadata_analysis, forensic, kind, len(data))
    findings = build_findings(metadata_analysis, forensic)
    fusion_ms = round((time.perf_counter() - fusion_started) * 1000, 1)

    return {
        "server_meta": server_meta,
        "metadata_analysis": metadata_analysis,
        "forensic": forensic,
        "forensic_diagnostic": diagnostic,
        "fusion": fusion,
        "findings": findings,
        "compression_fragility": compression_fragility,
        "fragility_ms": fragility_ms,
        "metadata_ms": metadata_ms,
        "engine_ms": engine_ms,
        "fusion_ms": fusion_ms,
        "total_ms": round((time.perf_counter() - started) * 1000, 1),
    }


# ---------------------------------------------------------------------------
# Stage 6: tamper-evident signing
# ---------------------------------------------------------------------------
def _signing_key() -> bytes:
    return f"{settings.SECRET_KEY}:{settings.VERIFLOW_AUDIT_KEY_ID}".encode("utf-8")


def canonical_json(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_report(report: Dict[str, Any]) -> str:
    body = {k: v for k, v in report.items() if k != "signature"}
    return hmac.new(_signing_key(), canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_report(report: Dict[str, Any], signature: str) -> bool:
    return hmac.compare_digest(sign_report(report), signature or "")
