"""
Health and readiness probes for cloud orchestrators.

Design rules:
  * ``/api/health/`` is a liveness probe: cheap, no network egress, 200 unless
    something is structurally broken. ``?deep=1`` additionally checks Gemini
    reachability (opt-in so a load balancer never hammers the API).
  * ``/api/ready/`` is a readiness probe: proves the database accepts a write and
    the process can still allocate a media-sized buffer, so a broken instance is
    pulled out of rotation with a 503.
  * Probes never touch user media and never write persistent rows: the database
    write test uses a TEMP table that is dropped inside the same connection.
"""
from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import Any, Dict

from django.conf import settings
from django.core.files.storage import default_storage
from django.db import connection

from . import forensics as fx

STARTED_AT = time.time()
GEMINI_HOST = "generativelanguage.googleapis.com"
MEMORY_PROBE_MB = 8


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 1)


def _rss_mb() -> float | None:
    try:
        import resource  # POSIX only; absent on Windows
    except Exception:
        return None
    try:
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------
def check_database(write: bool = True) -> Dict[str, Any]:
    started = time.perf_counter()
    engine = str(connection.settings_dict.get("ENGINE", "")).rsplit(".", 1)[-1]
    result: Dict[str, Any] = {"engine": engine, "writable": False}
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        if write:
            with connection.cursor() as cursor:
                # TEMP table: proves write capability, leaves no persistent row.
                cursor.execute("CREATE TEMP TABLE IF NOT EXISTS vf_health_probe (id INTEGER)")
                cursor.execute("DELETE FROM vf_health_probe")
                cursor.execute("INSERT INTO vf_health_probe (id) VALUES (1)")
                cursor.execute("SELECT COUNT(*) FROM vf_health_probe")
                rows = cursor.fetchone()[0]
                cursor.execute("DROP TABLE vf_health_probe")
            if rows != 1:
                raise RuntimeError("write probe returned an unexpected row count")
            result["writable"] = True
        result.update(status="ok", latency_ms=_ms(started))
    except Exception as exc:  # broken path, permissions, locked file, no server
        result.update(
            status="fail",
            detail=f"{type(exc).__name__}: {str(exc)[:160]}",
            latency_ms=_ms(started),
        )
    return result


def check_memory(required_mb: int = MEMORY_PROBE_MB) -> Dict[str, Any]:
    started = time.perf_counter()
    try:
        buffer = bytearray(required_mb * 1024 * 1024)
        buffer[0] = 1
        buffer[-1] = 1
        del buffer
        return {
            "status": "ok",
            "buffer_mb": required_mb,
            "allocation_ms": _ms(started),
            "process_rss_mb": _rss_mb(),
        }
    except (MemoryError, OverflowError) as exc:
        return {"status": "fail", "detail": type(exc).__name__, "latency_ms": _ms(started)}


def _resolved_default_storage():
    """
    ``default_storage`` is a lazy proxy (class DefaultStorage), so inspecting it
    directly would always report the wrapper. Resolve the configured backend.
    """
    try:
        from django.core.files.storage import storages

        return storages["default"]
    except Exception:
        return default_storage


def check_storage() -> Dict[str, Any]:
    storage_name = type(_resolved_default_storage()).__name__
    media_root = getattr(settings, "MEDIA_ROOT", None)
    handlers = [h.rsplit(".", 1)[-1] for h in settings.FILE_UPLOAD_HANDLERS]
    memory_only = storage_name == "InMemoryStorage" and not media_root
    return {
        "status": "ok" if memory_only else "warn",
        "default_storage": storage_name,
        "media_root_configured": bool(media_root),
        "upload_handlers": handlers,
        "max_upload_bytes": settings.MAX_UPLOAD_BYTES,
        "raw_media_retained": False,
    }


def check_static() -> Dict[str, Any]:
    root = Path(settings.STATIC_ROOT)
    collected = (root / "css" / "app.css").exists() and (root / "js" / "app.js").exists()
    if settings.DEBUG:
        return {"status": "ok", "detail": "DEBUG serves static from source", "collected": collected}
    return {
        "status": "ok" if collected else "warn",
        "static_root": str(root),
        "collected": collected,
        "whitenoise": bool(getattr(settings, "HAS_WHITENOISE", False)),
    }


def check_audit_store() -> Dict[str, Any]:
    started = time.perf_counter()
    try:
        from .models import AuditRecord

        return {
            "status": "ok",
            "records": AuditRecord.objects.count(),
            "latency_ms": _ms(started),
        }
    except Exception as exc:
        return {"status": "fail", "detail": type(exc).__name__, "latency_ms": _ms(started)}


def check_gemini(deep: bool = False) -> Dict[str, Any]:
    """Never sends the key anywhere: optional TCP/TLS reachability only."""
    configured = bool(getattr(settings, "GEMINI_API_KEY", ""))
    base = {
        "configured": configured,
        "model": getattr(settings, "GEMINI_MODEL", ""),
        "deep": deep,
    }
    if not configured:
        return {**base, "status": "skipped", "detail": "GEMINI_API_KEY not configured"}
    if not deep:
        return {**base, "status": "configured"}

    started = time.perf_counter()
    try:
        with socket.create_connection((GEMINI_HOST, 443), timeout=2.5):
            pass
        return {**base, "status": "ok", "reachable": True, "latency_ms": _ms(started)}
    except OSError as exc:
        return {
            **base,
            "status": "unreachable",
            "reachable": False,
            "detail": type(exc).__name__,
            "latency_ms": _ms(started),
        }


# ---------------------------------------------------------------------------
# Aggregates
# ---------------------------------------------------------------------------
def _overall(checks: Dict[str, Dict[str, Any]]) -> str:
    critical = ("database", "memory", "storage", "audit_store")
    if any(checks.get(name, {}).get("status") == "fail" for name in critical):
        return "unhealthy"
    if any(check.get("status") in ("warn", "unreachable") for check in checks.values()):
        return "degraded"
    if checks.get("gemini", {}).get("status") == "skipped":
        return "degraded"
    return "ok"


def collect_health(deep: bool = False) -> Dict[str, Any]:
    checks = {
        "database": check_database(write=True),
        "memory": check_memory(),
        "storage": check_storage(),
        "static": check_static(),
        "audit_store": check_audit_store(),
        "gemini": check_gemini(deep=deep),
    }
    return {
        "status": _overall(checks),
        "service": "veriflow-ai",
        "version": settings.VERIFLOW_PIPELINE_VERSION,
        "release": getattr(settings, "VERIFLOW_RELEASE", ""),
        "environment": getattr(settings, "VERIFLOW_ENV", "local"),
        "debug": settings.DEBUG,
        "deep": deep,
        "uptime_seconds": round(time.time() - STARTED_AT, 1),
        "checked_at_ist": fx.format_ist(fx.now_ist()),
        "checks": checks,
    }


def collect_readiness() -> Dict[str, Any]:
    """A 503 from here means: do not send this instance traffic."""
    database = check_database(write=True)
    memory = check_memory()
    store = check_audit_store()
    ready = (
        database.get("status") == "ok"
        and memory.get("status") == "ok"
        and store.get("status") == "ok"
    )
    return {
        "ready": ready,
        "status": "ready" if ready else "not_ready",
        "service": "veriflow-ai",
        "version": settings.VERIFLOW_PIPELINE_VERSION,
        "uptime_seconds": round(time.time() - STARTED_AT, 1),
        "checks": {"database": database, "memory": memory, "audit_store": store},
    }
