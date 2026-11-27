"""
Audit metadata model.

PRIVACY CONTRACT: this model intentionally has no FileField / ImageField and no
binary column. Only cryptographic digests, scores, verdicts, human-readable
findings and the signed report body are persisted. Raw media never touches the
database or the filesystem.
"""
from django.db import models


class AuditRecord(models.Model):
    VERDICT_AUTHENTIC = "AUTHENTIC"
    VERDICT_REVIEW = "SUSPICIOUS - REVIEW"
    VERDICT_SYNTHETIC = "SYNTHETIC / DEEPFAKE"

    # --- cryptographic custody -------------------------------------------------
    evidence_sha256 = models.CharField(max_length=64, db_index=True)
    payload_sha256 = models.CharField(max_length=64)
    integrity_verified = models.BooleanField(default=False)

    # --- submission context (no media, no PII) ---------------------------------
    media_kind = models.CharField(max_length=16)
    media_mime = models.CharField(max_length=64)
    media_bytes = models.PositiveIntegerField(default=0)
    workflow = models.CharField(max_length=64)

    # --- fusion output ---------------------------------------------------------
    risk_score = models.FloatField(default=0.0)
    verdict = models.CharField(max_length=32, default=VERDICT_REVIEW)
    engine = models.CharField(max_length=48, default="heuristic-fallback")
    fusion = models.JSONField(default=dict, blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    metadata_summary = models.JSONField(default=dict, blank=True)

    # --- signed report ---------------------------------------------------------
    report = models.JSONField(default=dict, blank=True)
    signature = models.CharField(max_length=128, blank=True)
    pipeline_version = models.CharField(max_length=32, blank=True)

    # --- human review ----------------------------------------------------------
    reviewer_decision = models.CharField(max_length=24, blank=True)
    reviewer_note = models.TextField(blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    created_at_ist = models.CharField(max_length=40, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["evidence_sha256", "-created_at"])]

    def __str__(self) -> str:
        return f"{self.evidence_sha256[:12]}… {self.verdict} ({self.risk_score})"
