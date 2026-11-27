from django.contrib import admin

from .models import AuditRecord


@admin.register(AuditRecord)
class AuditRecordAdmin(admin.ModelAdmin):
    list_display = ("evidence_sha256", "verdict", "risk_score", "workflow", "created_at_ist")
    search_fields = ("evidence_sha256",)
    readonly_fields = [f.name for f in AuditRecord._meta.fields]
