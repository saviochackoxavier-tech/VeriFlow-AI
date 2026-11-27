from django.urls import path

from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path("api/health/", views.health, name="api-health"),
    path("api/ready/", views.readiness, name="api-ready"),
    path("api/config/", views.api_config, name="api-config"),
    path("api/verify/", views.api_verify, name="api-verify"),
    path("api/audit/<str:digest>/", views.api_audit, name="api-audit"),
    path("api/audit/<str:digest>/review/", views.api_review, name="api-review"),
    path("api/audit/<str:digest>/export/", views.api_audit_export, name="api-audit-export"),
]
