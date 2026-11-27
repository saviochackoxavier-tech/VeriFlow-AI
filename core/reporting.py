"""
Compliance certificate rendering for VeriFlow AI audits.

Two outputs share one block model:
  * ``render_blocks``  -> ordered blocks used by the HTML template context
  * ``build_certificate_pdf`` -> a real PDF, emitted directly with the base-14
    Helvetica/Courier fonts.

Deliberately dependency-free: no ReportLab, WeasyPrint or headless browser, so
``requirements.txt`` stays at four packages and the export works on an old
Windows laptop with no office suite installed.

The certificate never contains media, crops or embeddings — only the digests,
scores, findings and signature that already exist in the audit record.
"""
from __future__ import annotations

import unicodedata
from typing import Any, Dict, List, Optional, Sequence, Tuple

PAGE_W, PAGE_H = 595.28, 841.89
MARGIN_X = 46.0
TOP_Y = 748.0
BOTTOM_Y = 62.0
BODY_LEADING = 13.5

FONT_REGULAR, FONT_BOLD, FONT_MONO = "F1", "F2", "F3"
INK = (0.09, 0.11, 0.16)
MUTED = (0.36, 0.40, 0.47)
ACCENT = (0.05, 0.45, 0.55)
DANGER = (0.72, 0.10, 0.20)
OK = (0.02, 0.48, 0.36)
WARN = (0.65, 0.40, 0.02)
HEADER_BG = (0.043, 0.071, 0.125)

VERDICT_TONE = {
    "AUTHENTIC": OK,
    "SUSPICIOUS - REVIEW": WARN,
    "SYNTHETIC / DEEPFAKE": DANGER,
}


# ---------------------------------------------------------------------------
# Block model (shared by HTML and PDF)
# ---------------------------------------------------------------------------
def _s(value: Any) -> str:
    return "" if value is None else str(value)


def render_blocks(
    report: Dict[str, Any], signature_valid: bool, review: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Normalise a signed report into presentation-ready sections."""
    subject = report.get("subject", {})
    risk = report.get("risk", {})
    engine = report.get("forensic_engine", {})
    metadata = report.get("metadata_analysis", {})
    retention = report.get("retention", {})
    review = review or {}

    components = []
    for key, part in (risk.get("components") or {}).items():
        components.append({
            "label": key.replace("_", " ").title(),
            "score": part.get("score"),
            "weight": part.get("weight"),
            "contribution": part.get("contribution"),
        })

    return {
        "reference": f"VF-{_s(subject.get('evidence_sha256'))[:10].upper()}",
        "issued_at": _s(report.get("issued_at_ist")),
        "schema": _s(report.get("schema")),
        "pipeline_version": _s(report.get("pipeline_version")),
        "subject": subject,
        "workflow": _s(report.get("workflow")),
        "verdict": _s(risk.get("verdict")),
        "risk_score": risk.get("risk_score"),
        "ambiguity_index": risk.get("ambiguity_index"),
        "calibration_pull": risk.get("calibration_pull"),
        "weighted_base": risk.get("weighted_base"),
        "model_confidence": risk.get("model_confidence"),
        "thresholds": risk.get("thresholds") or {},
        "components": components,
        "engine": engine,
        "metadata": metadata,
        "findings": report.get("findings") or [],
        "retention": retention,
        "signature": _s(report.get("signature")),
        "audit_key_id": _s(report.get("audit_key_id")),
        "signature_valid": signature_valid,
        "review": review,
    }


def review_summary(record) -> Dict[str, Any]:
    reviewed = getattr(record, "reviewed_at", None)
    return {
        "decision": getattr(record, "reviewer_decision", "") or "PENDING",
        "note": getattr(record, "reviewer_note", "") or "",
        "reviewed_at": reviewed.strftime("%d %b %Y, %H:%M UTC") if reviewed else "",
    }


# ---------------------------------------------------------------------------
# PDF writer (base-14 fonts, A4)
# ---------------------------------------------------------------------------
def _escape_pdf(text: str) -> str:
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _to_ascii(text: str) -> str:
    normalised = unicodedata.normalize("NFKD", text)
    return normalised.encode("ascii", "ignore").decode("ascii")


class _Canvas:
    """Accumulates page content streams with a simple flowing text cursor."""

    def __init__(self, running_title: str) -> None:
        self.running_title = running_title
        self.pages: List[List[str]] = []
        self._ops: List[str] = []
        self.y = TOP_Y
        self._new_page()

    # -- page plumbing ------------------------------------------------------
    def _new_page(self) -> None:
        if self._ops:
            self.pages.append(self._ops)
        self._ops = []
        self.y = TOP_Y
        header = (
            f"{HEADER_BG[0]} {HEADER_BG[1]} {HEADER_BG[2]} rg "
            f"0 {PAGE_H - 52:.2f} {PAGE_W:.2f} 52 re f"
        )
        self._ops.append(header)
        self._ops.append(
            f"BT {FONT_BOLD} 12 Tf 1 1 1 rg 1 0 0 1 {MARGIN_X:.2f} {PAGE_H - 32:.2f} Tm "
            f"({_escape_pdf(_to_ascii(self.running_title))}) Tj ET"
        )
        self._ops.append(
            f"0.05 0.45 0.55 rg 0 {PAGE_H - 54:.2f} {PAGE_W:.2f} 2 re f"
        )

    def _ensure(self, needed: float) -> None:
        if self.y - needed < BOTTOM_Y:
            self._new_page()

    # -- drawing ------------------------------------------------------------
    def text(
        self,
        value: str,
        *,
        font: str = FONT_REGULAR,
        size: float = 9.5,
        color: Sequence[float] = INK,
        indent: float = 0.0,
        leading: float = BODY_LEADING,
        gap: float = 3.0,
        max_chars: Optional[int] = None,
    ) -> None:
        usable = PAGE_W - (2 * MARGIN_X) - indent
        if max_chars is None:
            char_w = size * (0.6 if font == FONT_MONO else 0.5)
            max_chars = max(20, int(usable / char_w))
        for line in _wrap(_to_ascii(value), max_chars):
            self._ensure(leading)
            self._ops.append(
                f"BT {font} {size} Tf {color[0]} {color[1]} {color[2]} rg "
                f"1 0 0 1 {MARGIN_X + indent:.2f} {self.y:.2f} Tm "
                f"({_escape_pdf(line)}) Tj ET"
            )
            self.y -= leading
        self.y -= gap

    def rule(self, color: Sequence[float] = (0.80, 0.83, 0.87), gap: float = 8.0) -> None:
        self._ensure(6)
        self._ops.append(
            f"{color[0]} {color[1]} {color[2]} rg {MARGIN_X:.2f} {self.y:.2f} "
            f"{PAGE_W - 2 * MARGIN_X:.2f} 0.7 re f"
        )
        self.y -= gap

    def space(self, amount: float) -> None:
        self.y -= amount

    def finish(self) -> List[List[str]]:
        if self._ops:
            self.pages.append(self._ops)
            self._ops = []
        total = len(self.pages)
        for index, ops in enumerate(self.pages, start=1):
            ops.append(
                f"BT {FONT_REGULAR} 7.5 Tf 0.42 0.45 0.52 rg 1 0 0 1 {MARGIN_X:.2f} 34 Tm "
                f"(VeriFlow AI - Team CipherVanguard - SciX Stage 3    Page {index} of {total}) Tj ET"
            )
        return self.pages


def _wrap(text: str, width: int) -> List[str]:
    if not text:
        return [""]
    words, lines, current = text.split(), [], ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if len(candidate) <= width:
            current = candidate
        else:
            if current:
                lines.append(current)
            while len(word) > width:  # long hashes without spaces
                lines.append(word[:width])
                word = word[width:]
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def _build_pdf(pages: List[List[str]]) -> bytes:
    """Assemble page/content/font objects and a correct xref table."""
    n_pages = len(pages)
    font_base = 3 + 2 * n_pages
    fonts = {FONT_REGULAR: font_base, FONT_BOLD: font_base + 1, FONT_MONO: font_base + 2}

    objects: List[bytes] = []
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(n_pages))
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(
        f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode("latin-1")
    )

    for index, ops in enumerate(pages):
        page_obj = 3 + 2 * index
        content_obj = page_obj + 1
        resources = (
            f"<< /Font << /F1 {fonts[FONT_REGULAR]} 0 R /F2 {fonts[FONT_BOLD]} 0 R "
            f"/F3 {fonts[FONT_MONO]} 0 R >> >>"
        )
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources {resources} /Contents {content_obj} 0 R >>"
            ).encode("latin-1")
        )
        stream = "\n".join(ops).encode("latin-1", "replace")
        objects.append(
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
        )

    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"

    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_at}\n%%EOF\n"
    ).encode()
    return bytes(out)


def build_certificate_pdf(
    report: Dict[str, Any], signature_valid: bool, review: Optional[Dict[str, Any]] = None
) -> bytes:
    data = render_blocks(report, signature_valid, review)
    canvas = _Canvas("VeriFlow AI - Compliance Audit Certificate")
    subject, risk = data["subject"], data

    canvas.text("COMPLIANCE AUDIT CERTIFICATE", font=FONT_BOLD, size=17, color=HEADER_BG, gap=1)
    canvas.text("Synthetic media & identity verification attestation", size=10.5, color=MUTED, gap=4)
    canvas.text(
        f"Reference {data['reference']}    Issued {data['issued_at']}    "
        f"Pipeline {data['pipeline_version']}",
        size=8.5, color=MUTED, gap=6,
    )
    canvas.rule(gap=6)

    canvas.text("1. SUBJECT & CUSTODY", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    canvas.text("Evidence SHA-256", size=8.5, color=MUTED, gap=0)
    canvas.text(data["subject"].get("evidence_sha256", ""), font=FONT_MONO, size=8, gap=4)
    canvas.text("Transmitted payload SHA-256", size=8.5, color=MUTED, gap=0)
    canvas.text(data["subject"].get("payload_sha256", ""), font=FONT_MONO, size=8, gap=4)
    canvas.text(
        f"Digest source: {_s(subject.get('evidence_digest_source'))}    "
        f"Integrity verified: {'YES' if subject.get('integrity_verified') else 'NO'}    "
        f"Media: {_s(subject.get('media_kind'))} / {_s(subject.get('media_mime'))} "
        f"({subject.get('media_bytes', 0)} bytes)",
        size=8.5, gap=1,
    )
    canvas.text(f"Workflow: {data['workflow']}", size=8.5, gap=6)

    canvas.text("2. VERDICT", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    tone = VERDICT_TONE.get(data["verdict"], INK)
    canvas.text(
        f"{data['verdict']}    Risk score {data['risk_score']}/100",
        font=FONT_BOLD, size=12, color=tone, gap=2,
    )
    canvas.text(
        f"Forensic engine: {_s(data['engine'].get('model'))}    "
        f"Model confidence: {data['model_confidence']}/100    "
        f"Ambiguity index: {data['ambiguity_index']}    "
        f"Calibration pull: {data['calibration_pull']}",
        size=8.5, gap=6,
    )

    canvas.text("3. RISK FUSION BREAKDOWN", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    for part in data["components"]:
        canvas.text(
            f"{_s(part['label']):<22} score {_s(part['score']):>6}   "
            f"weight {_s(part['weight']):>5}   contribution {_s(part['contribution']):>6}",
            font=FONT_MONO, size=8, gap=1,
        )
    canvas.text(
        f"Weighted base {data['weighted_base']} -> calibration-adjusted fused score "
        f"{data['risk_score']} (AUTHENTIC < {data['thresholds'].get('authentic_below')}, "
        f"SYNTHETIC >= {data['thresholds'].get('synthetic_at_or_above')})",
        size=8.5, gap=6,
    )

    canvas.text("4. METADATA ANALYSIS", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    canvas.text(f"Metadata anomaly score: {data['metadata'].get('score')}/100", size=8.5, gap=1)
    tags = data["metadata"].get("tags") or {}
    if tags:
        canvas.text("Tags: " + ", ".join(f"{k}={v}" for k, v in tags.items()), size=8, gap=2)
    for signal in (data["metadata"].get("signals") or [])[:10]:
        canvas.text(
            f"- [{_s(signal.get('severity')).upper()}] {_s(signal.get('detail'))}",
            size=8.2, indent=8, gap=1,
        )
    canvas.space(4)

    canvas.text("5. FUSED FINDINGS", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    findings = data["findings"]
    if not findings:
        canvas.text("No findings recorded.", size=8.5, gap=4)
    for finding in findings[:16]:
        canvas.text(
            f"[{_s(finding.get('severity')).upper()}] {_s(finding.get('category'))}: "
            f"{_s(finding.get('finding'))}",
            size=8.4, indent=8, gap=1,
        )
    canvas.space(5)

    indicators = (data["engine"].get("indicators") or {})
    if indicators:
        canvas.text("6. FORENSIC INDICATORS", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
        for key, value in list(indicators.items())[:8]:
            canvas.text(f"{key.replace('_', ' ')}: {_s(value)}", size=8.3, indent=8, gap=1)
        canvas.space(5)

    canvas.text("7. HUMAN REVIEW", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    review = data["review"] or {}
    canvas.text(f"Decision: {_s(review.get('decision'))}", size=8.7, gap=1)
    if review.get("reviewed_at"):
        canvas.text(f"Recorded at: {review['reviewed_at']}", size=8.5, color=MUTED, gap=1)
    if review.get("note"):
        canvas.text(f"Analyst note: {review['note']}", size=8.5, gap=1)
    canvas.space(5)

    canvas.text("8. SIGNATURE & INTEGRITY", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    canvas.text("HMAC-SHA256", font=FONT_MONO, size=8, gap=2)
    canvas.text(data["signature"], font=FONT_MONO, size=7.5, gap=3)
    canvas.text(
        f"Signature verification: {'VALID - record is unaltered' if signature_valid else 'INVALID - record was modified after signing'}",
        font=FONT_BOLD, size=9, color=OK if signature_valid else DANGER, gap=2,
    )
    canvas.text(
        f"Key id {data['audit_key_id']}. HMAC binds this instance; production "
        f"deployments should publish an Ed25519 public key for third-party verification.",
        size=8, color=MUTED, gap=6,
    )

    canvas.text("9. RETENTION ATTESTATION", font=FONT_BOLD, size=9, color=ACCENT, gap=2)
    retained = data["retention"]
    canvas.text(
        "Raw media retained: NO. Biometric templates retained: NO. "
        "Stored: SHA-256 digests, scores, findings, verdict and this signature.",
        size=8.5, gap=1,
    )
    canvas.text(_s(retained.get("jurisdiction_note")), size=8, color=MUTED, gap=6)

    canvas.rule(gap=4)
    canvas.text(
        "This certificate attests to the automated assessment of the submitted sample at the "
        "stated time. It is decision support for a human reviewer, not an automated identity "
        "determination. Regenerate from the audit endpoint to confirm the signature.",
        size=7.6, color=MUTED, gap=0,
    )

    return _build_pdf(canvas.finish())
