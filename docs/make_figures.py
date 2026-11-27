"""
Build the three annotated README figures from a live dashboard capture.

    .venv/Scripts/python.exe docs/make_figures.py

Input : docs/figures/_raw-dashboard.png  (1440 CSS px wide, DPR 1.25)
Output: docs/figures/fig1-pipeline.png
        docs/figures/fig2-privacy-sandbox.png
        docs/figures/fig3-audit-certificate.png

Coordinates below are CSS pixels measured from the running page, so the crops and
callouts stay reproducible: re-capture at 1440 px wide and re-run this script.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

BASE = Path(__file__).resolve().parent
RAW = BASE / "figures" / "_raw-dashboard.png"
OUT = BASE / "figures"

PAGE_WIDTH = 1440
BG = (7, 12, 22)
LINE = (26, 39, 64)
CYAN = (34, 211, 238)
TEXT = (203, 213, 225)


def font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.load_default(size=size)


def marker(draw: ImageDraw.ImageDraw, x: float, y: float, number: int, scale: float) -> None:
    r = 15 * scale
    draw.ellipse([x - r, y - r, x + r, y + r], fill=BG, outline=CYAN, width=max(2, int(2 * scale)))
    label = str(number)
    f = font(int(19 * scale))
    box = draw.textbbox((0, 0), label, font=f)
    draw.text(
        (x - (box[2] - box[0]) / 2 - box[0], y - (box[3] - box[1]) / 2 - box[1]),
        label, font=f, fill=CYAN,
    )


def wrap(draw: ImageDraw.ImageDraw, text: str, f: ImageFont.FreeTypeFont, width: float) -> list[str]:
    lines: list[str] = []
    current = ""
    for word in text.split():
        trial = f"{current} {word}".strip()
        if not current or draw.textlength(trial, font=f) <= width:
            current = trial
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def legend(width: int, title: str, items: list[tuple[int, str]], scale: float) -> Image.Image:
    body_font = font(int(19 * scale))
    pad = int(26 * scale)
    head_h = int(54 * scale)
    text_width = width - pad * 2 - int(44 * scale)

    probe = ImageDraw.Draw(Image.new("RGB", (10, 10)))
    blocks = []
    for number, text in items:
        lines = wrap(probe, text, body_font, text_width)
        blocks.append((number, lines, int(26 * scale) * len(lines) + int(16 * scale)))

    height = head_h + sum(block[2] for block in blocks) + int(16 * scale)
    band = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(band)
    draw.line([(0, 0), (width, 0)], fill=LINE, width=max(1, int(scale)))
    draw.text((pad, int(14 * scale)), title, font=font(int(21 * scale)), fill=CYAN)

    y = head_h
    for number, lines, block_h in blocks:
        marker(draw, pad + 13 * scale, y + int(12 * scale), number, scale * 0.85)
        for index, line in enumerate(lines):
            draw.text((pad + int(42 * scale), y + index * int(26 * scale)),
                      line, font=body_font, fill=TEXT)
        y += block_h

    return band


FIGURES = [
    {
        "out": "fig1-pipeline.png",
        "crop": (0, 70, 1440, 1330),
        "title": "FIGURE 1  -  SEVEN-STAGE PIPELINE, RISK FUSION AND THE 68.1 GAUGE",
        "markers": [
            (1, 300, 129),
            (2, 530, 340),
            (3, 702, 925),
            (4, 712, 851),
            (5, 530, 658),
        ],
        "items": [
            (1, "KPI strip: 7 stages, 0 bytes of raw media, SHA-256 custody, HMAC audit"),
            (2, "Every stage publishes its own evidence and latency as it completes"),
            (3, "68.1 crosses the 68 threshold, so the verdict is SYNTHETIC / DEEPFAKE"),
            (4, "Ambiguity 0.395 pulls the fused score toward the neutral prior"),
            (5, "Stage 7 is a human decision: FLAGGED_FOR_MANUAL_KYC, never automatic"),
        ],
    },
    {
        "out": "fig2-privacy-sandbox.png",
        "crop": (20, 405, 505, 1065),
        "title": "FIGURE 2  -  BROWSER PRIVACY SANDBOX",
        "markers": [
            (1, 272, 787),
            (2, 228, 843),
            (3, 340, 905),
        ],
        "items": [
            (1, "Two digests: the original evidence hash and the sanitised payload hash"),
            (2, "VERIFIED = server recomputed the payload digest; 1 APP1 segment and 472 B of EXIF/GPS removed"),
            (3, "Sanitised file has no EXIF block, so no camera provenance survives"),
        ],
    },
    {
        "out": "fig3-audit-certificate.png",
        "crop": (490, 1320, 1410, 2055),
        "title": "FIGURE 3  -  TAMPER-EVIDENT CERTIFICATE AND HUMAN REVIEW",
        "markers": [
            (1, 860, 1506),
            (2, 860, 1607),
            (3, 1160, 1665),
            (4, 1300, 2014),
        ],
        "items": [
            (1, "Both digests printed: original evidence and transmitted payload"),
            (2, "The analyst decision is stored beside the signed body, not inside it"),
            (3, "HMAC-SHA256 over canonical JSON: any edit invalidates the signature"),
            (4, "Review console records the decision and the IST timestamp"),
        ],
    },
]


def main() -> None:
    if not RAW.exists():
        raise SystemExit(f"Missing capture: {RAW}")
    raw = Image.open(RAW).convert("RGB")
    scale = raw.width / PAGE_WIDTH

    for spec in FIGURES:
        x0, y0, x1, y1 = (int(v * scale) for v in spec["crop"])
        panel = raw.crop((x0, y0, x1, y1))
        draw = ImageDraw.Draw(panel)
        for number, cx, cy in spec["markers"]:
            marker(draw, (cx - spec["crop"][0]) * scale, (cy - spec["crop"][1]) * scale,
                   number, scale)

        band = legend(panel.width, spec["title"], spec["items"], scale)
        canvas = Image.new("RGB", (panel.width, panel.height + band.height), BG)
        canvas.paste(panel, (0, 0))
        canvas.paste(band, (0, panel.height))

        path = OUT / spec["out"]
        canvas.save(path, "PNG", optimize=True)
        print(f"{path.name}: {canvas.width}x{canvas.height} ({path.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
