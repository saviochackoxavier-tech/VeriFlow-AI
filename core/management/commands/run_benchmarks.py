"""
Stage 3 benchmark harness.

Builds a balanced in-memory sample set (synthetic / authentic / metadata-tampered),
pushes every sample through the exact production analysis path used by
``/api/verify/`` and reports detection accuracy, precision, recall, F1, a 3-class
confusion matrix and latency statistics.

Nothing is written to disk except an optional ``--json`` report, no media file is
created, and no audit row is persisted: the benchmark exercises the pipeline, not
the database.

Usage:
    python manage.py run_benchmarks
    python manage.py run_benchmarks --engine heuristic
    python manage.py run_benchmarks --per-class 10 --json benchmark.json
"""
from __future__ import annotations

import io
import json
import random
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from PIL import Image

from core import forensics as fx

LABELS = [fx.VERDICT_AUTHENTIC, fx.VERDICT_REVIEW, fx.VERDICT_SYNTHETIC]


# ---------------------------------------------------------------------------
# In-memory sample construction
# ---------------------------------------------------------------------------
def _base_canvas(seed: int, size: Tuple[int, int] = (512, 512)) -> Image.Image:
    rng = random.Random(seed)
    image = Image.new("RGB", size, (24, 32, 48))
    pixels = image.load()
    width, height = size
    for y in range(height):
        for x in range(width):
            grain = rng.randint(-9, 9)
            pixels[x, y] = (
                max(0, min(255, 26 + x // 24 + grain)),
                max(0, min(255, 34 + y // 26 + grain)),
                max(0, min(255, 52 + (x + y) // 60 + grain)),
            )
    return image


def _portrait(image: Image.Image, warm: bool = True) -> None:
    from PIL import ImageDraw, ImageFilter

    draw = ImageDraw.Draw(image)
    width, height = image.size
    cx, cy = width // 2, int(height * 0.42)
    rx, ry = int(width * 0.22), int(height * 0.27)

    aura = Image.new("RGB", image.size, (0, 0, 0))
    ImageDraw.Draw(aura).ellipse(
        [cx - rx * 2, cy - ry * 2, cx + rx * 2, cy + ry * 2], fill=(30, 60, 80)
    )
    aura = aura.filter(ImageFilter.GaussianBlur(46))
    image.paste(Image.blend(image, aura, 0.35), (0, 0))

    skin = (216, 180, 140) if warm else (198, 206, 214)
    draw.ellipse([cx - rx, cy - ry, cx + rx, cy + ry], fill=skin)
    draw.ellipse([cx - int(rx * 1.5), int(cy + ry * 1.05), cx + int(rx * 1.5), height], fill=(18, 24, 36))
    eye_y = cy - int(ry * 0.12)
    draw.ellipse([cx - int(rx * 0.45), eye_y, cx - int(rx * 0.22), eye_y + 9], fill=(28, 34, 44))
    draw.ellipse([cx + int(rx * 0.22), eye_y, cx + int(rx * 0.45), eye_y + 9], fill=(28, 34, 44))
    draw.arc(
        [cx - int(rx * 0.35), cy + int(ry * 0.18), cx + int(rx * 0.35), cy + int(ry * 0.52)],
        start=200, end=340, fill=(120, 78, 74), width=4,
    )
    draw.text((16, 16), "VERIFLOW BENCHMARK SAMPLE", fill=(190, 205, 220))


def build_sample(category: str, index: int) -> Dict[str, Any]:
    """Return {bytes, label, positive, description} for one benchmark sample."""
    seed = 1000 + index if category == "authentic" else 5000 + index if category == "synthetic" else 9000 + index
    image = _base_canvas(seed)
    _portrait(image, warm=category != "synthetic")
    buffer = io.BytesIO()

    if category == "authentic":
        exif = image.getexif()
        if index % 2 == 0:
            exif[0x010F] = "Canon"
            exif[0x0110] = "EOS R6"
            exif[0x0131] = "Canon EOS R6 firmware 1.8"
        else:
            exif[0x010F] = "Apple"
            exif[0x0110] = "iPhone 15"
            exif[0x0131] = "iOS 18.1"
        exif[0x0132] = "2026:11:20 09:14:03"
        image.save(buffer, "JPEG", quality=92, exif=exif)
        description = "camera-signed capture with consistent capture timestamps"
    elif category == "synthetic":
        # Real generative outputs arrive in both flavours: tagged by the pipeline,
        # or with all metadata stripped by the messaging app that carried them.
        if index % 2 == 0:
            exif = image.getexif()
            exif[0x0131] = "Stable Diffusion XL 1.0 (diffusers)"
            exif[0x0132] = "2026:11:26 22:41:17"
            image.save(buffer, "JPEG", quality=92, exif=exif)
            description = "generative-model output tagged by its own pipeline"
        else:
            image.save(buffer, "JPEG", quality=88)  # no metadata at all
            description = "generative output after metadata stripping"
    else:  # tampered
        exif = image.getexif()
        exif[0x010F] = "Samsung"
        exif[0x0110] = "SM-G991B"
        exif[0x0131] = ("Adobe Photoshop 25.0 (Windows)" if index % 2 == 0
                        else "FaceApp 12.1")
        exif[0x0132] = "2026:11:27 03:02:55"
        image.save(buffer, "JPEG", quality=92, exif=exif)
        description = "camera metadata re-written by an editing tool"

    return {
        "category": category,
        "bytes": buffer.getvalue(),
        "label": category,
        "positive": category != "authentic",
        "description": description,
    }


def client_metadata_for(data: bytes) -> Dict[str, Any]:
    """
    Mirror the browser privacy sandbox without a browser: read the EXIF summary
    and reproduce the same anomaly rules the client JS applies.
    """
    server_meta = fx.server_metadata_scan(data, "image")
    tags = dict(server_meta.get("tags") or {})
    anomalies: List[str] = []
    software = str(tags.get("Software", "")).lower()
    if any(tool in software for tool in fx.EDITOR_SOFTWARE):
        anomalies.append(f"Editing/generative software signature detected: {tags.get('Software')}")
    if not tags.get("Make") and not tags.get("Model"):
        anomalies.append("No camera make/model provenance in EXIF.")
    if tags.get("DateTime") and tags.get("DateTimeOriginal") and tags["DateTime"] != tags["DateTimeOriginal"]:
        anomalies.append("EXIF modify timestamp differs from original capture timestamp.")
    return {
        "exif_present": bool(tags),
        "exif_stripped": True,
        "tags": tags,
        "anomalies": anomalies,
    }


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def binary_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for row in rows:
        actual = bool(row["positive"])
        predicted = row["verdict"] != fx.VERDICT_AUTHENTIC
        if actual and predicted:
            tp += 1
        elif actual:
            fn += 1
        elif predicted:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + tn + fn
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "support_positive": tp + fn,
        "support_negative": tn + fp,
    }


def three_class_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    actual_labels = {"authentic": fx.VERDICT_AUTHENTIC,
                     "synthetic": fx.VERDICT_SYNTHETIC,
                     "tampered": fx.VERDICT_REVIEW}
    matrix = {label: {pred: 0 for pred in LABELS} for label in LABELS}
    correct = 0
    for row in rows:
        expected = actual_labels[row["category"]]
        matrix[expected][row["verdict"]] += 1
        if expected == row["verdict"]:
            correct += 1

    per_class = {}
    for label in LABELS:
        tp = matrix[label][label]
        support = sum(matrix[label].values())
        predicted = sum(matrix[src][label] for src in LABELS)
        precision = tp / predicted if predicted else 0.0
        recall = tp / support if support else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        per_class[label] = {
            "support": support, "predicted": predicted,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    macro_f1 = sum(v["f1"] for v in per_class.values()) / len(LABELS)
    return {
        "accuracy": round(correct / len(rows), 4) if rows else 0.0,
        "macro_f1": round(macro_f1, 4),
        "per_class": per_class,
        "confusion": matrix,
    }


def latency_stats(values: List[float]) -> Dict[str, float]:
    if not values:
        return {"mean_ms": 0.0, "median_ms": 0.0, "p95_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0}
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    return {
        "mean_ms": round(statistics.fmean(ordered), 1),
        "median_ms": round(statistics.median(ordered), 1),
        "p95_ms": round(p95, 1),
        "min_ms": round(ordered[0], 1),
        "max_ms": round(ordered[-1], 1),
    }


# ---------------------------------------------------------------------------
# Command
# ---------------------------------------------------------------------------
class Command(BaseCommand):
    help = "Run the VeriFlow Stage 3 benchmark suite and print accuracy / F1 / latency."

    def add_arguments(self, parser):
        parser.add_argument("--per-class", type=int, default=5,
                            help="Samples per category (default 5 -> 15 total).")
        parser.add_argument("--engine", choices=["auto", "heuristic", "demo"], default="auto",
                            help="auto = live Gemini if a key is set, else heuristic.")
        parser.add_argument("--json", dest="json_path", default="",
                            help="Write the full result set to this JSON path.")
        parser.add_argument("--min-f1", type=float, default=0.0,
                            help="Fail with a non-zero exit if binary F1 is below this value.")

    def handle(self, *args, **options):
        per_class = max(1, int(options["per_class"]))
        engine_mode = options["engine"]
        allow_live = engine_mode == "auto" and bool(settings.GEMINI_API_KEY)
        demo = engine_mode == "demo"

        if engine_mode == "auto" and not settings.GEMINI_API_KEY:
            self.stdout.write(self.style.WARNING(
                "No GEMINI_API_KEY configured - benchmarking the keyless heuristic path. "
                "Set the key to measure live Gemini 2.5 Flash accuracy."
            ))

        rows: List[Dict[str, Any]] = []
        started_all = time.perf_counter()

        for category in ("synthetic", "authentic", "tampered"):
            for index in range(per_class):
                sample = build_sample(category, index)
                data = sample["bytes"]
                digest = fx.sha256_hex(data)
                client_meta = client_metadata_for(data)

                started = time.perf_counter()
                analysis = fx.analyze_media(
                    data,
                    digest=digest,
                    kind="image",
                    mime="image/jpeg",
                    workflow="Remote e-KYC",
                    client_meta=client_meta,
                    demo=demo,
                    allow_live=allow_live,
                )
                elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

                rows.append({
                    "category": category,
                    "index": index,
                    "expected": fx.VERDICT_SYNTHETIC if category == "synthetic" else (
                        fx.VERDICT_REVIEW if category == "tampered" else fx.VERDICT_AUTHENTIC),
                    "verdict": analysis["fusion"]["verdict"],
                    "risk_score": analysis["fusion"]["risk_score"],
                    "positive": sample["positive"],
                    "bytes": len(data),
                    "latency_ms": elapsed_ms,
                    "engine": analysis["forensic"]["engine"],
                    "transport": analysis["forensic_diagnostic"].get("status"),
                    "findings": len(analysis["findings"]),
                })

        total_ms = round((time.perf_counter() - started_all) * 1000, 1)
        binary = binary_metrics(rows)
        three = three_class_metrics(rows)
        latency = latency_stats([row["latency_ms"] for row in rows])
        transports = sorted({str(row["transport"]) for row in rows})
        engines = sorted({str(row["engine"]) for row in rows})

        # ---- console report ---------------------------------------------------
        self.stdout.write("")
        self.stdout.write(self.style.MIGRATE_HEADING("VeriFlow AI - Stage 3 benchmark"))
        self.stdout.write(f"  samples          : {len(rows)} ({per_class} x synthetic / authentic / metadata-tampered)")
        self.stdout.write(f"  engine           : {', '.join(engines)}")
        self.stdout.write(f"  transport        : {', '.join(transports)}")
        self.stdout.write(f"  positive class   : flagged (SUSPICIOUS - REVIEW or SYNTHETIC / DEEPFAKE)")
        self.stdout.write("")
        self.stdout.write("  Per-sample results")
        self.stdout.write("  " + "-" * 84)
        self.stdout.write(f"  {'#':<3}{'category':<12}{'expected':<24}{'verdict':<24}{'risk':>7}{'ms':>9}")
        for row in rows:
            mark = "ok " if row["verdict"] == row["expected"] else "!  "
            self.stdout.write(
                f"  {mark}{row['category']:<12}{row['expected']:<24}{row['verdict']:<24}"
                f"{row['risk_score']:>7}{row['latency_ms']:>9}"
            )

        self.stdout.write("")
        self.stdout.write("  Detection metrics (binary: flagged vs authentic)")
        self.stdout.write(f"    accuracy  = {binary['accuracy']:.4f}")
        self.stdout.write(f"    precision = {binary['precision']:.4f}")
        self.stdout.write(f"    recall    = {binary['recall']:.4f}")
        self.stdout.write(f"    F1        = {binary['f1']:.4f}")
        self.stdout.write(f"    confusion : TP={binary['tp']} FP={binary['fp']} TN={binary['tn']} FN={binary['fn']}")

        self.stdout.write("")
        self.stdout.write("  3-class view (authentic / review / synthetic)")
        self.stdout.write(f"    accuracy  = {three['accuracy']:.4f}")
        self.stdout.write(f"    macro F1  = {three['macro_f1']:.4f}")
        for label, stats in three["per_class"].items():
            self.stdout.write(
                f"    {label:<22} precision={stats['precision']:.3f} "
                f"recall={stats['recall']:.3f} f1={stats['f1']:.3f} support={stats['support']}"
            )

        self.stdout.write("")
        self.stdout.write("  Latency (per sample, incl. metadata scan + engine + fusion)")
        self.stdout.write(
            f"    mean={latency['mean_ms']} ms  median={latency['median_ms']} ms  "
            f"p95={latency['p95_ms']} ms  min={latency['min_ms']} ms  max={latency['max_ms']} ms"
        )
        self.stdout.write(f"    suite wall clock = {total_ms} ms")
        self.stdout.write("")

        payload = {
            "pipeline_version": settings.VERIFLOW_PIPELINE_VERSION,
            "model": settings.GEMINI_MODEL,
            "engine_mode": engine_mode,
            "engines": engines,
            "transports": transports,
            "samples": rows,
            "binary": binary,
            "three_class": three,
            "latency": latency,
            "suite_ms": total_ms,
        }

        if options["json_path"]:
            path = Path(options["json_path"]).expanduser()
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            self.stdout.write(self.style.SUCCESS(f"  JSON report written to {path}"))

        minimum = float(options["min_f1"])
        if binary["f1"] < minimum:
            raise CommandError(
                f"Binary F1 {binary['f1']:.4f} is below the required {minimum:.4f}."
            )

        self.stdout.write(self.style.SUCCESS("Benchmark complete."))
