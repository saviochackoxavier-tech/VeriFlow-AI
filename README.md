# VeriFlow AI

**A privacy-first synthetic-identity defense layer for India's Digital Public Infrastructure.**

VeriFlow AI verifies a KYC image, video or audio sample through a seven-stage pipeline, returns a calibrated 0–100 risk score, and issues a tamper-evident, HMAC-signed audit certificate — **without ever writing the submitted media to disk.**

Built by **Team CipherVanguard** for the SciX India hackathon.

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Django](https://img.shields.io/badge/django-5.x-092E20?logo=django&logoColor=white)](https://www.djangoproject.com/)
[![Audit](https://img.shields.io/badge/audit-78%2F78%20checks-22d3ee)](#verification-evidence)
[![Raw media retained](https://img.shields.io/badge/raw%20media%20retained-0%20bytes-10b981)](#zero-retention-data-lifecycle)
[![License](https://img.shields.io/badge/license-MIT-3b82f6)](LICENSE)

> **What this is:** a working, auditable reference implementation of a consent-gated verification workflow, built to be inspected end to end.
> **What this is not:** a production identity authority, a liveness SDK, or a claim that a model can decide identity. Stage 7 is a human decision by design.

---

## Contents

- [The problem](#the-problem)
- [The seven-stage pipeline](#the-seven-stage-pipeline)
- [Architecture](#architecture)
- [Market differentiation](#market-differentiation)
- [Security and privacy model](#security-and-privacy-model)
- [Zero-retention data lifecycle](#zero-retention-data-lifecycle)
- [Visual walkthrough](#visual-walkthrough)
- [Verification evidence](#verification-evidence)
- [Quickstart](#quickstart)
- [API reference](#api-reference)
- [Configuration](#configuration)
- [Operations](#operations)
- [Testing and verification](#testing-and-verification)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Governance](#governance)

---

## The problem

India's identity rails are digital-first: Aadhaar, DigiLocker, UPI, Account Aggregator and ON-DC all assume that the person on the other side of a remote session is the person the credentials describe. Remote onboarding collapses that assumption into a single artifact — a selfie, a document photo, a short video — and that artifact is now trivially synthesizable.

The reported numbers describe the pressure this creates:

- **1,01,928** cybercrime cases were registered in India in 2024, **17.9%** more than the 86,420 recorded in 2023. **72.6%** of them (73,987 cases) were fraud-motivated. — *NCRB, Crime in India 2024, Volume I, ch. 9*
- **4,978** identity-theft cases and **25,334** cases of cheating by personation using a computer resource were recorded under cyber crime in 2023. — *NCRB, Crime in India 2023, cyber-crime heads*

Three gaps matter for a verification layer:

1. **Single-modality checks are easy to satisfy and hard to trust.** A face-match score says nothing about whether the pixels were generated.
2. **Most pipelines retain the evidence they are judging.** Storing the selfie to "improve the model" turns a verification request into a biometric database.
3. **A score is not an audit trail.** A regulator, a bank's fraud cell or a judge needs to know what was assessed, by which engine, at what time — and be able to prove the record was not edited afterwards.

VeriFlow AI is a direct response to those three gaps: **cross-modal evidence fusion, zero raw-media retention, and a signed record per decision.**

---

## The seven-stage pipeline

Every verification traverses the same seven stages. Stages 1 and 7 are owned by the browser and the human; stages 2–6 are owned by the server and are reported individually in the API response.

```mermaid
flowchart LR
    A["1 Input<br/>client MIME + size gate"] --> B["2 Secure Ingestion<br/>RAM-only, magic-byte re-check"]
    B --> C["3 Privacy Sandbox<br/>EXIF strip + Web Crypto SHA-256"]
    C --> D["4 Multimodal Forensic Engine<br/>Gemini 2.5 Flash / demo / heuristic"]
    D --> E["5 Risk Fusion<br/>0.22 metadata + 0.53 forensic + 0.25 prior"]
    E --> F["6 Signed Audit Report<br/>HMAC-SHA256 over canonical JSON"]
    F --> G["7 Human Review<br/>approve / flag / escalate"]
    G --> H[("Audit store<br/>digests · scores · findings · signature")]
    G --> I["HTML / PDF certificate"]
```

| # | Stage | What actually happens | Evidence produced |
|---|-------|----------------------|-------------------|
| 1 | **Input** | File type and size validated in the browser before any byte leaves the device. Unsupported containers never reach the network. | Rejected/queued state in the UI |
| 2 | **Secure Ingestion** | Payload read into RAM, magic bytes re-checked server-side (never trusting the declared MIME), 12 MiB guard, MIME resolved to image/video/audio. | `media_kind`, `media_mime`, `media_bytes` |
| 3 | **Privacy Sandbox** | JPEG APP1–APP15 and COM segments stripped in the browser; SHA-256 sealed on the original bytes *and* on the sanitised payload; server recomputes the payload digest and adopts the evidence digest only when they agree. | `evidence_sha256`, `payload_sha256`, `integrity_verified` |
| 4 | **Multimodal Forensic Engine** | Gemini 2.5 Flash with a JSON response schema, retries with backoff and typed error classification. Falls back to a content-driven heuristic, or a deterministic demo engine when requested. | `synthetic_likelihood`, `confidence`, `artifacts`, transport status |
| 5 | **Risk Fusion** | Weighted fusion plus ambiguity calibration: conflicting or low-confidence signals are pulled toward a neutral prior instead of being forced into a binary call. Thresholds: `<35` authentic, `35–67.9` review, `≥68` synthetic. | `risk_score`, `verdict`, component contributions |
| 6 | **Signed Audit Report** | Canonical JSON signed with HMAC-SHA256; only digests, scores, findings and the signature are persisted. | `signature`, `veriflow.audit/v1` report |
| 7 | **Human Review** | Analyst approves, flags for manual KYC, or escalates to a fraud cell, with a bounded note and a timestamp. | `reviewer_decision`, `reviewer_note`, `reviewed_at` |

**Why the fusion is weighted the way it is.** Metadata is cheap to forge and easy to strip, so it carries only 22% of the score. The multimodal engine carries 53%. The remaining 25% is a neutral prior that acts as a brake: when the two evidence sources disagree, or the model reports low confidence, the calibrated score moves toward 50 rather than producing a confident wrong answer. A file that lands at 68.1 is not "68.1% fake" — it is a case that crossed the escalation threshold and now requires a human.

---

## Architecture

```mermaid
flowchart TD
    subgraph device["User device (browser)"]
        O["Original file"] --> H1["SHA-256 evidence digest"]
        O --> ST["Strip APP1-APP15 + COM"]
        ST --> H2["SHA-256 payload digest"]
        ST --> P["Sanitised bytes"]
    end

    subgraph server["Server process memory"]
        P --> M["Bytes in RAM"]
        M --> AN["Metadata scan + forensic engine + fusion"]
        AN --> R["Signed report"]
        M -.->|"discarded when the request ends"| GONE["No copy on disk"]
    end

    H1 --> DB[("SQLite / PostgreSQL<br/>hashes, scores, findings, signature")]
    H2 --> DB
    R --> DB
    R --> C["HTML / PDF certificate"]
```

**Stack.** Django 5 on Python 3.11+, vanilla ES6 + Tailwind (CDN) on the client, SQLite by default and PostgreSQL via `DATABASE_URL`, `google-genai` for Gemini 2.5 Flash, Pillow for image inspection, `python-dotenv` for local configuration. Four runtime dependencies in `requirements.txt`; production extras (Gunicorn, WhiteNoise, psycopg) live in `requirements-prod.txt`. No PyTorch, no CUDA, no model weights to download.

**Repository layout.**

```
veriflow_ai/
├── core/
│   ├── forensics.py            # metadata scan, engines, fusion, HMAC signing, PII allowlist
│   ├── views.py                # verify, audit, review, export, health, readiness
│   ├── health.py               # liveness/readiness probes (DB write, RAM, storage, Gemini)
│   ├── reporting.py            # shared report model + hand-rolled PDF writer (base-14 fonts)
│   ├── models.py               # AuditRecord: no FileField, no BinaryField, no blobs
│   ├── management/commands/
│   │   ├── run_audit.py        # 78-check release audit (non-destructive)
│   │   └── run_benchmarks.py   # 15-sample detection + latency benchmark
│   └── migrations/0001_initial.py
├── templates/
│   ├── index.html              # 7-stage dashboard
│   └── audit_export.html       # standalone compliance certificate
├── static/{css,js}/            # dashboard styling + privacy sandbox / pipeline controller
├── veriflow/settings.py        # env-driven settings, zero-retention storage, security headers
├── docs/
│   ├── figures/                # the three annotated figures below
│   ├── make_figures.py         # reproducible figure builder
│   ├── audit_report.json       # machine-readable audit output
│   └── benchmark_report.json   # machine-readable benchmark output
├── Dockerfile · docker-compose.yml · docker/entrypoint.sh
├── demo_script.md              # 60-second walkthrough with captions
├── LICENSE · SECURITY.md · PRIVACY_POLICY.md · CONTRIBUTING.md
└── requirements.txt · requirements-prod.txt · .env.example
```

**Design decisions worth knowing.**

- `FILE_UPLOAD_HANDLERS` contains **only** `MemoryFileUploadHandler`, `MEDIA_ROOT` is unset, and default storage is `InMemoryStorage`. A future `FileField` could not silently persist media.
- The same `analyze_media()` function serves `/api/verify/` and `run_benchmarks`, so benchmark numbers describe the production path rather than a parallel copy.
- The PDF certificate is generated by a small in-process writer using base-14 fonts — no ReportLab, no WeasyPrint, no headless browser.
- Risk fusion, thresholds and weights live as named constants in one module, so an auditor can read the decision rule without tracing the UI.

---

## Market differentiation

The table compares **classes of tooling**, not named vendors. Validate any claim against your own RFP and test corpus.

| Capability | Legacy single-modality KYC | Cloud deepfake-detection API | **VeriFlow AI** |
|---|---|---|---|
| Evidence used | Document OCR + face match | Single classifier score on the upload | Container structure + EXIF provenance + multimodal model + calibrated fusion |
| Provenance handling | Rarely inspected | Not exposed | Browser strips EXIF/GPS before upload; server re-scans and stores an allowlist only |
| Conflict handling | Pass/fail per check | One score, no calibration | Ambiguity index pulls conflicting signals toward a neutral prior |
| Raw media retention | Commonly stored for audit | Typically retained for model improvement | **0 bytes** — RAM-only, no `MEDIA_ROOT`, no blob column |
| Audit trail | Application logs | Request logs | HMAC-SHA256 signed JSON per record, re-verified on every read and export |
| Tamper detection | Log integrity assumed | Not customer-verifiable | Any edit to a signed field invalidates the signature (tested) |
| Human-in-the-loop | Manual queue outside the system | Absent | Explicit stage 7 with decision, note and timestamp |
| Offline / no-key evaluation | Not possible | Not possible | Deterministic demo engine + keyless heuristic path |
| Cost profile | Per-seat licensing | Per-call pricing | Self-hosted; one model call per verification when enabled, ₹0 in demo/heuristic mode |
| Deployment | Vendor SaaS | Vendor SaaS | Single container, SQLite or PostgreSQL, no external queue |
| Data residency | Vendor-dependent | Vendor-dependent | Your database, your region, no media egress except the model call |

The differentiator is not "another deepfake classifier". It is the combination of **a custody chain that survives the privacy constraint** (two digests, one of them server-verified), **a decision rule that admits uncertainty**, and **a record that can be checked after the fact** — the three things a regulated onboarding flow actually needs.

---

## Security and privacy model

### The custody chain

1. The browser reads the file into an `ArrayBuffer`. Nothing is uploaded yet.
2. It computes **SHA-256 over the original bytes** — the evidence digest.
3. It strips JPEG metadata segments (APP1–APP15, COM) while keeping APP0/JFIF for decoder safety, then computes **SHA-256 over the sanitised payload**.
4. Both digests and the metadata summary travel with the sanitised bytes in one multipart request.
5. The server hashes what it received. It adopts the client's evidence digest **only if the server's own payload digest matches the client's payload digest**; otherwise it records the server digest and marks the claim unverified. A caller cannot plant an arbitrary 64-hex value as the canonical evidence identifier.
6. The signed report records both digests and which one is authoritative for what, so a reviewer can see the difference between "hash of the original" and "hash of what we received".

### Metadata allowlist

The browser surfaces free-text EXIF (Artist, UserComment, GPS) to the analyst locally, but the server **never persists it**. `sanitize_client_metadata()` keeps device provenance only — `make`, `model`, `software`, `datetime`, `datetimeoriginal` — and the server-side EXIF echo drops Artist/HostComputer as well. This closes the obvious leak path where a client that skips the browser sandbox could store a name or an address inside an audit row.

### Tamper-evident signing

`sign_report()` canonicalises the report (sorted keys, compact separators) and HMAC-SHA256s it with a key derived from `SECRET_KEY` and the audit key id (`vf-audit-v1`). Verification recomputes the signature from the stored body and compares in constant time. The audit proves three properties: a fresh signature verifies, mutating a signed field invalidates it, and restoring the field revalidates it. Human review state lives **outside** the signed body, so an analyst decision cannot silently rewrite the forensic finding.

### Threat model

| Threat | Control | Residual risk |
|---|---|---|
| Server retains submitted media | Memory-only upload handler, `InMemoryStorage`, no `MEDIA_ROOT`, no blob column; verified by scanning the DB file for JPEG/PNG signatures | OS swap or a core dump could capture process memory; mitigated by container limits and `--worker-tmp-dir /dev/shm` |
| Client substitutes a different evidence digest | Server recomputes the payload digest and only adopts the client digest when they agree; both digests stored | The *original* digest is client-attested — verifying it independently would require keeping the original, which the privacy model forbids. This trade-off is explicit in every report. |
| Audit record edited after the fact | HMAC over canonical JSON, re-verified on read and export; tamper test in the audit suite | HMAC is symmetric: whoever holds the signing key can re-sign. Ed25519 with a published public key is the roadmap item. |
| PII stored through EXIF | Client strip + server allowlist, enforced even when the client skips the sanitizer | Client-reported anomaly strings are stored as bounded, explicitly untrusted signal |
| Oversized or malformed uploads | 12 MiB guard, magic-byte sniffing, `415`/`400`/`413` responses, no disk spooling | Large payloads are still held in RAM up to the guard |
| CSRF / cross-origin writes | Django CSRF middleware, same-origin policy, `X-Frame-Options: DENY`, `nosniff` | Prototype has no user accounts; add auth before multi-tenant use |
| Model prompt injection via media | Structured JSON response schema, findings treated as data, mandatory human stage | A model can still be fooled; that is why the verdict is decision support, not a determination |
| API key exfiltration | Key read from the environment only, never serialised to the browser; `/api/config/` exposes a boolean | Standard secret-management hygiene is still required in deployment |

### What is deliberately absent

No accounts, no tenancy, no biometric templates, no face crops, no embeddings, no third-party analytics, no media CDN. `INSTALLED_APPS` contains no auth, session or admin app — the surface is the pipeline, the audit record and the probes.

---

## Zero-retention data lifecycle

| Asset | Where it exists | Lifetime | Persisted? |
|---|---|---|---|
| Original upload | Browser memory → server RAM | One request | **No** |
| EXIF / GPS values | Browser only (analyst view) | Tab session | **No** — allowlisted out before storage |
| Sanitised payload | Browser → server RAM | One request | **No** |
| Evidence + payload digests | Browser, then SQLite/PostgreSQL | Indefinite | Yes (hashes only) |
| Risk score, verdict, findings | SQLite/PostgreSQL | Indefinite | Yes |
| Signed report + HMAC | SQLite/PostgreSQL | Indefinite | Yes |
| Analyst decision | SQLite/PostgreSQL | Indefinite | Yes |
| Model request payload | Outbound TLS to the Gemini API | One call | Per the model provider's terms — disable the key to keep everything local |
| Application logs | stdout | Container lifetime | Digest prefix, verdict, score — never media |

The audit enforces this mechanically rather than by assertion: it inspects the schema for binary columns, walks every stored row for base64-sized strings, scans the SQLite file for JPEG/PNG signatures and `data:` URIs, and confirms that no `media/` directory or `FileField` exists anywhere in the project.

---

## Visual walkthrough

The three figures below are captures of a real run — demo engine, built-in sample, 68.1 risk score, human escalation — annotated with numbered callouts. `docs/make_figures.py` regenerates them from `docs/figures/_raw-dashboard.png`.

### Figure 1 — The seven-stage dashboard and risk gauge

![Figure 1: seven-stage pipeline, risk fusion and the 68.1 gauge](docs/figures/fig1-pipeline.png)

**What it shows.** A single verification, end to end, in 1.4 seconds.

1. **KPI strip** — the contract in four numbers: 7 stages, **0 bytes** of raw media retained, SHA-256 custody computed in the browser, HMAC audit integrity.
2. **Stage ledger** — each stage publishes its own evidence and latency: bytes ingested, digest prefix, engine and likelihood, fused score, signature prefix. A failure is attributable to a stage, not to "the system".
3. **The gauge** — 68.1 crosses the 68 threshold and therefore reads **SYNTHETIC / DEEPFAKE**. The same file below 68 would read `SUSPICIOUS - REVIEW`; below 35, `AUTHENTIC`.
4. **Calibration** — ambiguity 0.395 and calibration pull 0.118 explain *why* the score sits where it does. The three bars are the actual fusion weights (22 / 53 / 25), not decoration.
5. **Stage 7** — the pipeline does not end in an automatic rejection. It ends in `FLAGGED_FOR_MANUAL_KYC`, recorded with a timestamp.

### Figure 2 — The client-side privacy sandbox

![Figure 2: browser privacy sandbox with EXIF stripping and Web Crypto digests](docs/figures/fig2-privacy-sandbox.png)

**What it shows.** The bytes are sanitised and sealed *before* transmission.

1. **Two digests, on purpose** — `bafe7a06…` is the SHA-256 of the original file (evidence custody); `ddf1256e…` is the SHA-256 of the sanitised payload that actually travelled. They differ because the file was modified on the way out, and the report says so.
2. **`VERIFIED`** — the server recomputed the payload digest and matched it. One APP1 segment and 472 bytes of EXIF were removed in the browser, so the upload is smaller than the source and carries no GPS.
3. **No EXIF block remains** — the server's own Pillow scan of what it received finds no camera provenance. The analyst still sees the original tags locally; the database never does.

### Figure 3 — The signed certificate and human review console

![Figure 3: tamper-evident audit certificate and human review console](docs/figures/fig3-audit-certificate.png)

**What it shows.** The artifact a bank, a regulator or a judge can actually check.

1. **Both digests printed** — original evidence and transmitted payload, side by side, with the workflow and engine that produced the score.
2. **Reviewer decision** — `FLAGGED_FOR_MANUAL_KYC` sits in the certificate, but outside the signed body: the analyst's action cannot rewrite the forensic finding.
3. **HMAC-SHA256 signature** — computed over canonical JSON. Change one character of the risk score and the signature reads `INVALID`; restore it and it reads `VALID` again. The audit suite tests exactly that round trip.
4. **Review console** — the decision, the analyst note and the IST timestamp are stored with the record and reflected in the exported HTML/PDF certificate.

---

## Verification evidence

### Release audit — 78/78 checks

```bash
python manage.py run_audit --json docs/audit_report.json
```

```
78 checks | 78 passed | 0 failed
audit rows rolled back | uploads exercised=6 | zero media written
```

| Group | Checks | What it proves |
|---|---:|---|
| `pipeline` | 18 | Seven-stage contract in code, template and API; stage 2–6 reporting; verdict/risk bounds; demo mode; stage 7 state transition; tampered metadata outranks a clean capture |
| `crypto` | 8 | SHA-256 matches NIST vectors and `hashlib`; client digest adopted only when the server recomputes the payload digest; false and malformed custody claims rejected |
| `privacy` | 11 | APP1–APP15/COM stripped, APP0 kept, pixels identical, no EXIF survives; shipped JS really uses `crypto.subtle`; PII allowlist enforced even for a client that skips the sanitizer |
| `database` | 15 | No file/binary field, no blob column, no `MEDIA_ROOT`, no media directory; every row holds 64-hex digests and in-range scores; no base64 blob or JPEG/PNG signature in the DB file |
| `signature` | 8 | HMAC issued and verified; mutation invalidates; restoration revalidates; HTML and PDF exports render the signature |
| `probes` | 7 | `/api/health/` and `/api/ready/` contracts, memory-only storage, `no-store`, deep probe never fails the container |
| `security` | 11 | CSRF enforced, oversize/unsupported/empty rejected, 404 for unknown and hostile digests, review decision allowlist, security headers, no key leakage |

The audit is **non-destructive**: every row it creates is rolled back, and it never writes media. The full machine-readable result is in [`docs/audit_report.json`](docs/audit_report.json).

### Benchmark — detection and latency

```bash
python manage.py run_benchmarks --json docs/benchmark_report.json
```

15 generated fixtures (5 synthetic, 5 camera-signed authentic, 5 editor-rewritten), run through the exact production analysis path with **no API key** (keyless heuristic):

| Metric | Value |
|---|---|
| Binary detection — accuracy | **1.0000** |
| Binary detection — precision / recall / F1 | **1.0000 / 1.0000 / 1.0000** (TP=10, FP=0, TN=5, FN=0) |
| 3-class accuracy (authentic / review / synthetic) | **0.8667** |
| 3-class macro F1 | **0.8611** |
| Latency per sample | mean **2.2 ms**, median **2.0 ms**, p95 **3.4 ms** |

Read this for what it is: a **smoke benchmark on synthetic fixtures**, not a validation study. The fixtures are constructed by the same command that scores them, and the keyless heuristic is a conservative fallback, not a forensic model. What it does demonstrate is that the pipeline discriminates, that it is deterministic, and that the fusion math behaves as specified. A credible accuracy claim needs a labelled corpus of real generative outputs — see [Limitations](#limitations-and-roadmap).

---

## Quickstart

**Requirements:** Python 3.11+ (3.13 tested), no GPU, no model downloads.

```bash
git clone https://github.com/saviochackoxavier-tech/VeriFlow-AI.git
cd VeriFlow-AI

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

Open <http://127.0.0.1:8000>, then:

1. Toggle **Demo / Sample Mode** on (top right).
2. Click **Generate synthetic demo sample** — the browser computes both digests and strips the EXIF segment.
3. Click **Run 7-Stage Verification** — the built-in sample lands at **68.1 · SYNTHETIC / DEEPFAKE** with the deterministic demo engine.
4. Click **Flag for Manual KYC** to complete stage 7, then **PDF certificate** to download the signed certificate.

No API key is needed for any of that. Demo mode is hash-seeded, so the same file always produces the same verdict and the audit trail stays reproducible.

### Enabling live Gemini analysis

```bash
cp .env.example .env
# set GEMINI_API_KEY=... in .env
python manage.py runserver 127.0.0.1:8000
```

The key is read server-side only. `/api/config/` reports `gemini_available: true` and nothing else; the browser never sees the key. Without a key — or when the API is rate-limited or unreachable — the engine falls back to the heuristic and the report records the transport status.

### Docker

```bash
docker compose up --build
curl -fsS http://localhost:8000/api/health/ | python -m json.tool
```

The image is `python:3.11-slim` with Gunicorn, a non-root user, a read-only root filesystem, `tmpfs` for `/tmp` and `/dev/shm`, dropped capabilities, and a container healthcheck wired to `/api/health/`. See [Operations](#operations).

---

## API reference

| Method | Path | Purpose | Notes |
|---|---|---|---|
| `GET` | `/` | Seven-stage dashboard | Server-rendered shell, vanilla JS |
| `GET` | `/api/config/` | Capability discovery | Model name, accepted MIME types, upload limit, whether a key is configured — never the key |
| `POST` | `/api/verify/` | Run the pipeline | `multipart/form-data`: `file`, `workflow`, `payload_sha256`, `client_sha256`, `metadata` (JSON), `demo_mode` |
| `GET` | `/api/audit/<sha256>/` | Fetch an audit record | Accepts the evidence or payload digest; returns `signature_valid` and the full signed report |
| `POST` | `/api/audit/<sha256>/review/` | Record a human decision | JSON `{"decision": "approve" \| "flag" \| "escalate", "note": "..."}` |
| `GET` | `/api/audit/<sha256>/export/` | Compliance certificate | `?format=html` (default) or `?format=pdf`; re-verifies the signature on every export |
| `GET` | `/api/health/` | Liveness | `200` healthy/degraded, `503` unhealthy; `?deep=1` adds Gemini reachability |
| `GET` | `/api/ready/` | Readiness | `503` unless the database accepts a write, RAM is available and the audit store is readable |

Example:

```bash
curl -s -X POST http://127.0.0.1:8000/api/verify/ \
  -F "file=@sample.jpg;type=image/jpeg" \
  -F "workflow=Remote e-KYC" \
  -F "demo_mode=1" | python -m json.tool
```

Every response is JSON except the HTML/PDF exports. Errors return `{"ok": false, "error": "..."}` with a specific status: `400` empty payload (or a body beyond Django's upload-memory guard), `404` unknown digest, `413` oversized payload that reaches the view, `415` unsupported container.

---

## Configuration

All configuration is environment-driven; `.env` is loaded for local development only.

| Variable | Default | Purpose |
|---|---|---|
| `DJANGO_DEBUG` | `True` | Set `False` in production; enables the fail-fast guards below |
| `DJANGO_SECRET_KEY` | dev-only value | **Required** when `DEBUG=False`; must be ≥32 chars and not the dev default |
| `DJANGO_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Comma-separated hostnames |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | empty | e.g. `https://veriflow.example.com` |
| `DATABASE_URL` | SQLite in `data/` | `postgres://user:pass@host:5432/db` or `sqlite:///path` |
| `GEMINI_API_KEY` | empty | Enables live Gemini analysis; absent = heuristic fallback |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Model id |
| `VERIFLOW_MAX_UPLOAD_MB` | `12` | Ingestion guard |
| `VERIFLOW_DB_PATH` | `data/audit.sqlite3` | SQLite path when `DATABASE_URL` is unset |
| `DJANGO_SECURE_SSL_REDIRECT` | `True` when `DEBUG=False` | HTTPS redirect (probes are exempt) |
| `DJANGO_HSTS_SECONDS` | `31536000` | HSTS max-age in production |
| `DJANGO_HSTS_PRELOAD` | `False` (prod) | Set `1` to clear `security.W021`; only once every subdomain is HTTPS-only |
| `DJANGO_TRUST_PROXY_HEADERS` | `True` | Honour `X-Forwarded-Proto` behind a load balancer |
| `VERIFLOW_ENV` / `VERIFLOW_RELEASE` | `local` / `stage4` | Surfaced by the health probe |

With `DEBUG=False`, startup fails loudly if the secret key is missing/weak or `ALLOWED_HOSTS` is empty — misconfiguration is a boot error, not a silent vulnerability.

---

## Operations

**Probes.**

- `GET /api/health/` — liveness. Checks database connectivity and a TEMP-table write, an 8 MiB RAM allocation, memory-only storage configuration, static asset availability and audit-store readability. Returns `200` for `ok`/`degraded`, `503` for `unhealthy`, always with `Cache-Control: no-store`. The optional `?deep=1` adds a TCP/TLS reachability check to the Gemini endpoint — it never sends the key.
- `GET /api/ready/` — readiness. `503` unless the database accepts a write, RAM is available and the audit store is readable, so a broken instance is pulled out of rotation instead of serving errors.

Both probe paths are exempt from the HTTPS redirect, because an orchestrator probing over plain HTTP inside the network must get `200`, not `301`.

**Container posture.** Non-root user, read-only root filesystem, `tmpfs` for `/tmp` and `/dev/shm`, `--worker-tmp-dir /dev/shm` so Gunicorn's worker heartbeat never touches disk, WhiteNoise for compressed static files, logs to stdout.

**Scale-out note.** The audit store is the only shared state. SQLite is fine for a single container; use `DATABASE_URL` with PostgreSQL for more than one replica. There is no external queue, cache or object store to operate.

---

## Testing and verification

| Command | What it does | Expected |
|---|---|---|
| `python manage.py run_audit` | 78-check end-to-end audit across pipeline, crypto, privacy, database, signature, probes, security | `78 checks \| 78 passed \| 0 failed`, exit 0 |
| `python manage.py run_benchmarks` | 15-sample detection + latency benchmark through the production path | binary F1 `1.0000`, 3-class accuracy `0.8667` |
| `python manage.py check --deploy` | Django deployment checklist with a production-shaped environment | 0 errors; the only warning is `SECURE_HSTS_PRELOAD`, left off as an explicit opt-in (set `DJANGO_HSTS_PRELOAD=1` for a fully silent run) |
| `python manage.py run_audit --json docs/audit_report.json` | Machine-readable audit artifact for CI | JSON with per-check results |

`run_audit` is designed to be a CI gate: it exits non-zero on any failure, prints one line per check with its evidence, and leaves no rows behind. Add it to a pipeline as a post-migration step.

**What the audit does not cover.** No browser automation (the client strip is verified by a byte-exact Python port of the shipped JS plus static checks on the source), no live Gemini call (no key in this environment), no load testing beyond the probe concurrency check, and no third-party penetration test.

---

## Limitations and roadmap

Honest boundaries, because an audit trail is only useful if the claims around it are true:

- **The live Gemini path is implemented but unexercised here.** Schema-constrained calls, retry/backoff, error classification and fallback are in place; without a key the run records `heuristic` or `demo`. Set `GEMINI_API_KEY` and re-run `run_benchmarks` to measure the live engine.
- **The demo and heuristic engines are not forensic models.** The demo engine is deterministic and hash-seeded so evaluators can exercise all seven stages offline; the heuristic reads container structure and metadata signals. Neither should be read as a detection accuracy claim.
- **The benchmark is a smoke test, not a study.** 15 self-generated fixtures prove the plumbing and the decision rule; they do not estimate field accuracy. A labelled corpus of real generative outputs is the next step.
- **HMAC is symmetric.** Verification requires the issuing key, which is right for a single-tenant deployment and wrong for third-party verification. Ed25519 with a published public key is the roadmap item.
- **The original-bytes digest is client-attested.** Independently proving it would require retaining the original, which the privacy model forbids. The report stores both digests and labels which is which; that is the honest trade-off.
- **The Docker image was authored and statically validated but not built in this environment** (Docker is unavailable on the development machine). `docker compose up --build` is the first thing to run on a host that has it.
- **No accounts or tenancy.** The prototype is single-tenant by design; add authentication and per-tenant scoping before exposing it to multiple organisations.

Roadmap, in order: Ed25519 signing with a published key, a labelled evaluation corpus, liveness/challenge-response capture, an append-only audit sink (WORM), and a reviewer UI with case queues.

---

## Governance

| File | Purpose |
|---|---|
| [`LICENSE`](LICENSE) | MIT — use it, fork it, ship it |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure policy, scope, and what is in/out of bounds |
| [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md) | Zero-retention statement, data inventory, DPDP Act 2023 alignment |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development setup, privacy invariants every PR must preserve, review process |
| [`demo_script.md`](demo_script.md) | 60-second voiceless walkthrough with click path and captions |

**Privacy commitments, restated plainly.** No raw media is written to disk or stored in the database. No biometric template, face crop or embedding is created or retained. Only SHA-256 digests, scores, verdicts, findings, analyst decisions and HMAC signatures persist. EXIF free-text fields are dropped before storage. The only outbound network call is to the model provider, and only when a key is configured.

---

## Team

**Team CipherVanguard** — SciX India.

Built as a reference implementation for consent-gated verification on India's Digital Public Infrastructure. Human-in-the-loop by design; not an automated identity determination.

If you are evaluating this for a real deployment, start with [`SECURITY.md`](SECURITY.md) and [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md), then run `python manage.py run_audit` on your own machine before trusting a single number in this README.
