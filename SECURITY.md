# Security Policy

VeriFlow AI is a verification prototype that handles identity evidence. We would rather hear about a weakness than not hear about it.

## Supported versions

| Version | Supported |
|---|---|
| `1.2.x` (`1.2.0-scix-stage4`) | Yes |
| `< 1.2` | No — please reproduce on the latest `main` |

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Use GitHub's private reporting flow: **Security → Report a vulnerability** on this repository. That opens a private advisory visible only to the maintainers.

Please include:

- the affected endpoint, command or file,
- a minimal reproduction (request, payload shape or command),
- the impact you believe it has, and
- the version or commit you tested.

If private reporting is unavailable, open a public issue that says only *"security issue — requesting a private channel"* and nothing about the finding.

### What to expect

| Stage | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial triage and severity | within 7 working days |
| Fix or documented mitigation | depends on severity; we will tell you the plan and keep you updated |
| Public credit | offered after the fix ships, if you want it |

This is a hackathon project maintained by a small team. There is **no bug bounty**, and we cannot offer payment. We will not take legal action against good-faith research conducted under the safe harbour below.

## Scope

**In scope**

- `/api/verify/`, `/api/audit/<digest>/`, `/api/audit/<digest>/review/`, `/api/audit/<digest>/export/`
- `/api/health/`, `/api/ready/`, `/api/config/`
- The browser privacy sandbox in `static/js/app.js` (digest custody, EXIF strip)
- The audit record model, HMAC signing and verification path
- Container configuration in `Dockerfile` / `docker-compose.yml`
- Any path that could cause submitted media to be written to disk, logged, or returned

**Out of scope**

- Volumetric or denial-of-service testing against any host you do not own
- Social engineering, phishing or physical attacks
- Vulnerabilities in Google Gemini, Tailwind CDN, Google Fonts or the hosting platform
- Reports that the demo or heuristic engine is not a real forensic model — this is documented
- Reports that the prototype has no authentication or multi-tenancy — this is documented
- Missing security headers that Django cannot set without a TLS terminator you control

## What is already enforced

These are covered by `python manage.py run_audit` and are not findings on their own:

- Raw media is never written to disk: memory-only upload handler, `InMemoryStorage`, no `MEDIA_ROOT`, no binary column, no `media/` directory.
- The database file is scanned for JPEG/PNG signatures and `data:` URIs as part of the audit.
- Free-text EXIF (Artist, UserComment, GPS) is dropped by a server-side allowlist even when a client skips the browser sandbox.
- A client-supplied evidence digest is adopted only when the server's own hash of the received payload matches the client's payload digest.
- Audit records are HMAC-SHA256 signed; mutating a signed field invalidates the signature.
- CSRF is enforced on all state-changing endpoints; oversize, empty and unsupported uploads are refused before analysis.
- The Gemini API key is read server-side only and is never serialised to the browser.

## Safe harbour

We consider security research conducted in good faith — against your own deployment, without accessing other people's data, and with responsible disclosure — to be authorised. We will not pursue or support legal action for such research. Please do not test against a deployment you do not own or have written permission to test.

## Hardening checklist for deployers

This repository is a prototype. Before exposing it to real users:

1. Set `DJANGO_DEBUG=0` and a strong `DJANGO_SECRET_KEY` (≥32 random characters). Startup fails if you do not.
2. Set `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` to your real hostnames.
3. Terminate TLS in front of the app and keep `DJANGO_SECURE_SSL_REDIRECT=1`.
4. Store `GEMINI_API_KEY` in your platform's secret manager, not in the image or the repository.
5. Use PostgreSQL (`DATABASE_URL`) if you run more than one replica.
6. Add authentication and per-tenant scoping before serving multiple organisations.
7. Self-host the Tailwind and font assets if your privacy posture forbids third-party CDN requests.
8. Back up the audit database — it contains no media, but it is the evidence trail.
9. Rotate the signing key deliberately: rotating `DJANGO_SECRET_KEY` invalidates every existing signature. Export the records you need to keep verifiable first.
