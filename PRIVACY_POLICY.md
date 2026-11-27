# Privacy Policy

**Last updated: 27 November 2026**

VeriFlow AI verifies whether a submitted identity sample is likely synthetic, and issues a signed record of that assessment. This policy describes exactly what the software collects, what it stores, and what it deliberately does not.

It applies to the software in this repository. If you deploy VeriFlow AI for your own organisation, **you are the data controller** for the verifications you run, and you must adapt this document to your notice, your grievance officer and your retention schedule. The maintainers operate no hosted service and receive no verification data.

---

## The short version

- **No raw media is stored.** Images, video and audio are processed in memory and discarded when the request ends.
- **No biometric template is created.** No face crop, embedding, landmark set or voiceprint is generated or retained.
- **What persists** is a cryptographic digest, a risk score, a verdict, written findings, the analyst decision, and an HMAC signature.
- **EXIF free-text is dropped** before storage, even if a client sends it.
- **The only outbound call** is to the model provider, and only when an API key is configured.

---

## What is collected

| Data | Why | Where it lives | Retention |
|---|---|---|---|
| The submitted image / video / audio | To run the forensic assessment | Process memory only | Discarded at the end of the request |
| SHA-256 of the original file ("evidence digest") | Custody: lets a reviewer prove which file was assessed | Audit database | Until the operator deletes the record |
| SHA-256 of the sanitised payload | Integrity: lets the server prove what it actually received | Audit database | Until the operator deletes the record |
| Media type, MIME type, byte size | Reproducibility of the assessment | Audit database | Until the operator deletes the record |
| Workflow label (e.g. "Remote e-KYC") | Context for the reviewer | Audit database | Until the operator deletes the record |
| Device provenance from EXIF (`make`, `model`, `software`, capture timestamps) | Forensic signal | Audit database | Until the operator deletes the record |
| Risk score, verdict, fusion components, findings | The assessment itself | Audit database | Until the operator deletes the record |
| Forensic engine, model name, transport status, confidence | Auditability of the method | Audit database | Until the operator deletes the record |
| Analyst decision, note, timestamp | Human accountability for the outcome | Audit database | Until the operator deletes the record |
| HMAC-SHA256 signature | Tamper evidence | Audit database | Until the operator deletes the record |

### What is never collected

- The media file itself, in any form, on disk or in the database.
- Face crops, face embeddings, biometric templates, voiceprints.
- EXIF `Artist`, `UserComment`, `ImageDescription`, `HostComputer` or GPS coordinates. These are shown to the analyst in the browser session and **dropped by a server-side allowlist** before storage.
- Names, addresses, document numbers or any other field from the submitted document. The pipeline assesses media authenticity; it does not read identity documents.
- Advertising identifiers, analytics events or cross-site trackers. The application uses no analytics. The only cookie it sets is Django's `csrftoken`, which holds a random token used to protect state-changing requests and contains no identifier.

---

## How the media is handled

1. The browser reads the file, computes a SHA-256 digest of the original bytes, removes JPEG metadata segments (APP1–APP15 and COM) and computes a second digest of the sanitised payload.
2. The sanitised bytes are sent to the server in a single request, held in process memory, and analysed.
3. The bytes are explicitly released at the end of the request. Django's upload handler is memory-only, the default file storage is in-memory, no `MEDIA_ROOT` is configured, and the database schema has no binary column.
4. Only the digests, scores, findings and signature are written to the audit database.

Because the original file is not retained, **the evidence digest is client-attested**. The server independently verifies the digest of what it received (the payload digest) and records both, labelled, so a reviewer can see which is which. This is a deliberate trade-off: proving the original digest would require keeping the original.

---

## Model provider disclosure

When `GEMINI_API_KEY` is configured, the sanitised media and a short metadata summary are sent to Google's Gemini API for analysis. No name, account identifier or IP address is added by VeriFlow AI; the provider will still see the network origin of the request and handles the payload under its own terms.

**If you do not configure a key**, no media leaves the machine: the pipeline uses the local heuristic or the deterministic demo engine. For deployments where media must not leave the network, leave the key unset.

---

## Third-party requests from the dashboard

The default template loads Tailwind CSS from `cdn.tailwindcss.com` and the Inter/JetBrains Mono fonts from `fonts.googleapis.com` / `fonts.gstatic.com`. Those requests disclose the user's IP address and user agent to those providers. They carry no verification data.

For a strict deployment, self-host both assets and remove the CDN references — nothing in the pipeline depends on them.

---

## Cookies

One functional cookie is set: `csrftoken`, Django's cross-site request forgery token. It is a random value, contains no personal data, is not shared with third parties, and exists only so that a verification or review request cannot be forged by another site. There are no analytics, advertising or preference cookies, and nothing is written to `localStorage`. Blocking the cookie will prevent verification requests from being accepted.

---

## Legal basis and DPDP Act 2023 alignment

VeriFlow AI is designed for **consent-gated** verification. The operator must obtain the data principal's consent before submitting a sample, and must be able to show that consent.

| DPDP Act 2023 principle | How this implementation supports it |
|---|---|
| Lawful purpose and consent | Verification runs only on a submitted sample; the operator records consent outside this prototype |
| Purpose limitation | Data is used for the authenticity assessment and the audit trail, nothing else |
| Data minimisation | The media is not stored; metadata is allowlisted; no identity-document fields are read |
| Storage limitation | Only digests, scores, findings, decisions and signatures persist, under the operator's retention schedule |
| Security safeguards | Memory-only processing, CSRF protection, HMAC-signed records, security headers, no media on disk |
| Transparency | This policy, the in-product zero-retention panel, and the signed report's `retention` block |
| Grievance redressal | Handled by the deploying operator (see below) |
| Accuracy / correction | A human reviewer can approve, flag or escalate any assessment; the decision is recorded |

Nothing in this repository constitutes legal advice or a compliance certification.

---

## Retention and deletion

Audit records persist until the operator deletes them. To delete a record by digest:

```bash
python manage.py shell -c "from core.models import AuditRecord; print(AuditRecord.objects.filter(evidence_sha256='<sha256>').delete())"
```

Deleting the database removes every trace of a verification, because no media was ever stored elsewhere. Note that rotating `DJANGO_SECRET_KEY` invalidates existing signatures; export anything you need to keep verifiable before rotating.

---

## Rights

Data principals should contact the **operator** who ran their verification — the organisation that collected their consent. The maintainers of this repository cannot identify individuals from a digest and do not hold any verification data.

Requests an operator can satisfy directly: confirmation of whether a record exists for a given digest, a copy of the signed report, correction of an analyst note, and erasure of the record.

---

## Children

The software is not directed at children and has no age-verification feature. Operators must ensure they have a lawful basis for any verification involving a child.

---

## Changes

Material changes to this policy will be recorded in this file and in the repository history. The version of the pipeline that produced a given record is stored in that record (`pipeline_version`), so an assessment can always be read against the policy in force at the time.

---

## Contact

- **Security issues:** see [`SECURITY.md`](SECURITY.md) — private advisory, not a public issue.
- **Privacy questions about this implementation:** open a GitHub issue that contains no personal data.
- **Privacy questions about a specific verification:** contact the organisation that requested it.
