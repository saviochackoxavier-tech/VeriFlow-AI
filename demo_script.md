# VeriFlow AI — 60-second voiceless demo script

**Format:** screen recording, 1080p, 30–60 fps, no voiceover, no presenter.
**Narration is carried by burned-in captions** (large, bottom-third, high contrast) plus
cursor movement. Music optional and quiet: a low pulse under 60 BPM.
**Total:** 60.0 s. Every beat below is timed to the second.

**Before recording**
1. `python manage.py migrate && python manage.py runserver 127.0.0.1:8000`
2. Open <http://127.0.0.1:8000> at 1440×900, browser zoom 100%, hide bookmarks bar.
3. Turn **Demo / Sample Mode ON** (guarantees the same verdict on every take and works with
   no API key). If you want to show the live model, record a second take with the key set and
   the header pill reading `gemini-2.5-flash`.
4. Pre-generate one sample so the canvas draw does not stall the take, then reload before
   recording so stage 1 is clean.

---

## Beat sheet

| Time | On screen | Caption (burned in) |
|---|---|---|
| **0:00–0:05** | Dashboard idle, cyan/violet grid, cursor slowly crosses the header | `India's DPI runs on identity. Deepfakes break it.` |
| **0:05–0:11** | Cursor to **Workflow context** → selects **Banking Onboarding** | `VeriFlow AI — 7-stage synthetic identity defense` |
| **0:11–0:16** | Click **Generate synthetic demo sample**; the sample card fills in with size and MIME | `A KYC sample enters the pipeline — in RAM only` |
| **0:16–0:23** | Zoom the **Privacy Sandbox** panel: SHA-256 appears, "metadata stripped" count, integrity `pending` | `SHA-256 sealed in your browser — Web Crypto, before upload` |
| **0:23–0:28** | Cursor highlights the EXIF list and the stripped-segments line | `EXIF and GPS removed client-side. No raw media on disk.` |
| **0:28–0:36** | Click **Run 7-Stage Verification**; stages 1→6 light up in sequence, progress bar advances | `Seven stages. Metadata → Gemini 2.5 Flash → risk fusion.` |
| **0:36–0:43** | Gauge fills to **68.1**, turns red, verdict badge reads **SYNTHETIC / DEEPFAKE**, three fusion bars populate (31 / 88 / 50) | `Risk fusion: metadata + forensic + ambiguity calibration` |
| **0:43–0:50** | Scroll to **Signed Audit Certificate**; highlight the digest, IST timestamp and HMAC signature; click **PDF certificate** — the certificate opens in a new tab | `Tamper-evident HMAC-SHA256 certificate. Export as PDF.` |
| **0:50–0:56** | Back on the dashboard: click **Flag for Manual KYC**; stage 7 turns complete, bar reaches 100%, then click **Verify audit record** → "signature VALID" | `Human review is mandatory. The signature re-verifies.` |
| **0:56–1:00** | Slow zoom out to the full dashboard; end card over the grid | `Zero raw media retained. Team CipherVanguard · SciX Stage 4` |

---

## Exact click path (for the operator)

1. `#workflow` → **Banking Onboarding**
2. `#demoToggle` → ON (only if the header pill is not already violet)
3. `#sampleBtn` → **Generate synthetic demo sample**
4. Wait for the digest line to fill (≈0.4 s)
5. `#runBtn` → **Run 7-Stage Verification**
6. Wait for stage 7 to read `active` and the toast "Verification complete"
7. `#certPdfBtn` → opens `/api/audit/<digest>/export/?format=pdf`
8. Close the PDF tab, `#flagBtn` → **Flag for Manual KYC**
9. `#lookupBtn` → **Verify audit record**

## Numbers to point at

- Demo sample risk score: **68.1 / 100** → `SYNTHETIC / DEEPFAKE`
- Fusion components: metadata **31.0**, forensic **88.0**, ambiguity prior **50.0**
- Signature: 64 hex characters, verified `VALID` on re-lookup
- Benchmark (Stage 3, keyless path): binary **F1 1.00**, 3-class accuracy **0.867**, median
  latency **1.9 ms** — say it in the caption, not the voice

## Caption file (copy into the editor)

```
1  00:00:00,000 --> 00:00:05,000  India's DPI runs on identity. Deepfakes break it.
2  00:00:05,000 --> 00:00:11,000  VeriFlow AI — 7-stage synthetic identity defense
3  00:00:11,000 --> 00:00:16,000  A KYC sample enters the pipeline — in RAM only
4  00:00:16,000 --> 00:00:23,000  SHA-256 sealed in your browser, before upload
5  00:00:23,000 --> 00:00:28,000  EXIF and GPS removed client-side. No raw media on disk.
6  00:00:28,000 --> 00:00:36,000  Seven stages: metadata, Gemini 2.5 Flash, risk fusion
7  00:00:36,000 --> 00:00:43,000  Weighted fusion with ambiguity calibration → 68.1 risk
8  00:00:43,000 --> 00:00:50,000  HMAC-SHA256 certificate, exportable as PDF
9  00:00:50,000 --> 00:00:56,000  Analyst flags for manual KYC; signature re-verifies
10 00:00:56,000 --> 00:01:00,000  Zero raw media retained. Team CipherVanguard · SciX
```

## If the API key is offline or rate-limited

Demo Mode is the intended fallback and is not a workaround: it is a deterministic,
hash-seeded engine, so the recorded take is reproducible and the audit trail stays
verifiable. Say so in the caption if you like: `Demo Mode: deterministic engine, no quota`.
Do **not** record the heuristic-fallback path for the hero take — it is deliberately
labelled low-confidence and would undersell the fusion.

## Recording checklist

- [ ] Browser zoom 100%, window 1440×900, no extensions visible
- [ ] Demo Mode state matches the caption you burn in
- [ ] Cursor movements are slow and deliberate (no jitter, no circling)
- [ ] No mouse hovering over the toast when it fires
- [ ] Export tab opened and closed once so the PDF viewer is warm
- [ ] Final cut exactly 60 s, captions inside the title-safe area
- [ ] Audio track silent (voiceless submission) or music at −24 LUFS
