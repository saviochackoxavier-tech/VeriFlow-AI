# Contributing to VeriFlow AI

Thanks for looking. This project has an unusually strict privacy contract for a prototype, so the contribution rules are mostly about **not breaking it**.

## Set up

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

Optional, for production-parity work:

```bash
pip install -r requirements-prod.txt
```

## Before you open a pull request

Run all three and paste the results in the PR description:

```bash
python manage.py run_audit
python manage.py run_benchmarks
python manage.py check --deploy
```

`run_audit` is the contract. If your change makes a check fail, either fix the change or explain in the PR why the check itself is wrong — do not weaken a check to make it pass.

## Privacy invariants — every PR must preserve these

1. **No raw media on disk.** No `FileField`, `ImageField` or `BinaryField`. No `MEDIA_ROOT`. No `open(..., "wb")` on request data. No temp files. If you need to inspect bytes, use `io.BytesIO`.
2. **No biometric derivatives.** Do not add face crops, embeddings, landmark dumps, voiceprints or model weights derived from user media.
3. **Keep upload handlers memory-only.** `FILE_UPLOAD_HANDLERS` must stay limited to `MemoryFileUploadHandler`.
4. **Allowlist metadata, never denylist it.** New EXIF fields must be added to `CLIENT_METADATA_TAG_ALLOWLIST` deliberately, with a reason. Free-text fields stay out.
5. **Sign before you persist.** Any new field that belongs in the evidentiary record must go into the report before `sign_report()`, or be explicitly documented as review state outside the signed body.
6. **Never send the API key to the browser.** `/api/config/` may report whether a key exists; it must never report the key.
7. **Keep the dependency list lean.** `requirements.txt` is four packages on purpose. A new runtime dependency needs a paragraph in the PR explaining why the standard library, Pillow or Django cannot do the job.
8. **The pipeline must work without a key.** Demo mode and the heuristic fallback are evaluation features, not debug leftovers. Do not make them depend on network access.

## Style

- Match the surrounding code. Python is 4-space indented, type-hinted where the module already is, and documented with short docstrings that explain *why*, not *what*.
- No formatter or linter is configured. Do not reformat unrelated code in a functional PR.
- Frontend is vanilla ES6 and Tailwind utility classes; no build step, no framework, no bundler.
- Comments should carry reasoning an auditor would need: thresholds, trade-offs, and the reason a guard exists.

## What makes a good PR

- **One concern per PR.** A bug fix should not also restyle the dashboard.
- **Show the evidence.** For a pipeline change, include the `run_audit` output and, if detection behaviour changed, the benchmark delta.
- **Explain the failure mode.** If you are adding a guard, say what it prevents and what it costs.
- **Update the docs you invalidate.** `README.md`, `SECURITY.md`, `PRIVACY_POLICY.md` and `demo_script.md` make specific claims; if your change alters one, change the document in the same PR.

## Adding a forensic engine

1. Implement it in `core/forensics.py` returning the same shape as `heuristic_forensics()` (`engine`, `synthetic_likelihood`, `confidence`, `summary`, `artifacts`, `indicators`, `transport`).
2. Wire it through `analyze_media()` so the API and the benchmark share one path.
3. Add a transport status so the report records what actually ran.
4. Keep the fallback: a failed engine must degrade to the heuristic, never to a 500.
5. Add audit coverage and update the engine table in `README.md`.

## Security

Do not report vulnerabilities in a public issue or PR. See [`SECURITY.md`](SECURITY.md) for the private reporting channel.

## Conduct

Be direct about code, generous about people. Harassment, personal attacks and deliberately misleading technical claims are not welcome. Maintainers may close contributions that violate the privacy invariants without extended debate — those invariants are the product.

## Licence

By contributing, you agree that your contribution is licensed under the MIT License in [`LICENSE`](LICENSE).
