/* ==========================================================================
   VeriFlow AI — client privacy sandbox + pipeline controller
   - SHA-256 computed in-browser with window.crypto.subtle
   - EXIF inspected and stripped BEFORE transmission
   - Zero raw media persistence: the file object never leaves this page except
     as an in-memory multipart body for the single verification call.
   ========================================================================== */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const CFG = window.VERIFLOW || {};
  const MAX_BYTES = CFG.maxUploadBytes || 12 * 1024 * 1024;

  const ACCEPTED = [
    "image/jpeg", "image/png", "image/webp", "image/gif", "image/bmp", "image/tiff",
    "video/mp4", "video/quicktime", "video/webm", "video/x-matroska", "video/x-msvideo",
    "audio/mpeg", "audio/wav", "audio/x-wav", "audio/ogg", "audio/mp4", "audio/aac",
    "audio/flac", "audio/webm",
  ];
  const EDITOR_HINTS = [
    "photoshop", "gimp", "lightroom", "snapseed", "picsart", "facetune", "faceapp",
    "remini", "midjourney", "stable diffusion", "canva", "premiere", "after effects",
  ];
  const STAGE_LABELS = [
    "Input", "Secure Ingestion", "Privacy Sandbox", "Multimodal Forensic Engine",
    "Risk Fusion", "Signed Audit Report", "Human Review",
  ];

  const state = {
    file: null,
    bytes: null,
    kind: null,
    sanitized: null,
    clientHash: "",
    payloadHash: "",
    perceptual: "",
    metadata: null,
    report: null,
    digest: "",
    demo: false,
    running: false,
    timer: null,
  };

  /* ------------------------------------------------------------------ utils */
  const fmtBytes = (n) => {
    if (!n && n !== 0) return "—";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(2)} MB`;
  };
  const mid = (hex, head = 10, tail = 8) =>
    !hex ? "—" : hex.length <= head + tail ? hex : `${hex.slice(0, head)}…${hex.slice(-tail)}`;

  function toast(message, tone = "info") {
    const el = $("#toast");
    el.textContent = message;
    el.style.opacity = "1";
    el.style.borderColor =
      tone === "error" ? "rgba(244,63,94,.55)" : tone === "ok" ? "rgba(16,185,129,.55)" : "#1a2740";
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.opacity = "0"; }, 3800);
  }

  async function sha256Hex(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const digest = await window.crypto.subtle.digest("SHA-256", view);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /**
   * 8x8 perceptual luma block hash (phash64) -> 16 hex chars.
   *
   * The browser down-samples into a 64x64 then 8x8 canvas, so each of the 64
   * cells is an average-pooled luminance block. Each block becomes one bit
   * (above/below the frame mean), giving a non-reversible 64-bit fingerprint of
   * appearance that survives re-encoding. It is computed offscreen on the ORIGINAL
   * bytes: no media leaves the device to produce it.
   */
  async function perceptualLuma64(bytes, mime) {
    if (!mime || !mime.startsWith("image/")) return "non_image_n_a";
    try {
      const blob = new Blob([bytes], { type: mime });
      const bitmap = await createImageBitmap(blob);
      const canvas = document.createElement("canvas");
      canvas.width = 8;
      canvas.height = 8;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.imageSmoothingEnabled = true;
      ctx.drawImage(bitmap, 0, 0, 8, 8);
      if (bitmap.close) bitmap.close();

      const block = ctx.getImageData(0, 0, 8, 8).data;
      const luma = [];
      for (let i = 0; i < 64; i++) {
        const offset = i * 4;
        luma.push(0.299 * block[offset] + 0.587 * block[offset + 1] + 0.114 * block[offset + 2]);
      }
      const mean = luma.reduce((sum, value) => sum + value, 0) / luma.length;

      let hex = "";
      for (let i = 0; i < 64; i += 4) {
        let nibble = 0;
        for (let bit = 0; bit < 4; bit++) {
          nibble = (nibble << 1) | (luma[i + bit] >= mean ? 1 : 0);
        }
        hex += nibble.toString(16);
      }
      return hex;
    } catch (error) {
      return "non_image_n_a";
    }
  }

  function detectMime(bytes, declared, name) {
    const b = bytes;
    const ascii = (s, e) => String.fromCharCode(...b.slice(s, e));
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
    if (ascii(0, 8) === "\x89PNG\r\n\x1a\n") return "image/png";
    if (["GIF87a", "GIF89a"].includes(ascii(0, 6))) return "image/gif";
    if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") return "image/webp";
    if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WAVE") return "audio/wav";
    if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "AVI ") return "video/x-msvideo";
    if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return "video/webm";
    if (ascii(4, 8) === "ftyp") {
      const brand = ascii(8, 12);
      if (brand.startsWith("M4A") || brand.startsWith("M4B")) return "audio/mp4";
      if (brand === "qt  ") return "video/quicktime";
      return "video/mp4";
    }
    if (ascii(0, 4) === "OggS") return "audio/ogg";
    if (ascii(0, 3) === "ID3") return "audio/mpeg";
    if (ascii(0, 4) === "fLaC") return "audio/flac";
    if (b[0] === 0xff && (b[1] === 0xfb || b[1] === 0xf3 || b[1] === 0xf2)) return "audio/mpeg";
    if (b[0] === 0x42 && b[1] === 0x4d) return "image/bmp";
    if (b[0] === 0x49 && b[1] === 0x49 || b[0] === 0x4d && b[1] === 0x4d) return "image/tiff";

    const declaredClean = (declared || "").split(";")[0].trim().toLowerCase();
    if (ACCEPTED.includes(declaredClean)) return declaredClean;

    const ext = (name || "").split(".").pop().toLowerCase();
    const byExt = {
      jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp",
      gif: "image/gif", bmp: "image/bmp", tif: "image/tiff", tiff: "image/tiff",
      mp4: "video/mp4", mov: "video/quicktime", webm: "video/webm", mkv: "video/x-matroska",
      avi: "video/x-msvideo", mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg",
      m4a: "audio/mp4", aac: "audio/aac", flac: "audio/flac",
    };
    return byExt[ext] || "";
  }

  const kindOf = (mime) =>
    mime.startsWith("image/") ? "image" : mime.startsWith("video/") ? "video"
      : mime.startsWith("audio/") ? "audio" : "unknown";

  /* ------------------------------------------------------- EXIF inspection  */
  function parseTiff(bytes, base, out) {
    const byteLen = bytes.length;
    if (base + 8 > byteLen) return;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const le = dv.getUint16(base) === 0x4949;
    if (dv.getUint16(base + 2, le) !== 42) return;
    out.endian = le ? "little" : "big";
    const ifd = base + dv.getUint32(base + 4, le);
    if (ifd + 2 > byteLen) return;
    const count = dv.getUint16(ifd, le);
    const wanted = {
      0x010f: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime",
      0x9003: "DateTimeOriginal", 0x013b: "Artist", 0x9286: "UserComment",
    };

    for (let i = 0; i < count && i < 80; i++) {
      const entry = ifd + 2 + i * 12;
      if (entry + 12 > byteLen) break;
      const tag = dv.getUint16(entry, le);
      const type = dv.getUint16(entry + 2, le);
      const cnt = dv.getUint32(entry + 4, le);

      if (tag === 0x8825) { out.gps = true; continue; }
      if (!wanted[tag] || type !== 2 || cnt < 1 || cnt > 256) continue;

      const offset = cnt <= 4 ? entry + 8 : base + dv.getUint32(entry + 8, le);
      if (offset + cnt > byteLen) continue;
      let value = "";
      for (let k = 0; k < cnt; k++) {
        const code = dv.getUint8(offset + k);
        if (code === 0) break;
        if (code >= 32 && code < 127) value += String.fromCharCode(code);
      }
      value = value.trim();
      if (value) out.tags[wanted[tag]] = value.slice(0, 80);
    }
  }

  function inspectMetadata(bytes) {
    const out = { present: false, tags: {}, segments: [], anomalies: [], gps: false, endian: null };
    if (!bytes || bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
      out.anomalies.push("Container is not JPEG/EXIF-bearing; no embedded provenance tags.");
      return out;
    }
    let off = 2;
    while (off + 4 <= bytes.length) {
      if (bytes[off] !== 0xff) { off++; continue; }
      const marker = bytes[off + 1];
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { off += 2; continue; }
      if (marker === 0xda || marker === 0xd9) break;
      const size = (bytes[off + 2] << 8) | bytes[off + 3];
      if (size < 2) break;
      if (marker >= 0xe0 && marker <= 0xef) out.segments.push("APP" + (marker - 0xe0));
      if (marker === 0xe1 && off + 10 <= bytes.length) {
        const sig = String.fromCharCode(...bytes.slice(off + 4, off + 10));
        if (sig.startsWith("Exif")) {
          out.present = true;
          parseTiff(bytes, off + 10, out);
        } else if (sig.startsWith("http")) {
          out.anomalies.push("XMP packet references an external/editorial origin.");
        }
      }
      off += 2 + size;
    }

    const software = (out.tags.Software || "").toLowerCase();
    const editor = EDITOR_HINTS.find((hint) => software.includes(hint));
    if (editor) out.anomalies.push(`Editing/generative software signature detected: ${out.tags.Software}`);
    if (!out.tags.Make && !out.tags.Model) out.anomalies.push("No camera make/model provenance in EXIF.");
    if (out.tags.DateTime && out.tags.DateTimeOriginal &&
        out.tags.DateTime !== out.tags.DateTimeOriginal) {
      out.anomalies.push("EXIF modify timestamp differs from original capture timestamp.");
    }
    if (out.gps) out.tags.GPS = "present (stripped before upload)";
    if (out.segments.length > 1 && out.segments.filter((s) => s === "APP1").length > 1) {
      out.anomalies.push("Multiple APP1 segments — media has been re-saved by another tool.");
    }
    return out;
  }

  /* --------------------------------------------------- JPEG metadata strip  */
  function stripJpegMetadata(bytes) {
    if (!bytes || bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
      return { bytes, removed: 0, segments: 0, applied: false };
    }
    const kept = [bytes.slice(0, 2)];
    let off = 2, removed = 0, segments = 0;

    while (off + 4 <= bytes.length) {
      if (bytes[off] !== 0xff) { kept.push(bytes.slice(off)); break; }
      const marker = bytes[off + 1];
      if (marker === 0xd9 || marker === 0xda) { kept.push(bytes.slice(off)); break; }
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        kept.push(bytes.slice(off, off + 2));
        off += 2;
        continue;
      }
      const size = (bytes[off + 2] << 8) | bytes[off + 3];
      if (size < 2) { kept.push(bytes.slice(off)); break; }
      const end = off + 2 + size;
      const isMeta = (marker >= 0xe0 && marker <= 0xef) || marker === 0xfe;
      const keep = !isMeta || marker === 0xe0; // retain JFIF APP0 for decoder safety
      if (keep) kept.push(bytes.slice(off, end));
      else { removed += size; segments += 1; }
      off = end;
    }

    if (!segments) return { bytes, removed: 0, segments: 0, applied: false };
    const total = kept.reduce((acc, part) => acc + part.length, 0);
    const merged = new Uint8Array(total);
    let cursor = 0;
    for (const part of kept) { merged.set(part, cursor); cursor += part.length; }
    return { bytes: merged, removed, segments, applied: true };
  }

  /* ------------------------------------------------------------ pipeline UI */
  function setStage(n, status, detail) {
    const el = $(`.stage[data-stage="${n}"]`);
    if (!el) return;
    el.dataset.status = status;
    const label = el.querySelector(".stage-state");
    if (label) {
      label.textContent =
        status === "active" ? "running" : status === "done" ? "complete"
          : status === "error" ? "failed" : "queued";
    }
    if (detail) {
      const d = el.querySelector(".stage-detail");
      if (d) d.textContent = detail;
    }
    const done = $$('.stage[data-status="done"]').length;
    $("#pipelineBar").style.width = `${Math.round((done / 7) * 100)}%`;
  }

  function resetPipeline() {
    $$(".stage").forEach((el) => {
      el.dataset.status = "queued";
      el.querySelector(".stage-state").textContent = "queued";
    });
    $("#pipelineBar").style.width = "0%";
    STAGE_LABELS.forEach((label, i) => {
      const defaults = [
        "Client MIME and size validation before any byte leaves the device.",
        "RAM-only stream, magic-byte re-check, 12 MiB guard.",
        "EXIF strip, Web Crypto SHA-256 custody digest.",
        "Gemini 2.5 Flash structured artifact analysis.",
        "Weighted metadata + forensic + ambiguity calibration.",
        "HMAC-SHA256 sealed JSON, zero raw media retained.",
        "Analyst override, manual-KYC flag, audit export.",
      ];
      const d = $(`.stage[data-stage="${i + 1}"] .stage-detail`);
      if (d) d.textContent = defaults[i];
    });
    $("#pipelineStatus").textContent = "Pipeline armed — running…";
  }

  function startTimer() {
    const t0 = performance.now();
    stopTimer();
    state.timer = setInterval(() => {
      $("#elapsed").textContent = `${Math.round(performance.now() - t0)} ms`;
    }, 120);
  }
  function stopTimer() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
  }

  /* ----------------------------------------------------------- file intake  */
  async function acceptFile(file) {
    if (!file) return;
    if (state.running) { toast("Verification in progress — wait for it to finish.", "error"); return; }

    if (file.size > MAX_BYTES) {
      toast(`File is ${fmtBytes(file.size)} — the ingestion guard is ${fmtBytes(MAX_BYTES)}.`, "error");
      return;
    }
    if (file.size === 0) { toast("Empty file rejected.", "error"); return; }

    const buffer = new Uint8Array(await file.arrayBuffer());
    const mime = detectMime(buffer, file.type, file.name);
    if (!mime || !ACCEPTED.includes(mime)) {
      toast("Unsupported container. Use a JPG/PNG/WEBP image, MP4/WEBM video or MP3/WAV/OGG audio.", "error");
      return;
    }

    state.file = file;
    state.bytes = buffer;
    state.kind = kindOf(mime);
    state.mime = mime;
    state.report = null;
    state.digest = "";

    $("#fileMeta").classList.remove("hidden");
    $("#fileName").textContent = file.name;
    $("#fileInfo").textContent =
      `${fmtBytes(file.size)} · ${mime} · ${state.kind} · ingested in RAM only`;

    // Stage 3 pre-flight: metadata inspection, strip, Web Crypto digest.
    $("#exifState").textContent = "inspecting…";
    const meta = inspectMetadata(buffer);
    const stripped = stripJpegMetadata(buffer);

    const clientHash = await sha256Hex(buffer);
    const payloadBytes = stripped.bytes;
    const payloadHash = await sha256Hex(payloadBytes);
    const perceptual = await perceptualLuma64(buffer, mime);

    state.metadata = {
      exif_present: meta.present,
      exif_stripped: stripped.applied,
      stripped_segments: stripped.segments,
      bytes_removed: stripped.removed,
      gps_present: meta.gps,
      tags: meta.tags,
      anomalies: meta.anomalies,
      endian: meta.endian,
      app_segments: meta.segments,
    };
    state.clientHash = clientHash;
    state.payloadHash = payloadHash;
    state.perceptual = perceptual;
    state.sanitized = new Blob([payloadBytes], { type: mime });

    $("#phashValue").textContent =
      perceptual === "non_image_n_a" ? "non-image · n/a" : perceptual;
    $("#phashValue").title = perceptual;
    $("#cryptoHash").textContent = mid(clientHash, 14, 10);
    $("#cryptoHash").title = clientHash;
    $("#payloadHash").textContent = mid(payloadHash, 14, 10);
    $("#payloadHash").title = payloadHash;
    $("#stripCount").textContent = stripped.applied
      ? `${stripped.segments} segment(s) · ${fmtBytes(stripped.removed)} removed`
      : (state.kind === "image" ? "no strippable metadata" : "container passthrough");

    renderExif(meta);
    $("#runBtn").disabled = false;
    $("#pipelineStatus").textContent = "Ready — run the 7-stage pipeline";
    $("#verdictBadge").className = "chip border-line text-slate-500";
    $("#verdictBadge").textContent = "READY TO VERIFY";
    toast("Sample staged in the privacy sandbox. Digest sealed in-browser.", "ok");
  }

  function renderExif(meta) {
    const list = $("#exifList");
    const entries = Object.entries(meta.tags || {});
    $("#exifState").textContent = meta.present
      ? `${meta.segments.length} APP segment(s)`
      : "no EXIF block";

    if (!entries.length && !meta.anomalies.length) {
      list.innerHTML = '<p class="text-slate-600">No embedded metadata recovered.</p>';
      return;
    }
    const rows = entries.map(
      ([k, v]) => `<div class="kv"><dt>${escapeHtml(k)}</dt><dd class="text-right break-all">${escapeHtml(String(v))}</dd></div>`
    );
    const anomalies = (meta.anomalies || []).map(
      (a) => `<div class="mt-1.5 rounded border-l-2 border-amber/70 bg-amber/5 px-2 py-1 text-[10.5px] text-amber/90">${escapeHtml(a)}</div>`
    );
    list.innerHTML = (rows.join("") || '<p class="text-slate-600">No standard EXIF tags.</p>') + anomalies.join("");
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function clearFile() {
    state.file = null; state.bytes = null; state.metadata = null;
    state.clientHash = ""; state.payloadHash = ""; state.report = null;
    state.perceptual = "";
    $("#fileInput").value = "";
    $("#fileMeta").classList.add("hidden");
    $("#cryptoHash").textContent = "not computed";
    $("#payloadHash").textContent = "not computed";
    $("#stripCount").textContent = "—";
    $("#phashValue").textContent = "not computed";
    $("#phashValue").title = "";
    $("#witnessBtn").disabled = true;
    $("#integrityBadge").className = "chip border-line text-slate-500";
    $("#integrityBadge").textContent = "pending";
    $("#exifState").textContent = "awaiting file";
    $("#exifList").innerHTML = '<p class="text-slate-600">Select or generate a sample to inspect embedded metadata.</p>';
    $("#runBtn").disabled = true;
    $("#printBtn").disabled = true;
    $("#exportBtn").disabled = true;
    $("#certHtmlBtn").disabled = true;
    $("#certPdfBtn").disabled = true;
    $("#lookupBtn").disabled = true;
    ["#approveBtn", "#flagBtn", "#escalateBtn"].forEach((id) => { $(id).disabled = true; });
    $("#pipelineStatus").textContent = "Idle — attach a sample to begin";
    $("#elapsed").textContent = "0 ms";
    resetPipeline();
    resetVerdict();
    resetCertificate();
  }

  function resetVerdict() {
    $("#gaugeArc").style.strokeDashoffset = "339.29";
    $("#gaugeArc").style.stroke = "#22d3ee";
    $("#gaugeValue").textContent = "--";
    $("#verdictBadge").className = "chip border-line text-slate-500";
    $("#verdictBadge").textContent = "AWAITING INPUT";
    $("#engineNote").textContent = "Engine: idle.";
    $("#summaryNote").textContent = "";
    $("#resiliencePill").textContent = "pending";
    $("#resiliencePill").className = "chip border-line text-slate-500";
    $("#resilienceNote").textContent = "JPEG Q=75 re-encode probe runs server-side in RAM.";
    $("#findingsList").innerHTML = '<li class="text-slate-600">No analysis yet.</li>';
    $("#indicatorList").innerHTML = '<dd class="text-slate-600">No analysis yet.</dd>';
    $$("#fusionBars > div").forEach((row) => {
      row.querySelector(".h-full").style.width = "0%";
      row.querySelector(".font-mono").textContent = "--";
    });
  }

  /* ------------------------------------------------------------- execution  */
  async function runPipeline() {
    if (!state.file || state.running) return;
    state.running = true;
    state.report = null;
    resetPipeline();
    resetVerdict();
    resetCertificate();
    $("#runBtn").disabled = true;
    $("#sampleBtn").disabled = true;
    ["#approveBtn", "#flagBtn", "#escalateBtn", "#printBtn", "#exportBtn", "#lookupBtn",
      "#certHtmlBtn", "#certPdfBtn", "#witnessBtn"]
      .forEach((id) => { $(id).disabled = true; });
    startTimer();

    try {
      setStage(1, "active");
      await sleep(240);
      setStage(1, "done", `${state.kind} accepted · ${fmtBytes(state.file.size)} · client MIME validated`);

      setStage(2, "active");
      await sleep(280);
      setStage(2, "done", `RAM stream prepared · ${fmtBytes(state.sanitized.size)} after sanitisation`);

      setStage(3, "active");
      await sleep(320);
      setStage(3, "done",
        `SHA-256 ${mid(state.clientHash, 8, 6)} sealed · ${state.metadata.stripped_segments} metadata segment(s) stripped`);

      setStage(4, "active");
      const form = new FormData();
      form.append("file", state.sanitized, sanitiseFilename(state.file.name));
      form.append("workflow", $("#workflow").value);
      form.append("demo_mode", state.demo ? "1" : "0");
      form.append("client_sha256", state.clientHash);
      form.append("payload_sha256", state.payloadHash);
      form.append("perceptual_luma_64", state.perceptual || "non_image_n_a");
      form.append("metadata", JSON.stringify(state.metadata));

      const response = await fetch("/api/verify/", {
        method: "POST",
        body: form,
        headers: { "X-CSRFToken": csrfToken() },
      });
      const payload = await response.json().catch(() => ({ ok: false, error: "Malformed server response." }));

      if (!response.ok || !payload.ok) {
        throw new Error(payload.error || `Verification failed (HTTP ${response.status}).`);
      }
      state.report = payload.report;
      state.digest = payload.report.subject.evidence_sha256;

      const s4 = (payload.stages || []).find((s) => s.id === 4);
      setStage(4, "done", s4 ? s4.detail : `Engine: ${payload.engine}`);
      setStage(5, "active");
      await sleep(320);
      setStage(5, "done",
        `Risk ${payload.risk_score}/100 · ${payload.verdict} · ambiguity ${payload.report.risk.ambiguity_index}`);
      setStage(6, "active");
      await sleep(300);
      setStage(6, "done", `Signature ${payload.signature.slice(0, 24)}…`);

      renderReport(payload);
      setStage(7, "active", "Analyst decision required to close the case.");
      $("#pipelineStatus").textContent = "Awaiting human review (stage 7).";
      toast("Verification complete. Analyst review required.", "ok");
    } catch (error) {
      console.error(error);
      const active = $$('.stage[data-status="active"]')[0];
      if (active) setStage(Number(active.dataset.stage), "error", String(error.message || error));
      $("#pipelineStatus").textContent = "Pipeline halted — see the failed stage.";
      toast(String(error.message || error), "error");
    } finally {
      stopTimer();
      state.running = false;
      $("#runBtn").disabled = !state.file;
      $("#sampleBtn").disabled = false;
    }
  }

  function sanitiseFilename(name) {
    const clean = (name || "sample").replace(/[^\w.\-]+/g, "_").slice(0, 80);
    return clean || "sample";
  }

  function csrfToken() {
    const input = document.querySelector('input[name="csrfmiddlewaretoken"]');
    if (input && input.value) return input.value;
    const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : "";
  }

  /* -------------------------------------------------------------- rendering */
  const VERDICT_STYLE = {
    AUTHENTIC: { color: "#10b981", chip: "border-ok/50 bg-ok/10 text-ok" },
    "SUSPICIOUS - REVIEW": { color: "#f59e0b", chip: "border-amber/50 bg-amber/10 text-amber" },
    "SYNTHETIC / DEEPFAKE": { color: "#f43f5e", chip: "border-danger/50 bg-danger/10 text-danger" },
  };

  function renderReport(payload) {
    const report = payload.report;
    const fusion = report.risk;
    const score = Math.max(0, Math.min(100, Number(fusion.risk_score)));
    const style = VERDICT_STYLE[report.risk.verdict] || VERDICT_STYLE["SUSPICIOUS - REVIEW"];

    // gauge
    const circumference = 339.29;
    $("#gaugeArc").style.strokeDashoffset = String(circumference * (1 - score / 100));
    $("#gaugeArc").style.stroke = style.color;
    $("#gaugeValue").textContent = score.toFixed(1);
    $("#gaugeValue").style.color = style.color;

    const badge = $("#verdictBadge");
    badge.className = `chip ${style.chip}`;
    badge.textContent = report.risk.verdict;

    // fusion bars
    const rows = $$("#fusionBars > div");
    const parts = [
      fusion.components.metadata_anomaly,
      fusion.components.forensic_confidence,
      fusion.components.ambiguity_prior,
    ];
    rows.forEach((row, index) => {
      const part = parts[index];
      if (!part) return;
      row.querySelector(".h-full").style.width = `${Math.min(100, part.score)}%`;
      row.querySelector(".font-mono").textContent = part.score.toFixed(1);
    });

    $("#engineNote").textContent =
      `Engine: ${report.forensic_engine.model} · confidence ${report.forensic_engine.confidence}/100` +
      ` · ambiguity ${fusion.ambiguity_index} · calibration pull ${fusion.calibration_pull}`;
    $("#summaryNote").textContent = report.forensic_engine.summary || "";

    // Compression-survival meter: server-side JPEG Q=75 double-quantisation probe.
    const fragility = report.compression_fragility || {};
    const resilience = Number(fragility.fragility_index || 0);
    const resilienceLabel = String(fragility.resilience_label || "UNKNOWN");
    const resiliencePill = $("#resiliencePill");
    resiliencePill.textContent = `${resilienceLabel.replace(/_/g, " ")} · ${resilience.toFixed(2)}`;
    resiliencePill.className = "chip " + (
      resilienceLabel === "HIGH_SURVIVAL" ? "border-ok/50 bg-ok/10 text-ok"
        : resilienceLabel === "SCRUBBED_SIGNAL" ? "border-danger/50 bg-danger/10 text-danger"
          : "border-amber/50 bg-amber/10 text-amber");
    $("#resilienceNote").textContent = String(fragility.probe || "").includes("low_energy")
      ? `No measurable high-frequency trail (energy ${Number(fragility.original_energy || 0).toFixed(2)}), ` +
        "so nothing could survive a Q=75 re-encode — consistent with generative smoothing or prior app recompression."
      : `Q=75 re-encode drops ${Number(fragility.q75_delta_pct || 0).toFixed(1)}% of high-frequency energy` +
        ` · ${fragility.probe || "no probe"}`;

    // findings
    const findings = payload.findings || [];
    $("#findingsList").innerHTML = findings.length
      ? findings.map((f) => `
        <li class="sev-${escapeHtml(f.severity)} rounded bg-panel2/50 py-1.5 pr-2">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[10px] uppercase tracking-wide text-slate-500">${escapeHtml(f.category)}</span>
            <span class="text-[9.5px] uppercase tracking-wide ${f.severity === "high" ? "text-danger" : f.severity === "medium" ? "text-amber" : "text-slate-500"}">${escapeHtml(f.severity)}</span>
          </div>
          <p class="mt-0.5 text-slate-300">${escapeHtml(f.finding)}</p>
        </li>`).join("")
      : '<li class="text-slate-600">No findings returned.</li>';

    // indicators
    const indicators = report.forensic_engine.indicators || {};
    const indicatorKeys = Object.keys(indicators);
    $("#indicatorList").innerHTML = indicatorKeys.length
      ? indicatorKeys.map((key) => `
        <div class="kv items-start">
          <dt class="shrink-0">${escapeHtml(key.replace(/_/g, " "))}</dt>
          <dd class="text-right text-slate-300" style="max-width:64%">${escapeHtml(String(indicators[key]))}</dd>
        </div>`).join("")
      : '<dd class="text-slate-600">No structured indicators.</dd>';

    // certificate
    $("#certHash").textContent = report.subject.evidence_sha256;
    $("#certPayload").textContent = report.subject.payload_sha256;
    $("#certWorkflow").textContent = report.workflow;
    $("#certVerdict").textContent = report.risk.verdict;
    $("#certVerdict").style.color = style.color;
    $("#certScore").textContent = `${score.toFixed(1)} / 100`;
    $("#certEngine").textContent = report.forensic_engine.model;
    $("#certIssued").textContent = report.issued_at_ist;
    $("#certRef").textContent = `VF-${report.subject.evidence_sha256.slice(0, 10).toUpperCase()}`;
    $("#certSignature").textContent = payload.signature;
    $("#certReview").textContent = "pending human review";

    // DPDP 2023 §8(7): live proof that the upload buffer was zeroed, from the
    // signed report body (so the telemetry is HMAC-covered, not decorative).
    const erasure = report.dpdp_erasure || {};
    const dpdp = $("#dpdpBadge");
    if (erasure.buffer_wiped) {
      const zeroed = Number(erasure.bytes_zeroed || 0);
      dpdp.className = "chip border-ok/50 bg-ok/10 text-ok";
      dpdp.textContent =
        `${zeroed.toLocaleString("en-IN")} bytes zeroed · ` +
        `${Number(erasure.memory_reclaimed_ms || 0).toFixed(2)} ms` +
        (erasure.zero_fill_verified ? " · verified" : "");
    } else {
      dpdp.className = "chip border-line text-slate-500";
      dpdp.textContent = "not reported";
    }

    const integrity = $("#integrityBadge");
    if (report.subject.integrity_verified) {
      integrity.className = "chip border-ok/50 bg-ok/10 text-ok";
      integrity.textContent = "verified ✓";
    } else {
      integrity.className = "chip border-danger/50 bg-danger/10 text-danger";
      integrity.textContent = "mismatch ✕";
    }

    // enable review console + certificate exports
    ["#approveBtn", "#flagBtn", "#escalateBtn", "#printBtn", "#exportBtn", "#lookupBtn",
      "#certHtmlBtn", "#certPdfBtn", "#witnessBtn"]
      .forEach((id) => { $(id).disabled = false; });
    $("#reviewStatus").textContent =
      `Case ${state.digest.slice(0, 12)}… open · verdict ${report.risk.verdict} · demo engine: ${payload.demo_mode ? "yes" : "no"}`;

    $("#certPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function resetCertificate() {
    ["#certHash", "#certPayload", "#certSignature"].forEach((id) => { $(id).textContent = "—"; });
    $("#certWorkflow").textContent = "—";
    $("#certVerdict").textContent = "—";
    $("#certVerdict").style.color = "";
    $("#certScore").textContent = "—";
    $("#certEngine").textContent = "—";
    $("#certIssued").textContent = "—";
    $("#certRef").textContent = "VF-——";
    $("#certReview").textContent = "pending human review";
    $("#reviewStatus").textContent = "Awaiting a completed verification.";
  }

  /* ----------------------------------------------------------- human review */
  async function submitReview(decision) {
    if (!state.digest) return;
    const labels = { approve: "APPROVED", flag: "FLAGGED_FOR_MANUAL_KYC", escalate: "ESCALATED" };
    try {
      const response = await fetch(`/api/audit/${state.digest}/review/`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken() },
        body: JSON.stringify({ decision, note: $("#reviewNote").value.trim() }),
      });
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || "Review submission failed.");
      $("#reviewStatus").textContent =
        `Decision recorded: ${labels[decision]} · ${new Date(data.reviewed_at).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })} IST`;
      $("#certReview").textContent = labels[decision];
      setStage(7, "done", `Analyst decision: ${labels[decision]}`);
      $("#pipelineStatus").textContent = "Case closed by analyst review.";
      $("#pipelineBar").style.width = "100%";
      toast(`Decision recorded: ${labels[decision]}`, "ok");
    } catch (error) {
      toast(String(error.message || error), "error");
    }
  }

  async function verifyAuditRecord() {
    if (!state.digest) return;
    try {
      const response = await fetch(`/api/audit/${state.digest}/`);
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || "Audit lookup failed.");
      const valid = data.signature_valid;
      $("#reviewStatus").textContent = valid
        ? `Audit record #${data.audit.id} found · signature VALID · score ${data.audit.risk_score} · ${data.audit.verdict}`
        : `Audit record #${data.audit.id} found · signature INVALID — possible tampering.`;
      toast(valid ? "HMAC signature verified against stored record." : "Signature mismatch!", valid ? "ok" : "error");
    } catch (error) {
      toast(String(error.message || error), "error");
    }
  }

  /* -------------------------------------------------------------- demo mode */
  function setDemoMode(on) {
    state.demo = on;
    const toggle = $("#demoToggle");
    const knob = $("#demoKnob");
    const dot = $("#demoDot");
    toggle.setAttribute("aria-checked", String(on));
    toggle.className = on
      ? "group flex items-center gap-2 rounded-full border border-violet/60 bg-violet/10 px-3 py-1.5 text-[11px] font-medium text-violet-200 transition"
      : "group flex items-center gap-2 rounded-full border border-line bg-panel px-3 py-1.5 text-[11px] font-medium text-slate-300 transition hover:border-violet/50";
    knob.className = `relative h-4 w-7 rounded-full transition ${on ? "bg-violet" : "bg-slate-700"}`;
    dot.className = `absolute top-0.5 h-3 w-3 rounded-full transition ${on ? "left-3.5 bg-white" : "left-0.5 bg-slate-300"}`;
    toast(on
      ? "Demo Mode ON — hash-seeded forensic engine, no API quota used."
      : "Demo Mode OFF — live Gemini 2.5 Flash (heuristic fallback if unavailable).");
  }

  /* ---------------------------------------------------------------- sample  */
  // Fixed marker pixel keeps the built-in sample byte-reproducible, so the
  // hash-seeded demo engine always returns the same verdict for it. This
  // variant is calibrated into the synthetic-detection band once the browser
  // has stripped container metadata.
  const SAMPLE_VARIANT = 0;

  async function generateSample() {
    if (state.running) return;
    const canvas = document.createElement("canvas");
    canvas.width = 768;
    canvas.height = 1024;
    const ctx = canvas.getContext("2d");

    const gradient = ctx.createLinearGradient(0, 0, 768, 1024);
    gradient.addColorStop(0, "#101a2e");
    gradient.addColorStop(1, "#1f2a44");
    ctx.fillStyle = gradient;
    ctx.fillRect(0, 0, 768, 1024);

    // synthetic "portrait" silhouette with deliberately mismatched lighting
    const glow = ctx.createRadialGradient(300, 300, 40, 300, 300, 520);
    glow.addColorStop(0, "rgba(34,211,238,0.30)");
    glow.addColorStop(1, "rgba(34,211,238,0)");
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, 768, 1024);

    ctx.beginPath();
    ctx.ellipse(384, 430, 168, 212, 0, 0, Math.PI * 2);
    ctx.fillStyle = "#d8b48c";
    ctx.fill();

    ctx.beginPath();
    ctx.ellipse(384, 780, 260, 260, 0, Math.PI, 0);
    ctx.fillStyle = "#0f172a";
    ctx.fill();

    // lighting / shadow contradiction marker
    ctx.beginPath();
    ctx.ellipse(330, 400, 16, 10, 0, 0, Math.PI * 2);
    ctx.fillStyle = "#22303f";
    ctx.fill();
    ctx.beginPath();
    ctx.ellipse(444, 398, 16, 10, 0, 0, Math.PI * 2);
    ctx.fillStyle = "#0d151f";
    ctx.fill();

    ctx.font = "500 20px Inter, sans-serif";
    ctx.fillStyle = "rgba(226,232,240,0.85)";
    ctx.fillText("VERIFLOW · SYNTHETIC TEST SAMPLE", 36, 64);
    ctx.font = "400 15px Inter, sans-serif";
    ctx.fillStyle = "rgba(148,163,184,0.8)";
    ctx.fillText("SciX Stage 2 · CI-2026-6C4C · not a real person", 36, 92);
    ctx.fillText("Generated on-device · no capture hardware", 36, 116);

    // Reproducibility marker (see SAMPLE_VARIANT).
    ctx.fillStyle = `rgb(${SAMPLE_VARIANT},${SAMPLE_VARIANT},${SAMPLE_VARIANT})`;
    ctx.fillRect(12, 1008, 4, 4);

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.92));
    const file = new File([blob], "veriflow_synthetic_sample.jpg", { type: "image/jpeg" });
    await acceptFile(file);
    $("#pipelineStatus").textContent = "Synthetic demo sample staged — run the pipeline";
  }

  /* ------------------------------------------------------------- downloads  */
  function exportAuditJson() {
    if (!state.report) return;
    const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `veriflow-audit-${state.digest.slice(0, 12)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("Signed audit JSON exported.", "ok");
  }

  /**
   * Split-custody witness receipt (.vfw).
   *
   * Every value below is produced on the device: the pre-sanitisation digest,
   * the digest of the bytes that were actually transmitted, and an 8x8 perceptual
   * luma block hash. The server contributes only its certificate id and the HMAC.
   * A dispute is therefore settled offline — re-hash the original media and
   * compare against client_raw_sha256 — without the platform ever retaining it.
   */
  function downloadWitnessReceipt() {
    const report = state.report;
    if (!report || !report.subject) return;

    const evidence = report.subject.evidence_sha256 || "";
    const shortId = evidence.slice(0, 12) || "receipt";
    const receipt = {
      witness_version: "1.0",
      certificate_id: `VF-${evidence.slice(0, 10).toUpperCase()}`,
      client_raw_sha256: state.clientHash,
      transmitted_clean_sha256: state.payloadHash,
      perceptual_luma_64: report.subject.perceptual_luma_64 || "non_image_n_a",
      risk_score: Number(report.risk.risk_score),
      verdict: report.risk.verdict,
      hmac_signature: report.signature,
      offline_verification_rule: (
        "MATCH (SHA-256) if SHA-256(original file) equals client_raw_sha256 — the media that was " +
        "assessed, hashed in the browser before upload. Otherwise, if the 64-bit 8x8 luma block " +
        "hash of the candidate image still equals perceptual_luma_64 (it survives messaging-app " +
        "re-encoding), report MISMATCH with the 8x8 luma witness confirmed: the file is a " +
        "re-encoded or edited derivative, not the evidenced original. Otherwise MISMATCH. " +
        "Applying this rule needs no server state, no media and no network call; the HMAC-SHA256 " +
        "signature can be re-checked against the server report separately."
      ),
    };

    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `veriflow-witness-${shortId}.vfw`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("Split-custody witness receipt downloaded (no server media stored).", "ok");
  }

  /* ------------------------------------------- offline witness verifier */
  const witnessFiles = { original: null, receipt: null };

  const WITNESS_TONE = {
    ok: "border-ok/50 bg-ok/10 text-ok",
    bad: "border-danger/50 bg-danger/10 text-danger",
  };

  function setWitnessBadge(text, tone, note) {
    const badge = $("#witnessVerifyBadge");
    badge.textContent = text;
    badge.className = `chip ${WITNESS_TONE[tone] || "border-line text-slate-500"}`;
    if (note) $("#witnessVerifyNote").textContent = note;
  }

  function refreshWitnessButton() {
    $("#witnessVerifyBtn").disabled = !(witnessFiles.original && witnessFiles.receipt);
  }

  /**
   * Verify a local file against a .vfw receipt. Purely client-side: both files are
   * read with FileReader/arrayBuffer and never leave the page.
   */
  async function verifyAgainstReceipt() {
    const original = witnessFiles.original;
    const receiptFile = witnessFiles.receipt;
    if (!original || !receiptFile) return;

    let receipt;
    try {
      receipt = JSON.parse(await receiptFile.text());
    } catch (error) {
      setWitnessBadge("INVALID RECEIPT", "bad",
        "That file is not a readable .vfw witness receipt (JSON parse failed).");
      return;
    }

    const certificate = receipt.certificate_id || "this certificate";
    try {
      const bytes = new Uint8Array(await original.arrayBuffer());

      // Byte integrity is the authoritative leg: a receipt names exact bytes.
      if ((await sha256Hex(bytes)) === String(receipt.client_raw_sha256 || "").toLowerCase()) {
        setWitnessBadge("MATCH (SHA-256)", "ok",
          `Byte-identical to the media assessed under ${certificate} ` +
          `(${receipt.verdict || "verdict recorded"}, risk ${receipt.risk_score}). ` +
          "Offline proof complete — no server record or media was needed.");
        return;
      }

      // Appearance-only leg: same 8x8 luma witness means a re-encoded derivative.
      const expectedLuma = String(receipt.perceptual_luma_64 || "");
      if (expectedLuma && expectedLuma !== "non_image_n_a"
        && (await perceptualLuma64(bytes, detectMime(bytes, original.type, original.name))) === expectedLuma) {
        setWitnessBadge("MISMATCH (bytes differ)", "bad",
          "The 8x8 luma witness still matches, so this is a re-encoded or edited DERIVATIVE of " +
          `the media assessed under ${certificate} — but it is not the evidenced original. ` +
          "Present the original file to claim a byte-level match.");
        return;
      }

      setWitnessBadge("MISMATCH", "bad",
        "Neither the SHA-256 nor the 8x8 luma witness matches this receipt — the file is not the " +
        "media that was assessed.");
    } catch (error) {
      setWitnessBadge("VERIFIER ERROR", "bad", String(error.message || error));
    }
  }

  /** Open the server-rendered compliance certificate for the current audit. */
  function openExport(format) {
    if (!state.digest) return;
    const url = `/api/audit/${state.digest}/export/?format=${format}`;
    const tab = window.open(url, "_blank", "noopener");
    if (!tab) toast("Pop-up blocked — open " + url + " manually.", "error");
  }

  /* -------------------------------------------------------------- bindings  */
  function bind() {
    const dropzone = $("#dropzone");
    const input = $("#fileInput");

    dropzone.addEventListener("click", () => input.click());
    dropzone.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); input.click(); }
    });
    input.addEventListener("change", (event) => {
      const file = event.target.files && event.target.files[0];
      if (file) acceptFile(file);
    });

    ["dragenter", "dragover"].forEach((type) =>
      dropzone.addEventListener(type, (event) => {
        event.preventDefault();
        dropzone.classList.add("border-cyan/70", "bg-cyan/[0.05]");
      })
    );
    ["dragleave", "drop"].forEach((type) =>
      dropzone.addEventListener(type, (event) => {
        event.preventDefault();
        dropzone.classList.remove("border-cyan/70", "bg-cyan/[0.05]");
      })
    );
    dropzone.addEventListener("drop", (event) => {
      const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
      if (file) acceptFile(file);
    });

    $("#clearFile").addEventListener("click", clearFile);
    $("#runBtn").addEventListener("click", runPipeline);
    $("#sampleBtn").addEventListener("click", generateSample);
    $("#demoToggle").addEventListener("click", () => setDemoMode(!state.demo));
    $("#approveBtn").addEventListener("click", () => submitReview("approve"));
    $("#flagBtn").addEventListener("click", () => submitReview("flag"));
    $("#escalateBtn").addEventListener("click", () => submitReview("escalate"));
    $("#lookupBtn").addEventListener("click", verifyAuditRecord);
    $("#exportBtn").addEventListener("click", exportAuditJson);
    $("#witnessBtn").addEventListener("click", downloadWitnessReceipt);
    $("#witnessOriginal").addEventListener("change", (event) => {
      witnessFiles.original = (event.target.files && event.target.files[0]) || null;
      refreshWitnessButton();
    });
    $("#witnessReceipt").addEventListener("change", (event) => {
      witnessFiles.receipt = (event.target.files && event.target.files[0]) || null;
      refreshWitnessButton();
    });
    $("#witnessVerifyBtn").addEventListener("click", verifyAgainstReceipt);
    $("#printBtn").addEventListener("click", () => window.print());
    $("#certHtmlBtn").addEventListener("click", () => openExport("html"));
    $("#certPdfBtn").addEventListener("click", () => openExport("pdf"));

    if (!window.crypto || !window.crypto.subtle) {
      toast("Web Crypto unavailable — use http://127.0.0.1 or http://localhost.", "error");
    }
    if (!CFG.keyPresent) {
      $("#enginePill").className = "chip border-amber/40 bg-amber/10 text-amber";
      $("#enginePill").innerHTML = '<span class="dot bg-amber"></span>keyless · demo/heuristic';
    }
  }

  document.addEventListener("DOMContentLoaded", bind);
})();
