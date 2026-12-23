import { api, $, esc, fmtBytes, fmtDate, getHealth, renderShell, statusPill, toast } from "./ui.js";

const card = (icon, cls, v, l) => `<div class="col-sm-6 col-xl-4"><div class="panel stat"><div class="ico ${cls}"><i class="bi ${icon}"></i></div><div><div class="v">${v}</div><div class="l">${l}</div></div></div></div>`;
const row = (cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`;
const empty = (cols, icon, text) => `<tr><td colspan="${cols}"><div class="empty"><i class="bi ${icon}"></i>${text}</div></td></tr>`;

async function load(maxAgeMs = 10000) {
  try {
    const [h, d] = await Promise.all([getHealth({ maxAgeMs }), api.dashboard(8)]);
    const s = d.stats, a = d.activity, f = d.files;
    $("#cards").innerHTML = card("bi-files", "", s.total_files, "Total uploaded files") + card("bi-layers", "n", s.total_segments, "Total file segments") +
      card("bi-hdd", "", fmtBytes(s.storage_bytes), "Cloud storage used (encrypted)") + card("bi-cloud-check", "g", s.uploads_ok, "Successful uploads") +
      card("bi-cloud-download", "g", s.downloads_ok, "Successful downloads") + card("bi-exclamation-octagon", "r", s.uploads_failed + s.downloads_failed, "Failed operations");
    $("#activity").innerHTML = a.length ? a.map((x) => row([fmtDate(x.ts), esc(x.kind), esc(x.file_name || "-"), fmtBytes(x.file_size), statusPill(x.status)])).join("")
      : empty(5, "bi-inbox", "No activity yet. Upload your first file.");
    $("#files").innerHTML = f.length ? f.map((x) => row([esc(x.file_name), fmtBytes(x.file_size), x.segment_count, fmtBytes(x.total_encrypted_size), fmtDate(x.created_at)])).join("")
      : empty(5, "bi-folder2-open", 'No files stored in this account yet. <div class="mt-2"><a class="btn btn-sm btn-primary" href="upload.html"><i class="bi bi-cloud-arrow-up"></i> Upload your first file</a></div>');
    const kv = (k, v) => `<div class="d-flex justify-content-between py-2 border-bottom"><span class="text-secondary">${k}</span><span class="text-end">${v}</span></div>`;
    const quota = s.storage_quota_bytes || 1;
    const pct = Math.min(100, Math.round((s.storage_bytes / quota) * 100));
    const isAdminView = Boolean(h.storage_mode);
    const statusLabel = !h.cloud_ok
      ? "Not connected"
      : h.storage_mode === "s3"
        ? "Connected to AWS S3"
        : h.storage_mode === "local"
          ? "Local development mode"
          : "Cloud storage connected";
    const adminRows = isAdminView
      ? `${kv("Storage", h.storage_mode === "s3" ? "Amazon S3" : "Local folder (not AWS)")}${kv("Database", h.db_mode === "postgres" ? "Neon PostgreSQL" : "Local SQLite")}${kv("Bucket", esc(h.bucket || "-"))}${kv("Region", esc(h.region))}${kv("CloudFront", esc(h.cloudfront_domain || "not configured"))}`
      : "";
    $("#cloud").innerHTML = `<h2>${isAdminView ? "Cloud connection" : "Storage & limits"}</h2><div class="mb-3"><span class="pill ${!h.cloud_ok ? "bad" : h.storage_mode === "local" ? "warn" : "ok"}"><span class="dot"></span>${statusLabel}</span></div>
      ${isAdminView && h.detail ? `<p class="small text-secondary">${esc(h.detail)}</p>` : ""}
      <div class="mb-3"><div class="d-flex justify-content-between small mb-1"><span class="text-secondary">Account quota</span><span class="fw-semibold">${fmtBytes(s.storage_bytes)} / ${fmtBytes(quota)}</span></div><div class="progress"><div class="progress-bar" style="width:${pct}%"></div></div></div>
      ${adminRows}
      ${kv("Segment size", fmtBytes(h.segment_size))}${kv("Signed URL lifetime", (h.presign_expiry ?? "-") + " s")}${kv("Max file size", fmtBytes(h.max_file_size))}
      ${kv("Original data", fmtBytes(s.original_bytes))}`;
  } catch (e) { if (e.status !== 401) toast(e.message, "bad"); }
}

const shellPromise = renderShell("dashboard", "Dashboard");
const initialLoad = load(10000);
const user = await shellPromise;
if (user) {
  $("#refresh").onclick = () => load(0);
  setInterval(() => load(0), 20000);
}
await initialLoad;
