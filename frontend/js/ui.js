// Shared UI helpers: sidebar/topbar shell, auth guard, toasts, formatting, file saving.
import { createApi } from "./api.js";
export const api = createApi((window.SFS_CONFIG && window.SFS_CONFIG.API_BASE) || "");
export const $ = (s, r = document) => r.querySelector(s);
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export function fmtBytes(n) { if (n == null) return "-"; const u = ["B", "KB", "MB", "GB"]; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i ? 2 : 0)} ${u[i]}`; }
export const fmtMs = (ms) => (ms == null ? "-" : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(1)} ms`);
export const fmtDate = (s) => (s ? new Date(s).toLocaleString() : "-");

const NAV = [["dashboard", "Dashboard", "bi-speedometer2"], ["upload", "Secure Upload", "bi-cloud-arrow-up"], ["download", "Secure Download", "bi-cloud-arrow-down"],
["performance", "Performance", "bi-graph-up-arrow"], ["about", "About & Hosting", "bi-info-circle"]];
const PROTECTED = new Set(["dashboard", "upload", "download", "performance"]);

export function safeNextUrl(defaultUrl = "dashboard.html") {
  const n = new URLSearchParams(location.search).get("next") || "";
  return n.startsWith("/") && !n.startsWith("//") ? n : defaultUrl;
}

export function redirectToLogin() {
  const next = encodeURIComponent(location.pathname + location.search);
  location.replace(`login.html?next=${next}`);
}

export async function renderShell(active, title) {
  const isProtected = PROTECTED.has(active);
  const pageEl = $(".page");
  if (isProtected && pageEl) pageEl.style.opacity = "0.45";

  $("#sidebar").className = "sidebar";
  $("#sidebar").innerHTML = `<a class="brand" href="index.html"><span>Secure File Cloud<small>Segment · Encrypt · Deliver</small></span></a>
    ${NAV.map(([id, label, ic]) => `<a class="side-link ${id === active ? "active" : ""}" href="${id}.html"><i class="bi ${ic}"></i>${label}</a>`).join("")}
    <a class="side-link" href="index.html"><i class="bi bi-house"></i>Home</a>
    <div id="side-user" class="mt-auto"></div>
    <div class="side-foot"><i class="bi bi-lock"></i> AES-256-GCM · Amazon S3 · CloudFront</div>`;
  $("#topbar").className = "topbar";
  $("#topbar").innerHTML = `<button class="menu-btn" aria-label="Menu"><i class="bi bi-list"></i></button><h1>${esc(title)}</h1><span class="ms-auto pill" id="cloud-pill"><span class="dot"></span>Checking…</span>`;
  document.body.insertAdjacentHTML("beforeend", '<div class="scrim" id="scrim"></div><div class="toasts" id="toasts"></div>');
  const toggle = () => {
    if (window.innerWidth <= 991) {
      $("#sidebar").classList.toggle("open");
      $("#scrim").classList.toggle("show");
    } else {
      document.body.classList.toggle("sidebar-collapsed");
    }
  };
  $(".menu-btn").onclick = toggle;
  $("#scrim").onclick = toggle;
  refreshCloudPill();

  try {
    const { user } = await api.me();
    if (pageEl) pageEl.style.opacity = "";
    const used = user.storage_used_bytes || 0;
    const quota = user.storage_quota_bytes || 1;
    const pct = Math.min(100, Math.round((used / quota) * 100));
    $("#side-user").innerHTML = `
      <div class="user-card">
        <div class="d-flex align-items-center gap-2 mb-2">
          <div class="user-avatar">${esc((user.name || user.email || "U")[0].toUpperCase())}</div>
          <div class="min-w-0 flex-grow-1">
            <div class="fw-semibold text-truncate small text-dark">${esc(user.name)}</div>
            <div class="text-truncate" style="font-size:.73rem;color:var(--text-muted)">${esc(user.email)}</div>
          </div>
        </div>
        <div class="d-flex justify-content-between mb-1" style="font-size:.72rem;color:var(--text-muted)">
          <span>Storage</span><span>${fmtBytes(used)} / ${fmtBytes(quota)}</span>
        </div>
        <div class="progress mb-2" style="height:5px"><div class="progress-bar" style="width:${pct}%"></div></div>
        <button class="btn btn-sm btn-outline-primary w-100" id="logoutBtn"><i class="bi bi-box-arrow-right"></i> Sign out</button>
      </div>`;
    $("#logoutBtn").onclick = async () => {
      try { await api.logout(); } finally { location.replace("login.html"); }
    };
    return user;
  } catch (e) {
    if (isProtected) {
      if (e.status === 401) {
        redirectToLogin();
        return null;
      }
      if (pageEl) {
        pageEl.style.opacity = "";
        pageEl.innerHTML = `<div class="panel text-center p-5 mx-auto" style="max-width:480px">
          <i class="bi bi-shield-lock text-primary" style="font-size:2.5rem"></i>
          <h2 class="mt-3">Sign in required</h2>
          <p class="small text-secondary">${esc(e.message || "Please sign in to access this page.")}</p>
          <a class="btn btn-primary" href="login.html">Go to Sign in</a>
        </div>`;
      }
      return null;
    }
    $("#side-user").innerHTML = `<div class="user-card"><a class="btn btn-sm btn-primary w-100 mb-2" href="login.html">Sign in</a><a class="btn btn-sm btn-outline-primary w-100" href="register.html">Create account</a></div>`;
    return null;
  }
}

let _healthCache = null;

export function getHealth({ maxAgeMs = 10000 } = {}) {
  const now = Date.now();
  if (_healthCache && (now - _healthCache.ts) < maxAgeMs) return _healthCache.promise;
  const promise = api.health().catch((err) => {
    if (_healthCache && _healthCache.promise === promise) _healthCache = null;
    throw err;
  });
  _healthCache = { ts: now, promise };
  return promise;
}

export async function refreshCloudPill(opts) {
  const p = $("#cloud-pill"); if (!p) return null;
  try {
    const h = await getHealth(opts);
    const label = !h.cloud_ok
      ? "Cloud unreachable"
      : h.storage_mode === "s3"
        ? "AWS S3 connected"
        : h.storage_mode === "local"
          ? "Local dev storage"
          : "Cloud connected";
    p.className = "ms-auto pill " + (!h.cloud_ok ? "bad" : h.storage_mode === "local" ? "warn" : "ok");
    p.innerHTML = `<span class="dot"></span>${label}`;
    p.removeAttribute("title");
    return h;
  } catch { p.className = "ms-auto pill bad"; p.innerHTML = '<span class="dot"></span>Backend offline'; return null; }
}

export function toast(msg, type = "info", ms = 5000) {
  const ic = { ok: "bi-check-circle-fill text-success", bad: "bi-x-octagon-fill text-danger", warn: "bi-exclamation-triangle-fill text-warning", info: "bi-info-circle-fill text-primary" }[type];
  const t = document.createElement("div"); t.className = `toast-x ${type}`; t.setAttribute("role", "alert");
  t.innerHTML = `<i class="bi ${ic}"></i><div>${esc(msg)}</div>`; $("#toasts").append(t); setTimeout(() => t.remove(), ms);
}

export function saveBlob(blob, name) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.append(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 4000);
}

export const statusPill = (s) => `<span class="pill ${s === "success" ? "ok" : "bad"}"><span class="dot"></span>${s === "success" ? "Success" : "Failed"}</span>`;
export const segPill = (s) => { const m = { encrypting: ["busy", "Encrypting"], uploading: ["busy", "Uploading"], uploaded: ["ok", "Uploaded"], downloading: ["busy", "Downloading"], decrypting: ["busy", "Verifying"], verified: ["ok", "Verified"], failed: ["bad", "Failed"] }[s] || ["", s]; return `<span class="pill ${m[0]}"><span class="dot"></span>${m[1]}</span>`; };
export const shell = (inner) => `<div id="sidebar"></div><main class="content"><header id="topbar"></header><div class="page">${inner}</div></main>`;
