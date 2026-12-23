
"""REST API. The backend NEVER receives file contents or encryption keys:
it authenticates users, enforces ownership & quotas, issues presigned URLs, verifies stored objects, and keeps metadata."""
import json
import math
import re
import uuid
from datetime import datetime, timezone
from pathlib import PurePosixPath

from flask import Blueprint, current_app, g, jsonify, request

from . import activity
from .auth import admin_required, get_current_user, login_required
from .storage import OCTET

bp = Blueprint("api", __name__)
ID_RE = re.compile(r"^[0-9a-f]{32}$")
OVERHEAD = 28  # 12-byte nonce + 16-byte GCM tag added to every segment
MB = 1024 * 1024
METRIC_KEYS = ("segment_ms", "encrypt_ms", "upload_ms", "download_ms", "decrypt_ms", "reconstruct_ms", "total_ms")


def cfg():
    return current_app.config["SFS"]


def store():
    return current_app.extensions["storage"]


def db():
    return current_app.extensions["db"]


def err(msg, code=400):
    return jsonify(error=msg), code


def prefix(user_id, fid):
    return f"users/{user_id}/uploads/{fid}/"


def seg_name(i):
    return f"part{i:05d}.enc"


def clean_name(name):
    name = PurePosixPath(str(name or "").replace("\\", "/")).name
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return name[:255]


def parse_params(d):
    """Validate the upload parameters sent by the browser."""
    c = cfg()
    name = clean_name(d.get("filename"))
    size, seg = d.get("size"), d.get("segment_size", c.segment_size)
    if not name:
        raise ValueError("Invalid file name")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise ValueError("The file is empty or its size is invalid")
    if size > c.max_file_size:
        raise ValueError(f"File is larger than the {c.max_file_size // MB} MB limit")
    if not isinstance(seg, int) or isinstance(seg, bool) or not c.min_segment_size <= seg <= c.max_segment_size:
        raise ValueError("Segment size is outside the allowed range")
    count = math.ceil(size / seg)
    if count > c.max_segments:
        raise ValueError("Too many segments; choose a larger segment size")
    return name, size, seg, count, str(d.get("content_type") or OCTET)[:100]


def clean_metrics(m):
    m = m if isinstance(m, dict) else {}
    return {k: round(float(m[k]), 2) for k in METRIC_KEYS if isinstance(m.get(k), (int, float)) and not isinstance(m.get(k), bool)}


def read_manifest(storage_prefix):
    key = storage_prefix + "manifest.json"
    if store().head(key) is None:
        return None
    return json.loads(store().get_object(key))


def summary(f):
    return {k: f[k] for k in ("file_id", "file_name", "file_size", "file_type", "segment_size",
                              "segment_count", "total_encrypted_size", "created_at")}


def _health_payload(include_limits=False, include_infra=False):
    c = cfg()
    ok, detail = store().check()
    payload = {"status": "ok", "cloud_ok": ok}
    if include_limits:
        payload.update(
            segment_size=c.segment_size,
            max_file_size=c.max_file_size,
            presign_expiry=c.presign_expiry,
        )
    if include_infra:
        payload.update(
            detail=detail,
            storage_mode=store().mode,
            db_mode="postgres" if db().is_pg else "sqlite",
            bucket=c.data_bucket if store().mode == "s3" else None,
            region=c.aws_region,
            cloudfront_domain=c.cloudfront_domain or None,
        )
    return payload


@bp.get("/api/health")
def health():
    user = get_current_user()
    if not user:
        return jsonify(**_health_payload(include_limits=False, include_infra=False))
    is_admin = user.get("role") == "admin"
    return jsonify(**_health_payload(include_limits=True, include_infra=is_admin))


@bp.get("/api/admin/health")
@login_required
@admin_required
def admin_health():
    return jsonify(**_health_payload(include_limits=True, include_infra=True))


@bp.post("/api/upload/init")
@login_required
def upload_init():
    try:
        name, size, seg, count, _ = parse_params(request.get_json(silent=True) or {})
    except ValueError as e:
        return err(str(e))
    uid = g.current_user["id"]
    fid = uuid.uuid4().hex
    ok, used = db().reserve_upload(uid, fid, name, size, seg, count, cfg().presign_expiry, g.current_user["storage_quota_bytes"])
    if not ok:
        quota_mb = g.current_user["storage_quota_bytes"] // MB
        used_mb = round(used / MB, 1)
        return err(f"Storage quota exceeded ({used_mb} MB used of {quota_mb} MB limit)", 413)
    pfx = prefix(uid, fid)
    uploads = [{"index": i, "name": seg_name(i), "url": store().presign("PUT", pfx + seg_name(i), request.host_url)}
               for i in range(count)]
    return jsonify(file_id=fid, segment_size=seg, segment_count=count, expires_in=cfg().presign_expiry,
                   upload_headers={"Content-Type": OCTET}, uploads=uploads)


@bp.post("/api/upload/complete")
@login_required
def upload_complete():
    d = request.get_json(silent=True) or {}
    fid = str(d.get("file_id", ""))
    if not ID_RE.match(fid):
        return err("Invalid file id")
    try:
        name, size, seg, count, ctype = parse_params(d)
    except ValueError as e:
        return err(str(e))

    uid = g.current_user["id"]
    if db().get_user_file(fid, uid):
        return err("This upload was already completed", 409)
    pend = db().get_pending_upload(fid, uid)
    if not pend:
        return err("Upload session not found for your account", 404)
    if pend["file_size"] != size or pend["segment_size"] != seg or pend["segment_count"] != count:
        return err("Upload parameters do not match initialized upload", 400)

    s = store()
    pfx = prefix(uid, fid)
    found = dict(s.list(pfx))
    segments, problems = [], []
    for i in range(count):
        plain = min(seg, size - i * seg)
        key, expected = pfx + seg_name(i), plain + OVERHEAD
        if key not in found:
            problems.append(f"{seg_name(i)} is missing")
        elif found[key] != expected:
            problems.append(f"{seg_name(i)} has {found[key]} bytes, expected {expected}")
        segments.append({"index": i, "name": seg_name(i), "plain_size": plain, "encrypted_size": expected})
    if problems:
        s.delete_prefix(pfx)
        db().delete_pending_upload(fid, uid)
        activity.log(db(), uid, "upload", "failed", fid, name, size, count, detail="; ".join(problems[:3]))
        return err("Upload verification failed: " + "; ".join(problems[:3]), 422)

    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    total_enc = size + count * OVERHEAD
    manifest = {
        "version": 1, "file_id": fid, "file_name": name, "file_size": size, "file_type": ctype,
        "segment_size": seg, "segment_count": count, "total_encrypted_size": total_enc,
        "encryption": {"algorithm": "AES-256-GCM", "nonce_bytes": 12, "tag_bytes": 16,
                       "aad": "segment index as decimal ASCII text", "layout": "nonce || ciphertext || tag"},
        "created_at": created_at, "segments": segments,
    }
    s.put_object(pfx + "manifest.json", json.dumps(manifest).encode(), "application/json")
    db().complete_upload(uid, fid, name, size, ctype, seg, count, total_enc, pfx, created_at)
    activity.log(db(), uid, "upload", "success", fid, name, size, count, clean_metrics(d.get("metrics")))
    return jsonify(manifest), 201


@bp.post("/api/upload/fail")
@login_required
def upload_fail():
    d = request.get_json(silent=True) or {}
    fid = str(d.get("file_id", ""))
    uid = g.current_user["id"]
    if ID_RE.match(fid) and db().delete_pending_upload(fid, uid):
        store().delete_prefix(prefix(uid, fid))
    activity.log(db(), uid, "upload", "failed", fid, clean_name(d.get("filename")), int(d.get("size") or 0),
                 detail=str(d.get("error", ""))[:300])
    return jsonify(ok=True)


@bp.get("/api/files")
@login_required
def list_files():
    return jsonify(files=[summary(f) for f in db().list_user_files(g.current_user["id"])])


@bp.get("/api/files/<fid>")
@login_required
def file_details(fid):
    if not ID_RE.match(fid):
        return err("File not found", 404)
    f = db().get_user_file(fid, g.current_user["id"])
    if not f:
        return err("File not found", 404)
    m = read_manifest(f["storage_prefix"])
    if not m:
        return err("File not found", 404)
    downloads = [{"index": s_["index"], "url": store().presign("GET", f["storage_prefix"] + s_["name"], request.host_url)}
                 for s_ in m["segments"]]
    return jsonify(manifest=m, downloads=downloads, expires_in=cfg().presign_expiry)


@bp.post("/api/files/<fid>/download-result")
@login_required
def download_result(fid):
    if not ID_RE.match(fid):
        return err("File not found", 404)
    uid = g.current_user["id"]
    f = db().get_user_file(fid, uid)
    if not f:
        return err("File not found", 404)
    d = request.get_json(silent=True) or {}
    ok = d.get("status") == "success"
    activity.log(db(), uid, "download", "success" if ok else "failed", fid, f["file_name"], f["file_size"],
                 f["segment_count"], clean_metrics(d.get("metrics")) if ok else {}, str(d.get("error", "")))
    return jsonify(ok=True)


@bp.delete("/api/files/<fid>")
@login_required
def delete_file(fid):
    if not ID_RE.match(fid):
        return err("File not found", 404)
    uid = g.current_user["id"]
    f = db().delete_user_file(fid, uid)
    if not f:
        return err("File not found", 404)
    store().delete_prefix(f["storage_prefix"])
    activity.log(db(), uid, "delete", "success", fid, f["file_name"], f["file_size"], f["segment_count"])
    return jsonify(ok=True)


@bp.get("/api/stats")
@login_required
def stats():
    uid = g.current_user["id"]
    return jsonify(**db().get_user_stats_summary(uid),
                   storage_quota_bytes=int(g.current_user["storage_quota_bytes"]))


@bp.get("/api/dashboard")
@login_required
def dashboard():
    uid = g.current_user["id"]
    limit = max(1, min(request.args.get("limit", 8, type=int), 100))
    st, act, files = db().get_dashboard_data(uid, activity_limit=limit)
    return jsonify(
        stats={**st, "storage_quota_bytes": int(g.current_user["storage_quota_bytes"])},
        activity=act,
        files=[summary(f) for f in files],
    )


@bp.get("/api/activity")
@login_required
def get_activity():
    limit = max(1, min(request.args.get("limit", 10, type=int), 100))
    return jsonify(activity=activity.recent(db(), g.current_user["id"], limit))


@bp.get("/api/performance")
@login_required
def get_performance():
    return jsonify(records=activity.performance(db(), g.current_user["id"]))
