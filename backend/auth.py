"""Authentication and authorization (HttpOnly signed cookies + DB sessions + RBAC)."""
import hashlib
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

auth_bp = Blueprint("auth", __name__)
COOKIE_NAME = "sfc_session"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or request.remote_addr or "unknown"


def _rate_limited(bucket_key, limit, window_sec):
    """Sliding-window rate limiter stored per Flask app instance."""
    store = current_app.extensions.setdefault("rate_limit", {"lock": threading.Lock(), "buckets": defaultdict(deque)})
    now = time.monotonic()
    with store["lock"]:
        q = store["buckets"][bucket_key]
        while q and (now - q[0]) >= window_sec:
            q.popleft()
        if len(q) >= limit:
            return max(1, int(window_sec - (now - q[0])))
        q.append(now)
        return 0


def _cfg():
    return current_app.config["SFS"]


def _db():
    return current_app.extensions["db"]


def _serializer():
    return URLSafeTimedSerializer(_cfg().auth_secret, salt="sfc-session-v1")


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def safe_user(u, used=None, pending=None):
    out = {
        "id": u["id"],
        "name": u["name"],
        "email": u["email"],
        "role": u["role"],
        "storage_quota_bytes": int(u["storage_quota_bytes"]),
        "is_active": bool(u["is_active"]),
        "created_at": u["created_at"],
    }
    if used is not None:
        out["storage_used_bytes"] = int(used)
    if pending is not None:
        out["storage_pending_bytes"] = int(pending)
    return out


def _make_session_token(user):
    return _serializer().dumps({"uid": user["id"], "jti": secrets.token_hex(16)})


def _set_session_cookie(resp, token):
    c = _cfg()
    resp.set_cookie(
        COOKIE_NAME,
        token,
        max_age=c.session_ttl,
        httponly=True,
        samesite="Lax",
        secure=c.cookie_secure or request.is_secure,
        path="/",
    )
    return resp


def _issue_session(resp, user):
    c = _cfg()
    token = _make_session_token(user)
    _db().create_session(
        user["id"],
        _hash_token(token),
        c.session_ttl,
        user_agent=request.headers.get("User-Agent", ""),
        ip_address=request.remote_addr or "",
    )
    return _set_session_cookie(resp, token)


def _extract_token():
    tok = request.cookies.get(COOKIE_NAME)
    if tok:
        return tok
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.startswith("Bearer "):
        return auth_hdr[7:].strip()
    return None


def get_current_user(include_usage=False):
    token = _extract_token()
    if not token:
        return None
    try:
        data = _serializer().loads(token, max_age=_cfg().session_ttl)
    except (BadSignature, SignatureExpired):
        return None
    user = _db().get_active_session_user(_hash_token(token), include_usage=include_usage)
    if not user or not user["is_active"] or user["id"] != data.get("uid"):
        return None
    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify(error="Authentication required"), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(g, "current_user", None) or g.current_user.get("role") != "admin":
            return jsonify(error="Admin access required"), 403
        return fn(*args, **kwargs)

    return wrapper


@auth_bp.post("/api/auth/register")
def register():
    retry = _rate_limited(f"register:{_client_ip()}", limit=10, window_sec=600)
    if retry:
        resp = jsonify(error="Too many registration attempts. Please try again later.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry)
        return resp
    d = request.get_json(silent=True) or {}
    name = str(d.get("name") or "").strip()
    email = str(d.get("email") or "").strip().lower()
    password = str(d.get("password") or "")

    if len(name) < 2 or len(name) > 120:
        return jsonify(error="Name must be between 2 and 120 characters"), 400
    if not EMAIL_RE.match(email) or len(email) > 255:
        return jsonify(error="Please enter a valid email address"), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify(error="Password must be between 8 and 128 characters"), 400

    if _db().get_user_by_email(email):
        return jsonify(error="An account with this email already exists"), 409

    pw_hash = generate_password_hash(password)
    user = _db().create_user(name, email, pw_hash, role="user", quota_bytes=_cfg().default_quota_bytes)
    resp = jsonify(user=safe_user(user, used=0, pending=0))
    resp.status_code = 201
    return _issue_session(resp, user)


@auth_bp.post("/api/auth/login")
def login():
    d = request.get_json(silent=True) or {}
    email = str(d.get("email") or "").strip().lower()
    password = str(d.get("password") or "")
    ip = _client_ip()
    retry = _rate_limited(f"login:{ip}:{email[:120]}", limit=10, window_sec=300) or _rate_limited(f"login_ip:{ip}", limit=30, window_sec=300)
    if retry:
        resp = jsonify(error="Too many login attempts. Please wait a few minutes and try again.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry)
        return resp
    if not email or not password:
        return jsonify(error="Email and password are required"), 400

    user = _db().get_user_by_email(email)
    if not user or not check_password_hash(user["password_hash"], password):
        if user:
            _db().log_activity(user["id"], "login", "failed", detail="Invalid password")
        return jsonify(error="Invalid email or password"), 401
    if not user["is_active"]:
        return jsonify(error="This account has been disabled"), 403

    token = _make_session_token(user)
    used, pending = _db().complete_login(
        user["id"],
        _hash_token(token),
        _cfg().session_ttl,
        user_agent=request.headers.get("User-Agent", ""),
        ip_address=request.remote_addr or "",
    )
    resp = jsonify(user=safe_user(user, used=used, pending=pending))
    return _set_session_cookie(resp, token)


@auth_bp.post("/api/auth/logout")
def logout():
    token = _extract_token()
    if token:
        _db().revoke_session(_hash_token(token))
    resp = jsonify(ok=True)
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


@auth_bp.get("/api/auth/me")
def me():
    user = get_current_user(include_usage=True)
    if not user:
        return jsonify(error="Authentication required"), 401
    return jsonify(user=safe_user(user, used=user["storage_used_bytes"], pending=user["storage_pending_bytes"]))


@auth_bp.get("/api/admin/users")
@login_required
@admin_required
def admin_list_users():
    return jsonify(users=_db().list_users())


@auth_bp.patch("/api/admin/users/<user_id>")
@login_required
@admin_required
def admin_update_user(user_id):
    d = request.get_json(silent=True) or {}
    target = _db().get_user_by_id(user_id)
    if not target:
        return jsonify(error="User not found"), 404
    if str(user_id) == g.current_user["id"] and d.get("is_active") is False:
        return jsonify(error="You cannot disable your own admin account"), 400

    role = d.get("role")
    if role is not None and role not in ("user", "admin"):
        return jsonify(error="Invalid role"), 400
    quota = d.get("storage_quota_bytes")
    if quota is not None and (not isinstance(quota, int) or isinstance(quota, bool) or quota < 0):
        return jsonify(error="Invalid quota"), 400
    is_active = d.get("is_active")
    if is_active is not None and not isinstance(is_active, bool):
        return jsonify(error="Invalid is_active flag"), 400

    updated = _db().update_user(user_id, is_active=is_active, storage_quota_bytes=quota, role=role)
    if is_active is False:
        _db().revoke_all_user_sessions(user_id)
    return jsonify(user=safe_user(updated))

