"""Flask application factory.  Run with:  python -m backend.app"""
import logging
import sys

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from .api import OCTET, OVERHEAD, bp
from .auth import auth_bp
from .config import MB, Settings
from .db import Database
from .storage import StorageError, make_storage

log = logging.getLogger("sfs")


def create_app(settings=None):
    cfg = settings or Settings()
    app = Flask(__name__, static_folder=str(cfg.frontend_dir), static_url_path="")
    app.config["SFS"] = cfg
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_segment_size + MB
    if cfg.auth_secret in ("dev-only-auth-secret", "dev-only-secret", "secure-file-cloud-local-dev-secret-key-12345"):
        log.warning("Using default AUTH_SECRET; set a strong random AUTH_SECRET in production.")
    database = Database(cfg.database_url, cfg.data_dir / "activity.db", database_url_unpooled=cfg.database_url_unpooled)
    database.init()
    app.extensions["db"] = database
    app.extensions["storage"] = make_storage(cfg)

    @app.teardown_appcontext
    def _release_db(_exc=None):
        database.release_request_conn()
    app.register_blueprint(auth_bp)
    app.register_blueprint(bp)

    @app.route("/")
    def home():
        return send_from_directory(cfg.frontend_dir, "index.html")

    # ---- local development storage (only active when STORAGE_BACKEND=local) ----
    @app.route("/local-storage/<path:key>", methods=["GET", "PUT"])
    def local_storage(key):
        s = app.extensions["storage"]
        if s.mode != "local":
            abort(404)
        if not s.verify(request.method, key, request.args.get("exp"), request.args.get("sig")):
            return Response("Invalid or expired URL", 403)
        if request.method == "PUT":
            data = request.get_data()
            if len(data) > cfg.max_segment_size + OVERHEAD:
                return Response("Too large", 413)
            s.put_object(key, data)
            return Response("", 200)
        try:
            return Response(s.get_object(key), mimetype=OCTET)
        except FileNotFoundError:
            return Response("Not found", 404)

    # ---- CORS (browser on CloudFront domain -> API) + basic security headers ----
    @app.after_request
    def headers(resp):
        origin = request.headers.get("Origin")
        if origin and ("*" in cfg.allowed_origins or origin in cfg.allowed_origins):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,PATCH,DELETE,OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization"
            resp.headers["Vary"] = "Origin"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' https: http://127.0.0.1:* http://localhost:*; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
        )
        if cfg.cookie_secure or request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        elif request.method == "GET":
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.errorhandler(Exception)
    def on_error(e):
        if isinstance(e, HTTPException):
            if e.code == 404 and not request.path.startswith(("/api/", "/local-storage/")):
                return send_from_directory(cfg.frontend_dir, "error.html"), 404
            return (jsonify(error=e.description), e.code) if request.path.startswith("/api/") else e
        log.exception("Unhandled error")
        msg = "Storage error" if isinstance(e, StorageError) else f"Cloud storage error ({e.__class__.__name__}). Check AWS credentials, region and bucket name."
        return jsonify(error=msg), 502

    return app


def main():
    logging.basicConfig(level=logging.INFO)
    cfg = Settings()
    try:
        app = create_app(cfg)
    except (StorageError, ImportError) as e:
        sys.exit(f"\nStartup error: {e}\nFix your .env file (see .env.example) and try again.\n")
    import os
    host, port = os.getenv("HOST", "127.0.0.1"), int(os.getenv("PORT", "5000"))
    mode = app.extensions["storage"].mode
    app.extensions["db"].warm_pool(2)
    print(f"\n  Secure File Cloud  |  storage: {mode.upper()}  |  http://{host}:{port}\n")
    if mode == "local":
        print("  NOTE: local mode is for development only. Files are NOT going to AWS.\n")
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=16, max_request_body_size=cfg.max_segment_size + 2 * MB)
    except ImportError:
        app.run(host=host, port=port)


if __name__ == "__main__":
    main()
