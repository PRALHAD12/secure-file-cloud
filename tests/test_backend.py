"""Backend unit tests (standard library unittest).  Run:  python -m unittest discover -s tests -v"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["STORAGE_BACKEND"] = "local"
os.environ["DATABASE_URL"] = ""
os.environ["DATABASE_URL_UNPOOLED"] = ""
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.app import create_app  # noqa: E402
from backend.config import Settings  # noqa: E402


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = Settings(data_dir=Path(self.tmp), database_url="", database_url_unpooled="")
        cfg.segment_size = 1024 * 1024
        self.cfg = cfg
        self.app = create_app(cfg)
        self.c = self.app.test_client()
        self.user = self.register_user(self.c, "Alice", "alice@example.com", "StrongPass123!")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def register_user(self, client, name, email, password):
        r = client.post("/api/auth/register", json={"name": name, "email": email, "password": password})
        self.assertEqual(r.status_code, 201, r.get_json())
        return r.get_json()["user"]

    def init(self, size=2500, seg=65536, name="a.txt", client=None):
        client = client or self.c
        return client.post("/api/upload/init", json={"filename": name, "size": size, "segment_size": seg})

    def put(self, url, data, client=None):
        client = client or self.c
        path = url.split("http://localhost", 1)[-1]
        return client.put(path, data=data)

    def full_upload(self, size=200000, seg=65536, client=None):
        client = client or self.c
        j = self.init(size, seg, client=client).get_json()
        for u in j["uploads"]:
            plain = min(seg, size - u["index"] * seg)
            self.assertEqual(self.put(u["url"], os.urandom(plain + 28), client=client).status_code, 200)
        return j, client.post("/api/upload/complete", json={"file_id": j["file_id"], "filename": "a.txt", "size": size,
                                                             "segment_size": seg, "metrics": {"upload_ms": 12.5, "evil": 1}})

    def test_unauthenticated_requests_are_rejected(self):
        anon = self.app.test_client()
        for method, path in [
            ("GET", "/api/auth/me"),
            ("GET", "/api/files"),
            ("GET", "/api/stats"),
            ("GET", "/api/dashboard"),
            ("GET", "/api/activity"),
            ("GET", "/api/performance"),
            ("POST", "/api/upload/init"),
            ("POST", "/api/upload/complete"),
        ]:
            res = anon.open(path, method=method, json={})
            self.assertEqual(res.status_code, 401, f"{method} {path} returned {res.status_code}")

    def test_register_login_logout_and_session_revocation(self):
        c2 = self.app.test_client()
        self.assertEqual(c2.post("/api/auth/register", json={"name": "A", "email": "bad", "password": "123"}).status_code, 400)
        self.assertEqual(c2.post("/api/auth/register", json={"name": "Alice", "email": "ALICE@example.com", "password": "StrongPass123!"}).status_code, 409)
        self.assertEqual(c2.post("/api/auth/login", json={"email": "alice@example.com", "password": "wrong"}).status_code, 401)

        r = c2.post("/api/auth/login", json={"email": "alice@example.com", "password": "StrongPass123!"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c2.get("/api/auth/me").status_code, 200)

        self.assertEqual(c2.post("/api/auth/logout").status_code, 200)
        self.assertEqual(c2.get("/api/auth/me").status_code, 401)

    def test_cross_user_isolation_and_idor(self):
        j, r = self.full_upload()
        self.assertEqual(r.status_code, 201)
        fid = j["file_id"]

        bob_client = self.app.test_client()
        self.register_user(bob_client, "Bob", "bob@example.com", "BobSecret123!")

        self.assertEqual(bob_client.get("/api/files").get_json()["files"], [])
        self.assertEqual(bob_client.get("/api/stats").get_json()["total_files"], 0)
        self.assertEqual(bob_client.get(f"/api/files/{fid}").status_code, 404)
        self.assertEqual(bob_client.delete(f"/api/files/{fid}").status_code, 404)
        self.assertEqual(bob_client.post(f"/api/files/{fid}/download-result", json={"status": "success"}).status_code, 404)

        # Bob cannot hijack Alice's pending upload
        pend = self.init(size=1000, seg=65536).get_json()
        hijack = bob_client.post("/api/upload/complete", json={"file_id": pend["file_id"], "filename": "a.txt", "size": 1000, "segment_size": 65536})
        self.assertEqual(hijack.status_code, 404)
        self.assertEqual(len(self.c.get("/api/files").get_json()["files"]), 1)

    def test_storage_quota_enforcement(self):
        db = self.app.extensions["db"]
        db.update_user(self.user["id"], storage_quota_bytes=250000)
        _, r1 = self.full_upload(size=200000, seg=65536)
        self.assertEqual(r1.status_code, 201)
        r2 = self.init(size=100000, seg=65536)
        self.assertEqual(r2.status_code, 413)

    def test_admin_rbac_and_account_disable(self):
        bob_client = self.app.test_client()
        bob = self.register_user(bob_client, "Bob", "bob@example.com", "BobSecret123!")
        self.assertEqual(self.c.get("/api/admin/users").status_code, 403)

        db = self.app.extensions["db"]
        db.update_user(self.user["id"], role="admin")
        users_res = self.c.get("/api/admin/users")
        self.assertEqual(users_res.status_code, 200)
        self.assertEqual(len(users_res.get_json()["users"]), 2)

        patch_res = self.c.patch(f"/api/admin/users/{bob['id']}", json={"is_active": False})
        self.assertEqual(patch_res.status_code, 200)
        self.assertEqual(bob_client.get("/api/auth/me").status_code, 401)
        self.assertEqual(bob_client.post("/api/auth/login", json={"email": "bob@example.com", "password": "BobSecret123!"}).status_code, 403)

    def test_init_validation(self):
        self.assertEqual(self.c.post("/api/upload/init", json={"filename": "a", "size": 0}).status_code, 400)
        self.assertEqual(self.c.post("/api/upload/init", json={"filename": "a", "size": 10**12}).status_code, 400)
        self.assertEqual(self.c.post("/api/upload/init", json={"filename": "", "size": 10}).status_code, 400)
        self.assertEqual(self.c.post("/api/upload/init", json={"filename": "a", "size": 10, "segment_size": 5}).status_code, 400)
        self.assertEqual(self.c.post("/api/upload/init", json={"filename": "a", "size": True}).status_code, 400)

    def test_init_segment_names_and_count(self):
        j = self.init(size=200000, seg=65536).get_json()
        self.assertEqual(j["segment_count"], 4)
        self.assertEqual([u["name"] for u in j["uploads"]], [f"part{i:05d}.enc" for i in range(4)])

    def test_filename_is_sanitised(self):
        j = self.init(name="../../etc/pass\\wd.txt").get_json()
        self.assertIn("file_id", j)
        j2, r = self.full_upload()
        self.assertEqual(r.status_code, 201)

    def test_full_flow_list_stats_download_delete(self):
        j, r = self.full_upload()
        self.assertEqual(r.status_code, 201)
        m = r.get_json()
        self.assertEqual(m["segment_count"], 4)
        self.assertEqual(m["total_encrypted_size"], 200000 + 4 * 28)
        self.assertEqual(len(self.c.get("/api/files").get_json()["files"]), 1)
        st = self.c.get("/api/stats").get_json()
        self.assertEqual((st["total_files"], st["total_segments"], st["uploads_ok"]), (1, 4, 1))
        dash = self.c.get("/api/dashboard").get_json()
        self.assertEqual(dash["stats"]["total_files"], 1)
        self.assertEqual(len(dash["files"]), 1)
        self.assertGreaterEqual(len(dash["activity"]), 1)
        d = self.c.get(f"/api/files/{m['file_id']}").get_json()
        got = self.c.get(d["downloads"][0]["url"].split("http://localhost", 1)[-1])
        self.assertEqual(got.status_code, 200)
        self.c.post(f"/api/files/{m['file_id']}/download-result", json={"status": "success", "metrics": {"decrypt_ms": 3}})
        self.c.post(f"/api/files/{m['file_id']}/download-result", json={"status": "failed", "error": "bad key"})
        st = self.c.get("/api/stats").get_json()
        self.assertEqual((st["downloads_ok"], st["downloads_failed"]), (1, 1))
        self.assertEqual(self.c.delete(f"/api/files/{m['file_id']}").status_code, 200)
        self.assertEqual(self.c.get("/api/stats").get_json()["total_files"], 0)

    def test_metrics_whitelist(self):
        self.full_upload()
        rec = self.c.get("/api/performance").get_json()["records"][0]
        self.assertEqual(rec["metrics"], {"upload_ms": 12.5})

    def test_complete_rejects_wrong_size_and_cleans_up(self):
        j = self.init(size=100000, seg=65536).get_json()
        self.put(j["uploads"][0]["url"], os.urandom(65536 + 28))
        self.put(j["uploads"][1]["url"], os.urandom(10))
        r = self.c.post("/api/upload/complete", json={"file_id": j["file_id"], "filename": "a", "size": 100000, "segment_size": 65536})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.app.extensions["storage"].list(f"users/{self.user['id']}/uploads/{j['file_id']}/"), [])
        self.assertEqual(self.c.get("/api/stats").get_json()["uploads_failed"], 1)

    def test_complete_rejects_missing_segment_and_duplicates(self):
        j = self.init(size=100000, seg=65536).get_json()
        self.put(j["uploads"][0]["url"], os.urandom(65536 + 28))
        r = self.c.post("/api/upload/complete", json={"file_id": j["file_id"], "filename": "a", "size": 100000, "segment_size": 65536})
        self.assertEqual(r.status_code, 422)
        j, r = self.full_upload()
        r2 = self.c.post("/api/upload/complete", json={"file_id": j["file_id"], "filename": "a.txt", "size": 200000, "segment_size": 65536})
        self.assertEqual(r2.status_code, 409)

    def test_signed_urls_are_enforced(self):
        j = self.init().get_json()
        path = j["uploads"][0]["url"].split("http://localhost", 1)[-1]
        self.assertEqual(self.c.put(path.split("sig=")[0] + "sig=bad", data=b"x").status_code, 403)
        self.assertEqual(self.c.put("/local-storage/uploads/x/y.enc", data=b"x").status_code, 403)
        self.assertEqual(self.c.put(path.replace("exp=", "exp=1"), data=b"x").status_code, 403)

    def test_bad_ids_and_unknown_routes(self):
        self.assertEqual(self.c.get("/api/files/../../etc").status_code, 404)
        self.assertEqual(self.c.get("/api/files/" + "g" * 32).status_code, 404)
        self.assertEqual(self.c.post("/api/upload/complete", json={"file_id": "nope"}).status_code, 400)

    def test_cors_only_for_allowed_origins(self):
        ok = self.c.get("/api/health", headers={"Origin": "http://localhost:5000"})
        bad = self.c.get("/api/health", headers={"Origin": "http://evil.example"})
        self.assertEqual(ok.headers.get("Access-Control-Allow-Origin"), "http://localhost:5000")
        self.assertEqual(ok.headers.get("Access-Control-Allow-Credentials"), "true")
        self.assertIsNone(bad.headers.get("Access-Control-Allow-Origin"))

    def test_api_never_returns_key_material_fields(self):
        j, r = self.full_upload()
        text = json.dumps(r.get_json()).lower() + json.dumps(self.c.get(f"/api/files/{j['file_id']}").get_json()).lower()
        self.assertNotIn('"key"', text)

    def test_health_redacts_infra_for_non_admins_and_sets_security_headers(self):
        anon = self.app.test_client()
        r_anon = anon.get("/api/health")
        self.assertEqual(r_anon.status_code, 200)
        self.assertEqual(set(r_anon.get_json().keys()), {"status", "cloud_ok"})
        self.assertEqual(r_anon.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", r_anon.headers.get("Content-Security-Policy", ""))

        r_user = self.c.get("/api/health").get_json()
        self.assertIn("max_file_size", r_user)
        for secret_key in ("bucket", "region", "db_mode", "storage_mode", "detail", "cloudfront_domain"):
            self.assertNotIn(secret_key, r_user)
        self.assertEqual(self.c.get("/api/admin/health").status_code, 403)

        self.app.extensions["db"].update_user(self.user["id"], role="admin")
        r_admin = self.c.get("/api/admin/health")
        self.assertEqual(r_admin.status_code, 200)
        self.assertIn("storage_mode", r_admin.get_json())

    def test_login_rate_limiting(self):
        c2 = self.app.test_client()
        for _ in range(10):
            r = c2.post("/api/auth/login", json={"email": "alice@example.com", "password": "wrong"})
            self.assertEqual(r.status_code, 401)
        blocked = c2.post("/api/auth/login", json={"email": "alice@example.com", "password": "wrong"})
        self.assertEqual(blocked.status_code, 429)
        self.assertTrue(blocked.headers.get("Retry-After"))


if __name__ == "__main__":
    unittest.main()
