"""Regression checks using only disposable databases and synthetic identities."""
import os
import re
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from privacy_lab.__main__ import main
from privacy_lab.app import IncidentInput, create_app, from_environment
from privacy_lab.core import Lab, Store, initialise, password_hash


class SecurityRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts, cls.passwords = {}, {}
        for role in ("operator", "privacy"):
            pw, salt = secrets.token_urlsafe(16), secrets.token_hex(16)
            cls.passwords[role] = pw
            cls.accounts[role] = {"role": role, "salt": salt, "hash": password_hash(pw, salt)}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / "lab.db")
        self.store.setup()
        self.store.seed(20)
        self.lab = Lab(self.store, secrets.token_bytes(32))
        self.app = create_app(self.lab, self.accounts)
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def auth(self, role="privacy"):
        return role, self.passwords[role]

    def token(self):
        page = self.client.get("/", auth=self.auth())
        return re.search(r"name='csrf' value='([^']+)'", page.text).group(1)

    def test_incident_dashboard_shows_next_state(self):
        ident = self.lab.create_incident("operator", "operator", "phishing", "high")
        page = self.client.get("/", auth=self.auth("operator"))
        self.assertEqual(page.status_code, 200)
        self.assertIn(ident, page.text)
        self.assertIn("Avançar incidente", page.text)
        self.assertIn("triaged", page.text)

    def test_endpoint_retains_defence_in_depth_without_middleware(self):
        endpoint = next(route.endpoint for route in self.app.routes
                        if route.path == "/api/incidents" and "POST" in route.methods)
        payload = IncidentInput(category="phishing", severity="high")
        for headers, status in [
            ([(b"content-type", b"text/plain")], 415),
            ([(b"content-type", b"application/json"), (b"sec-fetch-site", b"cross-site")], 403),
        ]:
            with self.subTest(status=status):
                scope = {"type": "http", "method": "POST", "path": "/api/incidents", "headers": headers}
                with self.assertRaises(HTTPException) as error:
                    endpoint(Request(scope), payload, ("operator", "operator"))
                self.assertEqual(error.exception.status_code, status)
        self.assertEqual(self.lab.incidents("privacy", "privacy"), [])

    def test_rights_invalid_and_missing(self):
        ident = self.lab.rights_create("operator", "operator", "FICT-00001", "access")
        for case, expected in [(ident, 409), ("missing", 404)]:
            response = self.client.post(f"/api/rights/{case}/transition",
                                        json={"state": "closed"}, auth=self.auth())
            self.assertEqual(response.status_code, expected)

    def test_retention_invalid_and_missing(self):
        ident = self.lab.retention_create("privacy", "privacy", 365)
        for case, expected in [(ident, 409), ("missing", 404)]:
            response = self.client.post(f"/api/retention/{case}/transition",
                                        json={"state": "closed"}, auth=self.auth())
            self.assertEqual(response.status_code, expected)

    def test_ui_rejects_content_and_oversize_and_invalid_encoding(self):
        endpoint = "/ui/incident/create"
        for ctype, body, status in [
            ("text/plain", "x", 415),
            ("application/x-www-form-urlencoded", "a=" + "x"*4100, 413),
            ("application/x-www-form-urlencoded", b"csrf=\xff", 400),
        ]:
            with self.subTest(status=status):
                result = self.client.post(endpoint, content=body, headers={"Content-Type": ctype},
                                          auth=self.auth())
                self.assertEqual(result.status_code, status)

    def test_ui_rejects_unknown_action_bad_fields_and_cutoff(self):
        token = self.token()
        for path, fields, status in [
            ("unknown/create", {"x": "y"}, 404),
            ("incident/create", {"category": "phishing"}, 400),
            ("retention/create", {"cutoff": "not-a-number"}, 400),
            ("rights/transition", {"ident": "missing", "state": "reviewing"}, 404),
        ]:
            with self.subTest(path=path):
                result = self.client.post(f"/ui/{path}", data={"csrf": token, **fields},
                                          auth=self.auth())
                self.assertEqual(result.status_code, status)

    def test_retention_non_synthetic_identifier_detected(self):
        with self.store.tx(write=True) as conn:
            self.store.execute(conn, "UPDATE students SET student_id=? WHERE student_id=?",
                               ("INVALID-SYNTHETIC-ID", "FICT-00001"))
        with self.assertRaisesRegex(ValueError, "non-synthetic source"):
            self.lab.retention_create("privacy", "privacy", 365)
        self.assertEqual(self.lab.retention("privacy", "privacy"), [])

    def test_missing_and_invalid_checkpoint(self):
        invalid = self.root / "invalid.json"
        invalid.write_text("{")
        with self.store.tx() as conn:
            for path in (invalid, self.root / "absent"):
                self.assertEqual(self.lab.verify_checkpoint(conn, path)["reason"],
                                 "invalid or unavailable checkpoint")

    def test_initialise_preserves_preexisting_database(self):
        with self.assertRaisesRegex(FileExistsError, "already contains lab records"):
            initialise(self.root, n=20)
        self.assertFalse((self.root / "secret.key").exists())

    def test_environment_factory_and_serve_are_local(self):
        target = self.root / "runtime"
        creds = initialise(target, n=20)
        with patch.dict(os.environ, {"LAB_DIR": str(target)}, clear=False):
            with patch.dict(os.environ, {"DATABASE_URL": ""}):
                with TestClient(from_environment()) as client:
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(client.get("/api/metrics",
                                                auth=("operator", creds["operator"])).status_code, 200)
                with patch("sys.argv", ["privacy_lab", "serve", "--port", "8765"]), \
                     patch("uvicorn.run") as server:
                    main()
                    self.assertEqual(server.call_args.kwargs,
                                     {"host": "127.0.0.1", "port": 8765, "access_log": False})
