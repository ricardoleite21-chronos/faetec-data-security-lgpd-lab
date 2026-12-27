import hashlib, json, os, secrets, sqlite3, tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
from privacy_lab.app import create_app
from privacy_lab.core import Lab, Store, initialise, load, password_hash, pseudonym, mask_email

class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts={}; cls.pw={}
        for role in ("analyst","operator","privacy","auditor"):
            pw=secrets.token_urlsafe(18); salt=secrets.token_hex(16)
            cls.accounts[role]={"role":role,"salt":salt,"hash":password_hash(pw,salt)}
            cls.pw[role]=pw
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"lab.db"; self.store=Store(self.path)
        self.store.setup(); self.store.seed(240); self.lab=Lab(self.store,secrets.token_bytes(32))
        self.client=TestClient(create_app(self.lab,self.accounts))
        self.addCleanup(self.client.close)
    def creds(self,r): return (r,self.pw[r])
    def test_seed_idempotent(self):
        self.assertFalse(self.store.seed())
        with self.store.tx() as conn:
            rows=self.store.execute(conn,"SELECT * FROM students").fetchall()
        self.assertEqual(len(rows),240); self.assertEqual(len({r["email"] for r in rows}),240)
        self.assertTrue(all(r["student_id"].startswith("FICT-") and r["email"].endswith("@example.invalid") for r in rows))
    def test_unknown_credentials_fail(self):
        self.assertEqual(self.client.get("/api/metrics",auth=("invalid","wrong")).status_code,401)
    def test_unauthenticated_denial(self):
        r=self.client.get("/api/students")
        self.assertEqual(r.status_code,401); self.assertIn("Basic",r.headers["www-authenticate"])
    def test_dashboard_render(self):
        r=self.client.get("/",auth=self.creds("analyst"))
        self.assertEqual(r.status_code,200); self.assertIn("Data Privacy",r.text); self.assertIn("240",r.text)
        self.assertNotIn("demo00001@example.invalid",r.text); self.assertEqual(r.headers["cache-control"],"no-store")
    def test_role_projection_minimised(self):
        r=self.client.get("/api/students",auth=self.creds("analyst"))
        self.assertEqual(r.status_code,200); rows=r.json(); self.assertEqual(len(rows),240)
        self.assertEqual(set(rows[0]),{"token","course","region","attendance_band"}); self.assertEqual(len({x["token"] for x in rows}),240)
        self.assertNotIn("FICT-",r.text); self.assertNotIn("@example.invalid",r.text)
    def test_pseudonym_stable_separate_key(self):
        k=secrets.token_bytes(32); self.assertEqual(pseudonym(k,"FICT-00001"),pseudonym(k,"FICT-00001"))
        self.assertNotEqual(pseudonym(k,"FICT-00001"),pseudonym(k,"FICT-00002"))
        self.assertNotEqual(pseudonym(k,"FICT-00001"),pseudonym(secrets.token_bytes(32),"FICT-00001"))
    def test_analyst_cannot_view_contacts(self):
        r=self.client.get("/api/contact/FICT-00001?reason=support",auth=self.creds("analyst"));self.assertEqual(r.status_code,403)
    def test_operator_masked_and_purpose(self):
        r=self.client.get("/api/contact/FICT-00001?reason=support",auth=self.creds("operator"))
        self.assertEqual(r.status_code,200); self.assertEqual(r.json()["email"],"d***@example.invalid")
        self.assertEqual(self.client.get("/api/contact/FICT-00001?reason=access_request",auth=self.creds("operator")).status_code,403)
    def test_privacy_access_request(self):
        r=self.client.get("/api/contact/FICT-00001?reason=access_request",auth=self.creds("privacy"));self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["email"],"demo00001@example.invalid")
        self.assertEqual(self.client.get("/api/contact/FICT-00001?reason=curiosity",auth=self.creds("privacy")).status_code,403)
    def test_parameterised_query(self):
        r=self.client.get("/api/contact/FICT-00001%27%20OR%201%3D1?reason=support",auth=self.creds("operator"))
        self.assertEqual(r.status_code,404)
    def test_no_pii_in_audit(self):
        self.lab.contact("privacy","privacy","FICT-00001","access_request")
        report=self.lab.audit_report("auditor","auditor")
        self.assertTrue(report["integrity"]["valid"])
        self.assertNotIn("FICT-00001",json.dumps(report)); self.assertNotIn("example.invalid",json.dumps(report))
    def test_audit_denied_for_analyst(self):
        self.assertEqual(self.client.get("/api/audit",auth=self.creds("analyst")).status_code,403)
    def test_audit_tamper_detected(self):
        self.lab.records("analyst","analyst")
        with self.store.tx(write=True) as conn: self.store.execute(conn,"UPDATE audit SET decision='deny' WHERE seq=1")
        with self.store.tx() as conn: self.assertFalse(self.lab.verify_audit(conn)["valid"])
    def test_audit_internal_deletion_detected(self):
        self.lab.records("analyst","analyst"); self.lab.records("analyst","analyst"); self.lab.records("analyst","analyst")
        with self.store.tx(write=True) as conn: self.store.execute(conn,"DELETE FROM audit WHERE seq=2")
        with self.store.tx() as conn:self.assertFalse(self.lab.verify_audit(conn)["valid"])
    def test_incident_lifecycle(self):
        r=self.client.post("/api/incidents",json={"category":"phishing","severity":"high"},auth=self.creds("operator"))
        self.assertEqual(r.status_code,201); ident=r.json()["incident_id"]
        for state in ("triaged","contained","resolved","closed"):
            r=self.client.post(f"/api/incidents/{ident}/transition",json={"state":state},auth=self.creds("operator"))
            self.assertEqual(r.status_code,200)
        self.assertEqual(self.client.get("/api/incidents",auth=self.creds("auditor")).json()[0]["status"],"closed")
    def test_incident_denies_invalid_transition(self):
        ident=self.lab.create_incident("operator","operator","phishing","high")
        self.assertEqual(self.client.post(f"/api/incidents/{ident}/transition",json={"state":"closed"},auth=self.creds("operator")).status_code,409)
    def test_incident_roles(self):
        r=self.client.post("/api/incidents",json={"category":"phishing","severity":"high"},auth=self.creds("auditor"))
        self.assertEqual(r.status_code,403)
    def test_incident_payload_validated(self):
        r=self.client.post("/api/incidents",json={"category":"made-up","severity":"high"},auth=self.creds("operator"));self.assertEqual(r.status_code,400)
        self.assertEqual(self.client.post("/api/incidents",json={"category":"phishing","severity":"high","email":"fake@example.invalid"},auth=self.creds("operator")).status_code,422)
    def test_group_suppression(self):
        with self.store.tx(write=True) as conn:self.store.execute(conn,"UPDATE students SET course='TinyClass' WHERE student_id IN ('FICT-00001','FICT-00002')")
        data=self.lab.metrics("analyst","analyst");self.assertEqual(data["suppressed_course_groups"],1)
        self.assertNotIn("TinyClass",json.dumps(data))
    def test_restore_preserves_data(self):
        self.lab.records("analyst","analyst")
        target=Path(self.tmp.name)/"restore.db"; src=self.store.connect(); dst=sqlite3.connect(target)
        src.backup(dst);src.close();dst.close()
        other=Lab(Store(target),self.lab.key)
        with other.store.tx() as conn:
            self.assertTrue(other.verify_audit(conn)["valid"])
            self.assertEqual(other.store.execute(conn,"SELECT COUNT(*) AS n FROM students").fetchone()["n"],240)
    def test_headers_and_purpose(self):
        r=self.client.get("/health")
        self.assertEqual(r.status_code,200); self.assertEqual(r.headers["x-frame-options"],"DENY")
        self.assertIn("frame-ancestors 'none'",r.headers["content-security-policy"])
    def test_initialise_no_default_password_and_no_overwrite(self):
        root=Path(self.tmp.name)/"runtime"
        credentials=initialise(root,n=10); _,accounts=load(root)
        self.assertEqual(set(credentials),set(accounts)); self.assertTrue(all(credentials[k] not in json.dumps(accounts) for k in credentials))
        with self.assertRaises(FileExistsError): initialise(root)

@unittest.skipUnless(os.getenv("LAB_TEST_DATABASE_URL"),"PostgreSQL service not configured")
class PostgreSQLIntegration(unittest.TestCase):
    def test_postgres_roundtrip(self):
        # CI points to an isolated, disposable test database. No DROP or TRUNCATE.
        store=Store(Path("/tmp/unused-privacy-lab.db"),os.environ["LAB_TEST_DATABASE_URL"])
        store.setup(); store.seed(240); lab=Lab(store,secrets.token_bytes(32))
        with store.tx() as conn:
            prior=store.execute(conn,"SELECT COUNT(*) AS n FROM audit").fetchone()["n"]
        self.assertEqual(prior,0,"Use a fresh disposable CI test database")
        self.assertEqual(len(lab.records("analyst","analyst")),240)
        self.assertIsNone(lab.contact("analyst","analyst","FICT-00001","support"))
        ident=lab.create_incident("operator","operator","phishing","high")
        self.assertTrue(lab.transition("operator","operator",ident,"triaged"))
        req=lab.rights_create("operator","operator","FICT-00001","access")
        self.assertTrue(lab.rights_transition("privacy","privacy",req,"reviewing"))
        self.assertTrue(lab.rights_transition("privacy","privacy",req,"approved"))
        rev=lab.retention_create("privacy","privacy",365)
        self.assertTrue(lab.retention_transition("privacy","privacy",rev,"approved_dry_run"))
        self.assertTrue(lab.catalog("analyst","analyst"))
        # Complementary suppression is executed against the actual PostgreSQL adapter.
        with store.tx(write=True) as conn:
            store.execute(conn,"UPDATE students SET course=? WHERE student_id IN (?,?)",("TinyClass","FICT-00001","FICT-00002"))
        metrics=lab.metrics("analyst","analyst")
        self.assertIsNone(metrics["synthetic_students"])
        self.assertEqual(metrics["suppressed_course_groups"],1)
        self.assertEqual(metrics["complementary_suppressed_groups"],1)
        self.assertNotIn("TinyClass",{r["course"] for r in lab.records("analyst","analyst")})
        self.assertTrue(lab.audit_report("auditor","auditor")["integrity"]["valid"])

if __name__=="__main__": unittest.main()
