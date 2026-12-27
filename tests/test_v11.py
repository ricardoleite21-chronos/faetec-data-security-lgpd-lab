"""V1.1 validation - no real targets or data."""
import json, re, secrets, tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
from privacy_lab.core import Lab, Store, initialise, load, password_hash
from privacy_lab.app import create_app

class V11Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts={};cls.passwords={}
        for role in ("analyst","operator","privacy","auditor"):
            pw=secrets.token_urlsafe(16); salt=secrets.token_hex(16)
            cls.accounts[role]={"role":role,"salt":salt,"hash":password_hash(pw,salt)};cls.passwords[role]=pw
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.store=Store(self.root/"lab.db");self.store.setup();self.store.seed()
        self.lab=Lab(self.store,secrets.token_bytes(32));self.c=TestClient(create_app(self.lab,self.accounts));self.addCleanup(self.c.close)
    def auth(self,r):return r,self.passwords[r]
    def token(self,r):
        p=self.c.get("/",auth=self.auth(r))
        return re.search(r"name='csrf' value='([^']+)'",p.text).group(1)
    def audit_actions(self):
        with self.store.tx() as c:return [(r["action"],r["decision"]) for r in self.store.execute(c,"SELECT action,decision FROM audit ORDER BY seq").fetchall()]
    def count(self,t):
        with self.store.tx() as c:return self.store.execute(c,f"SELECT COUNT(*) AS n FROM {t}").fetchone()["n"]
    def test_415_instead_of_422(self):
        r=self.c.post("/api/incidents",content='{"category":"phishing","severity":"high"}',headers={"Content-Type":"text/plain"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,415);self.assertIn(("invalid_content_type","reject"),self.audit_actions())
    def test_invalid_payload_without_echo(self):
        r=self.c.post("/api/incidents",json={"category":"phishing","severity":"high","unexpected":"do-not-store-demo"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,422);self.assertNotIn("do-not-store-demo",r.text);self.assertIn(("schema_validation","reject"),self.audit_actions())
    def test_cross_site_403(self):
        r=self.c.post("/api/incidents",json={"category":"phishing","severity":"high"},headers={"Sec-Fetch-Site":"cross-site"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,403);self.assertIn(("cross_site_request","reject"),self.audit_actions())
    def test_invalid_incident_audited(self):
        r=self.c.post("/api/incidents",json={"category":"invalid","severity":"high"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,400);self.assertIn(("incident_invalid_input","reject"),self.audit_actions());self.assertEqual(self.count("incidents"),0)
    def test_invalid_transition_audited(self):
        ident=self.lab.create_incident("operator","operator","phishing","high")
        r=self.c.post(f"/api/incidents/{ident}/transition",json={"state":"closed"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,409);self.assertIn(("incident_invalid_transition","reject"),self.audit_actions())
    def test_not_found_audited(self):
        r=self.c.post("/api/incidents/nonexistent/transition",json={"state":"closed"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,404);self.assertIn(("incident_not_found","reject"),self.audit_actions())
    def test_checkpoint_prefix_and_new_events(self):
        self.lab.records("analyst","analyst");path=self.root/"anchor.json";self.lab.create_checkpoint(path)
        self.lab.records("analyst","analyst")
        with self.store.tx() as c:
            r=self.lab.verify_checkpoint(c,path);self.assertTrue(r["valid"]);self.assertEqual(r["unanchored_events"],1)
    def test_checkpoint_detects_tail_deletion(self):
        self.lab.records("analyst","analyst");self.lab.records("analyst","analyst")
        path=self.root/"anchor.json";self.lab.create_checkpoint(path)
        with self.store.tx(write=True) as c:self.store.execute(c,"DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
        with self.store.tx() as c:
            self.assertTrue(self.lab.verify_audit(c)["valid"]);self.assertFalse(self.lab.verify_checkpoint(c,path)["valid"])
    def test_checkpoint_signature(self):
        self.lab.records("analyst","analyst");path=self.root/"anchor.json";self.lab.create_checkpoint(path)
        a=json.loads(path.read_text());a["seq"]=0;path.write_text(json.dumps(a))
        with self.store.tx() as c:self.assertFalse(self.lab.verify_checkpoint(c,path)["valid"])
    def test_checkpoint_immutable_write(self):
        path=self.root/"anchor.json";self.lab.create_checkpoint(path)
        with self.assertRaises(FileExistsError):self.lab.create_checkpoint(path)
    def test_ui_incident_actual_form(self):
        token=self.token("operator")
        r=self.c.post("/ui/incident/create",data={"csrf":token,"category":"phishing","severity":"high"},auth=self.auth("operator"),follow_redirects=False)
        self.assertEqual(r.status_code,303)
        incident=self.c.get("/api/incidents",auth=self.auth("operator")).json()[0]
        self.assertEqual(incident["status"],"open")
        for state in ("triaged","contained","resolved","closed"):
            r=self.c.post("/ui/incident/transition",data={"csrf":token,"ident":incident["incident_id"],"state":state},auth=self.auth("operator"),follow_redirects=False)
            self.assertEqual(r.status_code,303)
        self.assertEqual(self.c.get("/api/incidents",auth=self.auth("operator")).json()[0]["status"],"closed")
    def test_ui_missing_token_denied(self):
        r=self.c.post("/ui/incident/create",data={"category":"phishing","severity":"high"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,403);self.assertIn(("ui_csrf_rejected","reject"),self.audit_actions());self.assertEqual(self.count("incidents"),0)
    def test_ui_token_bound_to_role(self):
        token=self.token("operator")
        r=self.c.post("/ui/incident/create",data={"csrf":token,"category":"phishing","severity":"high"},auth=self.auth("privacy"))
        self.assertEqual(r.status_code,403)
    def test_ui_cross_origin(self):
        token=self.token("operator")
        r=self.c.post("/ui/incident/create",data={"csrf":token,"category":"phishing","severity":"high"},headers={"Origin":"https://example.invalid"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,403)
    def test_ui_role_denial(self):
        token=self.token("operator")
        r=self.c.post("/ui/retention/create",data={"csrf":token,"cutoff":"365"},auth=self.auth("operator"))
        self.assertEqual(r.status_code,403)
    def test_rights_workflow_and_pseudonym(self):
        r=self.c.post("/api/rights",json={"subject_id":"FICT-00001","kind":"erasure"},auth=self.auth("operator"));self.assertEqual(r.status_code,201)
        i=r.json()["request_id"]
        r=self.c.post(f"/api/rights/{i}/transition",json={"state":"reviewing"},auth=self.auth("operator"));self.assertEqual(r.status_code,403)
        for state in ("reviewing","approved","closed"):
            r=self.c.post(f"/api/rights/{i}/transition",json={"state":state},auth=self.auth("privacy"));self.assertEqual(r.status_code,200)
        r=self.c.get("/api/rights",auth=self.auth("auditor"));self.assertEqual(r.json()[0]["outcome"],"approved_simulation_no_record_change");self.assertNotIn("FICT-00001",r.text);self.assertEqual(self.count("students"),240)
    def test_rights_invalid_subject(self):
        r=self.c.post("/api/rights",json={"subject_id":"unknown","kind":"access"},auth=self.auth("operator"));self.assertEqual(r.status_code,400);self.assertIn(("rights_invalid_request","reject"),self.audit_actions())
    def test_rights_read_analyst_denied(self):
        self.assertEqual(self.c.get("/api/rights",auth=self.auth("analyst")).status_code,403)
    def test_retention_workflow_no_delete(self):
        r=self.c.post("/api/retention",json={"cutoff":365},auth=self.auth("privacy"));self.assertEqual(r.status_code,201); ident=r.json()["review_id"]
        for state in ("approved_dry_run","closed"):
            r=self.c.post(f"/api/retention/{ident}/transition",json={"state":state},auth=self.auth("privacy"));self.assertEqual(r.status_code,200)
        rows=self.c.get("/api/retention",auth=self.auth("auditor")).json();self.assertEqual(rows[0]["candidate_count"],sum((i*17)%731>=365 for i in range(1,241)));self.assertEqual(self.count("students"),240)
    def test_retention_bad_cutoff_logged(self):
        r=self.c.post("/api/retention",json={"cutoff":1},auth=self.auth("privacy"));self.assertEqual(r.status_code,400);self.assertIn(("retention_invalid_cutoff","reject"),self.audit_actions())
    def test_retention_auditor_readonly(self):
        r=self.c.post("/api/retention",json={"cutoff":365},auth=self.auth("auditor"));self.assertEqual(r.status_code,403)
    def test_rights_and_retention_ui(self):
        t=self.token("privacy")
        self.assertEqual(self.c.post("/ui/rights/create",data={"csrf":t,"subject_id":"FICT-00001","kind":"information"},auth=self.auth("privacy"),follow_redirects=False).status_code,303)
        self.assertEqual(self.c.post("/ui/retention/create",data={"csrf":t,"cutoff":"365"},auth=self.auth("privacy"),follow_redirects=False).status_code,303)
        p=self.c.get("/",auth=self.auth("privacy"))
        self.assertIn("Solicitações de titulares",p.text);self.assertIn("Retenção: revisão dry-run",p.text)
    def test_auditor_ui_no_write_forms(self):
        p=self.c.get("/",auth=self.auth("auditor"));self.assertEqual(p.status_code,200);self.assertNotIn("<form method='post'",p.text)

if __name__=="__main__":unittest.main()
