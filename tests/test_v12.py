"""Regression tests for the V1.2 audit findings; all data fabricated."""
import base64, json, secrets, tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
from privacy_lab.core import Lab, Store, password_hash, disclosure_policy
from privacy_lab.app import create_app

class V12Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pw={};cls.accounts={}
        for role in ("analyst","operator","privacy","auditor"):
            p=secrets.token_urlsafe(16);salt=secrets.token_hex(16)
            cls.pw[role]=p;cls.accounts[role]={"role":role,"salt":salt,"hash":password_hash(p,salt)}
    def create(self,n):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        store=Store(Path(t.name)/"lab.db");store.setup();store.seed(n)
        lab=Lab(store,secrets.token_bytes(32))
        c=TestClient(create_app(lab,self.accounts));self.addCleanup(c.close)
        return c,lab
    def creds(self,r="analyst"):return r,self.pw[r]
    def events(self,l):
        with l.store.tx() as c:return [dict(r) for r in l.store.execute(c,"SELECT * FROM audit ORDER BY seq").fetchall()]
    def check_malformed(self,header):
        c,l=self.create(24)
        r=c.get("/api/metrics",headers={"Authorization":header})
        self.assertEqual(r.status_code,401);self.assertIn("Basic",r.headers["www-authenticate"])
        events=self.events(l)
        self.assertEqual(len(events),1);self.assertEqual(events[0]["action"],"authenticate_malformed")
        self.assertEqual(events[0]["decision"],"deny");self.assertEqual(events[0]["actor"],"anonymous")
        self.assertNotIn(header,json.dumps(events))
    def test_invalid_base64_audited(self):self.check_malformed("Basic !!!")
    def test_missing_colon_audited(self):self.check_malformed("Basic "+base64.b64encode(b"fake-no-colon").decode())
    def test_invalid_unicode_audited(self):self.check_malformed("Basic "+base64.b64encode(b"fake:\xff").decode())
    def test_wrong_scheme_audited(self):self.check_malformed("Bearer fabricated")
    def test_empty_username_audited(self):self.check_malformed("Basic "+base64.b64encode(b":fictional").decode())
    def test_oversize_audited(self):self.check_malformed("Basic "+"A"*2049)
    def test_missing_header_audited(self):
        c,l=self.create(24);self.assertEqual(c.get("/api/metrics").status_code,401)
        self.assertEqual([(e["action"],e["decision"]) for e in self.events(l)],[("authenticate","deny")])
    def test_failed_password_without_secret(self):
        c,l=self.create(24);self.assertEqual(c.get("/api/metrics",auth=("analyst","fictional-secret")).status_code,401)
        e=self.events(l);self.assertEqual(len(e),1);self.assertEqual(e[0]["decision"],"deny")
        self.assertNotIn("fictional-secret",json.dumps(e))
    def test_catalogue_audit_every_role(self):
        c,l=self.create(24)
        for role in self.accounts:
            self.assertEqual(c.get("/api/catalog",auth=self.creds(role)).status_code,200)
        events=self.events(l)
        self.assertEqual(len(events),4);self.assertEqual({e["role"] for e in events},set(self.accounts))
        self.assertTrue(all(e["action"]=="catalog" and e["decision"]=="allow" for e in events))
        with l.store.tx() as con:self.assertTrue(l.verify_audit(con)["valid"])
    def test_catalogue_dashboard_audited(self):
        c,l=self.create(240)
        self.assertEqual(c.get("/",auth=self.creds()).status_code,200)
        self.assertIn("catalog",[e["action"] for e in self.events(l)])
    def test_complementary_24(self):
        c,l=self.create(24);m=c.get("/api/metrics",auth=self.creds()).json()
        self.assertIsNone(m["synthetic_students"]);self.assertTrue(m["total_suppressed"]);self.assertEqual(m["suppressed_course_groups"],1)
        self.assertEqual(m["complementary_suppressed_groups"],1);self.assertEqual(len(m["courses"]),3)
        self.assertEqual(sum(x["count"] for x in m["courses"]),15)
        for role in ("analyst","privacy"):
            rows=c.get("/api/students",auth=self.creds(role)).json()
            self.assertEqual(len(rows),15)
            self.assertEqual({r["course"] for r in rows},{r["course"] for r in m["courses"]})
        page=c.get("/",auth=self.creds());self.assertIn("Supressão complementar: 1",page.text)
        self.assertNotIn("Redes · 4",page.text)
    def test_all_small_total_hidden(self):
        c,l=self.create(4);m=c.get("/api/metrics",auth=self.creds()).json()
        self.assertIsNone(m["synthetic_students"]);self.assertTrue(m["total_suppressed"])
        self.assertEqual(m["courses"],[]);self.assertEqual(c.get("/api/students",auth=self.creds()).json(),[])
        self.assertIn("Protegido",c.get("/",auth=self.creds()).text)
    def test_one_group_total_hidden(self):
        c,l=self.create(1);m=c.get("/api/metrics",auth=self.creds()).json()
        self.assertIsNone(m["synthetic_students"]);self.assertEqual(m["courses"],[])
    def test_no_suppression_240(self):
        c,l=self.create(240);m=c.get("/api/metrics",auth=self.creds()).json()
        self.assertEqual(m["synthetic_students"],240);self.assertEqual(m["complementary_suppressed_groups"],0)
        self.assertEqual(len(c.get("/api/students",auth=self.creds()).json()),240)
    def test_partition_deterministic(self):
        rows=[{"course":"B","n":5},{"course":"C","n":4},{"course":"A","n":5}]
        self.assertEqual(disclosure_policy(rows),({"A","C"},1,1))
        self.assertEqual(disclosure_policy(list(reversed(rows))),({"A","C"},1,1))
    def test_two_primary_no_extra(self):
        self.assertEqual(disclosure_policy([{"course":"A","n":3},{"course":"B","n":2},{"course":"C","n":9}]),({"A","B"},2,0))

if __name__=="__main__":unittest.main()
