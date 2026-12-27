"""Reproduces demo evidence to a specified directory; no credentials written."""
from pathlib import Path
import sys, tempfile, json, subprocess, platform
from fastapi.testclient import TestClient
from privacy_lab.core import initialise, load
from privacy_lab.app import create_app

def run(out):
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        creds=initialise(temp,n=240); lab,accounts=load(temp)
        with TestClient(create_app(lab,accounts)) as client:
            def auth(role):return (role,creds[role])
            unauth=client.get("/api/metrics")
            projection=client.get("/api/students",auth=auth("analyst"))
            denied=client.get("/api/contact/FICT-00001?reason=support",auth=auth("analyst"))
            masked=client.get("/api/contact/FICT-00001?reason=support",auth=auth("operator"))
            invalid=client.post("/api/incidents",json={"category":"other","severity":"high"},auth=auth("operator"))
            r=client.post("/api/incidents",json={"category":"phishing","severity":"high"},auth=auth("operator"))
            ident=r.json()["incident_id"]; transitions=[]
            for state in ("triaged","contained","resolved","closed"):
                resp=client.post(f"/api/incidents/{ident}/transition",json={"state":state},auth=auth("operator")); transitions.append(dict(state=state,status_code=resp.status_code))
            metrics=client.get("/api/metrics",auth=auth("analyst")).json()
            report=client.get("/api/audit",auth=auth("auditor")).json()
            page=client.get("/",auth=auth("auditor"))
            assert page.status_code==200 and report["integrity"]["valid"]
            summary={"scope":"synthetic dataset exclusively", "student_count":metrics["synthetic_students"],
                "course_counts":metrics["courses"],"unauthenticated_http":unauth.status_code,
                "analyst_projection_http":projection.status_code,"projection_count":len(projection.json()),
                "analyst_denial_http":denied.status_code,"operator_masked_http":masked.status_code,
                "operator_email_masked": masked.json()["email"]=="d***@example.invalid",
                "invalid_incident_http":invalid.status_code,"incident_create_http":r.status_code,
                "transitions":transitions,"open_incidents_after":metrics["open_incidents"],
                "denied_accesses":metrics["denied_accesses"],"audit_verified":report["integrity"]["valid"],
                "audit_events_checked_at_query":report["integrity"]["checked"],
                "dashboard_http":page.status_code}
            assert unauth.status_code==401 and denied.status_code==403 and all(t["status_code"]==200 for t in transitions)
            (out/"demo-summary.json").write_text(json.dumps(summary,indent=2,ensure_ascii=False)+"\n")
            (out/"dashboard-preview.html").write_text(page.text,encoding="utf-8")
        result=subprocess.run([sys.executable,"-m","privacy_lab","--dir",temp,"backup-drill","--out",str(Path(temp)/"drill")],capture_output=True,text=True,check=True)
        backup=json.loads(result.stdout); assert backup["integrity_ok"]
        (out/"backup-drill.json").write_text(json.dumps(backup,indent=2,ensure_ascii=False)+"\n")
        print(json.dumps(summary,indent=2,ensure_ascii=False)); print(json.dumps(backup,indent=2))
if __name__=="__main__":
    run(sys.argv[1] if len(sys.argv)>1 else "evidence")
