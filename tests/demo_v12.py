"""End-to-end V1.2 smoke test on localhost and synthetic temporary database."""
import concurrent.futures, json, pathlib, re, secrets, shutil, subprocess, sys, tempfile, time
import httpx, socket
from privacy_lab.core import Lab, Store, initialise,load

def run(out):
    out=pathlib.Path(out);out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        root=pathlib.Path(temp);creds=initialise(root);lab,_=load(root)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        server=subprocess.Popen([sys.executable,"-m","privacy_lab","--dir",str(root),"serve","--port",str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        url=f"http://127.0.0.1:{port}"
        c=httpx.Client(base_url=url,trust_env=False,timeout=15)
        auth=lambda r:(r,creds[r])
        summary={"version":"1.2.0","data":"synthetic","students":240}
        try:
            for _ in range(50):
                try:
                    if c.get("/health").status_code==200:break
                except httpx.TransportError:time.sleep(.1)
            else:raise RuntimeError("Server not reachable in localhost")
            summary["health_http"]=200
            roles=("analyst","operator","privacy","auditor")
            expected={
              "/":(200,200,200,200),"/api/metrics":(200,200,200,200),"/api/catalog":(200,200,200,200),
              "/api/students":(200,403,200,403),"/api/contact/FICT-00001?reason=support":(403,200,200,403),
              "/api/contact/FICT-00001?reason=access_request":(403,403,200,403),"/api/incidents":(403,200,200,200),
              "/api/audit":(403,403,200,200),"/api/rights":(403,200,200,200),"/api/retention":(403,403,200,200)}
            matrix=[]
            for ep,wanted in expected.items():
                actual=tuple(c.get(ep,auth=auth(role)).status_code for role in roles);assert actual==wanted,(ep,actual,wanted)
                matrix.append({"route":ep,"statuses":actual})
            summary["role_order"]=roles;summary["role_matrix"]=matrix;summary["role_checks_passed"]=len(matrix)*len(roles)
            def token(role):
                r=c.get("/",auth=auth(role))
                t=re.search("name='csrf' value='([^']+)'",r.text);assert t
                return t.group(1)
            def submit(role,path,csrf,data):
                r=c.post(path,data={"csrf":csrf,**data},auth=auth(role),follow_redirects=False)
                assert r.status_code==303,(path,r.status_code,r.text)
            t=token("operator")
            submit("operator","/ui/incident/create",t,{"category":"phishing","severity":"high"})
            incident=c.get("/api/incidents",auth=auth("operator")).json()[0]
            for state in ("triaged","contained","resolved","closed"):submit("operator","/ui/incident/transition",t,{"ident":incident["incident_id"],"state":state})
            submit("operator","/ui/rights/create",t,{"subject_id":"FICT-00001","kind":"erasure"})
            req=c.get("/api/rights",auth=auth("privacy")).json()[0]
            t2=token("privacy")
            for state in ("reviewing","approved","closed"):submit("privacy","/ui/rights/transition",t2,{"ident":req["request_id"],"state":state})
            submit("privacy","/ui/retention/create",t2,{"cutoff":"365"})
            rev=c.get("/api/retention",auth=auth("privacy")).json()[0]
            for state in ("approved_dry_run","closed"):submit("privacy","/ui/retention/transition",t2,{"ident":rev["review_id"],"state":state})
            status_inc=c.get("/api/incidents",auth=auth("auditor")).json()[0]["status"]
            req=c.get("/api/rights",auth=auth("auditor")).json()[0]
            rev=c.get("/api/retention",auth=auth("auditor")).json()[0]
            count=c.get("/api/metrics",auth=auth("privacy")).json()["synthetic_students"]
            assert status_inc==req["status"]==rev["status"]=="closed" and count==240
            summary.update(incident_final_status=status_inc,rights_final_status=req["status"],rights_outcome=req["outcome"],retention_final_status=rev["status"],retention_candidates=rev["candidate_count"],students_after_dry_run=count)
            r=c.post("/api/incidents",content='{}',headers={"Content-Type":"text/plain"},auth=auth("operator"));assert r.status_code==415
            summary["wrong_content_type_http"]=r.status_code
            r=c.post("/api/incidents",json={"category":"invalid","severity":"high"},auth=auth("operator"));assert r.status_code==400
            summary["invalid_incident_http"]=r.status_code
            r=c.post("/ui/incident/create",data={"csrf":"bad","category":"phishing","severity":"high"},auth=auth("operator"));assert r.status_code==403
            summary["invalid_csrf_http"]=r.status_code
            r=c.get("/api/metrics",headers={"Authorization":"Basic !!!"});assert r.status_code==401
            summary["malformed_auth_http"]=r.status_code
            r=c.get("/api/catalog",auth=auth("analyst"));assert r.status_code==200
            summary["catalog_http"]=r.status_code
            def parallel(i):
                with httpx.Client(base_url=url,trust_env=False,timeout=15) as cc:return cc.get("/api/metrics",auth=auth("analyst")).status_code
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:codes=list(pool.map(parallel,range(24)))
            assert codes==[200]*24
            summary["parallel_requests_passed"]=len(codes)
            report=c.get("/api/audit",auth=auth("auditor")).json()
            assert report["integrity"]["valid"]
            summary["audit_events_checked"]=report["integrity"]["checked"]
            assert any(e["action"]=="incident_invalid_input" and e["decision"]=="reject" for e in report["events"])
            assert any(e["action"]=="authenticate_malformed" and e["decision"]=="deny" for e in report["events"])
            assert any(e["action"]=="catalog" and e["decision"]=="allow" for e in report["events"])
            summary["malformed_auth_audited"]=True
            summary["catalog_audited"]=True
            summary["rejections_audited"]=True
            # Static auditor snapshot contains no live write forms.
            page=c.get("/",auth=auth("auditor"))
            assert page.status_code==200 and "<form method='post'" not in page.text
            (out/"dashboard-preview.html").write_text(page.text,encoding="utf-8")
            privacy=c.get("/",auth=auth("privacy"))
            assert "Operação de incidentes" in privacy.text and "Solicitações de titulares" in privacy.text
            # Static preview: redact CSRF and disable buttons; no active credentials.
            preview=re.sub("name='csrf' value='[^']+'","name='csrf' value='STATIC_PREVIEW'",privacy.text)
            preview=preview.replace("<button type='submit'>","<button type='submit' disabled>")
            preview=preview.replace("<div class=\"notice\">","<div class=\"notice\">Prévia estática; formulários desabilitados. ")
            (out/"operational-dashboard-preview.html").write_text(preview,encoding="utf-8")
            summary["dashboard_http"]=200
        finally:
            c.close();server.terminate();server.wait(timeout=8)
        anchor=root/"external-checkpoint.json"; created=lab.create_checkpoint(anchor)
        with lab.store.tx() as conn:verified=lab.verify_checkpoint(conn,anchor)
        assert verified["valid"]
        drill=subprocess.run([sys.executable,"-m","privacy_lab","--dir",str(root),"backup-drill","--out",str(root/"drill")],capture_output=True,text=True,check=True)
        backup=json.loads(drill.stdout);assert backup["integrity_ok"] and all(backup["row_comparison"].values())
        (out/"backup-drill.json").write_text(json.dumps(backup,indent=2,ensure_ascii=False)+"\n")
        copy=Store(root/"drill"/"restored.db");other=Lab(copy,lab.key)
        with copy.tx(write=True) as conn:copy.execute(conn,"DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
        with copy.tx() as conn:
            baseline=other.verify_audit(conn);anchored=other.verify_checkpoint(conn,anchor)
        assert baseline["valid"] and not anchored["valid"]
        summary["checkpoint"]={"anchored_seq":created["seq"],"verified":verified["valid"],"tail_truncation_detected":not anchored["valid"],"reason":anchored["reason"]}
        summary["backup_all_tables_identical"]=all(backup["row_comparison"].values())
        (out/"v12-review.json").write_text(json.dumps(summary,indent=2,ensure_ascii=False)+"\n")
        (out/"serve-smoke.json").write_text(json.dumps({"health_http":200,"dashboard_http":200,"role_checks_passed":summary["role_checks_passed"],"parallel_requests_passed":24,"version":"1.2.0"},indent=2)+"\n")
        print(json.dumps({k:v for k,v in summary.items() if k!="role_matrix"},indent=2,ensure_ascii=False))
if __name__=="__main__":run(sys.argv[1] if len(sys.argv)>1 else "evidence")
