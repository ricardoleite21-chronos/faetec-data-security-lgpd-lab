import argparse, json, os, sqlite3, time, hashlib
from pathlib import Path
from .core import initialise, load, Lab, Store, canonical

def main():
    p=argparse.ArgumentParser(description="Privacy Lab — only synthetic data")
    p.add_argument("--dir",default=os.environ.get("LAB_DIR",".runtime"))
    sub=p.add_subparsers(dest="command",required=True)
    init=sub.add_parser("init"); init.add_argument("--students",type=int,default=240)
    serve=sub.add_parser("serve"); serve.add_argument("--port",type=int,default=8000)
    verify=sub.add_parser("verify"); verify.add_argument("--checkpoint")
    ck=sub.add_parser("checkpoint"); ck.add_argument("--out",required=True)
    b=sub.add_parser("backup-drill"); b.add_argument("--out",default=".runtime/drill")
    sub.add_parser("scenario")
    a=p.parse_args(); url=os.environ.get("DATABASE_URL")
    if a.command=="init":
        creds=initialise(a.dir,url,a.students)
        print("Local demo credentials (shown once; do NOT commit or share):")
        for user,pw in creds.items(): print(f"{user}: {pw}")
        return
    lab,accounts=load(a.dir,url)
    if a.command=="serve":
        import uvicorn
        from .app import create_app
        uvicorn.run(create_app(lab,accounts),host="127.0.0.1",port=a.port,access_log=False)
    elif a.command=="verify":
        with lab.store.tx() as conn:
            result=lab.verify_audit(conn)
            if a.checkpoint:
                anchor=lab.verify_checkpoint(conn,a.checkpoint);result["checkpoint"]=anchor;result["valid"]=result["valid"] and anchor["valid"]
        print(json.dumps(result,indent=2)); raise SystemExit(0 if result["valid"] else 2)
    elif a.command=="checkpoint":
        check=lab.create_checkpoint(a.out)
        print(json.dumps({"checkpoint_seq":check["seq"],"head":check["head"],"path":a.out,"scope":"local external-to-db checkpoint"},indent=2))
    elif a.command=="scenario":
        # A simulated exercise only, not production incident response.
        lab.records("analyst","analyst")
        lab.contact("analyst","analyst","FICT-00001","support")
        ident=lab.create_incident("operator","operator","phishing","high")
        for state in ("triaged","contained","resolved","closed"):
            lab.transition("operator","operator",ident,state)
        req=lab.rights_create("operator","operator","FICT-00001","access")
        for state in ("reviewing","approved","closed"):lab.rights_transition("privacy","privacy",req,state)
        rev=lab.retention_create("privacy","privacy",365)
        for state in ("approved_dry_run","closed"):lab.retention_transition("privacy","privacy",rev,state)
        print(json.dumps({"incident_id":ident,"rights_request_id":req,"retention_review_id":rev,"outcome":"closed","scope":"synthetic exercise; no personal data deleted"},indent=2))
    elif a.command=="backup-drill":
        if url: raise SystemExit("Portable drill is SQLite-only. See docs/continuity.md for PostgreSQL procedures.")
        out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
        start=time.monotonic(); copy=out/"restored.db"
        if copy.exists(): raise SystemExit("Choose an empty drill directory; existing backup preserved.")
        src=lab.store.connect(); dst=sqlite3.connect(copy)
        try: src.backup(dst)
        finally: src.close(); dst.close()
        restored=Lab(Store(copy),lab.key)
        tables={"students":"student_id","incidents":"incident_id","rights_requests":"request_id","retention_reviews":"review_id","audit":"seq"}
        def snapshot(conn):
            counts={}; hashes={}
            for t,order in tables.items():
                rows=[dict(r) for r in conn.execute(f"SELECT * FROM {t} ORDER BY {order}").fetchall()]
                counts[t]=len(rows); hashes[t]=hashlib.sha256(canonical(rows)).hexdigest()
            return counts,hashes
        with restored.store.tx() as conn:
            integ=restored.verify_audit(conn)
            counts,hashes=snapshot(conn)
            db_integrity=conn.execute("PRAGMA integrity_check").fetchone()[0]
        with lab.store.tx() as conn:
            baseline,baseline_hashes=snapshot(conn)
        same_rows={t:hashes[t]==baseline_hashes[t] for t in tables}
        result={"scope":"offline synthetic SQLite snapshot","counts":counts,"source_counts":baseline,
                "hash_chain_valid":integ["valid"],"row_comparison":same_rows,"sqlite_integrity_check":db_integrity,
                "integrity_ok":counts==baseline and all(same_rows.values()) and db_integrity=="ok" and integ["valid"],
                "elapsed_seconds":round(time.monotonic()-start,4),
                "rpo_demo":"point-in-time local snapshot; no production RPO claim",
                "rto_demo":"elapsed lab drill only; not a guaranteed service RTO"}
        print(json.dumps(result,indent=2)); raise SystemExit(0 if result["integrity_ok"] else 2)

if __name__=="__main__":main()
