from __future__ import annotations
import hashlib, hmac, json, os, random, secrets, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager

ROLES = {"analyst", "operator", "privacy", "auditor"}
PERMISSIONS = {
    "metrics": ROLES,
    "catalog": ROLES,
    "students": {"analyst", "privacy"},
    "contact": {"operator", "privacy"},
    "incidents": {"operator", "privacy", "auditor"},
    "write_incident": {"operator", "privacy"},
    "audit": {"auditor", "privacy"},
    "rights": {"operator", "privacy", "auditor"},
    "write_rights": {"operator", "privacy"},
    "decide_rights": {"privacy"},
    "retention": {"privacy", "auditor"},
    "write_retention": {"privacy"},
}
CATEGORIES = {"phishing", "access_violation", "exposure", "availability", "misconfiguration"}
SEVERITIES = {"low", "medium", "high", "critical"}
TRANSITIONS = {"open": {"triaged"}, "triaged": {"contained"}, "contained": {"resolved"}, "resolved": {"closed"}, "closed": set()}
RIGHTS_KINDS = {"access", "rectification", "erasure", "information"}
RIGHTS_TRANSITIONS = {"open":{"reviewing"}, "reviewing":{"approved","rejected"}, "approved":{"closed"}, "rejected":{"closed"}, "closed":set()}
RETENTION_TRANSITIONS = {"pending_review":{"approved_dry_run","held"}, "approved_dry_run":{"closed"}, "held":{"closed"}, "closed":set()}
CATALOG = [
    ("student_id","Identificador interno","pessoal","matrícula e atendimento","restricted"),
    ("full_name","Nome fictício","pessoal","identificação","restricted"),
    ("email","Contato fictício","pessoal","comunicação acadêmica","restricted"),
    ("course","Curso","interno","planejamento de oferta","internal"),
    ("region","Região agregada","interno","planejamento","internal"),
    ("attendance","Frequência simulada","pessoal","acompanhamento pedagógico","restricted"),
    ("support_flag","Indicador de necessidade de apoio (proxy de informação sensível)","sensível simulado","apoio pedagógico","highly restricted"),
    ("token","Identificador pseudonimizado","pessoal pseudonimizado","analytics minimizado","restricted"),
]
RISKS = [
    {"id":"R01","scenario":"Acesso indevido a registros","likelihood":4,"impact":5,"control":"RBAC e auditoria","owner":"Privacidade"},
    {"id":"R02","scenario":"Engenharia social em atendimento","likelihood":4,"impact":4,"control":"Treinamento e confirmação por canal oficial","owner":"Operações"},
    {"id":"R03","scenario":"Exportação indevida de dados","likelihood":3,"impact":5,"control":"Projeção de campos e pseudonimização","owner":"Dados"},
    {"id":"R04","scenario":"Indisponibilidade do cadastro","likelihood":3,"impact":4,"control":"Backup e exercício de restauração","owner":"TI"},
    {"id":"R05","scenario":"Alteração do log de auditoria","likelihood":2,"impact":5,"control":"Encadeamento HMAC e verificação","owner":"Auditoria"},
    {"id":"R06","scenario":"Reidentificação em grupos pequenos","likelihood":3,"impact":4,"control":"Supressão primária e complementar; projeção restrita","owner":"Dados"},
    {"id":"R07","scenario":"Retenção excessiva","likelihood":3,"impact":4,"control":"Inventário e revisão periódica (procedimental)","owner":"Privacidade"},
]
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS students(
    student_id TEXT PRIMARY KEY, full_name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    course TEXT NOT NULL, region TEXT NOT NULL, attendance INTEGER NOT NULL CHECK(attendance BETWEEN 0 AND 100),
    support_flag INTEGER NOT NULL CHECK(support_flag IN (0,1)))""",
    """CREATE TABLE IF NOT EXISTS incidents(
    incident_id TEXT PRIMARY KEY, category TEXT NOT NULL,
    severity TEXT NOT NULL, status TEXT NOT NULL, opened_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS rights_requests(
    request_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
    opened_at TEXT NOT NULL, updated_at TEXT NOT NULL, outcome TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS retention_reviews(
    review_id TEXT PRIMARY KEY, cutoff_days INTEGER NOT NULL CHECK(cutoff_days BETWEEN 30 AND 730),
    candidate_count INTEGER NOT NULL, total_count INTEGER NOT NULL, status TEXT NOT NULL,
    opened_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS audit(
    event_id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    decision TEXT NOT NULL, prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""",
)
def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()

def digest(key, data):
    return hmac.new(key, canonical(data), hashlib.sha256).hexdigest()

def pseudonym(key, student_id):
    return "P-" + digest(key, {"domain":"student","id":student_id})[:24]

def password_hash(password, salt, rounds=310_000):
    return hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),rounds).hex()

def mask_email(email):
    local, domain = email.split("@",1)
    return local[:1] + "***@" + domain

def disclosure_policy(rows, k=5):
    """Return one fixed disclosure partition for aggregate and row-level views.
    Hide every group below k, plus one eligible group if exactly one is hidden.
    If any group is hidden, conceal the total as well. This is illustrative,
    not anonymity: prior snapshots, other attributes and authorised access matter.
    """
    counts = {r["course"]: r["n"] for r in rows}
    primary = {course for course,n in counts.items() if n < k}
    hidden = set(primary)
    candidates = sorted((n,course) for course,n in counts.items() if course not in hidden)
    if len(hidden) == 1 and candidates:
        hidden.add(candidates[0][1])
    return hidden, len(primary), len(hidden)-len(primary)

class Store:
    def __init__(self, path, database_url=None):
        self.path = Path(path)
        self.database_url = database_url
    def connect(self):
        if self.database_url:
            import psycopg
            from psycopg.rows import dict_row
            return psycopg.connect(self.database_url,row_factory=dict_row)
        conn=sqlite3.connect(self.path,timeout=15)
        conn.row_factory=sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn
    def execute(self, conn, query, params=()):
        return conn.execute(query.replace("?", "%s") if self.database_url else query, params)
    @contextmanager
    def tx(self, write=False):
        conn=self.connect()
        try:
            if write:
                if self.database_url:
                    # Lock serialises audit chain and state mutations.
                    self.execute(conn,"SELECT pg_advisory_xact_lock(910271)")
                else: conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally: conn.close()
    def setup(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.tx(write=True) as conn:
            for stmt in SCHEMA: self.execute(conn,stmt)
    def seed(self, n=240):
        if not 1 <= n <= 10000: raise ValueError("n must be in 1..10000")
        courses=["Informática","Administração","Logística","Design","Redes"]
        regions=["Centro","Norte","Sul","Leste","Oeste"]
        rng=random.Random(27122026)
        with self.tx(write=True) as conn:
            if self.execute(conn,"SELECT COUNT(*) AS n FROM students").fetchone()["n"]: return False
            for i in range(1,n+1):
                self.execute(conn,"INSERT INTO students VALUES(?,?,?,?,?,?,?)",(
                    f"FICT-{i:05d}", f"Estudante fictício {i:05d}", f"demo{i:05d}@example.invalid",
                    courses[(i-1)%len(courses)],regions[rng.randrange(len(regions))],rng.randint(40,100),int(rng.random()<.14)))
            return True

class Lab:
    def __init__(self, store, key):
        if len(key)<32: raise ValueError("key must be at least 32 bytes")
        self.store=store; self.key=key
        self.token_key=hmac.new(key,b"tokens-v1",hashlib.sha256).digest()
        self.audit_key=hmac.new(key,b"audit-v1",hashlib.sha256).digest()
        self.anchor_key=hmac.new(key,b"audit-anchor-v1",hashlib.sha256).digest()
        self.csrf_key=hmac.new(key,b"csrf-v1",hashlib.sha256).digest()
    def audit(self,conn,actor,role,action,target,decision):
        # Never store record values, credentials, contact details or free-form text.
        last=self.store.execute(conn,"SELECT seq,event_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        e={"event_id":str(uuid.uuid4()),"seq":last["seq"]+1 if last else 1,"occurred_at":utcnow(),
           "actor":actor,"role":role,"action":action,"target":target,"decision":decision,
           "prev_hash":last["event_hash"] if last else "0"*64}
        e["event_hash"]=digest(self.audit_key,e)
        self.store.execute(conn,"INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?,?)",tuple(e.values()))
    def check(self,conn,actor,role,action,target):
        allowed=role in PERMISSIONS.get(action,set())
        self.audit(conn,actor,role,action,target,"allow" if allowed else "deny")
        return allowed
    def catalog(self, actor, role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"catalog","field_catalog"): return None
            return [dict(zip(("field","description","classification","purpose","access"),r)) for r in CATALOG]
    def records(self, actor, role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"students","pseudonymized_projection"): return None
            groups=self.store.execute(conn,"SELECT course,COUNT(*) AS n FROM students GROUP BY course ORDER BY course").fetchall()
            hidden,_,_=disclosure_policy(groups)
            rows=self.store.execute(conn,"SELECT student_id,course,region,attendance FROM students ORDER BY student_id").fetchall()
            return [{"token":pseudonym(self.token_key,r["student_id"]),"course":r["course"],
                     "region":r["region"],"attendance_band": "80-100" if r["attendance"]>=80 else "60-79" if r["attendance"]>=60 else "40-59"} for r in rows if r["course"] not in hidden]
    def contact(self, actor,role,student_id,reason):
        with self.store.tx(write=True) as conn:
            if role not in PERMISSIONS["contact"] or reason not in {"support","access_request"} or (role=="operator" and reason!="support"):
                self.audit(conn,actor,role,"contact","restricted_contact","deny"); return None
            # Token-free audit target; no disclosure of identified student.
            row=self.store.execute(conn,"SELECT full_name,email FROM students WHERE student_id=?",(student_id,)).fetchone()
            self.audit(conn,actor,role,"contact","restricted_contact","allow" if row else "not_found")
            if not row: return {}
            return {"full_name":row["full_name"],"email":row["email"] if role=="privacy" else mask_email(row["email"])}
    def metrics(self,actor,role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"metrics","overview"): return None
            total=self.store.execute(conn,"SELECT COUNT(*) AS n FROM students").fetchone()["n"]
            by_course=self.store.execute(conn,"SELECT course,COUNT(*) AS n FROM students GROUP BY course ORDER BY course").fetchall()
            count=self.store.execute(conn,"SELECT COUNT(*) AS n FROM incidents WHERE status!='closed'").fetchone()["n"]
            denied=self.store.execute(conn,"SELECT COUNT(*) AS n FROM audit WHERE decision='deny'").fetchone()["n"]
            hidden,primary,complementary=disclosure_policy(by_course)
            # Do not publish a grand total when suppression is active.
            published_total=None if hidden else total
            return {"synthetic_students":published_total,"courses":[{"course":r["course"],"count":r["n"]} for r in by_course if r["course"] not in hidden],
                    "suppressed_course_groups":primary,"complementary_suppressed_groups":complementary,
                    "total_suppressed":published_total is None,"open_incidents":count,
                    "denied_accesses":denied,"risk_register":[{**r,"score":r["likelihood"]*r["impact"]} for r in RISKS]}
    def incidents(self,actor,role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"incidents","incident_register"): return None
            return [dict(r) for r in self.store.execute(conn,"SELECT * FROM incidents ORDER BY opened_at").fetchall()]
    def reject(self,actor,role,action,target="request_validation"):
        """Commit rejection separately; no raw payload or identifier in audit."""
        with self.store.tx(write=True) as conn:
            self.audit(conn,actor,role,action,target,"reject")
    def create_incident(self,actor,role,category,severity):
        ident=None
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"write_incident","incident_register"): return None
            if category not in CATEGORIES or severity not in SEVERITIES:
                self.audit(conn,actor,role,"incident_invalid_input","incident_register","reject")
            else:
                ident=str(uuid.uuid4()); now=utcnow()
                self.store.execute(conn,"INSERT INTO incidents VALUES(?,?,?,?,?,?)",(ident,category,severity,"open",now,now))
                self.audit(conn,actor,role,"incident_created","incident_register","allow")
        if ident is None: raise ValueError("invalid category or severity")
        return ident
    def transition(self,actor,role,ident,new_status):
        result=False; invalid=False
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"write_incident","incident_register"): return None
            r=self.store.execute(conn,"SELECT status FROM incidents WHERE incident_id=?",(ident,)).fetchone()
            if not r:
                self.audit(conn,actor,role,"incident_not_found","incident_register","reject")
            elif new_status not in TRANSITIONS[r["status"]]:
                self.audit(conn,actor,role,"incident_invalid_transition","incident_register","reject")
                invalid=True
            else:
                self.store.execute(conn,"UPDATE incidents SET status=?,updated_at=? WHERE incident_id=?",(new_status,utcnow(),ident))
                self.audit(conn,actor,role,"incident_transition","incident_register","allow")
                result=True
        if invalid: raise ValueError("invalid incident transition")
        return result
    def rights(self,actor,role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"rights","rights_register"): return None
            rows=self.store.execute(conn,"SELECT * FROM rights_requests ORDER BY opened_at").fetchall()
            return [{"request_id":r["request_id"], "subject_token":pseudonym(self.token_key,r["subject_id"]),
                     "kind":r["kind"], "status":r["status"],"outcome":r["outcome"],
                     "opened_at":r["opened_at"],"updated_at":r["updated_at"]} for r in rows]
    def rights_create(self,actor,role,subject_id,kind):
        ident=None; invalid=False
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"write_rights","rights_register"): return None
            if kind not in RIGHTS_KINDS or not self.store.execute(conn,"SELECT student_id FROM students WHERE student_id=?",(subject_id,)).fetchone():
                self.audit(conn,actor,role,"rights_invalid_request","rights_register","reject");invalid=True
            else:
                ident=str(uuid.uuid4());now=utcnow()
                self.store.execute(conn,"INSERT INTO rights_requests VALUES(?,?,?,?,?,?,?)",(ident,subject_id,kind,"open",now,now,"pending"))
                self.audit(conn,actor,role,"rights_created","rights_register","allow")
        if invalid: raise ValueError("unknown synthetic subject or request kind")
        return ident
    def rights_transition(self,actor,role,ident,new_status):
        result=False;invalid=False
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"decide_rights","rights_register"): return None
            row=self.store.execute(conn,"SELECT status,kind,outcome FROM rights_requests WHERE request_id=?",(ident,)).fetchone()
            if not row:self.audit(conn,actor,role,"rights_not_found","rights_register","reject")
            elif new_status not in RIGHTS_TRANSITIONS[row["status"]]:
                self.audit(conn,actor,role,"rights_invalid_transition","rights_register","reject");invalid=True
            else:
                outcome=row["outcome"]
                if new_status=="approved": outcome="approved_simulation_no_record_change"
                elif new_status=="rejected":outcome="rejected_simulation"
                self.store.execute(conn,"UPDATE rights_requests SET status=?,updated_at=?,outcome=? WHERE request_id=?",(new_status,utcnow(),outcome,ident))
                self.audit(conn,actor,role,"rights_transition","rights_register","allow");result=True
        if invalid: raise ValueError("invalid rights transition")
        return result
    def retention(self,actor,role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"retention","retention_register"): return None
            return [dict(r) for r in self.store.execute(conn,"SELECT * FROM retention_reviews ORDER BY opened_at").fetchall()]
    def retention_create(self,actor,role,cutoff):
        ident=None
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"write_retention","retention_register"): return None
            if not isinstance(cutoff,int) or isinstance(cutoff,bool) or not 30<=cutoff<=730:
                self.audit(conn,actor,role,"retention_invalid_cutoff","retention_register","reject")
            else:
                # Synthetic age only; deterministic sequence is not an observed activity date.
                rows=self.store.execute(conn,"SELECT student_id FROM students").fetchall()
                ids=[r["student_id"] for r in rows]
                if any(not x.startswith("FICT-") or not x[5:].isdigit() for x in ids):
                    self.audit(conn,actor,role,"retention_non_synthetic_source","retention_register","reject")
                else:
                    candidates=sum((int(x[5:])*17)%731>=cutoff for x in ids);ident=str(uuid.uuid4());now=utcnow()
                    self.store.execute(conn,"INSERT INTO retention_reviews VALUES(?,?,?,?,?,?,?)",(ident,cutoff,candidates,len(ids),"pending_review",now,now))
                    self.audit(conn,actor,role,"retention_dry_run","retention_register","allow")
        if ident is None:raise ValueError("invalid cutoff or non-synthetic source")
        return ident
    def retention_transition(self,actor,role,ident,state):
        result=False;invalid=False
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"write_retention","retention_register"):return None
            row=self.store.execute(conn,"SELECT status FROM retention_reviews WHERE review_id=?",(ident,)).fetchone()
            if not row:self.audit(conn,actor,role,"retention_not_found","retention_register","reject")
            elif state not in RETENTION_TRANSITIONS[row["status"]]:
                self.audit(conn,actor,role,"retention_invalid_transition","retention_register","reject");invalid=True
            else:
                self.store.execute(conn,"UPDATE retention_reviews SET status=?,updated_at=? WHERE review_id=?",(state,utcnow(),ident))
                self.audit(conn,actor,role,"retention_transition_no_delete","retention_register","allow");result=True
        if invalid:raise ValueError("invalid retention transition")
        return result
    def create_checkpoint(self,path):
        """Write authenticated checkpoint to a distinct file, never overwrite."""
        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
        with self.store.tx(write=True) as conn:
            result=self.verify_audit(conn)
            if not result["valid"]:raise ValueError("audit chain invalid")
            payload={"version":1,"seq":result["checked"],"head":result["head"],"created_at":utcnow()}
            payload["signature"]=digest(self.anchor_key,payload)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:
                f.write(canonical(payload));f.flush();os.fsync(f.fileno())
        return payload
    def verify_checkpoint(self,conn,path):
        try:
            a=json.loads(Path(path).read_text())
            if not isinstance(a,dict):raise ValueError()
            tag=a.pop("signature")
            if set(a)!={"version","seq","head","created_at"} or a["version"]!=1 or type(a["seq"])!=int or a["seq"]<0 or not isinstance(tag,str): raise ValueError()
            if not hmac.compare_digest(tag,digest(self.anchor_key,a)):
                return {"valid":False,"reason":"checkpoint signature invalid"}
            chain=self.verify_audit(conn)
            if not chain["valid"]:return {"valid":False,"reason":"audit chain invalid"}
            if chain["checked"]<a["seq"]:return {"valid":False,"reason":"audit truncated before checkpoint","checkpoint_seq":a["seq"],"current_seq":chain["checked"]}
            actual="0"*64 if a["seq"]==0 else self.store.execute(conn,"SELECT event_hash FROM audit WHERE seq=?",(a["seq"],)).fetchone()["event_hash"]
            if not hmac.compare_digest(actual,a["head"]):return {"valid":False,"reason":"checkpoint head mismatch"}
            return {"valid":True,"checkpoint_seq":a["seq"],"current_seq":chain["checked"],"unanchored_events":chain["checked"]-a["seq"]}
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            return {"valid":False,"reason":"invalid or unavailable checkpoint"}
    def verify_audit(self,conn):
        previous="0"*64; seq=1
        rows=self.store.execute(conn,"SELECT * FROM audit ORDER BY seq").fetchall()
        for row in rows:
            e=dict(row); actual=e.pop("event_hash")
            if e["seq"]!=seq or e["prev_hash"]!=previous or not hmac.compare_digest(actual,digest(self.audit_key,e)):
                return {"valid":False,"checked":seq-1,"first_error_seq":seq}
            previous=actual; seq+=1
        return {"valid":True,"checked":seq-1,"head":previous}
    def audit_report(self,actor,role):
        with self.store.tx(write=True) as conn:
            if not self.check(conn,actor,role,"audit","audit_chain"): return None
            integrity=self.verify_audit(conn)
            rows=[dict(r) for r in self.store.execute(conn,"SELECT * FROM audit ORDER BY seq DESC LIMIT 100").fetchall()]
            return {"integrity":integrity,"events":rows}

def initialise(workdir, database_url=None, n=240):
    if not 1 <= n <= 10000: raise ValueError("n must be in 1..10000")
    root=Path(workdir); root.mkdir(parents=True,exist_ok=True)
    key_path=root/"secret.key"; accounts_path=root/"accounts.json"
    if key_path.exists() or accounts_path.exists():
        raise FileExistsError("Runtime already initialised; do not silently overwrite keys or accounts")
    st=Store(root/"lab.db",database_url); st.setup()
    with st.tx() as conn:
        if any(st.execute(conn,f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"] for table in ("students","incidents","rights_requests","retention_reviews","audit")):
            raise FileExistsError("Database already contains lab records. Preserve existing key and database.")
    key=secrets.token_bytes(32); accounts={}; credentials={}
    for role in sorted(ROLES):
        password=secrets.token_urlsafe(18); salt=secrets.token_hex(16)
        accounts[role]={"role":role,"salt":salt,"hash":password_hash(password,salt)}
        credentials[role]=password
    # Exclusive writes: no default or embedded password.
    for path, data in [(key_path,key),(accounts_path,canonical(accounts))]:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f: f.write(data)
    st.seed(n)
    return credentials

def load(workdir, database_url=None):
    root=Path(workdir)
    key=(root/"secret.key").read_bytes()
    accounts=json.loads((root/"accounts.json").read_text())
    store=Store(root/"lab.db",database_url); store.setup()
    return Lab(store,key),accounts
