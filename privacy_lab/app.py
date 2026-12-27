from __future__ import annotations
import os, html, secrets, time, hmac, base64, binascii
from urllib.parse import parse_qs
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict
from .core import CATALOG, PERMISSIONS, Lab, load, password_hash, digest, CATEGORIES, SEVERITIES, TRANSITIONS, RIGHTS_KINDS, RIGHTS_TRANSITIONS, RETENTION_TRANSITIONS

CSS="""
:root{color-scheme:dark;--bg:#101c2d;--card:#1a2b40;--ink:#e7eef7;--muted:#b9c8dc;--cyan:#56d5c4;--line:#324761}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px system-ui, sans-serif}header,main{max-width:1200px;margin:auto;padding:24px}
header{padding-top:34px}small,.muted{color:var(--muted)}h1{font-size:clamp(26px,4vw,42px);margin:7px 0}h2{font-size:21px;margin:0 0 12px}
.eyebrow{color:var(--cyan);font-size:12px;letter-spacing:.12em;font-weight:bold}.badge{border:1px solid var(--line);border-radius:22px;padding:6px 12px;display:inline-block;margin:4px 3px 0 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;min-width:0}.value{font-size:34px;font-weight:700;color:var(--cyan);display:block}
.section{margin-top:22px}.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.two{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted)}.scroll{overflow:auto}.bar{height:8px;background:#263d53;border-radius:6px;overflow:hidden;margin:6px 0 12px}.bar span{display:block;height:100%;background:var(--cyan);border-radius:6px}
form{display:flex;flex-wrap:wrap;align-items:end;gap:10px;padding:12px 0}label{display:flex;flex-direction:column;gap:4px;color:var(--muted);font-size:13px}select,input,button{font:inherit;color:var(--ink);background:#12243a;border:1px solid #46607b;border-radius:7px;padding:8px}button{background:#0d766e;color:white;cursor:pointer;font-weight:600}button:hover{background:#148a7f}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}a{color:#8be4d9}footer{max-width:1200px;margin:auto;color:var(--muted);padding:24px}.notice{border-left:4px solid #f2b85e;padding:10px 14px;background:#233045;margin-top:14px}
"""
def esc(x): return html.escape(str(x),quote=True)
def table(headers, rows):
    return "<div class='scroll'><table><thead><tr>"+"".join("<th>"+esc(h)+"</th>" for h in headers)+"</tr></thead><tbody>"+"".join("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in row)+"</tr>" for row in rows)+"</tbody></table></div>"
def form(action,token,fields,title):
    hidden="<input type='hidden' name='csrf' value='"+esc(token)+"'>"
    items=""
    for name,label,values in fields:
        if isinstance(values,(list,tuple,set)):
            opts="".join("<option value='"+esc(x)+"'>"+esc(x)+"</option>" for x in values)
            items+="<label>"+esc(label)+"<select name='"+esc(name)+"' required>"+opts+"</select></label>"
        else:
            items+="<label>"+esc(label)+"<input name='"+esc(name)+"' value='"+esc(values)+"' maxlength='64' required></label>"
    return "<form method='post' action='"+esc(action)+"'>"+hidden+items+"<button type='submit'>"+esc(title)+"</button></form>"
def operational_sections(role,token,incidents,rights,retention,student_count):
    blocks=""
    if incidents is not None and role in PERMISSIONS["write_incident"]:
        blocks+="<section class='card section'><h2>Operação de incidentes</h2>"+form("/ui/incident/create",token,[("category","Categoria",sorted(CATEGORIES)),("severity","Severidade",sorted(SEVERITIES))],"Abrir incidente")
        for r in incidents:
            states=sorted(TRANSITIONS.get(r["status"],set()))
            if states:blocks+="<p><small>"+esc(r["incident_id"])+" • "+esc(r["category"])+" • "+esc(r["status"])+"</small></p>"+form("/ui/incident/transition",token,[("ident","Protocolo",r["incident_id"]),("state","Próximo estado",states)],"Avançar incidente")
        blocks+="</section>"
    if rights is not None:
        blocks+="<section class='card section'><h2>Solicitações de titulares (simulação)</h2><p class='muted'>Nenhuma solicitação autoriza alteração ou exclusão de dados reais. O resultado é exclusivamente procedimental.</p>"+table(["Protocolo","Token","Tipo","Estado","Resultado"],[(r["request_id"],r["subject_token"],r["kind"],r["status"],r["outcome"]) for r in rights])
        if role in PERMISSIONS["write_rights"]:
            blocks+=form("/ui/rights/create",token,[("subject_id","ID fictício","FICT-00001"),("kind","Tipo",sorted(RIGHTS_KINDS))],"Registrar solicitação")
        if role in PERMISSIONS["decide_rights"]:
            for r in rights:
                states=sorted(RIGHTS_TRANSITIONS.get(r["status"],set()))
                if states:blocks+=form("/ui/rights/transition",token,[("ident","Protocolo",r["request_id"]),("state","Próximo estado",states)],"Revisar solicitação")
        blocks+="</section>"
    if retention is not None:
        blocks+="<section class='card section'><h2>Retenção: revisão dry-run</h2><p class='muted'>Idades simuladas e limite ilustrativo, sem efetuar exclusão. Total na base: "+esc(student_count)+".</p>"+table(["Protocolo","Limite fictício (dias)","Candidatos","Total","Estado"],[(r["review_id"],r["cutoff_days"],r["candidate_count"],r["total_count"],r["status"]) for r in retention])
        if role in PERMISSIONS["write_retention"]:
            blocks+=form("/ui/retention/create",token,[("cutoff","Limiar simulado (30–730 dias)","365")],"Simular revisão")
            for r in retention:
                states=sorted(RETENTION_TRANSITIONS.get(r["status"],set()))
                if states:blocks+=form("/ui/retention/transition",token,[("ident","Protocolo",r["review_id"]),("state","Próximo estado",states)],"Registrar decisão")
        blocks+="</section>"
    return blocks

def dashboard(role,m,incidents=None,audit=None,rights=None,retention=None,token=""):
    cards=[("Estudantes sintéticos",m["synthetic_students"] if m["synthetic_students"] is not None else "Protegido"),("Incidentes não encerrados",m["open_incidents"]),("Acessos negados",m["denied_accesses"]),("Riscos catalogados",len(m["risk_register"]))]
    cards_html="".join("<div class='card'><small>"+esc(t)+"</small><span class='value'>"+esc(n)+"</span></div>" for t,n in cards)
    total=max(1,sum(x["count"] for x in m["courses"]))
    chart="".join("<div>"+esc(x["course"])+" · "+str(x["count"])+"<div class='bar'><span style='width:"+str(round(100*x["count"]/total,1))+"%'></span></div></div>" for x in m["courses"])
    risk=table(["ID","Cenário","P × I","Controle"],[(r["id"],r["scenario"],r["score"],r["control"]) for r in sorted(m["risk_register"],key=lambda r:r["score"],reverse=True)])
    catalog=table(["Campo","Classificação","Finalidade","Acesso"],[(x[0],x[2],x[3],x[4]) for x in CATALOG])
    extras=""
    if incidents is not None:
        extras+="<section class='card section'><h2>Incidentes simulados</h2>"+table(["Categoria","Severidade","Status","Abertura UTC"],[(r["category"],r["severity"],r["status"],r["opened_at"]) for r in incidents])+"</section>"
    if audit is not None:
        i=audit["integrity"]
        extras+="<section class='card section'><h2>Integridade da auditoria</h2><p>"+("Íntegra" if i["valid"] else "Falha detectada")+" · "+str(i["checked"])+" eventos verificados.</p>"+table(["Sequência","Perfil","Ação","Decisão"],[(r["seq"],r["role"],r["action"],r["decision"]) for r in audit["events"][:10]])+"</section>"
    extras+=operational_sections(role,token,incidents,rights,retention,(m["synthetic_students"] if m["synthetic_students"] is not None else "Protegido"))
    links=[("<a href='/api/metrics'>API de métricas</a>","metrics"),("<a href='/api/students'>Projeção pseudonimizada</a>","students"),("<a href='/api/incidents'>Incidentes</a>","incidents"),("<a href='/api/audit'>Auditoria</a>","audit"),("<a href='/api/rights'>Titulares</a>","rights"),("<a href='/api/retention'>Retenção</a>","retention")]
    return """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Data Privacy &amp; Security Command Center</title><style>"""+CSS+"""</style></head><body><header><div class="eyebrow">LABORATÓRIO AUTORAL · FAETEC · 160H</div><h1>Data Privacy &amp; Security Command Center</h1><p class="muted">Governança, proteção de dados e resposta a incidentes em uma instituição educacional simulada.</p><span class="badge">Perfil autenticado: """+esc(role)+"""</span><span class="badge">Dados 100% sintéticos</span><div class="notice">Ambiente didático local. Não é ferramenta de certificação de conformidade jurídica ou sistema produtivo.</div></header><main><div class="grid">"""+cards_html+"""</div><section class="two section"><div class="card"><h2>Estudantes por curso (grupos divulgáveis)</h2>"""+chart+"""<small>Grupos abaixo de 5 suprimidos: """+str(m["suppressed_course_groups"])+""" · Supressão complementar: """+str(m["complementary_suppressed_groups"])+"""</small></div><div class="card"><h2>Práticas exercitadas</h2><ul><li>Inventário e classificação</li><li>Autorização por perfil</li><li>Pseudonimização e mascaramento</li><li>Encadeamento de auditoria</li><li>Gestão de riscos e incidentes</li><li>Restauração de base sintética</li></ul><p>"""+ " · ".join(h for h,p in links if role in PERMISSIONS[p])+"""</p></div></section><section class="card section"><h2>Matriz de riscos</h2>"""+risk+"""</section><section class="card section"><h2>Catálogo de dados</h2>"""+catalog+"""</section>"""+extras+"""</main><footer>Projeto independente de Ricardo Oliveira Junqueira Leite · Sem autorização institucional e sem dados reais.</footer></body></html>"""

class IncidentInput(BaseModel):
    model_config=ConfigDict(extra="forbid")
    category: str
    severity: str

class RightsInput(BaseModel):
    model_config=ConfigDict(extra="forbid")
    subject_id: str
    kind: str

class RetentionInput(BaseModel):
    model_config=ConfigDict(extra="forbid")
    cutoff: int

class TransitionInput(BaseModel):
    model_config=ConfigDict(extra="forbid")
    state: str

def create_app(lab:Lab, accounts):
    app=FastAPI(title="Data Privacy & Security Lab", version="1.2.0", docs_url=None, redoc_url=None, openapi_url=None)
    @app.middleware("http")
    async def privacy_headers(request, call_next):
        if request.method=="POST" and request.url.path.startswith("/api/") and request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json":
            lab.reject("anonymous","none","invalid_content_type")
            response=JSONResponse({"detail":"JSON required"},status_code=415)
        elif request.method=="POST" and request.headers.get("sec-fetch-site")=="cross-site":
            lab.reject("anonymous","none","cross_site_request")
            response=JSONResponse({"detail":"Cross-site request denied"},status_code=403)
        else:
            response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Content-Security-Policy"]="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        return response
    @app.exception_handler(RequestValidationError)
    async def rejected_validation(request,exc):
        lab.reject("anonymous","none","schema_validation")
        return JSONResponse({"detail":"Invalid request schema"},status_code=422)
    def issue_token(actor,role):
        expires=int(time.time())+1200
        nonce=secrets.token_hex(12)
        sig=digest(lab.csrf_key,{"actor":actor,"role":role,"expires":expires,"nonce":nonce})
        return f"{expires}.{nonce}.{sig}"
    def valid_token(actor,role,token):
        try:
            stamp,nonce,sig=token.split(".")
            expires=int(stamp)
            if expires<int(time.time()) or expires>time.time()+1201:return False
            return hmac.compare_digest(sig,digest(lab.csrf_key,{"actor":actor,"role":role,"expires":expires,"nonce":nonce}))
        except (ValueError,AttributeError):return False
    def auth(request:Request):
        # Validate Basic ourselves so malformed headers cannot bypass audit.
        username=pw=""
        headers=request.headers.getlist("authorization")
        malformed=False
        if headers:
            try:
                if len(headers)!=1 or len(headers[0])>2048: raise ValueError()
                scheme,encoded=headers[0].split()
                if scheme.lower()!="basic":raise ValueError()
                decoded=base64.b64decode(encoded,validate=True).decode("ascii")
                username,separator,pw=decoded.partition(":")
                if not separator or not username or len(username)>128 or len(pw)>512: raise ValueError()
            except (ValueError,UnicodeError,binascii.Error):
                malformed=True;username=pw=""
        acc=accounts.get(username)
        salt=acc["salt"] if acc else "0"*32
        expected=acc["hash"] if acc else "0"*64
        good=secrets.compare_digest(password_hash(pw,salt),expected)
        if malformed or not acc or not good:
            with lab.store.tx(write=True) as conn:
                lab.audit(conn,"anonymous","none","authenticate_malformed" if malformed else "authenticate","session","deny")
            raise HTTPException(401,"Authentication required",headers={"WWW-Authenticate":'Basic realm="Privacy Lab"'})
        return username,acc["role"]
    def allowed(value):
        if value is None: raise HTTPException(403,"Not authorised for this role or purpose")
        return value
    def valid_json(request:Request):
        if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json":
            raise HTTPException(415,"JSON required")
        # Cross-origin JS cannot submit authenticated JSON unless server allows CORS (not enabled).
        if request.headers.get("sec-fetch-site")=="cross-site":
            raise HTTPException(403,"Cross-site request denied")
    @app.get("/health")
    def health(): return {"status":"ok","data":"synthetic"}
    @app.get("/",response_class=HTMLResponse)
    def page(identity=Depends(auth)):
        actor,role=identity
        m=allowed(lab.metrics(actor,role))
        allowed(lab.catalog(actor,role))
        inc=lab.incidents(actor,role) if role in PERMISSIONS["incidents"] else None
        audit=lab.audit_report(actor,role) if role in PERMISSIONS["audit"] else None
        rights=lab.rights(actor,role) if role in PERMISSIONS["rights"] else None
        retention=lab.retention(actor,role) if role in PERMISSIONS["retention"] else None
        return dashboard(role,m,inc,audit,rights,retention,issue_token(actor,role))
    @app.get("/api/metrics")
    def metrics(identity=Depends(auth)): return allowed(lab.metrics(*identity))
    @app.get("/api/catalog")
    def catalog(identity=Depends(auth)): return allowed(lab.catalog(*identity))
    @app.get("/api/students")
    def students(identity=Depends(auth)): return allowed(lab.records(*identity))
    @app.get("/api/contact/{student_id}")
    def contact(student_id:str,reason:str,identity=Depends(auth)):
        result=allowed(lab.contact(*identity,student_id,reason))
        if not result: raise HTTPException(404,"Not found")
        return result
    @app.get("/api/incidents")
    def incidents(identity=Depends(auth)): return allowed(lab.incidents(*identity))
    @app.post("/api/incidents",status_code=201)
    def create(request:Request,data:IncidentInput,identity=Depends(auth)):
        valid_json(request)
        try: ident=allowed(lab.create_incident(*identity,data.category,data.severity))
        except ValueError as e: raise HTTPException(400,str(e))
        return {"incident_id":ident,"status":"open"}
    @app.post("/api/incidents/{ident}/transition")
    def transition(ident:str,request:Request,data:TransitionInput,identity=Depends(auth)):
        valid_json(request)
        try: result=allowed(lab.transition(*identity,ident,data.state))
        except ValueError as e: raise HTTPException(409,str(e))
        if not result: raise HTTPException(404,"Incident not found")
        return {"incident_id":ident,"status":data.state}
    @app.get("/api/rights")
    def rights(identity=Depends(auth)):return allowed(lab.rights(*identity))
    @app.post("/api/rights",status_code=201)
    def create_rights(request:Request,data:RightsInput,identity=Depends(auth)):
        valid_json(request)
        try: ident=allowed(lab.rights_create(*identity,data.subject_id,data.kind))
        except ValueError as e:raise HTTPException(400,str(e))
        return {"request_id":ident,"status":"open"}
    @app.post("/api/rights/{ident}/transition")
    def transition_rights(ident:str,request:Request,data:TransitionInput,identity=Depends(auth)):
        valid_json(request)
        try:result=allowed(lab.rights_transition(*identity,ident,data.state))
        except ValueError as e:raise HTTPException(409,str(e))
        if not result:raise HTTPException(404,"Not found")
        return {"request_id":ident,"status":data.state}
    @app.get("/api/retention")
    def retention(identity=Depends(auth)):return allowed(lab.retention(*identity))
    @app.post("/api/retention",status_code=201)
    def create_retention(request:Request,data:RetentionInput,identity=Depends(auth)):
        valid_json(request)
        try:ident=allowed(lab.retention_create(*identity,data.cutoff))
        except ValueError as e:raise HTTPException(400,str(e))
        return {"review_id":ident,"status":"pending_review","mode":"dry_run"}
    @app.post("/api/retention/{ident}/transition")
    def transition_retention(ident:str,request:Request,data:TransitionInput,identity=Depends(auth)):
        valid_json(request)
        try:result=allowed(lab.retention_transition(*identity,ident,data.state))
        except ValueError as e:raise HTTPException(409,str(e))
        if not result:raise HTTPException(404,"Not found")
        return {"review_id":ident,"status":data.state,"mode":"dry_run"}
    @app.post("/ui/{area}/{operation}")
    async def ui(area:str,operation:str,request:Request,identity=Depends(auth)):
        actor,role=identity
        origin=request.headers.get("origin")
        if origin and origin!=str(request.base_url).rstrip("/"):
            lab.reject(actor,role,"ui_origin_rejected")
            raise HTTPException(403,"Origin not allowed")
        if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/x-www-form-urlencoded":
            lab.reject(actor,role,"ui_content_type");raise HTTPException(415,"Form required")
        data=bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data)>4096:
                lab.reject(actor,role,"ui_body_too_large");raise HTTPException(413,"Form too large")
        try:
            fields=parse_qs(data.decode("utf-8"),strict_parsing=True,max_num_fields=5)
            if any(len(v)!=1 for v in fields.values()):raise ValueError()
            values={k:v[0] for k,v in fields.items()}
        except (UnicodeError,ValueError):
            lab.reject(actor,role,"ui_bad_form");raise HTTPException(400,"Invalid form")
        if not valid_token(actor,role,values.pop("csrf","")):
            lab.reject(actor,role,"ui_csrf_rejected");raise HTTPException(403,"CSRF check failed; reopen dashboard")
        # No dynamic dispatch from untrusted names; map explicit operations.
        ops={
          ("incident","create"):(lab.create_incident,("category","severity")),
          ("incident","transition"):(lab.transition,("ident","state")),
          ("rights","create"):(lab.rights_create,("subject_id","kind")),
          ("rights","transition"):(lab.rights_transition,("ident","state")),
          ("retention","create"):(lab.retention_create,("cutoff",)),
          ("retention","transition"):(lab.retention_transition,("ident","state"))
        }
        if (area,operation) not in ops:
            lab.reject(actor,role,"ui_unknown_action");raise HTTPException(404,"Unknown operation")
        fn,keys=ops[(area,operation)]
        if set(values)!=set(keys) or any(len(v)>80 for v in values.values()):
            lab.reject(actor,role,"ui_bad_fields");raise HTTPException(400,"Invalid fields")
        try:
            args=[int(values[k]) if k=="cutoff" else values[k] for k in keys]
        except ValueError:
            lab.reject(actor,role,"ui_bad_cutoff");raise HTTPException(400,"Invalid integer")
        try:result=allowed(fn(actor,role,*args))
        except ValueError as e:raise HTTPException(400 if operation=="create" else 409,str(e))
        if result is False:raise HTTPException(404,"Not found")
        return RedirectResponse("/",status_code=303)
    @app.get("/api/audit")
    def audit(identity=Depends(auth)): return allowed(lab.audit_report(*identity))
    return app

def from_environment():
    lab,accounts=load(os.environ.get("LAB_DIR",".runtime"),os.environ.get("DATABASE_URL"))
    return create_app(lab,accounts)
