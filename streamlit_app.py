"""Optional alternate local reader; API owns authentication and authorisation."""
import httpx
import pandas as pd
import streamlit as st
st.set_page_config(page_title="Privacy & Security Lab",page_icon="🔐",layout="wide")
st.title("Data Privacy & Security Command Center")
st.caption("FAETEC • laboratório autoral • dados sintéticos • backend local na porta 8000")
with st.sidebar:
    st.header("Autenticação do laboratório")
    username=st.text_input("Usuário")
    password=st.text_input("Senha",type="password")
    st.caption("Use as credenciais geradas por init. Não insira dados ou senhas reais.")
if not username or not password:
    st.info("Informe as credenciais do laboratório para consultar o backend.")
    st.stop()
try:
    with httpx.Client(base_url="http://127.0.0.1:8000",auth=(username,password),timeout=10,trust_env=False) as client:
        response=client.get("/api/metrics")
        if response.status_code!=200:
            st.error(f"Acesso indisponível ({response.status_code}).")
            st.stop()
        m=response.json()
        catalog=client.get("/api/catalog")
except httpx.HTTPError:
    st.error("Backend local indisponível. Execute python -m privacy_lab serve.")
    st.stop()
cards=st.columns(4)
for column,title,value in zip(cards,("Estudantes sintéticos","Incidentes abertos","Acessos negados","Riscos"),(m["synthetic_students"],m["open_incidents"],m["denied_accesses"],len(m["risk_register"]))):
    column.metric(title,"Protegido" if value is None else value)
if m["courses"]:
    st.subheader("Matrículas por curso")
    st.bar_chart(pd.DataFrame(m["courses"]), x="course", y="count")
st.caption(f"Grupos suprimidos por tamanho: {m['suppressed_course_groups']} · Complementar: {m['complementary_suppressed_groups']}")
st.subheader("Matriz de riscos")
st.dataframe(m["risk_register"],hide_index=True,width='stretch')
if catalog.status_code==200:
    st.subheader("Inventário de dados")
    st.dataframe(catalog.json(),hide_index=True,width='stretch')
st.warning("Não é sistema de produção ou certificação de conformidade LGPD.")
