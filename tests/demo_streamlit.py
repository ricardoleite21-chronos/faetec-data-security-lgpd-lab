"""Optional Streamlit AppTest connected to a real, temporary local API."""
import json, pathlib, socket, subprocess, sys, tempfile, time
import httpx
from privacy_lab.core import initialise
from streamlit.testing.v1 import AppTest
import streamlit

def run(out):
    # The optional app's documented port is 8000. Refuse to use an existing service.
    with socket.socket() as s:s.bind(("127.0.0.1",8000))
    with tempfile.TemporaryDirectory() as d:
        creds=initialise(d)
        p=subprocess.Popen([sys.executable,"-m","privacy_lab","--dir",d,"serve"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(trust_env=False,timeout=5) as c:
                for _ in range(60):
                    try:
                        if c.get("http://127.0.0.1:8000/health").status_code==200:break
                    except httpx.TransportError:time.sleep(.1)
                else:raise RuntimeError("Local API did not start")
            app=AppTest.from_file(str(pathlib.Path(__file__).resolve().parents[1]/ "streamlit_app.py")).run(timeout=20)
            assert not app.exception
            assert len(app.text_input)==2
            app.text_input[0].set_value("analyst")
            app.text_input[1].set_value(creds["analyst"])
            app.run(timeout=20)
            assert not app.exception and not app.error
            assert len(app.metric)==4 and app.metric[0].value=="240"
            assert len(app.dataframe)>=2
            result={"version":streamlit.__version__,"mode":"Streamlit AppTest with real local FastAPI","metrics":len(app.metric),"student_count":int(app.metric[0].value),"dataframes":len(app.dataframe),"exceptions":len(app.exception),"errors":len(app.error)}
            pathlib.Path(out).write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result,indent=2))
        finally:p.terminate();p.wait(timeout=10)
if __name__=="__main__":run(sys.argv[1] if len(sys.argv)>1 else "evidence/streamlit-check.json")
