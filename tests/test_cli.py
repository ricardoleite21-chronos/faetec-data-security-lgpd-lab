import io, json, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from privacy_lab.__main__ import main
from privacy_lab.core import initialise,load

class CLITests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name);self.runtime=self.root/"lab"
        initialise(self.runtime)
    def cli(self,*args,exit_code=None):
        out=io.StringIO()
        with patch("sys.argv",["privacy_lab","--dir",str(self.runtime),*args]),redirect_stdout(out):
            if exit_code is None:main()
            else:
                with self.assertRaises(SystemExit) as e:main()
                self.assertEqual(e.exception.code,exit_code)
        return out.getvalue()
    def test_cli_scenario_checkpoint_verify(self):
        self.assertEqual(json.loads(self.cli("scenario"))["outcome"],"closed")
        anchor=self.root/"checkpoint.json"
        self.assertGreater(json.loads(self.cli("checkpoint","--out",str(anchor)))["checkpoint_seq"],0)
        self.assertTrue(json.loads(self.cli("verify","--checkpoint",str(anchor),exit_code=0))["valid"])
    def test_cli_backup(self):
        out=self.root/"restore"
        result=json.loads(self.cli("backup-drill","--out",str(out),exit_code=0))
        self.assertTrue(result["integrity_ok"]);self.assertEqual(result["counts"]["students"],240)
        self.assertTrue(all(result["row_comparison"].values()))
        with self.assertRaises(SystemExit):self.cli("backup-drill","--out",str(out))
    def test_cli_invalid_chain(self):
        lab,_=load(self.runtime);lab.records("analyst","analyst")
        with lab.store.tx(write=True) as c:lab.store.execute(c,"UPDATE audit SET decision='deny' WHERE seq=1")
        self.assertFalse(json.loads(self.cli("verify",exit_code=2))["valid"])
    def test_cli_init_and_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            self.runtime=Path(temp)
            out=self.cli("init","--students","10")
            self.assertIn("Local demo credentials",out)
            self.assertTrue((self.runtime/"accounts.json").is_file())
            self.assertTrue((self.runtime/"secret.key").is_file())
            self.assertNotIn(out.splitlines()[-1].split(": ")[1],(self.runtime/"accounts.json").read_text())
