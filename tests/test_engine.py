import copy
import pathlib
import tempfile
import unittest
from sentinel.engine import assess, drift, load_json, value_at, evaluate, MISSING
from sentinel.__main__ import main

ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies/baseline.json"
GOOD = ROOT / "fixtures/windows-good.json"
BAD = ROOT / "fixtures/windows-drifted.json"

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_json(POLICY)[0]
        self.good = load_json(GOOD)[0]
        self.bad = load_json(BAD)[0]
    def test_good(self):
        report = assess(self.policy, self.good)
        self.assertEqual(report["counts"], {"pass": 9, "fail": 0, "unknown": 0})
        self.assertEqual(report["risk_bounds_pct"], [0, 0])
    def test_drift(self):
        a,b = assess(self.policy,self.good),assess(self.policy,self.bad)
        self.assertEqual(b["counts"], {"pass": 6,"fail": 2,"unknown": 1})
        self.assertLess(b["risk_bounds_pct"][0], b["risk_bounds_pct"][1])
        self.assertEqual({x["id"] for x in drift(a,b)}, {"NET-01","LOG-02","DATA-01"})
    def test_type_confusion(self):
        self.assertEqual(evaluate(1,"eq",True)[0],"unknown")
        self.assertEqual(evaluate(True,"gte",1)[0],"unknown")
        self.assertEqual(evaluate(MISSING,"eq",False)[0],"unknown")
        self.assertEqual(evaluate(["authentication",1],"contains","authentication")[0],"unknown")
    def test_invalid_inputs(self):
        self.good["synthetic"]=False
        with self.assertRaises(ValueError): assess(self.policy,self.good)
        self.policy["rules"].append(copy.deepcopy(self.policy["rules"][0]))
        with self.assertRaises(ValueError): assess(self.policy,self.bad)
    def test_platform(self):
        linux=load_json(ROOT / "fixtures/linux-example.json")[0]
        ids={c["id"] for c in assess(self.policy,linux)["checks"]}
        self.assertIn("ID-03",ids)
        self.assertNotIn("ID-02",ids)
    def test_mismatched_asset(self):
        self.bad["asset_id"]="other"
        with self.assertRaises(ValueError): drift(assess(self.policy,self.good),assess(self.policy,self.bad))
    def test_duplicate_json(self):
        with tempfile.TemporaryDirectory() as directory:
            p=pathlib.Path(directory)/"duplicate.json"
            p.write_text('{"x":1,"x":2}')
            with self.assertRaises(ValueError): load_json(p)
    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            out=pathlib.Path(directory)/"report.json"
            args=["--policy",str(POLICY),"--evidence",str(BAD),"--output",str(out),"--fail-on-findings"]
            self.assertEqual(main(args),3)
            original=out.read_bytes()
            self.assertEqual(main(args),2)
            self.assertEqual(out.read_bytes(),original)

if __name__=="__main__": unittest.main()
