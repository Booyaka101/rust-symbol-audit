import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_sarif.py"
spec = importlib.util.spec_from_file_location("build_sarif", SCRIPT)
build_sarif = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_sarif)


class BuildSarifTests(unittest.TestCase):
    def test_exact_package_lines_with_multiple_versions_and_fallback(self):
        lock = (
            'version = 3\n'
            '\n'
            '[[package]]\n'
            'name = "netcap"\n'
            'version = "0.1.0"\n'
            '\n'
            '[[package]]\n'
            'name = "netcap"\n'
            'version = "0.2.0"\n'
            '\n'
            '[[package]]\n'
            'name = "dlmacro"\n'
            'version = "1.0.0"\n'
        )
        report = {
            "tool": "rust-symbol-audit",
            "schema": 1,
            "overall_tier": "critical",
            "crates": [
                {
                    "crate": "netcap",
                    "old": "0.1.0",
                    "new": "0.2.0",
                    "tier": "critical",
                    "advisories": [{"tier": "critical", "detail": "RUSTSEC-2099-0001"}],
                    "provenance": [
                        {"tier": "high", "kind": "trustpub-downgrade", "detail": "dropped to token"},
                        {"tier": "none", "kind": "trustpub-verified", "detail": "note only"},
                    ],
                    "compile_time": [
                        {"tier": "critical", "kind": "proc-macro-fetch-exec", "detail": "fetch+exec"},
                        {"tier": "medium", "kind": "native-link", "detail": "links foo"},
                    ],
                    "new_dependencies": [
                        {
                            "tier": "critical",
                            "kind": "new-dep-build-script",
                            "crate": "dlmacro",
                            "version": "1.0.0",
                            "detail": "downloads payload",
                        },
                        {
                            "tier": "high",
                            "kind": "new-dep-typosquat",
                            "crate": "pm2lke",
                            "version": "1.0.0",
                            "detail": "1 char from pm2like",
                        },
                        {
                            "tier": "none",
                            "kind": "new-dep-build-script",
                            "crate": "benign",
                            "version": "1.0.0",
                            "detail": "note only",
                        },
                    ],
                    "dependencies": [
                        {"tier": "medium", "name": "reqwest"},
                        {"tier": "info", "name": "serde"},
                    ],
                    "symbols": [
                        {"tier": "critical", "symbol": "std::net::TcpStream::connect"},
                    ],
                },
                {
                    "crate": "missing",
                    "old": None,
                    "new": "9.9.9",
                    "tier": "high",
                    "advisories": [],
                    "provenance": [{"tier": "high", "kind": "trustpub-repo-changed", "detail": "repo moved"}],
                    "compile_time": [],
                    "new_dependencies": [],
                    "dependencies": [],
                    "symbols": [],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep_path = Path(tmp) / "audit-report.json"
            lock_path = Path(tmp) / "Cargo.lock"
            rep_path.write_text(json.dumps(report), encoding="utf-8")
            lock_path.write_text(lock, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(rep_path), str(lock_path)],
                capture_output=True,
                check=True,
            )
            self.assertNotIn(b"\r", proc.stdout)
            sarif = json.loads(proc.stdout.decode("utf-8"))

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif", sarif["$schema"])
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "rust-symbol-audit")
        rule_ids = [r["id"] for r in driver["rules"]]

        by_rule = {}
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertEqual(driver["rules"][res["ruleIndex"]]["id"], res["ruleId"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "Cargo.lock")
            by_rule[res["ruleId"]] = res

        # netcap 0.2.0 starts on line 7 (not line 3 where 0.1.0 is!)
        self.assertEqual(by_rule["RSA/advisory"]["level"], "error")
        self.assertEqual(by_rule["RSA/advisory"]["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        self.assertEqual(by_rule["RSA/trustpub-downgrade"]["level"], "error")
        self.assertEqual(by_rule["RSA/trustpub-downgrade"]["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        self.assertEqual(by_rule["RSA/proc-macro-fetch-exec"]["level"], "error")
        self.assertEqual(by_rule["RSA/native-link"]["level"], "warning")
        self.assertEqual(by_rule["RSA/capability-dependency"]["level"], "warning")
        self.assertEqual(by_rule["RSA/symbol-capability"]["level"], "error")
        # dlmacro 1.0.0 is in Cargo.lock at line 11
        self.assertEqual(by_rule["RSA/build-script-alarm"]["locations"][0]["physicalLocation"]["region"]["startLine"], 11)
        # pm2lke is not in Cargo.lock -> falls back to parent crate netcap 0.2.0 line 7
        self.assertEqual(by_rule["RSA/typosquat"]["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        # missing 9.9.9 not in Cargo.lock -> falls back to line 1
        self.assertEqual(by_rule["RSA/trustpub-repo-changed"]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        # info/none items must be excluded (total 9 actionable results)
        self.assertEqual(len(run["results"]), 9)

    def test_zero_findings_produces_valid_empty_results(self):
        report = {"tool": "rust-symbol-audit", "schema": 1, "overall_tier": "none", "crates": []}
        with tempfile.TemporaryDirectory() as tmp:
            rep_path = Path(tmp) / "report.json"
            rep_path.write_text(json.dumps(report), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(rep_path), "--lockfile-uri", "backend/Cargo.lock"],
                capture_output=True,
                check=True,
            )
            sarif = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertTrue(len(sarif["runs"][0]["tool"]["driver"]["rules"]) >= 6)


if __name__ == "__main__":
    unittest.main()
