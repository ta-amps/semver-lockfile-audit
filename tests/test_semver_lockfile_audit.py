"""Comprehensive unit tests for semver-lockfile-audit."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from semver_lockfile_audit import (
    ResolutionConflictError,
    audit_lockfile,
    compute_manifest_sha256,
    damerau_levenshtein,
    detect_typosquats,
    diff_lockfiles,
    find_dependency_cycles,
    is_exact_pin,
    matches_constraint,
    parse_semver,
    sha256_digest,
    solve_constraints,
    topological_order,
    verify_lockfile,
)
from semver_lockfile_audit.bench import run_benchmark
from semver_lockfile_audit.cli import main as cli_main


class TestSemVerAndSolver(unittest.TestCase):
    def test_semver_2_0_0_section_11_precedence_and_build_metadata(self) -> None:
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ]
        parsed = [parse_semver(s) for s in ordered]
        for i in range(len(parsed) - 1):
            self.assertLess(parsed[i], parsed[i + 1])

        # Build metadata ignored in precedence
        self.assertEqual(parse_semver("1.2.3+build.1"), parse_semver("1.2.3+exp.sha.5114f85"))

        # Leading zeros rejected strictly
        for bad in ("01.2.3", "1.02.3", "1.2.03", "1.0.0-01", "1.2", "v1.2.3"):
            with self.assertRaises(ValueError):
                parse_semver(bad)

    def test_constraint_operators_caret_tilde_wildcard_or_and_pin_detection(self) -> None:
        self.assertTrue(matches_constraint("1.9.4", "^1.2.3"))
        self.assertFalse(matches_constraint("2.0.0", "^1.2.3"))
        self.assertTrue(matches_constraint("0.2.9", "^0.2.3"))
        self.assertFalse(matches_constraint("0.3.0", "^0.2.3"))
        self.assertTrue(matches_constraint("0.0.3", "^0.0.3"))
        self.assertFalse(matches_constraint("0.0.4", "^0.0.3"))
        self.assertTrue(matches_constraint("1.2.9", "~1.2.3"))
        self.assertFalse(matches_constraint("1.3.0", "~1.2.3"))
        self.assertTrue(matches_constraint("2.4.1", ">=1.0.0 <2.0.0 || 2.4.x"))
        self.assertFalse(matches_constraint("2.0.0-alpha.1", ">=1.0.0 <3.0.0"))
        self.assertTrue(matches_constraint("2.0.0-alpha.2", ">=2.0.0-alpha.1 <2.0.0"))

        self.assertTrue(is_exact_pin("1.2.3"))
        self.assertTrue(is_exact_pin("=1.2.3"))
        self.assertTrue(is_exact_pin("==1.2.3+meta"))
        for flt in ("^1.2.3", "~1.2.3", ">=1.2.3", "1.2.x", "*", "1.0.0 || 2.0.0", "1.0.0 - 2.0.0"):
            self.assertFalse(is_exact_pin(flt), msg=f"Expected floating: {flt}")

    def test_backtracking_constraint_solver_and_conflict_detection(self) -> None:
        registry = {
            "app": {"1.0.0": {"lib-a": "^1.0.0", "lib-b": "^1.0.0"}},
            "lib-a": {"1.2.0": {"core": "^2.0.0"}, "1.1.0": {"core": "^1.0.0"}},
            "lib-b": {"1.0.0": {"core": ">=1.5.0 <2.0.0"}},
            "core": {"2.1.0": {}, "1.8.0": {}, "1.4.0": {}},
        }
        # Highest lib-a (1.2.0) needs core ^2.0.0, conflicting with lib-b; solver must backtrack to lib-a 1.1.0 + core 1.8.0
        sol = solve_constraints({"app": "=1.0.0"}, registry)
        self.assertEqual(sol, {"app": "1.0.0", "lib-a": "1.1.0", "lib-b": "1.0.0", "core": "1.8.0"})

        # Unsatisfiable conflict raises ResolutionConflictError
        bad_reg = {
            "a": {"1.0.0": {"c": ">=2.0.0"}},
            "b": {"1.0.0": {"c": "<2.0.0"}},
            "c": {"1.5.0": {}, "2.1.0": {}},
        }
        with self.assertRaises(ResolutionConflictError):
            solve_constraints({"a": "=1.0.0", "b": "=1.0.0"}, bad_reg)


class TestTarjanAndTyposquat(unittest.TestCase):
    def test_iterative_tarjan_scc_deep_chain_and_cycles(self) -> None:
        # 1,500-node chain exceeds default Python recursion limit (1,000); iterative Tarjan must handle cleanly
        adj = {f"n{i}": [f"n{i + 1}"] for i in range(1500)}
        adj["n1500"] = []
        self.assertEqual(find_dependency_cycles(adj), [])
        order = topological_order(adj)
        self.assertIsNotNone(order)
        assert order is not None
        self.assertEqual(order[0], "n1500")
        self.assertEqual(order[-1], "n0")

        # Plant 3-cycle + self-loop
        adj["n10"].append("n8")
        adj["n50"].append("n50")
        cycles = find_dependency_cycles(adj)
        self.assertEqual(cycles, [["n10", "n8", "n9"], ["n50"]])
        self.assertIsNone(topological_order(adj))

    def test_damerau_levenshtein_and_typosquat_zero_false_positives(self) -> None:
        # Adjacent transpositions have distance 1
        self.assertEqual(damerau_levenshtein("requsets", "requests"), 1)
        self.assertEqual(damerau_levenshtein("crytpography", "cryptography"), 1)
        self.assertEqual(damerau_levenshtein("pydantci", "pydantic"), 1)
        self.assertEqual(damerau_levenshtein("urlib4", "urllib3"), 2)

        # Legitimate watchlist packages produce 0 alerts
        self.assertEqual(detect_typosquats(["requests", "cryptography", "pydantic", "urllib3"]), [])

        # Planted typosquats + separator spoof all caught
        hits = detect_typosquats(["requsets", "crytpography", "python_dateutil", "internal-helper-xyz"])
        by_pkg = {h.package: h for h in hits}
        self.assertEqual(set(by_pkg.keys()), {"requsets", "crytpography", "python_dateutil"})
        self.assertEqual(by_pkg["requsets"].target, "requests")
        self.assertEqual(by_pkg["requsets"].distance, 1)
        self.assertTrue(by_pkg["python_dateutil"].separator_spoof)


class TestLockfileAuditDiffAndCLI(unittest.TestCase):
    def test_verify_audit_diff_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art_dir = root / "artifacts"
            art_dir.mkdir()
            p1 = b"wheel-bytes-alpha-1.2.3"
            p2 = b"wheel-bytes-beta-2.0.0"
            (art_dir / "alpha-1.2.3.bin").write_bytes(p1)
            (art_dir / "beta-2.0.0.bin").write_bytes(p2)

            lock = {
                "schema": "semver-lockfile/v1",
                "packages": {
                    "alpha": {
                        "version": "1.2.3",
                        "resolved_spec": "=1.2.3",
                        "integrity": sha256_digest(p1),
                        "dependencies": {"beta": "^2.0.0"},
                    },
                    "beta": {
                        "version": "2.0.0",
                        "resolved_spec": "=2.0.0",
                        "integrity": sha256_digest(p2),
                        "dependencies": {},
                    },
                },
            }
            lock["lockfile_sha256"] = compute_manifest_sha256(lock)
            lock_path = root / "lock.json"
            lock_path.write_text(json.dumps(lock), encoding="utf-8")

            # Clean verify & audit exit 0
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_v = cli_main(["verify", str(lock_path), "--artifacts-dir", str(art_dir), "--json"])
            self.assertEqual(rc_v, 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_a = cli_main(["audit", str(lock_path), "--artifacts-dir", str(art_dir), "--json"])
            self.assertEqual(rc_a, 0)

            # Tamper 1 byte of beta artifact -> verify exits 2
            (art_dir / "beta-2.0.0.bin").write_bytes(p2 + b"X")
            rep_bad = verify_lockfile(lock, artifacts_dir=art_dir)
            self.assertFalse(rep_bad.ok)
            self.assertEqual(rep_bad.findings[0].code, "ARTIFACT_DIGEST_MISMATCH")

            # Diff same-version digest re-tag tamper -> CLI exits 2
            lock2 = json.loads(json.dumps(lock))
            lock2["packages"]["beta"]["integrity"] = sha256_digest(b"retagged-evil")
            lock2["lockfile_sha256"] = compute_manifest_sha256(lock2)
            lock2_path = root / "lock2.json"
            lock2_path.write_text(json.dumps(lock2), encoding="utf-8")

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_d = cli_main(["diff", str(lock_path), str(lock2_path), "--json"])
            self.assertEqual(rc_d, 2)
            d_json = json.loads(buf3.getvalue())
            self.assertEqual(len(d_json["same_version_digest_tamper"]), 1)

    def test_benchmark_100_percent_catch_smoke(self) -> None:
        res = run_benchmark(nodes=200)
        self.assertTrue(res["clean_audit"]["ok"])
        self.assertEqual(res["clean_audit"]["false_positives"], 0)
        self.assertEqual(res["planted_attack_matrix"]["catch_rate_pct"], 100.0)
        self.assertEqual(res["planted_attack_matrix"]["caught"], 9)


if __name__ == "__main__":
    unittest.main()
