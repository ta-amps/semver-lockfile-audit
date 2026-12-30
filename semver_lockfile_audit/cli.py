"""Command-line interface for semver-lockfile-audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .bench import run_benchmark
from .lockfile import audit_lockfile, diff_lockfiles, verify_lockfile


def _load_json(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="semver-lockfile-audit",
        description="SHA-256 content-addressed lockfile verifier, SemVer 2.0.0 solver, and security auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_aud = sub.add_parser("audit", help="Run full security audit on a lockfile JSON")
    p_aud.add_argument("lockfile", type=Path)
    p_aud.add_argument("--artifacts-dir", type=Path, default=None)
    p_aud.add_argument("--max-typosquat-distance", type=int, default=2)
    p_aud.add_argument("--json", action="store_true", dest="as_json")

    p_ver = sub.add_parser("verify", help="Verify SHA-256 manifest and artifact integrity digests")
    p_ver.add_argument("lockfile", type=Path)
    p_ver.add_argument("--artifacts-dir", type=Path, default=None)
    p_ver.add_argument("--json", action="store_true", dest="as_json")

    p_dif = sub.add_parser("diff", help="Diff two lockfiles and flag downgrades or same-version digest tamper")
    p_dif.add_argument("old_lockfile", type=Path)
    p_dif.add_argument("new_lockfile", type=Path)
    p_dif.add_argument("--json", action="store_true", dest="as_json")

    p_ben = sub.add_parser("bench", help="Run live 1,000-node dependency graph & 9-attack benchmark")
    p_ben.add_argument("--nodes", type=int, default=1000)
    p_ben.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        rep = audit_lockfile(
            _load_json(args.lockfile),
            artifacts_dir=args.artifacts_dir,
            max_typosquat_distance=args.max_typosquat_distance,
        )
        print(json.dumps(rep.to_dict(), indent=2) if args.as_json else _fmt_audit("audit", rep.to_dict()))
        return 0 if rep.ok else 2

    if args.command == "verify":
        rep = verify_lockfile(_load_json(args.lockfile), artifacts_dir=args.artifacts_dir)
        print(json.dumps(rep.to_dict(), indent=2) if args.as_json else _fmt_audit("verify", rep.to_dict()))
        return 0 if rep.ok else 2

    if args.command == "diff":
        rep = diff_lockfiles(_load_json(args.old_lockfile), _load_json(args.new_lockfile))
        print(json.dumps(rep.to_dict(), indent=2) if args.as_json else _fmt_diff(rep.to_dict()))
        return 2 if rep.has_security_alert else 0

    if args.command == "bench":
        res = run_benchmark(nodes=args.nodes)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            ca = res["clean_audit"]
            aa = res["attacked_audit"]
            pm = res["planted_attack_matrix"]
            print(
                f"Graph: {res['graph_nodes']} nodes, {res['graph_edges']} edges\n"
                f"  clean audit:    {ca['timings_ms']['total_ms']} ms (false_positives={ca['false_positives']})\n"
                f"  attacked audit: {aa['timings_ms']['total_ms']} ms ({aa['finding_count']} findings, {aa['cycles_isolated']} cycles)\n"
                f"  attack matrix:  {pm['caught']}/{pm['total']} ({pm['catch_rate_pct']}%) caught (diff={res['diff_retag_ms']} ms)"
            )
        return 0

    return 2


def _fmt_audit(cmd: str, d: Dict[str, Any]) -> str:
    return (
        f"{cmd}: ok={d['ok']} packages={d['package_count']} edges={d['edge_count']} "
        f"findings={d['finding_count']} ({d['timings_ms'].get('total_ms', 0)} ms)"
    )


def _fmt_diff(d: Dict[str, Any]) -> str:
    return (
        f"diff: added={len(d['added'])} removed={len(d['removed'])} "
        f"upgraded={len(d['upgraded'])} downgraded={len(d['downgraded'])} "
        f"same_version_digest_tamper={len(d['same_version_digest_tamper'])}"
    )
