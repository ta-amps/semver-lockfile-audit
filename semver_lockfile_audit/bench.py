"""Live 1,000-node dependency graph benchmark & 9-attack supply-chain detection matrix."""

from __future__ import annotations

import copy
from typing import Any, Dict, Tuple

from .lockfile import (
    audit_lockfile,
    compute_manifest_sha256,
    diff_lockfiles,
    sha256_digest,
)


def build_synthetic_lockfile(nodes: int = 1000) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """Generate a deterministic, clean, content-addressed DAG lockfile with `nodes` packages."""
    packages: Dict[str, Dict[str, Any]] = {}
    blobs: Dict[str, bytes] = {}

    for i in range(nodes):
        # Use clean non-watchlist internal names so the baseline graph has 0 false positives
        name = f"mod-svc-{i:04d}"
        major = 1 + (i % 4)
        minor = (i // 4) % 10
        patch = (i // 40) % 15
        ver = f"{major}.{minor}.{patch}"
        payload = f"artifact:{name}@{ver}:build-{(i * 7919) % 100000:05d}".encode("utf-8")
        blobs[name] = payload

        # Strict DAG edges: node i only depends on strictly lower indices j < i
        deps: Dict[str, str] = {}
        if i > 0:
            for offset in (1, 7, 29):
                if i >= offset:
                    j = i - offset
                    dep_name = f"mod-svc-{j:04d}"
                    dep_maj = 1 + (j % 4)
                    dep_min = (j // 4) % 10
                    deps[dep_name] = f">={dep_maj}.{dep_min}.0 <{dep_maj + 1}.0.0"

        packages[name] = {
            "version": ver,
            "resolved_spec": f"={ver}",
            "integrity": sha256_digest(payload),
            "dependencies": deps,
        }

    lockfile: Dict[str, Any] = {
        "schema": "semver-lockfile/v1",
        "packages": packages,
    }
    lockfile["lockfile_sha256"] = compute_manifest_sha256(lockfile)
    return lockfile, blobs


def run_benchmark(nodes: int = 1000) -> Dict[str, Any]:
    """Benchmark clean 1,000-node DAG audit + 100% detection across 9 planted supply-chain attacks."""
    if nodes < 30:
        raise ValueError(f"nodes must be >= 30, got {nodes}")
    clean_lock, clean_blobs = build_synthetic_lockfile(nodes=nodes)
    clean_report = audit_lockfile(clean_lock, artifact_blobs=clean_blobs)

    # Plant 8 audit attacks directly into a copy of the dependency graph + 1 diff re-tag attack
    attacked_lock = copy.deepcopy(clean_lock)
    attacked_blobs = dict(clean_blobs)
    pkgs = attacked_lock["packages"]

    def _pkg(idx: int) -> str:
        return f"mod-svc-{idx:04d}"

    i_tamper = nodes // 10
    i_md5 = i_tamper + 1
    i_cyc = (nodes * 2) // 10
    i_self = (nodes * 3) // 10
    i_float = (nodes * 4) // 10
    i_viol = (nodes * 5) // 10
    i_retag = (nodes * 6) // 10

    # Attack 1: 1-byte artifact payload tamper
    p_tamper = _pkg(i_tamper)
    attacked_blobs[p_tamper] = attacked_blobs[p_tamper] + b"!"

    # Attack 2: Malformed / weak MD5 integrity string
    pkgs[_pkg(i_md5)]["integrity"] = "md5:d41d8cd98f00b204e9800998ecf8427e"

    # Attack 3: 3-node transitive dependency cycle
    c0, c1, c2 = _pkg(i_cyc), _pkg(i_cyc + 1), _pkg(i_cyc + 2)
    pkgs[c0]["dependencies"][c2] = f"={pkgs[c2]['version']}"
    pkgs[c2]["dependencies"][c1] = f"={pkgs[c1]['version']}"
    pkgs[c1]["dependencies"][c0] = f"={pkgs[c0]['version']}"

    # Attack 4: Self-loop dependency cycle
    p_self = _pkg(i_self)
    pkgs[p_self]["dependencies"][p_self] = f"={pkgs[p_self]['version']}"

    # Attack 5: Floating/unpinned resolved_spec range
    pkgs[_pkg(i_float)]["resolved_spec"] = "^2.1.0"

    # Attack 6: Transitive SemVer constraint violation
    pkgs[_pkg(i_viol)]["dependencies"][_pkg(1)] = ">=9.0.0 <10.0.0"

    # Attack 7: Damerau-Levenshtein <= 2 typosquats (requsets, crytpography, pydantci)
    for typo_name in ("requsets", "crytpography", "pydantci"):
        tp_payload = f"typosquat:{typo_name}@1.0.0".encode("utf-8")
        attacked_blobs[typo_name] = tp_payload
        pkgs[typo_name] = {
            "version": "1.0.0",
            "resolved_spec": "=1.0.0",
            "integrity": sha256_digest(tp_payload),
            "dependencies": {},
        }

    # Attack 8: Lockfile manifest digest tamper (kept stale intentionally relative to mutated packages)
    attacked_report = audit_lockfile(attacked_lock, artifact_blobs=attacked_blobs)

    # Attack 9: Diff same-version SHA-256 re-tag mutation (version stays identical, digest swapped)
    retagged_lock = copy.deepcopy(clean_lock)
    retagged_lock["packages"][_pkg(i_retag)]["integrity"] = sha256_digest(b"evil-retagged-tarball")
    retagged_lock["lockfile_sha256"] = compute_manifest_sha256(retagged_lock)
    diff_report = diff_lockfiles(clean_lock, retagged_lock)

    by_code = attacked_report.findings_by_code()
    has_3node_cycle = any(len(c) >= 3 for c in attacked_report.cycles)
    has_self_loop = any(len(c) == 1 for c in attacked_report.cycles)

    attack_matrix = {
        "artifact_1byte_tamper": by_code.get("ARTIFACT_DIGEST_MISMATCH", 0) >= 1,
        "manifest_digest_tamper": by_code.get("LOCKFILE_MANIFEST_TAMPERED", 0) >= 1,
        "invalid_integrity_format": by_code.get("INVALID_INTEGRITY_FORMAT", 0) >= 1,
        "transitive_3node_cycle": has_3node_cycle,
        "self_loop_cycle": has_self_loop,
        "floating_unpinned_range": by_code.get("FLOATING_RANGE", 0) >= 1,
        "semver_constraint_violation": by_code.get("CONSTRAINT_VIOLATION", 0) >= 1,
        "typosquat_dl_le_2": by_code.get("TYPOSQUAT_SUSPECT", 0) >= 3,
        "same_version_digest_retag_diff": len(diff_report.same_version_digest_tamper) == 1,
    }
    caught = sum(1 for v in attack_matrix.values() if v)
    total_attacks = len(attack_matrix)

    return {
        "graph_nodes": clean_report.package_count,
        "graph_edges": clean_report.edge_count,
        "clean_audit": {
            "ok": clean_report.ok,
            "false_positives": len(clean_report.findings),
            "timings_ms": {k: round(v, 3) for k, v in clean_report.timings_ms.items()},
        },
        "attacked_audit": {
            "package_count": attacked_report.package_count,
            "finding_count": len(attacked_report.findings),
            "findings_by_code": by_code,
            "cycles_isolated": len(attacked_report.cycles),
            "timings_ms": {k: round(v, 3) for k, v in attacked_report.timings_ms.items()},
        },
        "diff_retag_ms": round(diff_report.elapsed_ms, 3),
        "planted_attack_matrix": {
            "caught": caught,
            "total": total_attacks,
            "catch_rate_pct": round((caught / total_attacks) * 100.0, 2),
            "checks": attack_matrix,
        },
    }
