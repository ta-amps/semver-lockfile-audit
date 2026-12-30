"""SHA-256 content-addressed lockfile verification, full security audit, and tamper-aware diff."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .graph import find_dependency_cycles
from .semver import SemVer, is_exact_pin, matches_constraint, parse_semver
from .typosquat import detect_typosquats

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def sha256_digest(payload: bytes) -> str:
    """Return canonical content-addressed 'sha256:<64-lowercase-hex>' digest."""
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def is_valid_sha256_digest(value: Any) -> bool:
    return isinstance(value, str) and SHA256_RE.fullmatch(value) is not None


def compute_manifest_sha256(lockfile: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over lockfile schema + packages (excluding lockfile_sha256)."""
    canonical_body = {
        "schema": lockfile.get("schema", "semver-lockfile/v1"),
        "packages": lockfile.get("packages", {}),
    }
    raw = json.dumps(canonical_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return sha256_digest(raw)


@dataclass(frozen=True)
class AuditFinding:
    code: str
    severity: str
    package: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "package": self.package,
            "detail": self.detail,
        }


@dataclass
class AuditReport:
    package_count: int
    edge_count: int
    findings: List[AuditFinding] = field(default_factory=list)
    cycles: List[List[str]] = field(default_factory=list)
    timings_ms: Dict[str, float] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return len(self.findings) == 0

    def findings_by_code(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.code] = counts.get(f.code, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "package_count": self.package_count,
            "edge_count": self.edge_count,
            "finding_count": len(self.findings),
            "findings_by_code": self.findings_by_code(),
            "cycles": self.cycles,
            "timings_ms": {k: round(v, 3) for k, v in self.timings_ms.items()},
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class DiffReport:
    added: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    upgraded: List[Dict[str, str]] = field(default_factory=list)
    downgraded: List[Dict[str, str]] = field(default_factory=list)
    major_bumps: List[Dict[str, str]] = field(default_factory=list)
    same_version_digest_tamper: List[Dict[str, str]] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def has_security_alert(self) -> bool:
        return bool(self.same_version_digest_tamper or self.downgraded)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "has_security_alert": self.has_security_alert,
            "added": self.added,
            "removed": self.removed,
            "upgraded": self.upgraded,
            "downgraded": self.downgraded,
            "major_bumps": self.major_bumps,
            "same_version_digest_tamper": self.same_version_digest_tamper,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


def _verify_cryptographic_integrity(
    lockfile: Dict[str, Any],
    *,
    artifact_blobs: Optional[Dict[str, bytes]] = None,
    artifacts_dir: Optional[Path] = None,
) -> List[AuditFinding]:
    findings: List[AuditFinding] = []
    manifest_digest = lockfile.get("lockfile_sha256")
    if manifest_digest is not None:
        if not is_valid_sha256_digest(manifest_digest):
            findings.append(
                AuditFinding(
                    "LOCKFILE_MANIFEST_TAMPERED",
                    "critical",
                    "<manifest>",
                    f"invalid lockfile_sha256 format: {manifest_digest!r}",
                )
            )
        else:
            expected_manifest = compute_manifest_sha256(lockfile)
            if not hmac.compare_digest(manifest_digest, expected_manifest):
                findings.append(
                    AuditFinding(
                        "LOCKFILE_MANIFEST_TAMPERED",
                        "critical",
                        "<manifest>",
                        f"manifest digest mismatch: locked={manifest_digest}, computed={expected_manifest}",
                    )
                )

    packages = lockfile.get("packages") or {}
    for pkg in sorted(packages):
        meta = packages[pkg]
        digest = meta.get("integrity")
        if not is_valid_sha256_digest(digest):
            findings.append(
                AuditFinding(
                    "INVALID_INTEGRITY_FORMAT",
                    "high",
                    pkg,
                    f"integrity must match sha256:<64-hex>, got {digest!r}",
                )
            )
            continue

        payload: Optional[bytes] = None
        if artifact_blobs is not None:
            if pkg not in artifact_blobs:
                findings.append(AuditFinding("MISSING_ARTIFACT", "high", pkg, "artifact blob missing"))
                continue
            payload = artifact_blobs[pkg]
        elif artifacts_dir is not None:
            artifact_file = meta.get("artifact") or f"{pkg}-{meta.get('version', '')}.bin"
            fp = Path(artifacts_dir) / artifact_file
            if not fp.is_file():
                findings.append(AuditFinding("MISSING_ARTIFACT", "high", pkg, f"missing artifact file {artifact_file}"))
                continue
            payload = fp.read_bytes()

        if payload is not None:
            actual = sha256_digest(payload)
            if not hmac.compare_digest(digest, actual):
                findings.append(
                    AuditFinding(
                        "ARTIFACT_DIGEST_MISMATCH",
                        "critical",
                        pkg,
                        f"SHA-256 mismatch: locked={digest}, actual={actual}",
                    )
                )
    return findings


def verify_lockfile(
    lockfile: Dict[str, Any],
    *,
    artifact_blobs: Optional[Dict[str, bytes]] = None,
    artifacts_dir: Optional[Path] = None,
) -> AuditReport:
    """Verify SHA-256 manifest and per-package artifact integrity."""
    t0 = time.perf_counter()
    packages = lockfile.get("packages") or {}
    edges = sum(len((m.get("dependencies") or {})) for m in packages.values())
    findings = _verify_cryptographic_integrity(
        lockfile,
        artifact_blobs=artifact_blobs,
        artifacts_dir=artifacts_dir,
    )
    elapsed = (time.perf_counter() - t0) * 1000.0
    return AuditReport(
        package_count=len(packages),
        edge_count=edges,
        findings=findings,
        timings_ms={"sha256_verify_ms": elapsed, "total_ms": elapsed},
    )


def audit_lockfile(
    lockfile: Dict[str, Any],
    *,
    artifact_blobs: Optional[Dict[str, bytes]] = None,
    artifacts_dir: Optional[Path] = None,
    watchlist: Optional[Sequence[str]] = None,
    max_typosquat_distance: int = 2,
) -> AuditReport:
    """Run full security & integrity audit over a dependency-graph lockfile."""
    t_total = time.perf_counter()
    packages = lockfile.get("packages") or {}
    findings: List[AuditFinding] = []
    adjacency: Dict[str, List[str]] = {}
    parsed_versions: Dict[str, SemVer] = {}
    edge_count = 0

    # 1. Cryptographic SHA-256 verification
    t0 = time.perf_counter()
    findings.extend(
        _verify_cryptographic_integrity(
            lockfile,
            artifact_blobs=artifact_blobs,
            artifacts_dir=artifacts_dir,
        )
    )
    t_sha = (time.perf_counter() - t0) * 1000.0

    # 2. SemVer 2.0.0 parsing, floating range detection & transitive constraint satisfaction
    t1 = time.perf_counter()
    for pkg in sorted(packages):
        meta = packages[pkg]
        ver_str = meta.get("version", "")
        try:
            parsed_versions[pkg] = parse_semver(ver_str)
        except ValueError as exc:
            findings.append(AuditFinding("INVALID_SEMVER", "high", pkg, str(exc)))

        resolved_spec = meta.get("resolved_spec")
        if resolved_spec is not None and not is_exact_pin(str(resolved_spec)):
            findings.append(
                AuditFinding(
                    "FLOATING_RANGE",
                    "medium",
                    pkg,
                    f"resolved_spec {resolved_spec!r} is unpinned/floating",
                )
            )

        deps = meta.get("dependencies") or {}
        adjacency[pkg] = sorted(deps.keys())
        edge_count += len(deps)

    for pkg in sorted(packages):
        deps = packages[pkg].get("dependencies") or {}
        for dep, spec in sorted(deps.items()):
            if not is_exact_pin(str(spec)):
                # Check if lockfile policy explicitly marks floating dependency specs
                if packages[pkg].get("require_pinned_deps", False):
                    findings.append(
                        AuditFinding(
                            "FLOATING_RANGE",
                            "medium",
                            pkg,
                            f"dependency {dep} uses floating range {spec!r}",
                        )
                    )
            if dep not in packages:
                findings.append(
                    AuditFinding(
                        "MISSING_DEPENDENCY",
                        "high",
                        pkg,
                        f"depends on missing locked package {dep!r} ({spec})",
                    )
                )
                continue
            dep_ver = parsed_versions.get(dep)
            if dep_ver is not None:
                try:
                    ok = matches_constraint(dep_ver, str(spec))
                except ValueError as exc:
                    findings.append(
                        AuditFinding(
                            "CONSTRAINT_VIOLATION",
                            "high",
                            pkg,
                            f"invalid constraint {spec!r} on {dep}: {exc}",
                        )
                    )
                    continue
                if not ok:
                    findings.append(
                        AuditFinding(
                            "CONSTRAINT_VIOLATION",
                            "high",
                            pkg,
                            f"{pkg} requires {dep} {spec}, locked at {dep_ver}",
                        )
                    )
    t_semver = (time.perf_counter() - t1) * 1000.0

    # 3. Iterative Tarjan SCC dependency cycle isolation
    t2 = time.perf_counter()
    cycles = find_dependency_cycles(adjacency)
    for comp in cycles:
        findings.append(
            AuditFinding(
                "DEPENDENCY_CYCLE",
                "high",
                comp[0],
                f"strongly connected dependency cycle ({len(comp)} nodes): {' -> '.join(comp)}",
            )
        )
    t_tarjan = (time.perf_counter() - t2) * 1000.0

    # 4. Damerau-Levenshtein <= 2 typosquat scan
    t3 = time.perf_counter()
    typo_matches = detect_typosquats(
        packages.keys(),
        watchlist=watchlist,
        max_distance=max_typosquat_distance,
    )
    for m in typo_matches:
        findings.append(
            AuditFinding(
                "TYPOSQUAT_SUSPECT",
                "high",
                m.package,
                f"Damerau-Levenshtein distance={m.distance} to top package {m.target!r}",
            )
        )
    t_typo = (time.perf_counter() - t3) * 1000.0

    t_all = (time.perf_counter() - t_total) * 1000.0
    return AuditReport(
        package_count=len(packages),
        edge_count=edge_count,
        findings=findings,
        cycles=cycles,
        timings_ms={
            "sha256_verify_ms": t_sha,
            "semver_constraints_ms": t_semver,
            "tarjan_scc_ms": t_tarjan,
            "typosquat_scan_ms": t_typo,
            "total_ms": t_all,
        },
    )


def diff_lockfiles(old_lock: Dict[str, Any], new_lock: Dict[str, Any]) -> DiffReport:
    """Compare two lockfiles, flagging downgrades, major bumps, and same-version SHA-256 tamper."""
    t0 = time.perf_counter()
    old_pkgs = old_lock.get("packages") or {}
    new_pkgs = new_lock.get("packages") or {}
    report = DiffReport()

    old_names = set(old_pkgs.keys())
    new_names = set(new_pkgs.keys())
    report.added = sorted(new_names - old_names)
    report.removed = sorted(old_names - new_names)

    for pkg in sorted(old_names & new_names):
        o = old_pkgs[pkg]
        n = new_pkgs[pkg]
        ov_s = str(o.get("version", ""))
        nv_s = str(n.get("version", ""))
        od = str(o.get("integrity", ""))
        nd = str(n.get("integrity", ""))

        if ov_s == nv_s:
            if od != nd:
                report.same_version_digest_tamper.append(
                    {
                        "code": "SAME_VERSION_DIGEST_TAMPER",
                        "package": pkg,
                        "version": ov_s,
                        "old_integrity": od,
                        "new_integrity": nd,
                    }
                )
            continue

        ov = parse_semver(ov_s)
        nv = parse_semver(nv_s)
        entry = {"package": pkg, "from": ov_s, "to": nv_s}
        if nv > ov:
            report.upgraded.append(entry)
            if nv.major > ov.major:
                report.major_bumps.append(entry)
        elif nv < ov:
            report.downgraded.append(entry)

    report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return report
