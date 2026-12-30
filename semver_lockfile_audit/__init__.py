"""Zero-dependency SHA-256 lockfile verifier, SemVer 2.0.0 solver, and supply-chain auditor."""

from .graph import find_dependency_cycles, topological_order
from .lockfile import (
    AuditFinding,
    AuditReport,
    DiffReport,
    audit_lockfile,
    compute_manifest_sha256,
    diff_lockfiles,
    is_valid_sha256_digest,
    sha256_digest,
    verify_lockfile,
)
from .semver import (
    ResolutionConflictError,
    SemVer,
    is_exact_pin,
    matches_constraint,
    parse_semver,
    solve_constraints,
)
from .typosquat import (
    DEFAULT_WATCHLIST,
    TyposquatMatch,
    damerau_levenshtein,
    detect_typosquats,
    normalize_pkg_name,
)

__all__ = [
    "SemVer",
    "ResolutionConflictError",
    "parse_semver",
    "matches_constraint",
    "is_exact_pin",
    "solve_constraints",
    "find_dependency_cycles",
    "topological_order",
    "DEFAULT_WATCHLIST",
    "TyposquatMatch",
    "damerau_levenshtein",
    "normalize_pkg_name",
    "detect_typosquats",
    "AuditFinding",
    "AuditReport",
    "DiffReport",
    "sha256_digest",
    "is_valid_sha256_digest",
    "compute_manifest_sha256",
    "audit_lockfile",
    "verify_lockfile",
    "diff_lockfiles",
]
__version__ = "0.1.0"
