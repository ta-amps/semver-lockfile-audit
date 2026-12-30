"""Exact SemVer 2.0.0 parser, Section 11 precedence comparator, and backtracking constraint solver."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Dict, List, Optional, Tuple, Union

_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+(?P<build>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)

_COMP_RE = re.compile(r"^(==|>=|<=|!=|>|<|=|\^|~)?\s*(.+)$")


class ResolutionConflictError(ValueError):
    """Raised when transitive SemVer constraints have no satisfying assignment."""


@total_ordering
@dataclass(frozen=True)
class SemVer:
    """Immutable Semantic Versioning 2.0.0 version object."""

    major: int
    minor: int
    patch: int
    prerelease: Tuple[Union[int, str], ...] = ()
    build: Tuple[str, ...] = ()

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    @property
    def core(self) -> Tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def __str__(self) -> str:
        s = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            s += "-" + ".".join(str(x) for x in self.prerelease)
        if self.build:
            s += "+" + ".".join(self.build)
        return s

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        # SemVer 2.0.0 Section 10/11: build metadata MUST be ignored in precedence
        return (self.major, self.minor, self.patch, self.prerelease) == (
            other.major,
            other.minor,
            other.patch,
            other.prerelease,
        )

    def __hash__(self) -> int:
        return hash((self.major, self.minor, self.patch, self.prerelease))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        if self.core != other.core:
            return self.core < other.core
        if not self.prerelease and not other.prerelease:
            return False
        if not self.prerelease:
            return False
        if not other.prerelease:
            return True
        for a, b in zip(self.prerelease, other.prerelease):
            if a == b:
                continue
            a_int = isinstance(a, int)
            b_int = isinstance(b, int)
            if a_int and b_int:
                return a < b
            if a_int != b_int:
                # Numeric identifiers always have lower precedence than non-numeric
                return a_int
            return str(a) < str(b)
        return len(self.prerelease) < len(other.prerelease)


def parse_semver(version_str: str) -> SemVer:
    """Strictly parse a SemVer 2.0.0 version string."""
    if not isinstance(version_str, str):
        raise ValueError(f"Expected string SemVer, got {type(version_str).__name__}")
    m = _SEMVER_RE.fullmatch(version_str.strip())
    if m is None:
        raise ValueError(f"Invalid SemVer 2.0.0 string: {version_str!r}")
    pre_raw = m.group("prerelease")
    pre: Tuple[Union[int, str], ...] = ()
    if pre_raw:
        parts: List[Union[int, str]] = []
        for ident in pre_raw.split("."):
            parts.append(int(ident) if ident.isdigit() else ident)
        pre = tuple(parts)
    build_raw = m.group("build")
    build = tuple(build_raw.split(".")) if build_raw else ()
    return SemVer(
        major=int(m.group("major")),
        minor=int(m.group("minor")),
        patch=int(m.group("patch")),
        prerelease=pre,
        build=build,
    )


def _expand_token(token: str) -> List[Tuple[str, SemVer]]:
    tok = token.strip()
    if not tok or tok in ("*", "x", "X"):
        return [(">=", SemVer(0, 0, 0))]

    m = _COMP_RE.fullmatch(tok)
    if m is None:
        raise ValueError(f"Invalid constraint token: {tok!r}")
    op = m.group(1) or "="
    body = m.group(2).strip()

    # Wildcard forms: 1.x, 1.2.x, 1.*, 1.2.*
    if any(w in body for w in ("x", "X", "*")):
        parts = body.split(".")
        if parts[0] in ("*", "x", "X"):
            return [(">=", SemVer(0, 0, 0))]
        maj = int(parts[0])
        if len(parts) == 2 or parts[1] in ("*", "x", "X"):
            return [(">=", SemVer(maj, 0, 0)), ("<", SemVer(maj + 1, 0, 0))]
        mn = int(parts[1])
        return [(">=", SemVer(maj, mn, 0)), ("<", SemVer(maj, mn + 1, 0))]

    # Partial versions for ~ or = like ~1.2
    dot_parts = body.split(".")
    if op == "~" and len(dot_parts) == 2 and all(p.isdigit() for p in dot_parts):
        maj, mn = int(dot_parts[0]), int(dot_parts[1])
        return [(">=", SemVer(maj, mn, 0)), ("<", SemVer(maj, mn + 1, 0))]

    v = parse_semver(body)
    if op in ("=", "=="):
        return [("=", v)]
    if op in (">=", "<=", ">", "<", "!="):
        return [(op, v)]
    if op == "^":
        if v.major > 0:
            upper = SemVer(v.major + 1, 0, 0)
        elif v.minor > 0:
            upper = SemVer(0, v.minor + 1, 0)
        else:
            upper = SemVer(0, 0, v.patch + 1)
        return [(">=", v), ("<", upper)]
    if op == "~":
        upper = SemVer(v.major, v.minor + 1, 0)
        return [(">=", v), ("<", upper)]
    raise ValueError(f"Unsupported operator {op!r} in {tok!r}")


def _parse_conjunction(expr: str) -> List[Tuple[str, SemVer]]:
    expr = expr.strip()
    if " - " in expr:
        lo_s, hi_s = expr.split(" - ", 1)
        lo_v = parse_semver(lo_s.strip())
        hi_v = parse_semver(hi_s.strip())
        return [(">=", lo_v), ("<=", hi_v)]
    tokens = [t for t in re.split(r"[\s,]+", expr) if t]
    if not tokens:
        raise ValueError("Empty constraint clause")
    clauses: List[Tuple[str, SemVer]] = []
    for tok in tokens:
        clauses.extend(_expand_token(tok))
    return clauses


def _eval_comparator(ver: SemVer, op: str, target: SemVer) -> bool:
    if op == "=":
        return ver == target
    if op == "!=":
        return ver != target
    if op == ">=":
        return ver >= target
    if op == "<=":
        return ver <= target
    if op == ">":
        return ver > target
    if op == "<":
        return ver < target
    raise ValueError(f"Unknown comparator: {op!r}")


def matches_constraint(version: Union[str, SemVer], spec: str) -> bool:
    """Return True iff `version` satisfies SemVer constraint `spec`."""
    ver = version if isinstance(version, SemVer) else parse_semver(version)
    branches = [b.strip() for b in spec.split("||")]
    for branch in branches:
        comps = _parse_conjunction(branch)
        if ver.is_prerelease:
            # SemVer prerelease guard: only match if branch mentions same core with prerelease
            if not any(t.is_prerelease and t.core == ver.core for _, t in comps):
                continue
        if all(_eval_comparator(ver, op, target) for op, target in comps):
            return True
    return False


def is_exact_pin(spec: str) -> bool:
    """Return True only when `spec` pins a single immutable SemVer (no ranges/wildcards)."""
    s = spec.strip()
    if not s or "||" in s or " - " in s or "," in s or " " in s:
        return False
    if any(ch in s for ch in ("^", "~", ">", "<", "!", "*")):
        return False
    if s.startswith("=="):
        s = s[2:].strip()
    elif s.startswith("="):
        s = s[1:].strip()
    try:
        parse_semver(s)
        return True
    except ValueError:
        return False


def solve_constraints(
    root_reqs: Dict[str, str],
    registry: Dict[str, Dict[str, Dict[str, str]]],
) -> Dict[str, str]:
    """Deterministic highest-compatible backtracking SemVer constraint solver.

    Args:
        root_reqs: Mapping of direct dependency name -> SemVer constraint string.
        registry: Mapping of package -> {version_str: {dep_name: constraint_str}}.

    Returns:
        Resolved mapping of package_name -> selected version string.
    """
    parsed_reg: Dict[str, List[Tuple[SemVer, str, Dict[str, str]]]] = {}
    for pkg, vers in registry.items():
        items = [(parse_semver(vs), vs, deps) for vs, deps in vers.items()]
        items.sort(key=lambda x: x[0], reverse=True)
        parsed_reg[pkg] = items

    def _backtrack(
        assigned: Dict[str, SemVer],
        assigned_str: Dict[str, str],
        constraints: Dict[str, List[Tuple[str, str]]],
    ) -> Optional[Dict[str, str]]:
        # Pick next unassigned package deterministically (fewest valid candidates first — MRV)
        pending = [p for p in sorted(constraints) if p not in assigned]
        if not pending:
            return dict(assigned_str)

        best_pkg = ""
        best_cands: Optional[List[Tuple[SemVer, str, Dict[str, str]]]] = None
        for pkg in pending:
            req_list = constraints[pkg]
            cands = [
                item
                for item in parsed_reg.get(pkg, [])
                if all(matches_constraint(item[0], spec) for _, spec in req_list)
            ]
            if not cands:
                return None
            if best_cands is None or len(cands) < len(best_cands):
                best_pkg = pkg
                best_cands = cands

        assert best_cands is not None
        for sv, vs, deps in best_cands:
            conflict = False
            new_constraints = {k: list(v) for k, v in constraints.items()}
            for dep, dep_spec in deps.items():
                if dep in assigned and not matches_constraint(assigned[dep], dep_spec):
                    conflict = True
                    break
                new_constraints.setdefault(dep, []).append((f"{best_pkg}@{vs}", dep_spec))
            if conflict:
                continue
            new_assigned = dict(assigned)
            new_assigned[best_pkg] = sv
            new_assigned_str = dict(assigned_str)
            new_assigned_str[best_pkg] = vs
            sol = _backtrack(new_assigned, new_assigned_str, new_constraints)
            if sol is not None:
                return sol
        return None

    init_constraints: Dict[str, List[Tuple[str, str]]] = {
        pkg: [("root", spec)] for pkg, spec in root_reqs.items()
    }
    result = _backtrack({}, {}, init_constraints)
    if result is None:
        raise ResolutionConflictError(f"UNSATISFIABLE_CONSTRAINT for root requirements: {root_reqs}")
    return result
