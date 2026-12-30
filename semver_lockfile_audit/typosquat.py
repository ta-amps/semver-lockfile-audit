"""Damerau-Levenshtein <= 2 typosquat detector against top-package watchlists."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_SEP_RE = re.compile(r"[-_.]+")

# Curated high-target PyPI + npm top-package watchlist
DEFAULT_WATCHLIST: Tuple[str, ...] = (
    "aiohttp",
    "axios",
    "babel",
    "bcryptjs",
    "beautifulsoup4",
    "boto3",
    "botocore",
    "celery",
    "certifi",
    "chalk",
    "charset-normalizer",
    "click",
    "colorama",
    "commander",
    "cryptography",
    "dayjs",
    "django",
    "dotenv",
    "eslint",
    "express",
    "fastapi",
    "flask",
    "graphql",
    "grpcio",
    "gunicorn",
    "httpx",
    "idna",
    "jinja2",
    "jsonwebtoken",
    "lodash",
    "lxml",
    "markupsafe",
    "matplotlib",
    "minimist",
    "moment",
    "mypy",
    "next",
    "numpy",
    "openai",
    "orjson",
    "packaging",
    "pandas",
    "paramiko",
    "pillow",
    "pip",
    "playwright",
    "prettier",
    "prisma",
    "protobuf",
    "psycopg2",
    "pyarrow",
    "pydantic",
    "pyjwt",
    "pymongo",
    "pytest",
    "python-dateutil",
    "pytz",
    "pyyaml",
    "react",
    "redis",
    "requests",
    "rich",
    "ruff",
    "scikit-learn",
    "scipy",
    "semver",
    "sentry-sdk",
    "setuptools",
    "sqlalchemy",
    "starlette",
    "stripe",
    "torch",
    "tqdm",
    "typescript",
    "typing-extensions",
    "undici",
    "urllib3",
    "uvicorn",
    "vite",
    "webpack",
    "werkzeug",
    "wheel",
    "yargs",
    "zod",
)


def normalize_pkg_name(name: str) -> str:
    """Normalize PEP-503 / npm separator variants (lowercase, collapse -_. to -)."""
    return _SEP_RE.sub("-", name.strip().lower())


def damerau_levenshtein(a: str, b: str, max_distance: Optional[int] = None) -> int:
    """Compute exact Optimal String Alignment / Damerau-Levenshtein edit distance.

    Counts insertions, deletions, substitutions, and adjacent transpositions
    (e.g. 'requsets' <-> 'requests' == 1, 'pydantci' <-> 'pydantic' == 1).
    Fast-exits when length difference exceeds `max_distance`.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if max_distance is not None and abs(la - lb) > max_distance:
        return max_distance + 1
    if la == 0:
        return lb
    if lb == 0:
        return la

    # True Damerau-Levenshtein with unrestricted transpositions
    max_dist = la + lb
    d = [[0] * (lb + 2) for _ in range(la + 2)]
    d[0][0] = max_dist
    for i in range(la + 1):
        d[i + 1][0] = max_dist
        d[i + 1][1] = i
    for j in range(lb + 1):
        d[0][j + 1] = max_dist
        d[1][j + 1] = j

    da: Dict[str, int] = {}
    for i in range(1, la + 1):
        db = 0
        ch_a = a[i - 1]
        for j in range(1, lb + 1):
            ch_b = b[j - 1]
            i1 = da.get(ch_b, 0)
            j1 = db
            if ch_a == ch_b:
                cost = 0
                db = j
            else:
                cost = 1
            d[i + 1][j + 1] = min(
                d[i][j] + cost,  # substitution / match
                d[i + 1][j] + 1,  # insertion
                d[i][j + 1] + 1,  # deletion
                d[i1][j1] + (i - i1 - 1) + 1 + (j - j1 - 1),  # transposition
            )
        da[ch_a] = i

    return d[la + 1][lb + 1]


@dataclass(frozen=True)
class TyposquatMatch:
    package: str
    target: str
    distance: int
    separator_spoof: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "package": self.package,
            "target": self.target,
            "distance": self.distance,
            "separator_spoof": self.separator_spoof,
        }


def detect_typosquats(
    package_names: Iterable[str],
    *,
    watchlist: Optional[Sequence[str]] = None,
    max_distance: int = 2,
    min_name_length: int = 4,
) -> List[TyposquatMatch]:
    """Flag packages within Damerau-Levenshtein distance <= `max_distance` of a watchlist target.

    Exact matches (`raw == target`) are never flagged; separator-only spoofs
    (e.g. `python_dateutil` vs `python-dateutil` when raw differs) and edit
    distances 1..max_distance are reported with the closest watchlist match.
    """
    raw_watch = list(watchlist if watchlist is not None else DEFAULT_WATCHLIST)
    watch_exact = {w.strip().lower() for w in raw_watch}
    # Bucket normalized targets by length + precomputed character set for exact lower-bound pruning
    buckets: Dict[int, List[Tuple[str, str, frozenset]]] = {}
    for w in raw_watch:
        norm_w = normalize_pkg_name(w)
        if len(norm_w) < min_name_length:
            continue
        buckets.setdefault(len(norm_w), []).append((w, norm_w, frozenset(norm_w)))

    matches: List[TyposquatMatch] = []
    for pkg in sorted(set(package_names)):
        low = pkg.strip().lower()
        if low in watch_exact:
            continue
        norm_p = normalize_pkg_name(low)
        if len(norm_p) < min_name_length:
            continue

        best_target: Optional[str] = None
        best_dist = max_distance + 1
        sep_spoof = False
        chars_p = frozenset(norm_p)

        plen = len(norm_p)
        for cand_len in range(max(min_name_length, plen - max_distance), plen + max_distance + 1):
            for raw_t, norm_t, chars_t in buckets.get(cand_len, ()):
                if norm_p == norm_t:
                    best_target = raw_t
                    best_dist = 1
                    sep_spoof = True
                    break
                # Adaptive cap: short 4-char targets require distance <= 1 to avoid false positives
                cap = 1 if min(plen, cand_len) <= 4 else max_distance
                # Exact lower bound: removing/adding distinct chars needs >= max(|A-B|, |B-A|) edits
                if len(chars_p - chars_t) > cap or len(chars_t - chars_p) > cap:
                    continue
                dist = damerau_levenshtein(norm_p, norm_t, max_distance=cap)
                if 1 <= dist <= cap and dist < best_dist:
                    best_dist = dist
                    best_target = raw_t
                    sep_spoof = False
            if sep_spoof:
                break

        if best_target is not None:
            matches.append(
                TyposquatMatch(
                    package=pkg,
                    target=best_target,
                    distance=best_dist,
                    separator_spoof=sep_spoof,
                )
            )

    return matches
