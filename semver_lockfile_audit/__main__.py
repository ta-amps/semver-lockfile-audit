"""Module entry point for python3 -m semver_lockfile_audit."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
