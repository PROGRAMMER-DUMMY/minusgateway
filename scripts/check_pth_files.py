"""Audit active Python site-packages directories for unexpected or executable .pth files.

This guard blocks supply-chain attacks modeled after litellm==1.82.8's malicious
litellm_init.pth payload, where an executable ``import `` line inside a .pth file
runs automatically on every Python interpreter startup.

Usage:
    python scripts/check_pth_files.py
    python scripts/check_pth_files.py --include-user-site
    python scripts/check_pth_files.py --site-packages /path/to/site-packages --allow custom.pth
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import site
import sys
import sysconfig
from pathlib import Path

DEFAULT_ALLOWED_PATTERNS: tuple[str, ...] = (
    "distutils-precedence.pth",
    "pywin32.pth",
    "__editable__.minusgateway-*.pth",
)

# Exact executable import lines permitted only inside their matching standard .pth file.
# Allowlisting a filename via --allow does not bypass the executable-line check.
_ALLOWED_EXEC_LINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "distutils-precedence.pth",
        re.compile(
            r"^import os;\s*var\s*=\s*'SETUPTOOLS_USE_DISTUTILS';\s*"
            r"enabled\s*=\s*os\.environ\.get\(var,\s*'local'\)\s*==\s*'local';\s*"
            r"enabled\s+and\s+__import__\('_distutils_hack'\)\.add_shim\(\);\s*$"
        ),
    ),
    (
        "pywin32.pth",
        re.compile(r"^import pywin32_bootstrap\s*$"),
    ),
    (
        "__editable__.minusgateway-*.pth",
        re.compile(
            r"^import __editable___minusgateway_[0-9A-Za-z_]+_finder;\s*"
            r"__editable___minusgateway_[0-9A-Za-z_]+_finder\.install\(\)\s*$"
        ),
    ),
)

_EXEC_LINE_RE = re.compile(r"^\s*import(?:[\s(]|$)")


def _dedupe_dirs(candidates: list[str | os.PathLike[str]]) -> list[Path]:
    seen: set[str] = set()
    resolved_dirs: list[Path] = []
    for raw in candidates:
        if not raw:
            continue
        path = Path(raw)
        key = os.path.normcase(str(path.resolve()))
        if key in seen:
            continue
        seen.add(key)
        resolved_dirs.append(path)
    return resolved_dirs


def discover_site_packages(*, include_user_site: bool = False) -> list[Path]:
    """Return existing active site-packages directories for the current interpreter."""
    candidates: list[str] = []
    try:
        candidates.extend(site.getsitepackages())
    except AttributeError:
        pass

    paths = sysconfig.get_paths()
    for key in ("purelib", "platlib"):
        value = paths.get(key)
        if value:
            candidates.append(value)

    if include_user_site:
        try:
            user_site = site.getusersitepackages()
        except AttributeError:
            user_site = ""
        if isinstance(user_site, str) and user_site:
            candidates.append(user_site)

    return [p for p in _dedupe_dirs(candidates) if p.is_dir()]


def _is_allowed_filename(filename: str, allow_patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(filename, pattern) for pattern in allow_patterns)


def _is_allowed_exec_line(filename: str, line: str) -> bool:
    for file_pattern, line_regex in _ALLOWED_EXEC_LINE_PATTERNS:
        if fnmatch.fnmatchcase(filename, file_pattern) and line_regex.match(line):
            return True
    return False


def scan_site_packages(
    directories: list[Path],
    *,
    extra_allow: tuple[str, ...] = (),
) -> tuple[int, list[str]]:
    """Scan directories for disallowed or executable .pth files.

    Returns a tuple of (scanned_file_count, violation_messages).
    """
    allow_patterns = DEFAULT_ALLOWED_PATTERNS + extra_allow
    scanned_count = 0
    violations: list[str] = []

    for directory in directories:
        for pth_file in sorted(directory.glob("*.pth")):
            scanned_count += 1
            if not _is_allowed_filename(pth_file.name, allow_patterns):
                violations.append(f"Disallowed .pth file: {pth_file}")

            try:
                content = pth_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                violations.append(f"Unreadable .pth file {pth_file}: {exc}")
                continue

            for lineno, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if _EXEC_LINE_RE.match(line) and not _is_allowed_exec_line(pth_file.name, stripped):
                    violations.append(
                        f"Executable import line in .pth file {pth_file}:{lineno}: {stripped}"
                    )

    return scanned_count, violations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail if unexpected or executable .pth files exist in Python site-packages."
    )
    parser.add_argument(
        "--site-packages",
        action="append",
        default=[],
        metavar="PATH",
        help="Explicit site-packages directory to scan (repeatable; overrides auto-discovery).",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Additional allowed .pth filename or glob pattern (does not permit arbitrary imports).",
    )
    parser.add_argument(
        "--include-user-site",
        action="store_true",
        help="Also scan site.getusersitepackages() during auto-discovery.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.site_packages:
        directories = _dedupe_dirs(args.site_packages)
        missing = [str(d) for d in directories if not d.is_dir()]
        if missing:
            for path_str in missing:
                print(f"ERROR: site-packages directory not found: {path_str}", file=sys.stderr)
            return 2
    else:
        directories = discover_site_packages(include_user_site=bool(args.include_user_site))

    scanned_count, violations = scan_site_packages(directories, extra_allow=tuple(args.allow))
    if violations:
        for violation in violations:
            print(f"FAIL: {violation}", file=sys.stderr)
        print(
            f"FAILED: scanned {len(directories)} directory(ies), {scanned_count} .pth file(s), "
            f"{len(violations)} violation(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: scanned {len(directories)} directory(ies), {scanned_count} .pth file(s), 0 violations."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
