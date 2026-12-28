#!/usr/bin/env python3
"""Collect peer artefacts read-only, screen them for secrets and land them with provenance.

Component 2 of the consolidated-review acquisition pipeline (stages S2-S4).
It takes one repository from the discovery candidate inventory through the
retrieval ladder L1-L7, enumerates every file at the pinned revision,
classifies each one, screens the bytes that may be landed for secret values,
applies the landing gate, lands what the gate admits under ``corpus/``, and
records provenance in ``review/provenance/manifest.json`` and
``review/provenance/retrieval-attempts.tsv``.

Read-only guarantee
-------------------
Every git invocation passes through :func:`_run_git`, which refuses any
subcommand outside :data:`ALLOWED_GIT_VERBS` and every form of a verb that
could write: only ``bundle verify``, only ``sparse-checkout set``/``init``, and
never ``archive --remote``.  Git runs with ``GIT_TERMINAL_PROMPT=0``,
``GIT_OPTIONAL_LOCKS=0`` and an emptied askpass helper, so no command can block
on a credential prompt.  Subprocesses are invoked with argv lists and
``shell=False``.  Nothing outside this workspace is written: the only writes
are the corpus, the provenance files and a staging directory (``--staging``,
``.work`` by default) that is removed once a repository has been landed.  No
credential value is read, printed, logged or stored; every byte destined for a
committed path is screened by :mod:`redact` first and secret values are
replaced by ``[REDACTED:<rule-id>]`` before the write.

Interface contract
------------------
:func:`classify_artefact`, :func:`is_lockfile_or_dependency_manifest` and
:func:`decide_landing` are pure functions over paths and sizes: importing this
module performs no I/O, writes nothing and parses no arguments.  Only
:func:`main` reads and writes files.

Exit codes (in precedence order)
--------------------------------
``2`` internal error; ``4`` a candidate was reached only partially (per-path
``not_retrieved`` rows alongside landed ones); ``3`` no route reached any
candidate; ``0`` otherwise, including a mixed estate.  Codes ``3`` and ``4``
are normal outcomes of this stage: the documented run continues past them to
rendering and verification.  Under ``--reevaluate-landing`` only ``0`` and
``2`` are produced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

# The redactor is a sibling module, not an installed package: `tools/` carries no
# `__init__.py` and must not, so the directory is put at the front of the path.
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) in sys.path:
    sys.path.remove(str(_TOOLS_DIR))
sys.path.insert(0, str(_TOOLS_DIR))

import redact  # noqa: E402  (the path bootstrap above must run before the import)

__all__ = [
    "ALLOWED_GIT_VERBS",
    "ARTEFACT_CLASSES",
    "ATTEMPT_OUTCOMES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_LOCKFILE_BYTES",
    "EXIT_INTERNAL",
    "EXIT_NO_ROUTE",
    "EXIT_OK",
    "EXIT_PARTIAL",
    "LANDING_VALUES",
    "GitVerbNotAllowed",
    "InternalError",
    "classify_artefact",
    "decide_landing",
    "is_lockfile_or_dependency_manifest",
    "main",
]

# ---------------------------------------------------------------------------
# Vocabulary fixed by the review's data model
# ---------------------------------------------------------------------------

ARTEFACT_CLASSES: tuple[str, ...] = (
    "source",
    "project_document",
    "configuration",
    "binary",
    "other",
)

LANDING_VALUES: tuple[str, ...] = (
    "verbatim",
    "excerpt",
    "filelist_only",
    "not_retrieved",
)

ATTEMPT_OUTCOMES: tuple[str, ...] = (
    "success",
    "denied",
    "not_found",
    "unsupported",
    "absent",
    "unparsed",
    "not_converted",
    "oversize",
    "exceeds_screening_ceiling",
    "no_credential",
    "no_route",
)

ACCESS_ROUTES: tuple[str, ...] = (
    "local_worktree",
    "clone",
    "archive_endpoint",
    "export",
    "derived",
)

ALLOWED_GIT_VERBS: frozenset[str] = frozenset(
    {
        "rev-parse",
        "ls-tree",
        "cat-file",
        "show",
        "clone",
        "sparse-checkout",
        "bundle",
        "archive",
    }
)

# Verbs that are read-only only in particular forms: `bundle verify` inspects a
# bundle, while `bundle create` would write one; `sparse-checkout init`/`set`
# configure a clone this tool created, while `add`/`reapply` rewrite a worktree.
_GIT_RESTRICTED_FORMS: dict[str, frozenset[str]] = {
    "bundle": frozenset({"verify"}),
    "sparse-checkout": frozenset({"set", "init"}),
}

# The landing-gate ceilings of the peer-material boundary: one fixed pair, not a
# second threshold.  The screening ceiling lives in `redact` (1 MiB).
DEFAULT_MAX_FILE_BYTES: int = 262_144
DEFAULT_MAX_LOCKFILE_BYTES: int = 1_048_576

EXIT_OK: int = 0
EXIT_INTERNAL: int = 2
EXIT_NO_ROUTE: int = 3
EXIT_PARTIAL: int = 4

ATTEMPT_HEADER: tuple[str, ...] = (
    "attempt_id",
    "repository_id",
    "resource",
    "rung",
    "method",
    "interface",
    "credential_source",
    "outcome",
    "bytes",
    "detail",
    "attempted_at",
)

FILELIST_HEADER: tuple[str, ...] = (
    "path",
    "artefact_class",
    "digest",
    "landing",
    "size_bytes",
    "redaction_count",
    "notes",
)

_DETAIL_MAX_LENGTH: int = 400
_BINARY_SNIFF_BYTES: int = 8192
_EXCERPT_MAX_LINES: int = 200
_EXCERPT_MAX_BYTES: int = 65_536
_GIT_TIMEOUT_SECONDS: int = 300
_ARCHIVE_DOWNLOAD_LIMIT_BYTES: int = 134_217_728
_REPOSITORY_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*$")


class InternalError(Exception):
    """An invariant of the provenance record was violated; the run must stop."""


class GitVerbNotAllowed(InternalError):
    """A git subcommand or form outside the read-only allow-list was requested."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def utc_now() -> str:
    """Return the current UTC time as an RFC 3339 timestamp with a trailing ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitise_field(text: Any, limit: int = _DETAIL_MAX_LENGTH) -> str:
    """Collapse a value to one line of plain text that cannot break a TSV row.

    Tabs, newlines and control characters become single spaces, the result is
    trimmed and capped at ``limit`` characters.
    """
    collapsed = re.sub(r"[\s\x00-\x1f\x7f]+", " ", str(text)).strip()
    if len(collapsed) > limit:
        collapsed = collapsed[: limit - 3].rstrip() + "..."
    return collapsed


def _sha256_hex(data: bytes) -> str:
    """Return the lower-case hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _decode(data: bytes) -> str:
    """Decode subprocess output for logs and details, never raising."""
    return data.decode("utf-8", errors="replace")


def _safe_relative_path(path: str) -> bool:
    """Return whether ``path`` is a safe repository-relative POSIX path.

    Refuses empty paths, absolute paths (POSIX or Windows), drive-qualified
    paths, control characters and any ``..`` component, so a path taken from a
    peer's tree or an archive can never escape the directory it is joined to.
    """
    if not path or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        return False
    if path.startswith("/") or path.startswith("\\"):
        return False
    if re.match(r"^[A-Za-z]:", path):
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _display_path(path: Path, root: Path) -> str:
    """Return ``path`` relative to ``root`` when it lies inside it, else as given."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.as_posix()


def _to_rfc3339_utc(text: str) -> str | None:
    """Convert an ISO 8601 timestamp to ``YYYY-MM-DDTHH:MM:SSZ``, or ``None``."""
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.endswith("Z"):
        stripped = stripped[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(stripped)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Artefact classification (fixed precedence, first match wins)
# ---------------------------------------------------------------------------

_PROJECT_DOCUMENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^readme"),
    re.compile(r"^changelog"),
    re.compile(r"^contributing"),
    re.compile(r"^code[_-]of[_-]conduct"),
    re.compile(r"^security"),
    re.compile(r"^architecture"),
    re.compile(r"^design(?:[-_.0-9]|$)"),
    re.compile(r"^adr(?:[-_.0-9]|$)"),
    re.compile(r"^runbook"),
    re.compile(r"^licen[cs]e"),
    re.compile(r"^notice"),
    re.compile(r"^(?:code)?owners$"),
)
_PROJECT_DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".markdown", ".rst", ".adoc"}
)
_DOCUMENTATION_DIRECTORIES: frozenset[str] = frozenset({"docs"})

_CONFIGURATION_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".ini",
        ".conf",
        ".cfg",
        ".properties",
        ".toml",
        ".yaml",
        ".yml",
        ".tf",
        ".tfvars",
    }
)
_CONFIGURATION_NAMES: frozenset[str] = frozenset(
    {
        "makefile",
        "gnumakefile",
        "jenkinsfile",
        "package.json",
        "pom.xml",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "pyproject.toml",
        "pipfile",
        ".nvmrc",
        ".tool-versions",
        ".editorconfig",
        ".flake8",
        ".pylintrc",
        ".prettierignore",
        ".eslintignore",
        ".coveragerc",
        ".npmrc",
        ".yarnrc",
        ".gitignore",
        ".gitattributes",
        ".dockerignore",
        ".babelrc",
        ".browserslistrc",
        ".jshintrc",
        "tsconfig.json",
        "jsconfig.json",
        "biome.json",
    }
)
_CONFIGURATION_PREFIXES: tuple[str, ...] = (
    "dockerfile",
    "docker-compose",
    "build.gradle",
    "settings.gradle",
    ".env",
    ".eslintrc",
    ".prettierrc",
    ".stylelintrc",
    ".markdownlint",
    ".yamllint",
    ".golangci",
    ".rubocop",
    ".isort",
)
# `*lock*` and `*.lock`: the token test keeps a source file such as `clock.py`
# or `blockchain.py` out of the configuration class.
_LOCK_TOKEN_RE = re.compile(r"(?<![a-z])lock(?:[-_.]|$)|[-_.]lock(?![a-z])")

_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".vue",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".go",
        ".rs",
        ".rb",
        ".cs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".m",
        ".swift",
        ".php",
        ".pl",
        ".sh",
        ".bash",
        ".ps1",
        ".sql",
        ".proto",
        ".graphql",
        ".lua",
        ".r",
        ".jl",
        ".dart",
        ".ex",
        ".exs",
        ".clj",
        ".fs",
        ".vb",
    }
)

_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".7z",
        ".a",
        ".avi",
        ".bin",
        ".bmp",
        ".bz2",
        ".class",
        ".db",
        ".dll",
        ".doc",
        ".docx",
        ".dylib",
        ".eot",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".iso",
        ".jar",
        ".jpeg",
        ".jpg",
        ".lockb",
        ".m4a",
        ".mkv",
        ".mov",
        ".mp3",
        ".mp4",
        ".o",
        ".obj",
        ".ogg",
        ".otf",
        ".parquet",
        ".pdf",
        ".png",
        ".ppt",
        ".pptx",
        ".pyc",
        ".pyo",
        ".rar",
        ".so",
        ".sqlite",
        ".sqlite3",
        ".tar",
        ".tgz",
        ".tif",
        ".tiff",
        ".ttf",
        ".war",
        ".wav",
        ".webm",
        ".webp",
        ".whl",
        ".woff",
        ".woff2",
        ".xls",
        ".xlsx",
        ".xz",
        ".zip",
        ".zst",
    }
)

# Dependency manifests and lock files carry the larger ceiling: dependency drift
# cannot be measured from a truncated lock file.
_DEPENDENCY_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pom.xml",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "pyproject.toml",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        "gemfile",
        "gemfile.lock",
        "composer.json",
        "composer.lock",
        "mix.lock",
        "flake.lock",
        "packages.lock.json",
        "gradle.lockfile",
    }
)


def _basename_parts(path: str) -> tuple[tuple[str, ...], str, str]:
    """Return ``(parts, lower-case basename, lower-case suffix)`` for a path."""
    normalised = path.replace("\\", "/")
    parts = PurePosixPath(normalised).parts
    if not parts:
        return (), "", ""
    name = parts[-1].lower()
    return parts, name, PurePosixPath(name).suffix


def _is_ci_workflow(parts: Sequence[str]) -> bool:
    """Return whether ``parts`` lies under a ``.github/workflows`` directory."""
    directories = [part.lower() for part in parts[:-1]]
    return any(
        directories[index] == ".github" and directories[index + 1] == "workflows"
        for index in range(len(directories) - 1)
    )


def _is_project_document(parts: Sequence[str], name: str, suffix: str) -> bool:
    """Return whether a path is a project document (classification order 1)."""
    if suffix in _PROJECT_DOCUMENT_EXTENSIONS:
        return True
    # A known binary suffix is not a project document even directly under
    # `docs/`: a non-text document there is recorded with class `binary` and
    # listed without being collected, which the docs/ path rule would make
    # unreachable by claiming it first.
    if suffix in _BINARY_EXTENSIONS:
        return False
    if any(part.lower() in _DOCUMENTATION_DIRECTORIES for part in parts[:-1]):
        return True
    return any(pattern.search(name) for pattern in _PROJECT_DOCUMENT_PATTERNS)


def _is_lock_name(name: str) -> bool:
    """Return whether a basename names a lock file (``*lock*`` or ``*.lock``)."""
    if name.endswith(".lock") or name.endswith("lockfile"):
        return True
    return _LOCK_TOKEN_RE.search(name) is not None


def _is_configuration(parts: Sequence[str], name: str, suffix: str) -> bool:
    """Return whether a path is configuration (classification order 2)."""
    if _is_ci_workflow(parts):
        return True
    if name in _CONFIGURATION_NAMES:
        return True
    if name.startswith(".env") or name.endswith(".env"):
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.startswith("constraints") and name.endswith(".txt"):
        return True
    if _is_lock_name(name):
        return True
    if suffix in _CONFIGURATION_EXTENSIONS:
        return True
    return any(name.startswith(prefix) for prefix in _CONFIGURATION_PREFIXES)


def classify_artefact(path: str, head: bytes | None = None) -> str:
    """Return the artefact class of a repository-relative path.

    Precedence is fixed so two callers cannot classify one path differently:
    ``project_document`` (known document names, anything under ``docs/``, and
    the ``.md``/``.markdown``/``.rst``/``.adoc`` extensions, none of them for a
    known binary suffix), then
    ``configuration`` (path and filename patterns, build files and lock files),
    then ``source`` (the source-extension list), then ``binary`` (a NUL byte in
    the first 8 KiB of content, or a known archive, image, font, media, office
    or compiled extension), then ``other``.

    Arguments:
        path: Repository-relative path of the artefact.
        head: The first at most 8192 bytes of the file when they are in hand;
            used only for the NUL-byte binary sniff.  ``None`` classifies from
            the path alone.

    Returns:
        One of :data:`ARTEFACT_CLASSES`.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if not isinstance(path, str) or not path:
        return "other"
    parts, name, suffix = _basename_parts(path)
    if not parts:
        return "other"
    if _is_project_document(parts, name, suffix):
        return "project_document"
    if _is_configuration(parts, name, suffix):
        return "configuration"
    if suffix in _SOURCE_EXTENSIONS:
        return "source"
    if head is not None and b"\x00" in head[:_BINARY_SNIFF_BYTES]:
        return "binary"
    if suffix in _BINARY_EXTENSIONS:
        return "binary"
    return "other"


def is_lockfile_or_dependency_manifest(path: str) -> bool:
    """Return whether ``path`` is a lock file or dependency manifest.

    These carry the larger landing-gate ceiling (1 MiB) because dependency
    drift cannot be measured from a truncated lock file.  The set is fixed by
    name, not by judgement: the manifests of npm, Maven, Gradle, Go, Cargo,
    Python, Bundler, Composer, Mix, Flake and the ``*.lock`` family.
    """
    if not isinstance(path, str) or not path:
        return False
    _, name, _ = _basename_parts(path)
    if name in _DEPENDENCY_MANIFEST_NAMES:
        return True
    if _is_lock_name(name):
        return True
    if name.startswith("build.gradle") or name.startswith("settings.gradle"):
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.startswith("constraints") and name.endswith(".txt"):
        return True
    return False


def decide_landing(
    artefact_class: str,
    size_bytes: int | None,
    cited: bool,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_lockfile_bytes: int = DEFAULT_MAX_LOCKFILE_BYTES,
    readable: bool = True,
    path: str = "",
) -> tuple[str, str | None]:
    """Return ``(landing, notes_reason)`` for one artefact, per the landing gate.

    Rows are applied in order so no artefact matches two:

    1. class ``binary`` -> ``filelist_only``, reason ``binary`` (never landed,
       never analysed, therefore never screened).
    2. any other class above the 1 MiB screening ceiling -> ``not_retrieved``,
       reason ``exceeds_screening_ceiling`` (cannot be screened in full, so
       neither landed nor excerpted, whatever the class or citation).
    3. content the screening pass could not read -> ``not_retrieved``, reason
       ``unreadable``.
    4. ``configuration`` or ``project_document`` within the ceiling ->
       ``verbatim``; above it and cited -> ``excerpt`` (reason ``oversize``);
       above it and not cited -> ``filelist_only`` (reason ``oversize``).
    5. ``source`` within the ceiling and cited -> ``verbatim``; above it ->
       ``filelist_only`` (reason ``oversize``); not cited -> ``filelist_only``
       (reason ``not_cited``).
    6. ``other`` -> ``filelist_only``, reason ``not_cited``: the boundary admits
       only configuration, project documents, cited source and licence files.

    Arguments:
        artefact_class: One of :data:`ARTEFACT_CLASSES`.
        size_bytes: Size of the content when in hand; ``None`` for a file the
            collector never reads, which cannot be over any ceiling.
        cited: Whether an authored narrative file cites this path.
        max_file_bytes: Ceiling for ordinary artefacts (default 256 KiB).
        max_lockfile_bytes: Ceiling for lock files and dependency manifests
            (default 1 MiB).
        readable: ``False`` when the content could not be read.
        path: Repository-relative path, used for the lock-file ceiling only.

    Returns:
        ``(landing, notes)`` where ``landing`` is one of :data:`LANDING_VALUES`
        and ``notes`` is the reason recorded on the artefact, or ``None`` for a
        verbatim landing.

    Raises:
        ValueError: ``artefact_class`` is not one of :data:`ARTEFACT_CLASSES`.

    Touches neither the filesystem nor the network.
    """
    if artefact_class not in ARTEFACT_CLASSES:
        raise ValueError(f"unknown artefact class: {artefact_class!r}")
    if artefact_class == "binary":
        return "filelist_only", "binary"
    if size_bytes is not None and size_bytes > redact.SCREENING_CEILING_BYTES:
        return "not_retrieved", "exceeds_screening_ceiling"
    if not readable:
        return "not_retrieved", "unreadable"
    ceiling = (
        max_lockfile_bytes
        if is_lockfile_or_dependency_manifest(path)
        else max_file_bytes
    )
    within_ceiling = size_bytes is None or size_bytes <= ceiling
    if artefact_class in ("configuration", "project_document"):
        if within_ceiling:
            return "verbatim", None
        if cited:
            return "excerpt", "oversize"
        return "filelist_only", "oversize"
    if artefact_class == "source":
        if within_ceiling and cited:
            return "verbatim", None
        return "filelist_only", ("oversize" if not within_ceiling else "not_cited")
    return "filelist_only", "not_cited"


# ---------------------------------------------------------------------------
# Read-only git by construction
# ---------------------------------------------------------------------------

_TOOL_VERSION_CACHE: dict[str, str] = {}

_VERSION_NUMBER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")

# Removed from the child environment so `-C <path>` (or ``cwd``) decides which
# repository a command reads, and so a hook's repository context cannot leak in.
_GIT_ENVIRONMENT_OVERRIDES: tuple[str, ...] = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def _child_environment() -> dict[str, str]:
    """Return the environment for a subprocess: no prompt, no optional locks.

    ``GIT_TERMINAL_PROMPT=0`` and an emptied askpass helper stop git from
    blocking on a credential prompt; ``GIT_OPTIONAL_LOCKS=0`` keeps a read
    command from taking an optional lock on another team's repository;
    ``LC_ALL=C`` fixes the error text that failure classification reads.
    """
    env = dict(os.environ)
    for name in _GIT_ENVIRONMENT_OVERRIDES:
        env.pop(name, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_ASKPASS"] = ""
    env["SSH_ASKPASS"] = ""
    env["LC_ALL"] = "C"
    return env


def _run_command(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = _GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[bytes]:
    """Run one command with an argv list and no shell.

    Arguments:
        argv: Command and arguments; never a shell string.
        cwd: Working directory, or ``None`` for the current one.
        timeout: Seconds to wait before the command is abandoned.

    Returns:
        The completed process with byte output.  A timeout is reported as exit
        124 and an unlaunchable binary as exit 127, so every caller reads one
        shape instead of catching two exception families.

    Raises:
        Nothing for a failing command; only an empty ``argv`` raises.

    Reads nothing and writes nothing itself; the command it launches may read
    files and, for the allow-listed git verbs, only ever reads a peer's objects.
    """
    command = list(argv)
    if not command:
        raise InternalError("empty command")
    try:
        return subprocess.run(
            command,
            cwd=str(cwd) if cwd is not None else None,
            env=_child_environment(),
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            command, 124, b"", f"timed out after {timeout}s".encode("utf-8")
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            command, 127, b"", f"could not run {command[0]}: {exc}".encode("utf-8")
        )


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = _GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[bytes]:
    """Run one read-only git command, refusing every verb off the allow-list.

    Arguments:
        args: Git arguments beginning with the subcommand, e.g.
            ``["ls-tree", "-r", "-z", revision]``.
        cwd: Repository or directory to read from.
        timeout: Seconds to wait before the command is abandoned.

    Returns:
        The completed process: exit 0 on success, 124 on timeout, 127 when the
        binary could not be launched, git's own exit code otherwise.

    Raises:
        GitVerbNotAllowed: The subcommand is not in :data:`ALLOWED_GIT_VERBS`, or
            it is one of the restricted verbs in a form that could write, or it
            is ``archive --remote``.
        InternalError: ``args`` carries no subcommand.

    Never writes to a peer repository: the allow-list is the whole write
    protection, and it is asserted here rather than trusted to callers.
    """
    argv = list(args)
    if not argv:
        raise InternalError("git invocation requires a subcommand")
    verb = argv[0]
    if verb not in ALLOWED_GIT_VERBS:
        raise GitVerbNotAllowed(
            f"git {verb!r} is not one of the allowed read verbs "
            f"({', '.join(sorted(ALLOWED_GIT_VERBS))})"
        )
    permitted_forms = _GIT_RESTRICTED_FORMS.get(verb)
    if permitted_forms is not None:
        form = argv[1] if len(argv) > 1 else ""
        if form not in permitted_forms:
            raise GitVerbNotAllowed(
                f"git {verb} is only allowed as "
                f"{', '.join(f'{verb} {name}' for name in sorted(permitted_forms))}"
            )
    if verb == "archive":
        for token in argv[1:]:
            if token == "--remote" or token.startswith("--remote="):
                raise GitVerbNotAllowed(
                    "git archive --remote is not used: host archive endpoints are "
                    "the archive route"
                )
    return _run_command(
        ["git", "-c", "core.askPass=", *argv], cwd=cwd, timeout=timeout
    )


def _command_version(argv: Sequence[str]) -> str | None:
    """Return the first version number printed by ``argv``, or ``None``."""
    proc = _run_command(argv, timeout=30)
    if proc.returncode != 0:
        return None
    match = _VERSION_NUMBER_RE.search(_decode(proc.stdout + proc.stderr))
    if match is None:
        return None
    return match.group(1)


def tool_versions() -> dict[str, str]:
    """Return the versions of the runtime tools this stage uses.

    Cached for the process: the values are recorded in every repository record
    so a reader can tell which tool produced a given retrieval.
    """
    if not _TOOL_VERSION_CACHE:
        versions: dict[str, str] = {"python": platform.python_version()}
        for name, argv in (
            ("git", ("git", "--version")),
            ("tar", ("tar", "--version")),
            ("rg", ("rg", "--version")),
        ):
            found = _command_version(argv)
            if found is not None:
                versions[name] = found
        _TOOL_VERSION_CACHE.update(versions)
    return dict(_TOOL_VERSION_CACHE)


def _git_interface() -> str:
    """Return the interface label recorded for a git-object retrieval."""
    return f"git {tool_versions().get('git', 'unknown')}"


def _rev_parse(git_dir: Path, expression: str) -> str | None:
    """Resolve one read-only revision expression, or ``None`` when it fails."""
    proc = _run_git(["rev-parse", "--verify", expression], cwd=git_dir)
    if proc.returncode != 0:
        return None
    value = _decode(proc.stdout).strip().splitlines()
    return value[-1].strip() if value else None


def _commit_timestamp(git_dir: Path, revision: str) -> str | None:
    """Return the snapshot commit's own date as RFC 3339 UTC, or ``None``.

    Only the committer date is read.  Author identity is never requested, and
    no per-author history is derived (NFR-4).
    """
    proc = _run_git(["show", "-s", "--format=%cI", revision], cwd=git_dir)
    if proc.returncode != 0:
        return None
    lines = [line for line in _decode(proc.stdout).splitlines() if line.strip()]
    if not lines:
        return None
    return _to_rfc3339_utc(lines[-1])


_DENIED_STATUS_RE = re.compile(r"\b(401|403)\b")
_NOT_FOUND_STATUS_RE = re.compile(r"\b(404|410)\b")


def _classify_git_failure(stderr: str) -> str:
    """Map git's error text to an attempt outcome.

    ``denied`` and ``no_credential`` are kept distinct because a reader who can
    grant access needs to tell "you may not" from "nobody told this run who it
    is"; neither triggers a retry with altered parameters or any probing of the
    peer's access controls.
    """
    text = stderr.lower()
    if (
        "could not read username" in text
        or "could not read password" in text
        or "terminal prompts disabled" in text
    ):
        return "no_credential"
    if (
        "permission denied" in text
        or "authentication failed" in text
        or "access denied" in text
        or "publickey" in text
        or "invalid username or password" in text
        or _DENIED_STATUS_RE.search(text)
    ):
        return "denied"
    if (
        "not found" in text
        or "does not exist" in text
        or "no such file or directory" in text
        or "not our ref" in text
        or _NOT_FOUND_STATUS_RE.search(text)
    ):
        return "not_found"
    return "no_route"


def _classify_http_status(status: int) -> str:
    """Map an HTTP status to an attempt outcome."""
    if status in (401, 403):
        return "denied"
    if status in (404, 410):
        return "not_found"
    return "no_route"


# ---------------------------------------------------------------------------
# Comment and whitespace normalisation for the duplication register
# ---------------------------------------------------------------------------

_NORMALISED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".java",
        ".kt",
        ".kts",
        ".go",
        ".rs",
        ".rb",
        ".cs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".sh",
        ".bash",
        ".php",
        ".scala",
        ".swift",
    }
)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_DOCSTRING_DELIMITERS: tuple[str, ...] = ('"""', "'''")
_WHITESPACE_RUN_RE = re.compile(r"\s+")


def _strip_line_comment(line: str) -> str:
    """Cut a line at its first ``#`` or ``//`` comment marker.

    A naive cut, as the normalisation rule specifies: the result groups copies
    of a file that differ only in comments and whitespace, and the rule is
    fixed rather than left to judgement.
    """
    cut = len(line)
    for marker in ("#", "//"):
        index = line.find(marker)
        if index != -1:
            cut = min(cut, index)
    return line[:cut]


def normalise_source_text(text: str) -> str:
    """Return ``text`` with comments and whitespace normalised.

    Block comments are removed first, then Python docstring-only lines are
    dropped, then ``#`` and ``//`` line comments are cut, blank lines dropped,
    whitespace runs collapsed to a single space and each kept line trimmed.
    The kept lines are joined with a newline and the result ends with one, so
    a file that normalises to no lines at all yields the empty string.

    Arguments:
        text: The decoded source text to normalise.

    Returns:
        The normalised text, or ``""`` when no line survives.
    """
    without_blocks = _BLOCK_COMMENT_RE.sub(" ", text)
    kept: list[str] = []
    docstring_delimiter: str | None = None
    for raw_line in without_blocks.splitlines():
        line = raw_line.strip()
        if docstring_delimiter is not None:
            if docstring_delimiter in line:
                docstring_delimiter = None
            continue
        opened = next(
            (delimiter for delimiter in _DOCSTRING_DELIMITERS if line.startswith(delimiter)),
            None,
        )
        if opened is not None:
            if opened not in line[len(opened) :]:
                docstring_delimiter = opened
            continue
        cut = _strip_line_comment(raw_line)
        collapsed = _WHITESPACE_RUN_RE.sub(" ", cut).strip()
        if collapsed:
            kept.append(collapsed)
    if not kept:
        return ""
    return "\n".join(kept) + "\n"


def normalised_digest(path: str, data: bytes) -> str | None:
    """Return the sha256 of the comment- and whitespace-normalised content.

    Only the fixed extension list of :data:`_NORMALISED_EXTENSIONS` yields a
    value; any other extension returns ``None``, so the set of artefacts that
    can appear in the normalised duplication grouping is fixed by extension
    rather than by an implementer's judgement.
    """
    _, _, suffix = _basename_parts(path)
    if suffix not in _NORMALISED_EXTENSIONS:
        return None
    text = data.decode("utf-8", errors="replace")
    return _sha256_hex(normalise_source_text(text).encode("utf-8"))


# ---------------------------------------------------------------------------
# Unresolved external configuration keys
# ---------------------------------------------------------------------------

_DOTENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
_INTERPOLATION_BRACED_RE = re.compile(r"\$\{\s*([A-Za-z_][A-Za-z0-9_]*)[^}]*\}")
_INTERPOLATION_BARE_RE = re.compile(r"(?<!\$)\$([A-Za-z_][A-Za-z0-9_]*)")
_CI_SECRET_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_CI_ENV_RE = re.compile(r"(?:\$\{\{\s*env\.|\benv\.)([A-Za-z_][A-Za-z0-9_]*)\b")
_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")


def is_ci_definition(path: str) -> bool:
    """Return whether ``path`` is a CI definition, where ``env.X`` means a variable."""
    parts, name, _ = _basename_parts(path)
    if _is_ci_workflow(parts):
        return True
    return name in {"jenkinsfile", ".gitlab-ci.yml", "azure-pipelines.yml"}


def extract_external_config_keys(path: str, text: str) -> list[tuple[str, str]]:
    """Return ``(key, source_kind)`` pairs the file expects to receive from outside.

    This is what the review collects in place of values held in a secret store:
    the names a repository's configuration expects, never their values.  Four
    sources are recognised — keys declared in a ``.env*`` file (``dotenv``),
    ``${VAR}``/``$VAR`` interpolations (``interpolation``), ``${{ secrets.X }}``
    in CI definitions (``ci_secret``) and ``env.X`` references
    (``ci_env``).  A value is never read or recorded.

    Arguments:
        path: Repository-relative path, used to tell a ``.env`` file and a CI
            definition from other configuration.
        text: The configuration file's text, as retrieved.

    Returns:
        Sorted ``(key, source_kind)`` pairs.  Keys are identifier-shaped names;
        anything else is discarded rather than recorded.
    """
    normalised = path.replace("\\", "/")
    _, name, _ = _basename_parts(path)
    is_dotenv = name.startswith(".env") or name.endswith(".env")
    is_ci = is_ci_definition(normalised)
    found: set[tuple[str, str]] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if is_dotenv:
            match = _DOTENV_LINE_RE.match(line)
            if match is not None and _KEY_NAME_RE.match(match.group(1)):
                found.add((match.group(1), "dotenv"))
        for match in _CI_SECRET_RE.finditer(line):
            found.add((match.group(1), "ci_secret"))
        if is_ci:
            for match in _CI_ENV_RE.finditer(line):
                found.add((match.group(1), "ci_env"))
        for match in _INTERPOLATION_BRACED_RE.finditer(line):
            found.add((match.group(1), "interpolation"))
        for match in _INTERPOLATION_BARE_RE.finditer(line):
            found.add((match.group(1), "interpolation"))
    return sorted(found)



# ---------------------------------------------------------------------------
# Route snapshots: one revision-pinned view of a peer repository
# ---------------------------------------------------------------------------


class SnapshotError(Exception):
    """One ladder rung could not yield a usable snapshot.

    Attributes:
        outcome: The :data:`ATTEMPT_OUTCOMES` value the attempt row records.
        detail: One sanitised line explaining the failure.
    """

    def __init__(self, outcome: str, detail: str) -> None:
        super().__init__(detail)
        self.outcome = outcome if outcome in ATTEMPT_OUTCOMES else "no_route"
        self.detail = detail


@dataclass(frozen=True)
class FileEntry:
    """One entry enumerated at the pinned revision, before any bytes are read."""

    path: str
    entry_type: str
    object_id: str | None
    sha256: str | None
    size_bytes: int | None


@dataclass
class Snapshot:
    """A revision-pinned view of one peer repository, obtained by one ladder rung.

    ``source_kind`` is ``"object_db"`` for the git routes (L1 local worktree,
    L2 blobless clone, L4 bundle), where a file is identified by its blob object
    id and read with ``git cat-file blob``; and ``"tree"`` for archive routes
    (L3 host archive, L4 tar/zip/directory export), which carry no object
    database, so content is digested with SHA-256 and read from the extracted
    tree.
    """

    rung: str
    method: str
    interface: str
    credential_source: str
    access_route: str
    revision: str | None
    tree_oid: str | None
    snapshot_commit_at: str | None
    source_kind: str
    git_dir: Path | None = None
    tree_root: Path | None = None
    cleanup_path: Path | None = None
    notes: list[str] = field(default_factory=list)

    def list_entries(self) -> list[FileEntry]:
        """Enumerate every file at the pinned revision, sorted by path."""
        if self.source_kind == "object_db":
            return _list_git_entries(self.git_dir, self.revision)
        return _list_tree_entries(self.tree_root)

    def size_of(self, entry: FileEntry) -> int:
        """Return the size of one entry's content without keeping the bytes.

        On the git routes this asks ``cat-file -s``, which costs the transfer of
        that one blob but no memory, so a blob above the screening ceiling is
        recorded rather than loaded.
        """
        if entry.size_bytes is not None:
            return entry.size_bytes
        if self.source_kind != "object_db" or not entry.object_id:
            raise SnapshotError("no_route", f"{entry.path}: no size is available")
        if self.git_dir is None:
            raise SnapshotError("no_route", "no git object database to size")
        proc = _run_git(["cat-file", "-s", entry.object_id], cwd=self.git_dir)
        text = _decode(proc.stdout).strip()
        if proc.returncode != 0 or not text.isdigit():
            raise SnapshotError(
                "no_route",
                f"cat-file -s failed for {entry.path}: {sanitise_field(_decode(proc.stderr))}",
            )
        return int(text)

    def read_bytes(self, entry: FileEntry) -> bytes:
        """Return one entry's content as retrieved, redaction not yet applied."""
        if self.source_kind == "object_db":
            if self.git_dir is None or not entry.object_id:
                raise SnapshotError("no_route", f"{entry.path}: no object id to read")
            proc = _run_git(["cat-file", "blob", entry.object_id], cwd=self.git_dir)
            if proc.returncode != 0:
                raise SnapshotError(
                    "no_route",
                    f"cat-file blob failed for {entry.path}: "
                    f"{sanitise_field(_decode(proc.stderr))}",
                )
            return proc.stdout
        if self.tree_root is None:
            raise SnapshotError("no_route", f"{entry.path}: no tree to read from")
        try:
            return (self.tree_root / entry.path).read_bytes()
        except OSError as exc:
            raise SnapshotError(
                "unparsed", f"could not read {entry.path}: {sanitise_field(exc)}"
            ) from exc

    def configure_sparse_checkout(self, paths: Iterable[str]) -> None:
        """Point the clone's sparse patterns at the directories to be read.

        A failure here is not fatal: this collector reads objects through
        ``ls-tree`` and ``cat-file`` and never through the worktree, so the
        patterns only bound what a checkout could ever materialise.
        """
        if self.rung != "L2" or self.git_dir is None:
            return
        directories = sorted({path.split("/", 1)[0] for path in paths if "/" in path})
        if not directories:
            return
        _run_git(["sparse-checkout", "set", *directories], cwd=self.git_dir)


def _list_git_entries(git_dir: Path | None, revision: str | None) -> list[FileEntry]:
    """Enumerate a revision with ``git ls-tree -r -z`` and no size query.

    ``-l`` is deliberately absent: on a blobless clone, asking git for sizes
    forces it to fetch every blob it must size, which transfers the whole tree
    the bounded-retrieval rule exists to avoid.
    """
    if git_dir is None or revision is None:
        raise SnapshotError("no_route", "no repository or revision to enumerate")
    proc = _run_git(["ls-tree", "-r", "-z", revision], cwd=git_dir)
    if proc.returncode != 0:
        raise SnapshotError(
            "no_route",
            f"git ls-tree failed at {revision[:12]}: "
            f"{sanitise_field(_decode(proc.stderr))}",
        )
    entries: list[FileEntry] = []
    for record in proc.stdout.split(b"\x00"):
        if not record:
            continue
        meta, separator, raw_path = record.partition(b"\t")
        if not separator:
            continue
        fields = meta.decode("utf-8", errors="replace").split()
        if len(fields) < 3:
            continue
        object_id, kind = fields[2], fields[1]
        path = raw_path.decode("utf-8", errors="surrogateescape")
        if kind == "commit":
            entries.append(FileEntry(path, "submodule", None, None, None))
        elif kind == "blob":
            entries.append(FileEntry(path, "blob", object_id, None, None))
    entries.sort(key=lambda entry: entry.path)
    return entries


def _file_digest(path: Path) -> tuple[str, int]:
    """Return ``(sha256, size)`` of a local file, streamed in 1 MiB chunks."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1_048_576), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _list_tree_entries(root: Path | None) -> list[FileEntry]:
    """Enumerate an extracted export tree, digesting each file with SHA-256."""
    if root is None:
        raise SnapshotError("no_route", "no extracted tree to enumerate")
    entries: list[FileEntry] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name != ".git")
        for filename in sorted(filenames):
            full = Path(directory) / filename
            relative = full.relative_to(root).as_posix()
            if full.is_symlink():
                entries.append(FileEntry(relative, "symlink", None, None, None))
                continue
            try:
                digest, size = _file_digest(full)
            except OSError as exc:
                raise SnapshotError(
                    "unparsed", f"could not read {relative}: {sanitise_field(exc)}"
                ) from exc
            entries.append(FileEntry(relative, "file", None, digest, size))
    entries.sort(key=lambda entry: entry.path)
    return entries


def _remove_tree(path: Path) -> None:
    """Remove a staging path this tool created; refuse anything that looks global."""
    if not path.exists() and not path.is_symlink():
        return
    if path.name in ("", ".", "..") or path.parent == path:
        raise InternalError(f"refusing to remove {path}")
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    shutil.rmtree(path)


def _local_path(location: str | None) -> Path | None:
    """Return the local filesystem path a location names, or ``None`` for a network one.

    A scheme-qualified URL and an scp-like ``user@host:path`` are network
    locations; a plain path and a ``file://`` URL are local.
    """
    if not location:
        return None
    text = location.strip()
    if text.startswith("file://"):
        return Path(text[len("file://") :])
    if "://" in text:
        return None
    colon = text.find(":")
    slash = text.find("/")
    if colon != -1 and (slash == -1 or colon < slash):
        if re.match(r"^[A-Za-z]:[\\/]", text):
            return Path(text)
        return None
    return Path(text)


def _is_git_checkout(path: Path) -> bool:
    """Return whether ``path`` is a git checkout or a bare repository."""
    if not path.is_dir():
        return False
    if (path / ".git").exists():
        return True
    return (path / "HEAD").is_file() and (path / "objects").is_dir()


def _open_local_worktree(local: Path) -> Snapshot:
    """Read an existing checkout through git plumbing, without touching it."""
    revision = _rev_parse(local, "HEAD")
    if revision is None:
        raise SnapshotError(
            "no_route", "the local checkout has no readable HEAD revision"
        )
    return Snapshot(
        rung="L1",
        method="ls-tree",
        interface=f"{_git_interface()} ls-tree",
        credential_source="none",
        access_route="local_worktree",
        revision=revision,
        tree_oid=_rev_parse(local, "HEAD^{tree}"),
        snapshot_commit_at=_commit_timestamp(local, revision),
        source_kind="object_db",
        git_dir=local,
    )


def _open_clone(location: str, destination: Path) -> Snapshot:
    """Clone depth 1, blobless and sparse into the staging area."""
    _remove_tree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_git(
        [
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--no-checkout",
            location,
            str(destination),
        ]
    )
    if proc.returncode != 0:
        detail = sanitise_field(_decode(proc.stderr))
        _remove_tree(destination)
        raise SnapshotError(
            _classify_git_failure(_decode(proc.stderr)), f"git clone failed: {detail}"
        )
    revision = _rev_parse(destination, "HEAD")
    if revision is None:
        _remove_tree(destination)
        raise SnapshotError("no_route", "the clone carries no readable HEAD revision")
    return Snapshot(
        rung="L2",
        method="clone",
        interface=f"{_git_interface()} clone",
        credential_source="none",
        access_route="clone",
        revision=revision,
        tree_oid=_rev_parse(destination, "HEAD^{tree}"),
        snapshot_commit_at=_commit_timestamp(destination, revision),
        source_kind="object_db",
        git_dir=destination,
        cleanup_path=destination,
    )


def _open_bundle(bundle: Path, destination: Path) -> Snapshot:
    """Read a team-supplied git bundle: clone from it, then verify it."""
    _remove_tree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_git(["clone", "--no-checkout", str(bundle), str(destination)])
    if proc.returncode != 0:
        detail = sanitise_field(_decode(proc.stderr))
        _remove_tree(destination)
        raise SnapshotError(
            _classify_git_failure(_decode(proc.stderr)),
            f"clone from bundle failed: {detail}",
        )
    # `git bundle verify` needs a repository to read prerequisites against, so it
    # runs inside the clone made from the bundle rather than beside it.
    verify = _run_git(["bundle", "verify", str(bundle)], cwd=destination)
    if verify.returncode != 0:
        detail = sanitise_field(_decode(verify.stderr))
        _remove_tree(destination)
        raise SnapshotError("no_route", f"git bundle verify refused it: {detail}")
    revision = _rev_parse(destination, "HEAD")
    if revision is None:
        _remove_tree(destination)
        raise SnapshotError("no_route", "the bundle carries no readable HEAD revision")
    return Snapshot(
        rung="L4",
        method="bundle",
        interface=f"{_git_interface()} bundle",
        credential_source="none",
        access_route="export",
        revision=revision,
        tree_oid=_rev_parse(destination, "HEAD^{tree}"),
        snapshot_commit_at=_commit_timestamp(destination, revision),
        source_kind="object_db",
        git_dir=destination,
        cleanup_path=destination,
    )


def _strip_common_root(names: Sequence[str]) -> str:
    """Return the single top-level directory every member shares, or ``""``."""
    first_segments: set[str] = set()
    for name in names:
        cleaned = name[2:] if name.startswith("./") else name
        cleaned = cleaned.rstrip("/")
        if not cleaned:
            continue
        if "/" not in cleaned:
            return ""
        first_segments.add(cleaned.split("/", 1)[0])
        if len(first_segments) > 1:
            return ""
    if len(first_segments) != 1:
        return ""
    return f"{next(iter(first_segments))}/"


def _relative_member_name(
    raw_name: str, prefix: str, *, container: str
) -> str | None:
    """Validate one archive member name and return its repository-relative path.

    Returns ``None`` for a member that names a directory.  Refuses absolute
    names and any ``..`` escape rather than stripping them.
    """
    name = raw_name[2:] if raw_name.startswith("./") else raw_name
    if name.endswith("/") and not name.strip("/"):
        return None
    name = name.rstrip("/")
    if not name:
        return None
    if not _safe_relative_path(name):
        raise SnapshotError(
            "no_route",
            f"{container} member refused as unsafe: {sanitise_field(raw_name)}",
        )
    if prefix and name.startswith(prefix):
        name = name[len(prefix) :]
    if not _safe_relative_path(name):
        raise SnapshotError(
            "no_route",
            f"{container} member refused as unsafe: {sanitise_field(raw_name)}",
        )
    return name


def _open_tar_export(
    archive: Path,
    destination: Path,
    *,
    rung: str,
    method: str,
    interface: str,
    access_route: str,
    revision: str | None,
    notes: Sequence[str] = (),
) -> Snapshot:
    """List a tar archive with ``tar -tf``, then extract its regular files."""
    listing = _run_command(["tar", "-tf", str(archive)])
    if listing.returncode != 0:
        raise SnapshotError(
            "no_route",
            f"tar -tf failed: {sanitise_field(_decode(listing.stderr))}",
        )
    listed_names = [
        line
        for line in _decode(listing.stdout).splitlines()
        if line.strip()
    ]
    prefix = _strip_common_root(listed_names)
    tree_root = destination / "tree"
    _remove_tree(destination)
    tree_root.mkdir(parents=True, exist_ok=True)
    skipped_links = 0
    try:
        with tarfile.open(archive, "r:*") as handle:
            for member in handle.getmembers():
                if member.isdir():
                    continue
                if member.issym() or member.islnk():
                    skipped_links += 1
                    continue
                if not member.isfile():
                    continue
                relative = _relative_member_name(
                    member.name, prefix, container="tar archive"
                )
                if relative is None:
                    continue
                target = tree_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                source = handle.extractfile(member)
                if source is None:
                    continue
                with source, target.open("wb") as out:
                    shutil.copyfileobj(source, out)
    except (tarfile.TarError, OSError) as exc:
        _remove_tree(destination)
        raise SnapshotError(
            "no_route", f"tar extraction failed: {sanitise_field(exc)}"
        ) from exc
    collected_notes = list(notes)
    if skipped_links:
        collected_notes.append(
            f"{skipped_links} symbolic or hard link member(s) were not extracted"
        )
    return Snapshot(
        rung=rung,
        method=method,
        interface=interface,
        credential_source="none",
        access_route=access_route,
        revision=revision,
        tree_oid=None,
        snapshot_commit_at=None,
        source_kind="tree",
        tree_root=tree_root,
        cleanup_path=destination,
        notes=collected_notes,
    )


def _open_zip_export(
    archive: Path,
    destination: Path,
    *,
    rung: str,
    method: str,
    interface: str,
    access_route: str,
    revision: str | None,
    notes: Sequence[str] = (),
) -> Snapshot:
    """List a zip archive with :mod:`zipfile` and extract its regular files."""
    tree_root = destination / "tree"
    try:
        with zipfile.ZipFile(archive) as handle:
            infos = handle.infolist()
            prefix = _strip_common_root([info.filename for info in infos])
            _remove_tree(destination)
            tree_root.mkdir(parents=True, exist_ok=True)
            skipped_links = 0
            for info in infos:
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    skipped_links += 1
                    continue
                relative = _relative_member_name(
                    info.filename, prefix, container="zip archive"
                )
                if relative is None:
                    continue
                target = tree_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                with handle.open(info) as source, target.open("wb") as out:
                    shutil.copyfileobj(source, out)
    except (zipfile.BadZipFile, OSError) as exc:
        _remove_tree(destination)
        raise SnapshotError(
            "no_route", f"zip extraction failed: {sanitise_field(exc)}"
        ) from exc
    collected_notes = list(notes)
    if skipped_links:
        collected_notes.append(
            f"{skipped_links} symbolic link member(s) were not extracted"
        )
    return Snapshot(
        rung=rung,
        method=method,
        interface=interface,
        credential_source="none",
        access_route=access_route,
        revision=revision,
        tree_oid=None,
        snapshot_commit_at=None,
        source_kind="tree",
        tree_root=tree_root,
        cleanup_path=destination,
        notes=collected_notes,
    )


def _open_archive_endpoint(
    location: str, revision: str | None, destination: Path
) -> Snapshot:
    """Fetch a host's archive for one pinned commit with a single read GET."""
    if not location.lower().startswith(("http://", "https://")):
        raise SnapshotError(
            "unsupported", "the recorded location is not an http(s) host"
        )
    if not revision:
        raise SnapshotError(
            "unsupported", "no pinned revision is recorded to request an archive for"
        )
    base = location.rstrip("/")
    if base.endswith(".git"):
        base = base[: -len(".git")]
    url = f"{base}/archive/{revision}.tar.gz"
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "collect-artefacts/1"}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            payload = response.read(_ARCHIVE_DOWNLOAD_LIMIT_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise SnapshotError(
            _classify_http_status(exc.code),
            f"archive endpoint returned HTTP {exc.code}",
        ) from exc
    except (urllib.error.URLError, OSError) as exc:
        raise SnapshotError(
            "no_route", f"archive endpoint unreachable: {sanitise_field(exc)}"
        ) from exc
    if len(payload) > _ARCHIVE_DOWNLOAD_LIMIT_BYTES:
        raise SnapshotError("unsupported", "the archive exceeds the download bound")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # The archive is written beside the extraction directory, not inside it:
    # extraction clears its destination before unpacking into it.
    archive = destination.parent / f"{destination.name}.tar.gz"
    archive.write_bytes(payload)
    try:
        return _open_tar_export(
            archive,
            destination,
            rung="L3",
            method="archive_endpoint",
            interface="urllib GET",
            access_route="archive_endpoint",
            revision=revision,
            notes=[
                "the commit was recorded from the request: the archive carries no .git"
            ],
        )
    finally:
        archive.unlink(missing_ok=True)


def _open_directory_export(root: Path) -> Snapshot:
    """Read a directory an owning team exported into place, never revising it."""
    return Snapshot(
        rung="L4",
        method="directory",
        interface="filesystem",
        credential_source="none",
        access_route="export",
        revision=None,
        tree_oid=None,
        snapshot_commit_at=None,
        source_kind="tree",
        tree_root=root,
        cleanup_path=None,
        notes=["an exported directory carries no revision"],
    )


# ---------------------------------------------------------------------------
# Attempt ledger and manifest store
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttemptRow:
    """One retrieval attempt, as written to ``retrieval-attempts.tsv``."""

    attempt_id: str
    repository_id: str
    resource: str
    rung: str
    method: str
    interface: str
    credential_source: str
    outcome: str
    bytes_count: int
    detail: str
    attempted_at: str

    def as_fields(self) -> list[str]:
        """Return the row's fields in header order."""
        return [
            self.attempt_id,
            self.repository_id,
            self.resource,
            self.rung,
            self.method,
            self.interface,
            self.credential_source,
            self.outcome,
            str(self.bytes_count),
            self.detail,
            self.attempted_at,
        ]


class AttemptLog:
    """Append-only ledger of retrieval attempts.

    The file is created with its header when absent and appended to as each
    rung is tried; ``attempt_id`` continues from the existing maximum
    (``A-0001``, ``A-0002``, ...) and is never renumbered.  Every field is
    sanitised to one line so ``awk -F'\\t' '{print NF}'`` yields one value on
    every line.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.appended = 0
        self._next_id = 1
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            text = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise InternalError(f"{self.path}: unreadable: {exc}") from exc
        for index, line in enumerate(text.splitlines()):
            if not line.strip():
                continue
            fields = line.split("\t")
            if index == 0 and fields[0] == ATTEMPT_HEADER[0]:
                continue
            match = re.fullmatch(r"A-(\d+)", fields[0].strip())
            if match is not None:
                self._next_id = max(self._next_id, int(match.group(1)) + 1)

    def ensure_exists(self) -> None:
        """Create the file with its header when it is not there yet."""
        if self.path.is_file():
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("\t".join(ATTEMPT_HEADER) + "\n", encoding="utf-8")

    def append(
        self,
        *,
        repository_id: str,
        resource: str,
        rung: str,
        method: str,
        interface: str,
        credential_source: str,
        outcome: str,
        bytes_count: int,
        detail: str,
        attempted_at: str | None = None,
    ) -> AttemptRow:
        """Append one attempt row and return it.

        Arguments:
            repository_id: ``<team-slug>/<repository-slug>``, or ``estate`` for
                the estate-level request recorded when discovery admits nothing.
            resource: ``repository``, a class name, or a repository-relative path.
            rung: ``L1``-``L7``.
            method: The concrete action (``ls-tree``, ``clone``,
                ``archive_endpoint``, ``bundle``, ``tar``, ``zip``,
                ``directory``, ``published``, ``request``, ``derived``).
            interface: The tool or interface used.
            credential_source: A credential variable *name*, or ``none``.
            outcome: One of :data:`ATTEMPT_OUTCOMES`.
            bytes_count: Bytes obtained, ``0`` when none.
            detail: One sanitised line.
            attempted_at: RFC 3339 UTC, or ``None`` for now.

        Returns:
            The row as written.

        Raises:
            InternalError: ``outcome`` is outside the fixed vocabulary.

        Writes only to the attempts file, appending one line.
        """
        if outcome not in ATTEMPT_OUTCOMES:
            raise InternalError(f"attempt outcome {outcome!r} is not allowed")
        attempt_id = f"A-{self._next_id:04d}"
        self._next_id += 1
        row = AttemptRow(
            attempt_id=attempt_id,
            repository_id=sanitise_field(repository_id, 200),
            resource=sanitise_field(resource, 300),
            rung=rung,
            method=method,
            interface=sanitise_field(interface, 200),
            credential_source=sanitise_field(credential_source, 120),
            outcome=outcome,
            bytes_count=int(bytes_count),
            detail=sanitise_field(detail),
            attempted_at=attempted_at or utc_now(),
        )
        self.ensure_exists()
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write("\t".join(row.as_fields()) + "\n")
        self.appended += 1
        return row


def _repository_sort_key(row: dict[str, Any]) -> str:
    """Sort key for repository records: ``repository_id``."""
    return str(row.get("repository_id", ""))


def _artefact_sort_key(row: dict[str, Any]) -> tuple[str, str]:
    """Sort key for artefact records: ``(repository_id, path)``."""
    return (str(row.get("repository_id", "")), str(row.get("path", "")))


def _redaction_sort_key(row: dict[str, Any]) -> tuple[str, str, int, str, str]:
    """Sort and dedupe key for redaction records."""
    return (
        str(row.get("repository_id", "")),
        str(row.get("path", "")),
        int(row.get("line", 0) or 0),
        str(row.get("rule_id", "")),
        str(row.get("placeholder", "")),
    )


def _unresolved_sort_key(row: dict[str, Any]) -> tuple[str, str, str, str]:
    """Sort key for unresolved-external-configuration records."""
    return (
        str(row.get("repository_id", "")),
        str(row.get("path", "")),
        str(row.get("key", "")),
        str(row.get("source_kind", "")),
    )


def _unresolved_dedupe_key(row: dict[str, Any]) -> tuple[str, str, str]:
    """Dedupe key for unresolved-external-configuration records."""
    return (
        str(row.get("repository_id", "")),
        str(row.get("path", "")),
        str(row.get("key", "")),
    )


def _dedupe_sorted(
    rows: Iterable[dict[str, Any]],
    sort_key: Callable[[dict[str, Any]], Any],
    dedupe_key: Callable[[dict[str, Any]], Any],
) -> list[dict[str, Any]]:
    """Sort rows on ``sort_key`` and drop repeats of ``dedupe_key``."""
    ordered = sorted(rows, key=sort_key)
    seen: set[Any] = set()
    unique: list[dict[str, Any]] = []
    for row in ordered:
        marker = dedupe_key(row)
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(row)
    return unique


class ManifestStore:
    """The single writer of ``review/provenance/manifest.json`` during collection.

    Rows are keyed on ``(repository_id, path, revision)`` — the revision lives
    on the repository record — so re-running a repository replaces its rows
    instead of duplicating them.  Arrays are rebuilt sorted on every write, so
    identical inputs yield identical arrays apart from ``generated_at`` and
    ``retrieved_at``.
    """

    _LIST_KEYS: tuple[str, ...] = (
        "repositories",
        "artefacts",
        "redactions",
        "unresolved_external_config",
    )

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = self._load()

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "schema_version": "1",
            "generated_at": utc_now(),
            "repositories": [],
            "artefacts": [],
            "redactions": [],
            "unresolved_external_config": [],
        }

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return self._empty()
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise InternalError(f"{self.path}: unreadable manifest: {exc}") from exc
        if not isinstance(payload, dict):
            raise InternalError(f"{self.path}: the manifest is not a JSON object")
        for key in self._LIST_KEYS:
            value = payload.get(key)
            if value is None:
                payload[key] = []
            elif not isinstance(value, list):
                raise InternalError(f"{self.path}: {key} is not a list")
        payload.setdefault("schema_version", "1")
        payload.setdefault("generated_at", utc_now())
        return payload

    def put_repository(
        self,
        record: dict[str, Any],
        artefacts: Sequence[dict[str, Any]],
        redactions: Sequence[dict[str, Any]],
        unresolved: Sequence[dict[str, Any]],
    ) -> None:
        """Replace every row one repository owns with its freshly derived set."""
        repository_id = str(record["repository_id"])
        self.data["repositories"] = sorted(
            [
                row
                for row in self.data["repositories"]
                if row.get("repository_id") != repository_id
            ]
            + [record],
            key=_repository_sort_key,
        )
        self.replace_artefacts(repository_id, artefacts)
        self.replace_redactions(repository_id, redactions)
        self.replace_unresolved(repository_id, unresolved)

    def replace_artefacts(
        self, repository_id: str, artefacts: Sequence[dict[str, Any]]
    ) -> None:
        """Replace one repository's artefact rows, keeping the array sorted."""
        self.data["artefacts"] = sorted(
            [
                row
                for row in self.data["artefacts"]
                if row.get("repository_id") != repository_id
            ]
            + list(artefacts),
            key=_artefact_sort_key,
        )

    def replace_redactions(
        self, repository_id: str, redactions: Sequence[dict[str, Any]]
    ) -> None:
        """Replace one repository's redaction rows."""
        merged = [
            row
            for row in self.data["redactions"]
            if row.get("repository_id") != repository_id
        ] + list(redactions)
        self.data["redactions"] = _dedupe_sorted(
            merged, _redaction_sort_key, _redaction_sort_key
        )

    def replace_unresolved(
        self, repository_id: str, unresolved: Sequence[dict[str, Any]]
    ) -> None:
        """Replace one repository's unresolved-external-configuration rows."""
        merged = [
            row
            for row in self.data["unresolved_external_config"]
            if row.get("repository_id") != repository_id
        ] + list(unresolved)
        self.data["unresolved_external_config"] = _dedupe_sorted(
            merged, _unresolved_sort_key, _unresolved_dedupe_key
        )

    def add_redactions(self, redactions: Sequence[dict[str, Any]]) -> None:
        """Merge further redaction records without disturbing other rows."""
        if not redactions:
            return
        self.data["redactions"] = _dedupe_sorted(
            list(self.data["redactions"]) + list(redactions),
            _redaction_sort_key,
            _redaction_sort_key,
        )

    def add_unresolved(self, unresolved: Sequence[dict[str, Any]]) -> None:
        """Merge further unresolved-external-configuration records."""
        if not unresolved:
            return
        self.data["unresolved_external_config"] = _dedupe_sorted(
            list(self.data["unresolved_external_config"]) + list(unresolved),
            _unresolved_sort_key,
            _unresolved_dedupe_key,
        )

    def save(self) -> None:
        """Write the manifest, refreshing ``generated_at``."""
        self.data["generated_at"] = utc_now()
        ordered = {
            "schema_version": "1",
            "generated_at": self.data["generated_at"],
            "repositories": self.data["repositories"],
            "artefacts": self.data["artefacts"],
            "redactions": self.data["redactions"],
            "unresolved_external_config": self.data["unresolved_external_config"],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")



# ---------------------------------------------------------------------------
# Landing: classification, redaction gate, landing gate and the corpus writes
# ---------------------------------------------------------------------------


@dataclass
class RunContext:
    """Roots, thresholds and ledgers one collection run works with."""

    corpus_root: Path
    corpus_prefix: str
    narrative_root: Path
    workspace_root: Path
    staging_root: Path
    max_file_bytes: int
    max_lockfile_bytes: int
    manifest: ManifestStore
    attempts: AttemptLog


@dataclass
class LandingReport:
    """What landing one artefact produced beyond the record it fills in."""

    findings: list[redact.Redaction] = field(default_factory=list)
    attempt_outcome: str | None = None
    attempt_detail: str = ""
    attempt_bytes: int = 0
    external_keys: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class RepositoryOutcome:
    """The one-line summary of collecting one repository."""

    repository_id: str
    reached: bool
    partial: bool
    artefacts: int
    landed: int
    excerpts: int
    not_retrieved: int
    route: str | None


@dataclass
class LadderOutcome:
    """The snapshot a ladder rung yielded, with its enumeration already taken."""

    snapshot: Snapshot | None
    entries: list[FileEntry]


def _new_artefact(
    repository_id: str, path: str, citations: Sequence[str]
) -> dict[str, Any]:
    """Return an empty artefact record carrying the §0.7.2 field set."""
    return {
        "repository_id": repository_id,
        "path": path,
        "artefact_class": "other",
        "landing": "filelist_only",
        "corpus_path": None,
        "size_bytes": None,
        "blob_oid": None,
        "sha256": None,
        "normalised_digest": None,
        "citation": sorted(citations),
        "redaction_count": 0,
        "notes": None,
    }


def _is_licence_file(path: str) -> bool:
    """Return whether ``path`` is a ``LICENSE*`` or ``NOTICE*`` file."""
    _, name, _ = _basename_parts(path)
    return name.startswith("licen") or name.startswith("notice")


def _render_excerpt(
    repository_id: str,
    path: str,
    revision: str | None,
    screened: bytes,
    cited_ranges: Sequence[tuple[int, int]] = (),
) -> str:
    """Return a locator-headed excerpt of already-screened bytes.

    An excerpt lives only under ``excerpts/`` and never under ``files/``: it
    carries a one-line header naming the repository, path and revision, so a
    reader cannot mistake it for a verbatim copy.  The bytes it is cut from have
    already passed the redaction gate.

    Arguments:
        repository_id: ``<team-slug>/<repository-slug>`` the bytes came from.
        path: Repository-relative path of the excerpted file.
        revision: The commit the bytes were read at, or ``None``.
        screened: The redacted content the excerpt is cut from.
        cited_ranges: The ``(start, end)`` line ranges the narrative cites for
            this path.  The excerpt starts at the earliest cited line and runs
            to the latest, clamped to the file's lines and bounded by the
            excerpt caps below; an empty sequence, or a first cited line past
            the end of the file, cuts from the head instead.

    Returns:
        The header line, a blank line, the kept lines and a single trailing
        newline, with at most ``_EXCERPT_MAX_LINES`` lines and
        ``_EXCERPT_MAX_BYTES`` bytes of kept lines.
    """
    text = screened.decode("utf-8", errors="replace")
    lines = text.splitlines()
    window = lines
    if cited_ranges:
        earliest = max(min(start for start, _ in cited_ranges), 1)
        latest = max(end for _, end in cited_ranges)
        if earliest <= len(lines) and latest >= earliest:
            window = lines[earliest - 1 : min(latest, len(lines))]
    kept: list[str] = []
    used = 0
    for line in window[:_EXCERPT_MAX_LINES]:
        cost = len(line.encode("utf-8")) + 1
        if kept and used + cost > _EXCERPT_MAX_BYTES:
            break
        kept.append(line)
        used += cost
    header = (
        f"Excerpt: repository={repository_id} path={path} "
        f"revision={revision or 'unknown'}"
    )
    return "\n".join([header, "", *kept]) + "\n"


def _land_single(
    entry: FileEntry,
    artefact: dict[str, Any],
    snapshot: Snapshot,
    *,
    repository_id: str,
    cited: bool,
    context: RunContext,
    cited_ranges: Sequence[tuple[int, int]] = (),
) -> LandingReport:
    """Screen and land one enumerated artefact, filling its record in place.

    The order is fixed: classify, decide whether the collector reads the bytes
    at all, apply the landing gate, screen the bytes with :func:`redact.redact_bytes`
    before anything is written under the corpus root, then write.  A file the
    collector never reads is enumerated and never landed, so its ``size_bytes``
    stays ``null``.

    Arguments:
        entry: The enumerated entry at the pinned revision.
        artefact: The record to fill; its ``citation`` is already set.
        snapshot: The route the entry came from.
        repository_id: ``<team-slug>/<repository-slug>``.
        cited: Whether an authored narrative cites this path.
        context: Roots, ceilings and ledgers of the run.
        cited_ranges: The line ranges the narrative cites for this path, which
            an excerpt is cut around.  Empty when no range is cited.

    Returns:
        The findings, any terminal landing outcome for the attempts log, and the
        external configuration keys the file expects.

    Raises:
        OSError: a corpus file could not be written.

    Writes only under ``<corpus_root>/<repository_id>/files`` or ``/excerpts``.
    """
    report = LandingReport()
    path = entry.path
    classification = classify_artefact(path, None)
    landing, reason = "filelist_only", "not_cited"
    size: int | None = None
    data: bytes | None = None
    screened: bytes | None = None
    known_size: int | None = None
    failure_detail = ""

    fetch_eligible = classification in ("configuration", "project_document") or (
        classification == "source" and cited
    )
    if fetch_eligible:
        try:
            known_size = snapshot.size_of(entry)
        except SnapshotError:
            known_size = None
        if known_size is not None and known_size > redact.SCREENING_CEILING_BYTES:
            landing, reason = decide_landing(
                classification,
                known_size,
                cited,
                max_file_bytes=context.max_file_bytes,
                max_lockfile_bytes=context.max_lockfile_bytes,
                path=path,
            )
        else:
            try:
                data = snapshot.read_bytes(entry)
            except SnapshotError as exc:
                failure_detail = exc.detail
            else:
                size = len(data)
                classification = classify_artefact(path, data[:_BINARY_SNIFF_BYTES])
                landing, reason = decide_landing(
                    classification,
                    size,
                    cited,
                    max_file_bytes=context.max_file_bytes,
                    max_lockfile_bytes=context.max_lockfile_bytes,
                    path=path,
                )
                if size > redact.SCREENING_CEILING_BYTES:
                    landing, reason = "not_retrieved", "exceeds_screening_ceiling"
                else:
                    try:
                        screened, findings = redact.redact_bytes(path, data)
                    except redact.RedactionRefused as exc:
                        if exc.reason == "binary":
                            classification = "binary"
                            landing, reason = decide_landing(
                                classification,
                                size,
                                cited,
                                max_file_bytes=context.max_file_bytes,
                                max_lockfile_bytes=context.max_lockfile_bytes,
                                path=path,
                            )
                        elif exc.reason == "exceeds_screening_ceiling":
                            landing, reason = (
                                "not_retrieved",
                                "exceeds_screening_ceiling",
                            )
                        else:
                            landing, reason = "not_retrieved", "unreadable"
                    else:
                        report.findings = findings
    else:
        landing, reason = decide_landing(
            classification,
            None,
            cited,
            max_file_bytes=context.max_file_bytes,
            max_lockfile_bytes=context.max_lockfile_bytes,
            path=path,
        )

    if failure_detail:
        landing, reason = "not_retrieved", "unreadable"
    if landing in ("verbatim", "excerpt") and screened is None:
        landing, reason = "not_retrieved", (
            "exceeds_screening_ceiling"
            if (size or known_size or 0) > redact.SCREENING_CEILING_BYTES
            else "unreadable"
        )

    corpus_path: str | None = None
    if landing == "verbatim" and screened is not None:
        corpus_path = f"{context.corpus_prefix}/{repository_id}/files/{path}"
        target = context.corpus_root / repository_id / "files" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(screened)
    elif landing == "excerpt" and screened is not None:
        corpus_path = f"{context.corpus_prefix}/{repository_id}/excerpts/{path}"
        target = context.corpus_root / repository_id / "excerpts" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            _render_excerpt(
                repository_id, path, snapshot.revision, screened, cited_ranges
            ),
            encoding="utf-8",
        )

    if classification == "configuration" and data is not None:
        report.external_keys = extract_external_config_keys(
            path, data.decode("utf-8", errors="replace")
        )

    # Terminal landing outcomes are recorded as an attempt row for the rung that
    # retrieved the bytes, so the gaps register still shows how they were got.
    measured = size if size is not None else (known_size or 0)
    if landing in ("excerpt", "filelist_only") and reason == "oversize":
        report.attempt_outcome = "oversize"
        report.attempt_bytes = measured
        report.attempt_detail = (
            f"above the ceiling for its class; excerpted to {corpus_path}"
            if landing == "excerpt"
            else "above the ceiling for its class; enumerated only"
        )
    elif landing == "not_retrieved" and reason == "exceeds_screening_ceiling":
        report.attempt_outcome = "exceeds_screening_ceiling"
        report.attempt_bytes = measured
        report.attempt_detail = (
            f"above the {redact.SCREENING_CEILING_BYTES} byte screening ceiling; "
            "neither landed nor excerpted"
        )
    elif landing == "not_retrieved" and reason == "unreadable":
        report.attempt_outcome = "unparsed"
        report.attempt_bytes = measured
        report.attempt_detail = (
            f"content could not be screened: {failure_detail}"
            if failure_detail
            else "content could not be screened"
        )

    artefact.update(
        {
            "artefact_class": classification,
            "landing": landing,
            "corpus_path": corpus_path,
            "size_bytes": size if landing in ("verbatim", "excerpt") else None,
            "blob_oid": entry.object_id,
            "sha256": entry.sha256,
            "normalised_digest": (
                normalised_digest(path, data) if data is not None else None
            ),
            "redaction_count": len(report.findings),
            "notes": reason,
        }
    )
    return report


def _repository_counts(
    artefacts: Sequence[dict[str, Any]], redaction_total: int
) -> dict[str, Any]:
    """Return the ``counts`` object of a repository record."""
    by_class = {name: 0 for name in ARTEFACT_CLASSES}
    for artefact in artefacts:
        by_class[str(artefact["artefact_class"])] += 1
    return {
        "files_total": len(artefacts),
        "files_by_class": by_class,
        "artefacts_landed": sum(
            1 for artefact in artefacts if artefact["landing"] == "verbatim"
        ),
        "excerpts": sum(
            1 for artefact in artefacts if artefact["landing"] == "excerpt"
        ),
        "redactions": redaction_total,
        "unparsed": sum(
            1
            for artefact in artefacts
            if str(artefact.get("notes") or "").startswith("unparsed")
        ),
    }


def _repository_record(
    candidate: dict[str, Any],
    *,
    retrieval: dict[str, Any] | None,
    counts: dict[str, Any],
    licence_files: Sequence[str],
) -> dict[str, Any]:
    """Build the repository record for the manifest and ``_provenance.json``."""
    repository_id = str(candidate.get("repository_id", ""))
    if not _REPOSITORY_ID_RE.match(repository_id):
        raise InternalError(
            f"repository id {repository_id!r} is not a <team-slug>/<repository-slug> slug"
        )
    access_route = str(candidate.get("access_route") or "clone")
    if access_route not in ACCESS_ROUTES:
        raise InternalError(
            f"{repository_id}: access_route {access_route!r} is not one of {ACCESS_ROUTES}"
        )
    record: dict[str, Any] = {
        "repository_id": repository_id,
        "repository_name": str(
            candidate.get("repository_name") or repository_id.split("/", 1)[1]
        ),
        "owning_team": candidate.get("owning_team"),
        "remote_location": _strip_userinfo(candidate.get("remote_location")),
        "connection_evidence": sorted(
            {str(item) for item in (candidate.get("connection_evidence") or [])}
        ),
        "discovery_rung": str(candidate.get("discovery_rung") or "R1"),
        "access_route": access_route,
        "revision": None,
        "tree_oid": None,
        "archived": bool(candidate.get("archived", False)),
        "fork": bool(candidate.get("fork", False)),
        "read_only": True,
        "write_permitted": False,
        "licence_files": sorted(set(licence_files)),
        "retrieved_at": None,
        "tool_versions": tool_versions(),
        "counts": counts,
        "snapshot_commit_at": None,
    }
    if retrieval is not None:
        record.update(retrieval)
    return record


def _write_provenance(repository_dir: Path, record: dict[str, Any]) -> None:
    """Write ``_provenance.json``, the repository's own copy of its record."""
    repository_dir.mkdir(parents=True, exist_ok=True)
    (repository_dir / "_provenance.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )


def _write_filelist(
    repository_dir: Path, artefacts: Sequence[dict[str, Any]]
) -> None:
    """Write ``_inventory/filelist.tsv``: one row per file at the pinned revision."""
    inventory = repository_dir / "_inventory"
    inventory.mkdir(parents=True, exist_ok=True)
    lines = ["\t".join(FILELIST_HEADER)]
    for artefact in sorted(artefacts, key=_artefact_sort_key):
        digest = artefact.get("blob_oid") or artefact.get("sha256") or ""
        size = artefact.get("size_bytes")
        lines.append(
            "\t".join(
                [
                    sanitise_field(artefact["path"], 1000),
                    str(artefact["artefact_class"]),
                    str(digest),
                    str(artefact["landing"]),
                    "" if size is None else str(size),
                    str(artefact.get("redaction_count", 0)),
                    sanitise_field(artefact.get("notes") or "", 200),
                ]
            )
        )
    (inventory / "filelist.tsv").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def _prune_empty_directory(path: Path) -> None:
    """Remove ``path`` only when it is an empty directory."""
    try:
        path.rmdir()
    except OSError:
        return


def _corpus_prefix(corpus_root: Path, workspace_root: Path) -> str:
    """Return the corpus root as the manifest records it: root-relative when inside.

    ``corpus_path`` values are repository-root-relative (``corpus/<team>/<repo>/
    files/<path>``) so a consumer can resolve them against the workspace root
    and refuse any path that escapes it.  A corpus root outside the workspace
    keeps its own path, because it cannot be expressed relative to the root.
    """
    try:
        return corpus_root.resolve().relative_to(workspace_root.resolve()).as_posix()
    except (OSError, ValueError):
        return corpus_root.as_posix()


def _cleanup_staging(snapshot: Snapshot | None, staging_root: Path) -> None:
    """Remove the staging copy this attempt made, never a peer's own directory."""
    if snapshot is not None and snapshot.cleanup_path is not None:
        _remove_tree(snapshot.cleanup_path)
        _prune_empty_directory(snapshot.cleanup_path.parent)
    _prune_empty_directory(staging_root)


# ---------------------------------------------------------------------------
# The retrieval ladder L1-L7
# ---------------------------------------------------------------------------


def _export_kind(path: Path) -> str | None:
    """Return the export container kind a local path names, or ``None``."""
    if path.is_dir():
        return None if _is_git_checkout(path) else "directory"
    name = path.name.lower()
    if name.endswith(".bundle"):
        return "bundle"
    if name.endswith((".tar.gz", ".tgz", ".tar")):
        return "tar"
    if name.endswith(".zip"):
        return "zip"
    return None


def _export_interface(kind: str) -> str:
    """Return the interface label for one export container kind."""
    if kind == "bundle":
        return f"{_git_interface()} bundle"
    if kind == "tar":
        return "tar -tf"
    if kind == "zip":
        return "python zipfile"
    return "filesystem"


def _clone_applicable(location: str | None, local: Path | None) -> bool:
    """Return whether rung L2 can be attempted for a location.

    A network location is always attemptable; a local path only when it is a
    directory (a repository to clone from) or does not exist at all (where the
    failure is itself the evidence).  An export container is not a git remote.
    """
    if not location:
        return False
    if local is None:
        return True
    if local.exists():
        return local.is_dir()
    return True


def _strip_userinfo(location: Any) -> Any:
    """Return a location with any ``user:password@`` userinfo removed.

    Discovery already strips userinfo before recording a location; this repeats
    that at the point of writing the manifest so no credential can reach a
    committed path even when the candidate record was produced elsewhere.
    """
    if not isinstance(location, str) or not location:
        return location
    if "://" in location:
        scheme, rest = location.split("://", 1)
        cut = len(rest)
        for marker in ("/", "?", "#"):
            position = rest.find(marker)
            if 0 <= position < cut:
                cut = position
        authority, tail = rest[:cut], rest[cut:]
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        return f"{scheme}://{authority}{tail}"
    if "@" in location:
        user, remainder = location.split("@", 1)
        if user and "/" not in user and ":" not in user and ":" in remainder:
            return remainder
    return location


def _display_location(location: str | None) -> str:
    """Return a location for a log line, with any userinfo removed."""
    if not location:
        return "none"
    return sanitise_field(str(_strip_userinfo(str(location))), 160)


def _derive_secondary_evidence(
    candidate: dict[str, Any], context: RunContext
) -> str | None:
    """Return a derived fact about a repository from another repository's manifest.

    The minimum fact inferable from a reachable artefact — here, a dependency
    line in a landed lock file or manifest of another repository naming this
    one.  It is tagged ``derived`` and states its source; it is never cited as
    the repository's own statement about itself.
    """
    repository_id = str(candidate.get("repository_id", ""))
    name = str(
        candidate.get("repository_name") or repository_id.split("/", 1)[-1]
    ).lower()
    if not name:
        return None
    for artefact in sorted(context.manifest.data["artefacts"], key=_artefact_sort_key):
        if artefact.get("repository_id") == repository_id:
            continue
        if artefact.get("landing") != "verbatim":
            continue
        if artefact.get("artefact_class") != "configuration":
            continue
        path = str(artefact.get("path", ""))
        if not is_lockfile_or_dependency_manifest(path):
            continue
        corpus_path = artefact.get("corpus_path")
        if not isinstance(corpus_path, str) or not corpus_path:
            continue
        target = Path(corpus_path)
        if not target.is_absolute():
            target = context.workspace_root / target
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if name in line.lower() and re.search(r"\d+\.\d+", line):
                return (
                    f"{artefact['repository_id']}:{path}: "
                    f"{sanitise_field(line, 160)}"
                )
    return None


def _attempt_ladder(
    candidate: dict[str, Any],
    context: RunContext,
) -> LadderOutcome:
    """Attempt rungs L1-L7 in order, stopping at the first that yields a snapshot.

    One row per rung attempted is appended to the attempts log as it happens.
    Rungs that cannot apply to a candidate's shape — L1 without a local working
    copy, L3 without an http(s) host, L4 without an export — are not attempted
    and not recorded; L5, L6 and L7 are always attempted once something is
    still missing, because a recorded request is the last useful action.
    """
    repository_id = str(candidate["repository_id"])
    location = candidate.get("remote_location")
    local = _local_path(location)
    staging_slot = context.staging_root / repository_id.replace("/", "--")

    def record(
        rung: str,
        method: str,
        interface: str,
        outcome: str,
        detail: str,
        byte_count: int = 0,
    ) -> None:
        context.attempts.append(
            repository_id=repository_id,
            resource="repository",
            rung=rung,
            method=method,
            interface=interface,
            credential_source="none",
            outcome=outcome,
            bytes_count=byte_count,
            detail=detail,
        )

    # L1 — a local working copy already reachable; read with plumbing only.
    if local is not None and _is_git_checkout(local):
        try:
            snapshot = _open_local_worktree(local)
            entries = snapshot.list_entries()
        except SnapshotError as exc:
            record(
                "L1",
                "ls-tree",
                f"{_git_interface()} ls-tree",
                exc.outcome,
                f"local checkout: {exc.detail}",
            )
        else:
            record(
                "L1",
                "ls-tree",
                snapshot.interface,
                "success",
                f"enumerated {len(entries)} entry(s) at revision "
                f"{(snapshot.revision or '')[:12]}",
            )
            return LadderOutcome(snapshot, entries)

    # L2 — depth-1 blobless sparse clone using whatever credential is configured.
    if _clone_applicable(location, local):
        destination = staging_slot / "clone"
        try:
            snapshot = _open_clone(str(location), destination)
            entries = snapshot.list_entries()
        except SnapshotError as exc:
            _remove_tree(destination)
            record(
                "L2",
                "clone",
                f"{_git_interface()} clone",
                exc.outcome,
                f"clone from {_display_location(location)}: {exc.detail}",
            )
        else:
            record(
                "L2",
                "clone",
                snapshot.interface,
                "success",
                f"cloned {len(entries)} entry(s) at revision "
                f"{(snapshot.revision or '')[:12]}",
            )
            return LadderOutcome(snapshot, entries)

    # L3 — a host archive endpoint, pinned to an exact commit.
    if location and str(location).lower().startswith(("http://", "https://")):
        destination = staging_slot / "archive"
        pinned = candidate.get("revision")
        try:
            snapshot = _open_archive_endpoint(
                str(location), pinned if isinstance(pinned, str) else None, destination
            )
            entries = snapshot.list_entries()
        except SnapshotError as exc:
            _remove_tree(destination)
            record(
                "L3",
                "archive_endpoint",
                "urllib GET",
                exc.outcome,
                f"archive endpoint: {exc.detail}",
            )
        else:
            record(
                "L3",
                "archive_endpoint",
                snapshot.interface,
                "success",
                f"archive for {str(pinned)[:12]} yielded {len(entries)} entry(s)",
            )
            return LadderOutcome(snapshot, entries)

    # L4 — an export or handoff supplied by the owning team.
    if local is not None and local.exists():
        kind = _export_kind(local)
        if kind is not None:
            destination = staging_slot / "export"
            try:
                if kind == "bundle":
                    snapshot = _open_bundle(local, destination / "bundle")
                elif kind == "tar":
                    snapshot = _open_tar_export(
                        local,
                        destination,
                        rung="L4",
                        method="tar",
                        interface=_export_interface("tar"),
                        access_route="export",
                        revision=None,
                        notes=["an exported archive carries no commit id"],
                    )
                elif kind == "zip":
                    snapshot = _open_zip_export(
                        local,
                        destination,
                        rung="L4",
                        method="zip",
                        interface=_export_interface("zip"),
                        access_route="export",
                        revision=None,
                        notes=["an exported archive carries no commit id"],
                    )
                else:
                    snapshot = _open_directory_export(local)
                entries = snapshot.list_entries()
            except SnapshotError as exc:
                _remove_tree(destination)
                record(
                    "L4",
                    kind,
                    _export_interface(kind),
                    exc.outcome,
                    f"export {local.name}: {exc.detail}",
                )
            else:
                record(
                    "L4",
                    kind,
                    snapshot.interface,
                    "success",
                    f"export yielded {len(entries)} entry(s)",
                )
                return LadderOutcome(snapshot, entries)

    # L5 — published material the team maintains: no admitted location exists.
    record(
        "L5",
        "published",
        "none",
        "unsupported",
        "no published location is recorded for this repository; published "
        "material would have to be named by the owning team",
    )

    # L6 — a recorded request; the run never waits, contacts anyone or asks again.
    owning_team = str(candidate.get("owning_team") or "the owning team")
    record(
        "L6",
        "request",
        "attempts-log",
        "no_route",
        f"request recorded for {owning_team}: supply a remote, a local path, an "
        f"export or a credential scope for {repository_id} at a named revision",
    )

    # L7 — the minimum fact derivable from another reachable artefact.
    derived = _derive_secondary_evidence(candidate, context)
    if derived:
        record(
            "L7",
            "derived",
            "manifest",
            "success",
            f"derived fact, not the repository's own statement: {derived}",
        )
    else:
        record(
            "L7",
            "derived",
            "manifest",
            "absent",
            "no reachable artefact carries a derived fact about this repository",
        )
    return LadderOutcome(None, [])


def _collect_repository(
    candidate: dict[str, Any], context: RunContext
) -> RepositoryOutcome:
    """Run the ladder for one candidate and land whatever the gate admits."""
    repository_id = str(candidate["repository_id"])
    ladder = _attempt_ladder(candidate, context)
    snapshot = ladder.snapshot
    artefacts: list[dict[str, Any]] = []
    redactions: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    licence_files: list[str] = []

    try:
        if snapshot is not None:
            known_paths = {entry.path for entry in ladder.entries}
            citations = citations_for_repository(
                repository_id,
                known_paths,
                context.narrative_root,
                context.workspace_root,
            )
            read_paths = {
                entry.path
                for entry in ladder.entries
                if classify_artefact(entry.path)
                in ("configuration", "project_document")
            } | set(citations.narratives)
            snapshot.configure_sparse_checkout(read_paths)
            for entry in ladder.entries:
                artefact = _new_artefact(
                    repository_id,
                    entry.path,
                    citations.narratives.get(entry.path, []),
                )
                if entry.entry_type == "submodule":
                    artefact.update(
                        {
                            "artefact_class": classify_artefact(entry.path),
                            "landing": "not_retrieved",
                            "notes": "submodule not initialised",
                        }
                    )
                    context.attempts.append(
                        repository_id=repository_id,
                        resource=entry.path,
                        rung=snapshot.rung,
                        method="ls-tree",
                        interface=snapshot.interface,
                        credential_source="none",
                        outcome="absent",
                        bytes_count=0,
                        detail=(
                            "submodule entry not initialised; a submodule is a "
                            "separate repository with a different owner"
                        ),
                    )
                    artefacts.append(artefact)
                    continue
                if entry.entry_type == "symlink":
                    artefact.update(
                        {
                            "artefact_class": classify_artefact(entry.path),
                            "landing": "not_retrieved",
                            "notes": "symbolic link not followed",
                        }
                    )
                    context.attempts.append(
                        repository_id=repository_id,
                        resource=entry.path,
                        rung=snapshot.rung,
                        method=snapshot.method,
                        interface=snapshot.interface,
                        credential_source="none",
                        outcome="absent",
                        bytes_count=0,
                        detail="symbolic link in the export was not followed",
                    )
                    artefacts.append(artefact)
                    continue
                if not _safe_relative_path(entry.path):
                    artefact.update(
                        {
                            "artefact_class": "other",
                            "landing": "not_retrieved",
                            "notes": "unsafe path",
                        }
                    )
                    artefacts.append(artefact)
                    continue
                report = _land_single(
                    entry,
                    artefact,
                    snapshot,
                    repository_id=repository_id,
                    cited=bool(artefact["citation"]),
                    context=context,
                    cited_ranges=citations.ranges.get(entry.path, ()),
                )
                artefacts.append(artefact)
                for finding in report.findings:
                    redactions.append(finding.as_record(repository_id, entry.path))
                for key, source_kind in report.external_keys:
                    unresolved.append(
                        {
                            "repository_id": repository_id,
                            "path": entry.path,
                            "key": key,
                            "source_kind": source_kind,
                        }
                    )
                if report.attempt_outcome is not None:
                    context.attempts.append(
                        repository_id=repository_id,
                        resource=entry.path,
                        rung=snapshot.rung,
                        method=snapshot.method,
                        interface=snapshot.interface,
                        credential_source="none",
                        outcome=report.attempt_outcome,
                        bytes_count=report.attempt_bytes,
                        detail=report.attempt_detail,
                    )
                if _is_licence_file(entry.path):
                    licence_files.append(entry.path)
    finally:
        _cleanup_staging(snapshot, context.staging_root)

    counts = _repository_counts(artefacts, len(redactions))
    retrieval: dict[str, Any] | None = None
    if snapshot is not None:
        retrieval = {
            "access_route": snapshot.access_route,
            "revision": snapshot.revision,
            "tree_oid": snapshot.tree_oid,
            "snapshot_commit_at": snapshot.snapshot_commit_at,
            "retrieved_at": utc_now(),
        }
    record = _repository_record(
        candidate,
        retrieval=retrieval,
        counts=counts,
        licence_files=licence_files,
    )
    repository_dir = context.corpus_root / repository_id
    _write_provenance(repository_dir, record)
    _write_filelist(repository_dir, artefacts)
    context.manifest.put_repository(record, artefacts, redactions, unresolved)
    context.manifest.save()

    not_retrieved = sum(
        1 for artefact in artefacts if artefact["landing"] == "not_retrieved"
    )
    return RepositoryOutcome(
        repository_id=repository_id,
        reached=snapshot is not None,
        partial=not_retrieved > 0,
        artefacts=len(artefacts),
        landed=sum(1 for a in artefacts if a["landing"] == "verbatim"),
        excerpts=sum(1 for a in artefacts if a["landing"] == "excerpt"),
        not_retrieved=not_retrieved,
        route=snapshot.rung if snapshot is not None else None,
    )



# ---------------------------------------------------------------------------
# Citations from the authored narrative
# ---------------------------------------------------------------------------

_REPO_CITATION_RE = re.compile(
    r"(?P<repo>[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*)"
    r":(?P<path>[^\s`'\"()\[\]{}<>,;]+)"
)
_BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")
_LOCATOR_SUFFIX_RE = re.compile(r":(?P<start>\d+)(?:-(?P<end>\d+))?$")


def _split_locator(text: str) -> tuple[str, tuple[int, int] | None]:
    """Split a trailing ``:line`` or ``:line-range`` locator off a citation.

    Trailing sentence punctuation is removed first, because prose writes
    ``team/repo:path:12-20.`` as often as it writes the bare locator.

    Arguments:
        text: The citation or backticked span as the narrative writes it.

    Returns:
        The path part and, when a locator suffix is present, the line range it
        names: ``:12`` is ``(12, 12)`` and a reversed range is normalised to
        ``(low, high)``.  The range is ``None`` for a citation with no locator,
        including one whose digit run is too long to be a line number.
    """
    candidate = text.strip().rstrip(".,;:")
    match = _LOCATOR_SUFFIX_RE.search(candidate)
    if match is None:
        return candidate, None
    try:
        start = int(match.group("start"))
        end = int(match.group("end")) if match.group("end") is not None else start
    except ValueError:
        # A digit run above the interpreter's integer-string limit is not a
        # line number; leave it on the path so it cannot match a cited path.
        return candidate, None
    low, high = (start, end) if start <= end else (end, start)
    return candidate[: match.start()], (low, high)


def _extract_citations(
    text: str,
    repository_id: str,
    known_paths: set[str],
    *,
    bare_paths_apply: bool,
) -> dict[str, list[tuple[int, int]]]:
    """Return the repository paths one narrative file cites, with line ranges.

    Two citation forms are recognised: ``repository:path:line-range`` anywhere
    in the text, and — in the repository's own chapter file, where a bare path
    is unambiguous — a repository-relative path inside backticks.  A path that
    is not in ``known_paths`` is not a citation.

    Returns:
        ``{path: [(start, end), ...]}``: the unique line ranges cited for the
        path, in order of appearance, or an empty list where the path is cited
        with no locator.
    """
    found: dict[str, list[tuple[int, int]]] = {}

    def record(candidate: str, locator: tuple[int, int] | None) -> None:
        if candidate not in known_paths:
            return
        ranges = found.setdefault(candidate, [])
        if locator is not None and locator not in ranges:
            ranges.append(locator)

    for match in _REPO_CITATION_RE.finditer(text):
        if match.group("repo") != repository_id:
            continue
        record(*_split_locator(match.group("path")))
    if bare_paths_apply:
        for match in _BACKTICK_SPAN_RE.finditer(text):
            candidate, locator = _split_locator(match.group(1))
            if candidate.startswith("./"):
                candidate = candidate[2:]
            record(candidate, locator)
    return found


@dataclass
class CitationIndex:
    """What one repository's narratives cite: the files and the line ranges.

    Attributes:
        narratives: ``{path: [narrative file, ...]}``, each list sorted.
        ranges: ``{path: [(start, end), ...]}`` for every cited path that
            carries at least one locator, each list sorted.
    """

    narratives: dict[str, list[str]]
    ranges: dict[str, list[tuple[int, int]]]


def citations_for_repository(
    repository_id: str,
    known_paths: set[str],
    narrative_root: Path,
    workspace_root: Path,
) -> CitationIndex:
    """Map each cited path of one repository to the narratives and the ranges.

    Arguments:
        repository_id: ``<team-slug>/<repository-slug>``.
        known_paths: Every path the repository has at its pinned revision.
        narrative_root: ``review/narrative`` by default.
        workspace_root: Root that citation paths are rendered relative to.

    Returns:
        The :class:`CitationIndex` of the repository: ``narratives`` maps each
        cited path to the sorted narrative files citing it, and ``ranges`` maps
        each path cited with a locator to the sorted unique line ranges cited
        for it.  A repository with no narrative file simply has no citations;
        that is not an error.
    """
    narratives: dict[str, list[str]] = {}
    ranges: dict[str, list[tuple[int, int]]] = {}
    team, _, repository = repository_id.partition("/")
    sources: list[tuple[Path, bool]] = []
    per_repository = narrative_root / team / f"{repository}.md"
    if per_repository.is_file():
        sources.append((per_repository, True))
    cross = narrative_root / "cross-repository-conclusions.md"
    if cross.is_file():
        sources.append((cross, False))
    for narrative, bare_paths_apply in sources:
        try:
            text = narrative.read_text(encoding="utf-8")
        except OSError:
            continue
        display = _display_path(narrative, workspace_root)
        cited = _extract_citations(
            text, repository_id, known_paths, bare_paths_apply=bare_paths_apply
        )
        for path, locators in cited.items():
            files = narratives.setdefault(path, [])
            if display not in files:
                files.append(display)
            seen = ranges.setdefault(path, [])
            for locator in locators:
                if locator not in seen:
                    seen.append(locator)
    cited_ranges = {
        path: sorted(found) for path, found in ranges.items() if found
    }
    return CitationIndex(
        narratives={path: sorted(files) for path, files in narratives.items()},
        ranges=cited_ranges,
    )


# ---------------------------------------------------------------------------
# The post-authoring citation pass
# ---------------------------------------------------------------------------


def _open_record_snapshot(
    record: dict[str, Any], repository_id: str, context: RunContext
) -> Snapshot | None:
    """Re-open the route a recorded repository was collected from.

    Used only by the citation pass, which needs the bytes of a source file the
    authored narrative now cites.  When the recorded revision is no longer
    carried by the route, the snapshot is refused rather than silently read at
    a different revision: provenance must stay pinned.
    """
    location = record.get("remote_location")
    local = _local_path(location)
    revision = record.get("revision")
    access_route = str(record.get("access_route") or "clone")
    slot = context.staging_root / f"{repository_id.replace('/', '--')}-reevaluate"
    try:
        snapshot: Snapshot | None = None
        if local is not None and local.exists():
            kind = _export_kind(local)
            if kind == "bundle":
                snapshot = _open_bundle(local, slot / "bundle")
            elif kind == "tar":
                snapshot = _open_tar_export(
                    local,
                    slot,
                    rung="L4",
                    method="tar",
                    interface=_export_interface("tar"),
                    access_route="export",
                    revision=None,
                )
            elif kind == "zip":
                snapshot = _open_zip_export(
                    local,
                    slot,
                    rung="L4",
                    method="zip",
                    interface=_export_interface("zip"),
                    access_route="export",
                    revision=None,
                )
            elif _is_git_checkout(local):
                snapshot = _open_local_worktree(local)
            elif kind == "directory":
                snapshot = _open_directory_export(local)
        elif location:
            if access_route == "archive_endpoint" and str(location).lower().startswith(
                ("http://", "https://")
            ):
                snapshot = _open_archive_endpoint(
                    str(location),
                    revision if isinstance(revision, str) else None,
                    slot / "archive",
                )
            else:
                snapshot = _open_clone(str(location), slot / "clone")
    except SnapshotError as exc:
        _remove_tree(slot)
        print(
            f"{repository_id}: the recorded route could not be re-opened: "
            f"{exc.outcome}: {exc.detail}",
            file=sys.stderr,
        )
        return None
    if snapshot is None:
        return None
    if snapshot.source_kind == "object_db" and snapshot.git_dir is not None:
        pinned = revision if isinstance(revision, str) else None
        if pinned:
            resolved = _rev_parse(snapshot.git_dir, pinned)
            if resolved is None:
                _cleanup_staging(snapshot, context.staging_root)
                print(
                    f"{repository_id}: the recorded revision {pinned[:12]} is no "
                    "longer carried by the route; nothing was re-landed",
                    file=sys.stderr,
                )
                return None
            snapshot.revision = resolved
            snapshot.tree_oid = _rev_parse(snapshot.git_dir, f"{resolved}^{{tree}}")
            snapshot.snapshot_commit_at = _commit_timestamp(snapshot.git_dir, resolved)
    return snapshot


def _reevaluate_landing(args: argparse.Namespace, context: RunContext) -> int:
    """Land source files the authored narrative now cites, without re-discovering.

    Every artefact's ``citation`` field is refreshed from the narrative files;
    a ``source`` artefact that is cited and was enumerated only is fetched
    through the recorded route, screened by the same redaction gate and landed
    verbatim when the landing gate admits it.  Already-landed artefacts keep
    their ``redaction_count`` and provenance, and no other artefact's landing
    value changes.  Idempotent: a second pass over the same narrative finds
    nothing left to land.
    """
    manifest = context.manifest
    records = {
        str(row.get("repository_id")): row for row in manifest.data["repositories"]
    }
    if args.repository:
        if args.repository not in records:
            raise InternalError(f"{args.repository}: not present in {args.manifest}")
        targets = [args.repository]
    else:
        targets = sorted(records)

    updated = 0
    for repository_id in targets:
        record = records[repository_id]
        artefacts = [
            artefact
            for artefact in manifest.data["artefacts"]
            if artefact.get("repository_id") == repository_id
        ]
        known_paths = {str(artefact["path"]) for artefact in artefacts}
        citations = citations_for_repository(
            repository_id, known_paths, context.narrative_root, context.workspace_root
        )
        pending: list[dict[str, Any]] = []
        citations_changed = False
        for artefact in artefacts:
            path = str(artefact["path"])
            fresh = list(citations.narratives.get(path, []))
            if list(artefact.get("citation") or []) != fresh:
                artefact["citation"] = fresh
                citations_changed = True
            if (
                fresh
                and artefact["artefact_class"] == "source"
                and artefact["landing"] == "filelist_only"
            ):
                pending.append(artefact)
        if not pending:
            if citations_changed:
                manifest.replace_artefacts(repository_id, artefacts)
                manifest.save()
            continue
        snapshot = _open_record_snapshot(record, repository_id, context)
        if snapshot is None:
            print(
                f"{repository_id}: {len(pending)} cited source file(s) could not be "
                "re-evaluated: the recorded route is unavailable",
                file=sys.stderr,
            )
            continue
        new_redactions: list[dict[str, Any]] = []
        new_unresolved: list[dict[str, Any]] = []
        try:
            entries = {entry.path: entry for entry in snapshot.list_entries()}
            for artefact in pending:
                path = str(artefact["path"])
                entry = entries.get(path)
                if entry is None or entry.entry_type not in ("blob", "file"):
                    context.attempts.append(
                        repository_id=repository_id,
                        resource=path,
                        rung=snapshot.rung,
                        method=snapshot.method,
                        interface=snapshot.interface,
                        credential_source="none",
                        outcome="absent",
                        bytes_count=0,
                        detail="cited path is not a file at the pinned revision",
                    )
                    continue
                report = _land_single(
                    entry,
                    artefact,
                    snapshot,
                    repository_id=repository_id,
                    cited=True,
                    context=context,
                    cited_ranges=citations.ranges.get(path, ()),
                )
                for finding in report.findings:
                    new_redactions.append(finding.as_record(repository_id, path))
                for key, source_kind in report.external_keys:
                    new_unresolved.append(
                        {
                            "repository_id": repository_id,
                            "path": path,
                            "key": key,
                            "source_kind": source_kind,
                        }
                    )
                if report.attempt_outcome is not None:
                    context.attempts.append(
                        repository_id=repository_id,
                        resource=path,
                        rung=snapshot.rung,
                        method=snapshot.method,
                        interface=snapshot.interface,
                        credential_source="none",
                        outcome=report.attempt_outcome,
                        bytes_count=report.attempt_bytes,
                        detail=report.attempt_detail,
                    )
        finally:
            _cleanup_staging(snapshot, context.staging_root)

        manifest.replace_artefacts(repository_id, artefacts)
        manifest.add_redactions(new_redactions)
        manifest.add_unresolved(new_unresolved)
        record["counts"] = _repository_counts(
            artefacts,
            sum(int(artefact.get("redaction_count", 0)) for artefact in artefacts),
        )
        repository_dir = context.corpus_root / repository_id
        _write_provenance(repository_dir, record)
        _write_filelist(repository_dir, artefacts)
        manifest.save()
        updated += 1
        print(
            f"{repository_id}: re-evaluated {len(pending)} cited source file(s); "
            f"{sum(1 for a in artefacts if a['landing'] == 'verbatim')} landed verbatim"
        )
    print(f"citation pass: {len(targets)} repository(ies) examined, {updated} updated")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------

_CLI_EPILOG = """\
exit codes, in precedence order:
  2  internal error: a missing or unreadable discovery record, a repository id
     absent from the candidate set, a git verb outside the read-only allow-list,
     an unreadable manifest or a non-positive threshold
  4  a candidate was reached only partially: per-path not_retrieved rows sit
     alongside landed ones
  3  no route reached any candidate: every candidate ended as a recorded gap, or
     the candidate set was empty
  0  every candidate either landed everything the landing gate admitted or ended
     as a recorded gap with nothing landed (a mixed estate is a 0)
Codes 3 and 4 are normal outcomes of this stage and the documented run continues
past them to rendering and verification; only 2 stops it.  Under
--reevaluate-landing only 0 and 2 are produced: the pass re-evaluates, it does
not discover.

discovery.json resolution:
  the candidate inventory is read from <manifest directory>/discovery.json --
  review/provenance/discovery.json for the default --manifest.  No separate flag
  exists for it, and collection never invents a repository.  Authored narrative
  is read from <manifest directory>/../narrative, review/narrative by default.

read-only guarantee:
  git is invoked only through an allow-list of read verbs (rev-parse, ls-tree,
  cat-file, show, clone, sparse-checkout set/init, bundle verify) and never as
  `git archive --remote`.  Nothing is pushed, committed, tagged, or fetched into
  another team's worktree, and nothing outside this workspace is written.  Every
  byte written under the corpus root has been screened by tools/redact.py first;
  no credential value is read, printed or stored.
"""


def _build_parser() -> argparse.ArgumentParser:
    """Return the argument parser of the command line interface."""
    parser = argparse.ArgumentParser(
        prog="collect_artefacts.py",
        description=(
            "Take peer repositories from the discovery candidate inventory through "
            "the retrieval ladder L1-L7, classify and screen their artefacts, land "
            "what the landing gate admits under the corpus root, and record "
            "provenance in the manifest and the attempts log."
        ),
        epilog=_CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument(
        "--repository",
        metavar="TEAM/REPO",
        help=(
            "Collect this one repository, named by the <team-slug>/<repository-slug> "
            "id the candidate inventory uses.  An id absent from the inventory is an "
            "internal error (exit 2): collection never invents a repository."
        ),
    )
    selector.add_argument(
        "--all",
        action="store_true",
        help=(
            "Collect every candidate in the inventory.  An empty candidate list is a "
            "recorded outcome, not an error: the estate-level request is logged and "
            "the exit code is 3."
        ),
    )
    parser.add_argument(
        "--corpus",
        default="corpus",
        metavar="PATH",
        help=(
            "Corpus root for landed artefacts (default: corpus).  Landed copies keep "
            "their repository-relative path under <root>/<team>/<repo>/files/, "
            "excerpts under .../excerpts/."
        ),
    )
    parser.add_argument(
        "--manifest",
        default="review/provenance/manifest.json",
        metavar="PATH",
        help=(
            "Provenance manifest this stage alone writes (default: "
            "review/provenance/manifest.json).  discovery.json is resolved beside it."
        ),
    )
    parser.add_argument(
        "--attempts",
        default="review/provenance/retrieval-attempts.tsv",
        metavar="PATH",
        help=(
            "Append-only attempts ledger (default: review/provenance/"
            "retrieval-attempts.tsv).  One row is written per rung attempted as it "
            "happens; attempt ids continue from the existing maximum."
        ),
    )
    parser.add_argument(
        "--staging",
        default=".work",
        metavar="PATH",
        help=(
            "Git-ignored staging area for clones and extracted exports (default: "
            ".work).  Removed once landing for a repository completes; unredacted "
            "bytes never exist anywhere else."
        ),
    )
    parser.add_argument(
        "--reevaluate-landing",
        action="store_true",
        help=(
            "Post-authoring citation pass: refresh each artefact's citation list from "
            "the narrative files and land verbatim any cited source file the landing "
            "gate admits.  Already-landed artefacts keep their provenance."
        ),
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        metavar="INT",
        help=(
            f"Landing-gate ceiling for ordinary artefacts (default: "
            f"{DEFAULT_MAX_FILE_BYTES}, 256 KiB)."
        ),
    )
    parser.add_argument(
        "--max-lockfile-bytes",
        type=int,
        default=DEFAULT_MAX_LOCKFILE_BYTES,
        metavar="INT",
        help=(
            f"Landing-gate ceiling for lock files and dependency manifests (default: "
            f"{DEFAULT_MAX_LOCKFILE_BYTES}, 1 MiB)."
        ),
    )
    parser.add_argument(
        "--no-git-archive-remote",
        dest="no_git_archive_remote",
        action="store_true",
        default=True,
        help=(
            "Never use `git archive --remote` (default: on).  Host archive endpoints "
            "(rung L3) are the archive route; this collector does not rely on the "
            "remote archive protocol at all."
        ),
    )
    return parser


def _load_discovery(path: Path) -> dict[str, Any]:
    """Read the frozen candidate inventory, failing loudly when it is unusable."""
    if not path.is_file():
        raise InternalError(
            f"{path}: discovery record is missing; run "
            "tools/discover_connected_repositories.py first"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InternalError(f"{path}: discovery record is unreadable: {exc}") from exc
    if not isinstance(payload, dict):
        raise InternalError(f"{path}: the discovery record is not a JSON object")
    return payload


def _outcome_line(outcome: RepositoryOutcome) -> str:
    """Return the one stdout line summarising one repository's collection."""
    if not outcome.reached:
        return (
            f"{outcome.repository_id}: gap - no route reached it; every rung's "
            "outcome is recorded in the attempts log"
        )
    state = "partial" if outcome.partial else "complete"
    return (
        f"{outcome.repository_id}: reached via {outcome.route}; "
        f"{outcome.artefacts} file(s), landed {outcome.landed}, excerpts "
        f"{outcome.excerpts}, not_retrieved {outcome.not_retrieved} - {state}"
    )


def _record_estate_request(attempts: AttemptLog) -> None:
    """Record the estate-level request made when discovery admitted nothing.

    With no connected repository there is no per-repository resource to attempt,
    so the one row names the estate: the gaps register built from this log then
    names the missing repository set as the single blocking gap.
    """
    attempts.append(
        repository_id="estate",
        resource="repository",
        rung="L6",
        method="request",
        interface="discovery.json",
        credential_source="none",
        outcome="no_route",
        bytes_count=0,
        detail=(
            "no connected repository was discovered by rungs R1-R5; request "
            "recorded for the requester to supply a remote, a local path, an export "
            "or a credential scope; the missing repository set is the single "
            "blocking gap"
        ),
    )


def _run(args: argparse.Namespace) -> int:
    """Carry out one collection or citation pass; returns the exit code."""
    if args.max_file_bytes <= 0 or args.max_lockfile_bytes <= 0:
        print(
            "collect_artefacts: --max-file-bytes and --max-lockfile-bytes must be "
            "positive",
            file=sys.stderr,
        )
        return EXIT_INTERNAL
    manifest_path = Path(args.manifest)
    discovery_path = manifest_path.parent / "discovery.json"
    narrative_root = manifest_path.parent.parent / "narrative"
    corpus_root = Path(args.corpus)
    workspace_root = Path.cwd().resolve()
    attempts = AttemptLog(Path(args.attempts))
    manifest = ManifestStore(manifest_path)
    context = RunContext(
        corpus_root=corpus_root,
        corpus_prefix=_corpus_prefix(corpus_root, workspace_root),
        narrative_root=narrative_root,
        workspace_root=workspace_root,
        staging_root=Path(args.staging),
        max_file_bytes=args.max_file_bytes,
        max_lockfile_bytes=args.max_lockfile_bytes,
        manifest=manifest,
        attempts=attempts,
    )

    # `--no-git-archive-remote` has no off switch: the prohibition lives in
    # `_run_git`, which refuses `archive --remote` whatever the caller passes.
    if args.reevaluate_landing:
        return _reevaluate_landing(args, context)

    discovery = _load_discovery(discovery_path)
    candidates = [
        candidate
        for candidate in discovery.get("candidates", [])
        if isinstance(candidate, dict)
    ]
    by_id = {str(candidate.get("repository_id", "")): candidate for candidate in candidates}
    if args.repository:
        candidate = by_id.get(args.repository)
        if candidate is None:
            raise InternalError(f"{args.repository}: not present in {discovery_path}")
        targets = [candidate]
    else:
        targets = candidates
    for candidate in targets:
        repository_id = str(candidate.get("repository_id", ""))
        if not _REPOSITORY_ID_RE.match(repository_id):
            raise InternalError(
                f"{discovery_path}: candidate id {repository_id!r} is not a "
                "<team-slug>/<repository-slug> slug"
            )

    attempts.ensure_exists()
    if not targets:
        # Zero is a success: discovery admitted no connected repository.  No
        # corpus directory is created, the manifest keeps its shape, and the
        # estate-level request is recorded so the gap is never silent.
        _record_estate_request(attempts)
        manifest.save()
        print(
            "estate: no connected repository discovered (R1-R5 exhausted); "
            "request recorded, gap to be named in the review"
        )
        return EXIT_NO_ROUTE

    outcomes: list[RepositoryOutcome] = []
    for candidate in targets:
        outcome = _collect_repository(candidate, context)
        outcomes.append(outcome)
        print(_outcome_line(outcome))
    if any(outcome.partial for outcome in outcomes):
        return EXIT_PARTIAL
    if not any(outcome.reached for outcome in outcomes):
        return EXIT_NO_ROUTE
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Run the command line interface.

    Arguments:
        argv: Argument list; ``None`` reads ``sys.argv[1:]``.

    Returns:
        ``0`` complete, ``2`` internal error, ``3`` no route reached any
        candidate, ``4`` a candidate was reached only partially (``0`` or ``2``
        under ``--reevaluate-landing``).

    Raises:
        Nothing beyond argparse's own usage errors.

    Reads the discovery record, the narrative files and the manifest; reads
    peer material through read-only git verbs, an archive endpoint or an
    export; writes the corpus, the manifest, the attempts log and a staging
    directory that it removes again.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except GitVerbNotAllowed as exc:
        print(f"collect_artefacts: git verb refused: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    except InternalError as exc:
        print(f"collect_artefacts: internal error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    except OSError as exc:
        print(f"collect_artefacts: internal error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    raise SystemExit(main())
