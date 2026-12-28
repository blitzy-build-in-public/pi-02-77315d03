#!/usr/bin/env python3
"""Discover the repositories connected to other teams (review stage S1).

Read-only guarantee
-------------------
This tool writes only the two files named by ``--out`` and ``--log``. Everything it
inspects, it inspects read-only: filesystem listings, ``git`` plumbing that reads
configuration and objects, ``findmnt``, and at most one HTTP ``GET``. It never writes
into a peer repository, never runs a mutating git verb, never reads a credential value
out of the environment (credential-shaped variable *names* are inspected, their values
are not), never probes a host the evidence did not name, and never prompts for input.

Admission rule
--------------
A repository is admitted as *connected* only when evidence shows that another team's
repository is reachable through one of rungs R1-R5. Every admitted candidate carries a
non-empty ``connection_evidence`` list naming what established it. Zero admitted
candidates is a successful discovery: the outcome is recorded together with the
evidence of every rung attempted, and no candidate is ever manufactured.

Exclusion of this workspace's own repository
--------------------------------------------
The checkout this tool runs in is this product's own delivery repository, not a peer
team's repository. Its configured remotes, and any declared reference naming its own
repository, are therefore excluded from admission and the exclusion is recorded in the
discovery log. Only a checkout found *inside* the workspace, or a reference naming
another repository, can admit a candidate.

Interface contract
------------------
Command line::

    python3 tools/discover_connected_repositories.py \\
        [--workspace PATH] [--max-depth N] \\
        [--out review/provenance/discovery.json] \\
        [--log review/provenance/discovery-log.tsv] \\
        [--rungs R1,R2,R3,R4,R5]

Outputs:

* ``--out``  JSON candidate inventory (default ``review/provenance/discovery.json``)
* ``--log``  TSV of one row per probe attempted (default ``review/provenance/discovery-log.tsv``)
* stdout     one line per rung attempted

Relative ``--out`` and ``--log`` paths resolve against the workspace root.

Exit codes: ``0`` discovery completed, including when zero candidates were admitted;
``2`` internal error (bad argument, unknown rung, unwritable output).

Standard library only; nothing is imported that the runtime does not already provide.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

# --------------------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------------------

ALL_RUNGS: tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5")

DEFAULT_OUT = "review/provenance/discovery.json"
DEFAULT_LOG = "review/provenance/discovery-log.tsv"
DEFAULT_MAX_DEPTH = 3

OUTCOME_SUCCESS = "success"
OUTCOME_ABSENT = "absent"
OUTCOME_DENIED = "denied"
OUTCOME_NO_CREDENTIAL = "no_credential"
OUTCOME_UNSUPPORTED = "unsupported"

LOG_COLUMNS: tuple[str, ...] = (
    "rung",
    "command_shape",
    "exit_status",
    "outcome",
    "detail",
    "attempted_at",
)

# Directories never descended into, whatever the rung is looking for.
SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".work",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
    }
)

# Top-level directories of the workspace that are the tool's own tree or the review's
# own output. A rendered review lists peer repositories, so scanning it would feed the
# review's findings back in as discovery evidence; fixtures under tests/ would too.
WORKSPACE_SCAN_SKIP = frozenset({"tests", "tools", "corpus", "review", ".work"})

# Filesystems that cannot hold a peer handoff the run could read.
PSEUDO_FSTYPES = frozenset(
    {
        "tmpfs",
        "devtmpfs",
        "proc",
        "sysfs",
        "devpts",
        "mqueue",
        "overlay",
        "squashfs",
        "autofs",
        "tracefs",
        "securityfs",
        "debugfs",
        "pstore",
        "hugetlbfs",
        "ramfs",
        "configfs",
        "fusectl",
        "binfmt_misc",
        "nsfs",
        "rpc_pipefs",
        "selinuxfs",
        "efivarfs",
    }
)

# Roots that are never a peer handoff: the host temp area (which on a shared host holds
# other agents' checkouts of this same product), container-engine storage, and pseudo
# trees. Excluding them keeps every walk inside places a peer team could have supplied.
EXCLUDED_MOUNT_ROOTS: tuple[str, ...] = (
    "/tmp",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/proc",
    "/sys",
    "/dev",
    "/run",
)

WORKSPACE_MARKER = "<workspace>"
ELIDED_PATH = "<path outside workspace>"

MAX_WALK_ENTRIES = 4000
MAX_SCAN_FILE_BYTES = 1_048_576
MAX_LISTED_CANDIDATES = 200
MAX_REFERENCES = 1000
MAX_LISTING_BYTES = 4 * 1024 * 1024
MAX_SCAN_LINE_LENGTH = 8192
DETAIL_MAX_LENGTH = 400
RG_BATCH_SIZE = 200

COMMAND_TIMEOUT_SECONDS = 20
HTTP_TIMEOUT_SECONDS = 10

# Environment for every git invocation: no prompt, no optional lock, no pager, and the
# askpass helpers neutralised so a read can never block waiting for a credential.
GIT_READ_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_ASKPASS": "",
    "SSH_ASKPASS": "",
    "GIT_PAGER": "cat",
    "PAGER": "cat",
    "LC_ALL": "C",
}

ARCHIVE_SUFFIXES: tuple[str, ...] = (".bundle", ".tar.gz", ".tgz", ".zip")

SLUG_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")
REPEATED_HYPHEN_RE = re.compile(r"-{2,}")

CHECKOUT_NAME_TOKENS = frozenset(
    {"SRC", "SRCROOT", "REPO", "REPOS", "CHECKOUT", "WORKSPACE", "PROJECTDIR"}
)

# Credential-shaped variable names: the token vocabulary and the host prefixes the plan
# names. Matching is on the *name* only; no value is read for detection purposes.
CREDENTIAL_NAME_RE = re.compile(
    r"(?:^|_)(?:TOKEN|PAT|API_KEY|APIKEY|CREDENTIAL|CREDENTIALS|SECRET|ACCESS_KEY)(?:$|_)"
    r"|^(?:GH|GITHUB|GITLAB|BITBUCKET)_"
    r"|^AZURE_.*TOKEN",
    re.IGNORECASE,
)

# Declared-relationship files searched by R2, and the reference shapes it recognises.
R2_NAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^repos.*\.(?:txt|json|ya?ml)$", re.IGNORECASE),
    re.compile(r"^catalog-info\.ya?ml$", re.IGNORECASE),
    re.compile(r"^(?:CODEOWNERS|OWNERS)$"),
    re.compile(r"^(?:README|ARCHITECTURE)(?:\.[A-Za-z0-9]+)?$", re.IGNORECASE),
)

R2_REFERENCE_PATTERNS: tuple[str, ...] = (
    r"git@[^:\s]+:[^\s\"'<>]+",
    r"ssh://[^\s\"'<>]+",
    r"https?://[^\s\"'<>]+\.git",
    r"\brepository:\s*[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+",
)

TRAILING_PUNCTUATION = ".,;:)]}\"'"

# Prose documents are scanned with their code examples blanked out: a URL or a
# ``repository: org/repo`` line inside a fenced block or an inline code span is an
# illustration, not a declared connection, and a workspace whose own README documents this
# tool would otherwise admit itself a fictitious peer repository.
MARKDOWN_SUFFIXES = frozenset({".md", ".markdown", ".rst", ".adoc"})
FENCED_BLOCK_RE = re.compile(
    r"^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$", re.DOTALL | re.MULTILINE
)
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")


# --------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------


def utc_now() -> str:
    """Return the current UTC time as an RFC 3339 timestamp with a trailing ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(value: str) -> str:
    """Return a kebab-case slug: lower-case, other characters collapsed to hyphens."""
    slug = SLUG_SEPARATOR_RE.sub("-", str(value).strip().lower()).strip("-")
    slug = REPEATED_HYPHEN_RE.sub("-", slug)
    return slug or "unknown"


def sanitise_field(text: Any) -> str:
    """Collapse a value to one line of plain text that cannot break a TSV row.

    Tabs, newlines and control characters become single spaces, the result is trimmed
    and capped at :data:`DETAIL_MAX_LENGTH` characters.
    """
    collapsed = re.sub(r"[\s\x00-\x1f\x7f]+", " ", str(text)).strip()
    if len(collapsed) > DETAIL_MAX_LENGTH:
        collapsed = collapsed[: DETAIL_MAX_LENGTH - 3].rstrip() + "..."
    return collapsed


def strip_userinfo(location: str) -> str:
    """Return ``location`` with any ``user:password@`` userinfo removed.

    Handles both URL forms (``https://user:pass@host/path``) and scp-like git
    locations (``user@host:path``). A location without userinfo is returned unchanged.
    """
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


def run_command(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    env_extra: dict[str, str] | None = None,
    timeout: int = COMMAND_TIMEOUT_SECONDS,
) -> tuple[int, str, str]:
    """Run a command non-interactively and return ``(exit_status, stdout, stderr)``.

    ``exit_status`` is ``-1`` when the command could not be started or timed out, so a
    missing binary or a hung probe becomes a recorded outcome rather than an exception.
    """
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        completed = subprocess.run(
            list(command),
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return -1, "", "command not found"
    except subprocess.TimeoutExpired:
        return -1, "", "timed out"
    except OSError as exc:
        return -1, "", f"could not run command: {exc.strerror or exc}"
    return (
        completed.returncode,
        completed.stdout.decode("utf-8", "replace"),
        completed.stderr.decode("utf-8", "replace"),
    )


def git_version() -> str:
    """Return the version of the git binary on PATH, or ``"unknown"``."""
    status, stdout, _ = run_command(["git", "--version"], timeout=10)
    if status == 0:
        match = re.search(r"(\d+\.\d+(?:\.\d+)?)", stdout)
        if match:
            return match.group(1)
    return "unknown"


def python_version() -> str:
    """Return the running interpreter's version as ``major.minor.micro``."""
    version = sys.version_info
    return f"{version.major}.{version.minor}.{version.micro}"


def is_excluded_mount_root(target: str) -> bool:
    """Return whether ``target`` is a mount root that is never a peer handoff."""
    for prefix in EXCLUDED_MOUNT_ROOTS:
        if target == prefix or target.startswith(prefix + "/"):
            return True
    return False


def is_checkout_shaped_name(name: str) -> bool:
    """Return whether an environment variable *name* suggests a checkout or source root."""
    upper = name.upper()
    if upper in {"PWD", "OLDPWD"}:
        return False
    if "SRCROOT" in upper or "PROJECTDIR" in upper or "PROJECT_DIR" in upper:
        return True
    tokens = [token for token in re.split(r"[^A-Z0-9]+", upper) if token]
    return any(token in CHECKOUT_NAME_TOKENS for token in tokens)


@dataclass
class LogRow:
    """One probe attempted by one rung; the row written to ``discovery-log.tsv``."""

    rung: str
    command_shape: str
    exit_status: int
    outcome: str
    detail: str
    attempted_at: str


@dataclass
class RungResult:
    """The single summary recorded for a rung in ``discovery.json``."""

    rung: str
    command_shape: str
    outcome: str
    candidates_found: int
    detail: str

    def to_record(self) -> dict[str, Any]:
        return {
            "rung": self.rung,
            "command_shape": self.command_shape,
            "outcome": self.outcome,
            "candidates_found": self.candidates_found,
            "detail": self.detail,
        }


@dataclass
class Candidate:
    """A repository admitted on evidence, before any retrieval has happened."""

    repository_id: str
    repository_name: str
    owning_team: str | None
    remote_location: str | None
    connection_evidence: list[str]
    discovery_rung: str
    access_route: str
    archived: bool = False
    fork: bool = False

    def to_record(self) -> dict[str, Any]:
        """Render the §0.7.2 repository record with its retrieval fields still null.

        No retrieval has run at discovery time, so the object-typed fields
        ``tool_versions`` and ``counts`` stay empty mappings rather than null: the
        record's types are fixed by §0.7.2 and a consumer reading ``counts`` as a
        mapping must never receive ``None``.
        """
        return {
            "repository_id": self.repository_id,
            "repository_name": self.repository_name,
            "owning_team": self.owning_team,
            "remote_location": self.remote_location,
            "connection_evidence": sorted(set(self.connection_evidence)),
            "discovery_rung": self.discovery_rung,
            "access_route": self.access_route,
            "revision": None,
            "tree_oid": None,
            "archived": self.archived,
            "fork": self.fork,
            "read_only": True,
            "write_permitted": False,
            "licence_files": [],
            "retrieved_at": None,
            "tool_versions": {},
            "counts": {},
        }


# --------------------------------------------------------------------------------------
# Git location parsing
# --------------------------------------------------------------------------------------


def classify_location(location: str) -> tuple[str | None, str, str]:
    """Split a git location into ``(owning_namespace, repository_name, form)``.

    ``form`` is ``"url"`` for a scheme-qualified URL, ``"scp"`` for a scp-like
    ``user@host:path`` location and ``"path"`` for a filesystem path. The owning
    namespace is the path segment(s) preceding the repository name for the two network
    forms and ``None`` for a filesystem path, which carries no organisational evidence.
    """
    cleaned = strip_userinfo(location.strip())
    if "://" in cleaned:
        remainder = cleaned.split("://", 1)[1]
        path = remainder.split("/", 1)[1] if "/" in remainder else ""
        segments = [segment for segment in path.split("/") if segment]
        form = "url"
    elif ":" in cleaned and "/" not in cleaned.split(":", 1)[0]:
        path = cleaned.split(":", 1)[1]
        segments = [segment for segment in path.split("/") if segment]
        form = "scp"
    else:
        segments = [
            segment
            for segment in cleaned.replace("\\", "/").split("/")
            if segment and segment not in {".", ".."}
        ]
        form = "path"
    if segments and segments[-1].endswith(".git"):
        segments[-1] = segments[-1][:-4]
    if not segments:
        return None, "", form
    repository = segments[-1]
    if form == "path":
        return None, repository, form
    namespace = "/".join(segments[:-1]) or None
    return namespace, repository, form


def mask_markdown_code(text: str) -> str:
    """Blank fenced code blocks and inline code spans, preserving line numbers.

    Prose that quotes an example repository URL or a ``repository:`` field is not a
    declared connection, so the quoted spans are removed before the reference patterns
    run while every remaining character keeps its line.
    """
    masked = FENCED_BLOCK_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), masked)


# --------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------


class Discovery:
    """Attempt rungs R1-R5 and build the candidate inventory from the evidence found."""

    def __init__(
        self,
        workspace: Path,
        *,
        max_depth: int = DEFAULT_MAX_DEPTH,
        rungs: Sequence[str] = ALL_RUNGS,
    ) -> None:
        self.workspace = workspace
        self.max_depth = max_depth
        self.rungs = sorted(set(rungs))
        self.log_rows: list[LogRow] = []
        self.candidates: dict[str, Candidate] = {}
        self.credential_scope: dict[str, Any] = {
            "present": False,
            "variable_names": [],
            "claimed_scope": "none",
        }
        self._identity_index: dict[str, str] = {}
        self._own_names: set[str] | None = None
        self._mount_roots: list[Path] | None = None
        self._workspace_head: str | None = None
        self._workspace_head_resolved = False

    # -- run ---------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Attempt every requested rung in order and return the discovery document."""
        handlers = {
            "R1": self._run_r1,
            "R2": self._run_r2,
            "R3": self._run_r3,
            "R4": self._run_r4,
            "R5": self._run_r5,
        }
        results = [handlers[rung]() for rung in self.rungs]
        return {
            "as_of": utc_now(),
            "rungs": [result.to_record() for result in results],
            "candidates": [
                self.candidates[key].to_record()
                for key in sorted(self.candidates)
            ],
            "credential_scope": self.credential_scope,
        }

    # -- bookkeeping -------------------------------------------------------------------

    def _record(
        self,
        rung: str,
        command_shape: str,
        exit_status: int,
        outcome: str,
        detail: str,
    ) -> None:
        """Append one probe row to the discovery log."""
        self.log_rows.append(
            LogRow(
                rung=rung,
                command_shape=sanitise_field(command_shape),
                exit_status=int(exit_status),
                outcome=outcome,
                detail=sanitise_field(detail),
                attempted_at=utc_now(),
            )
        )

    def _relative(self, path: Path) -> str:
        """Return ``path`` relative to the workspace, or a placeholder when it is outside."""
        try:
            return path.resolve().relative_to(self.workspace).as_posix()
        except (ValueError, OSError):
            return ELIDED_PATH

    # -- admission ---------------------------------------------------------------------

    def _admit(
        self,
        *,
        rung: str,
        repository_name: str,
        owning_team: str | None,
        remote_location: str | None,
        access_route: str,
        evidence: str,
        identity: str | None = None,
        archived: bool = False,
        fork: bool = False,
    ) -> Candidate | None:
        """Admit a candidate on evidence, deduplicating and disambiguating by identity.

        A repository reached twice (by two rungs, or by a re-run) keeps one record: the
        first admission fixes ``repository_id`` and ``discovery_rung`` and later evidence
        is appended to ``connection_evidence``. A name collision between two distinct
        identities receives a numeric suffix on the repository slug.
        """
        name = repository_name.strip()
        if not name or not evidence.strip():
            return None
        if identity:
            key = re.sub(r"\s+", "", identity)
        elif remote_location:
            key = re.sub(r"\s+", "", strip_userinfo(remote_location))
        else:
            key = f"{rung}:{slugify(name)}"
        if key in self._identity_index:
            existing = self.candidates[self._identity_index[key]]
            existing.connection_evidence.append(evidence)
            return existing
        team_slug = slugify(owning_team) if owning_team else "unattributed"
        repository_slug = slugify(name)
        repository_id = f"{team_slug}/{repository_slug}"
        suffix = 2
        while repository_id in self.candidates:
            repository_id = f"{team_slug}/{repository_slug}-{suffix}"
            suffix += 1
        candidate = Candidate(
            repository_id=repository_id,
            repository_name=name,
            owning_team=owning_team,
            remote_location=remote_location,
            connection_evidence=[evidence],
            discovery_rung=rung,
            access_route=access_route,
            archived=archived,
            fork=fork,
        )
        self.candidates[repository_id] = candidate
        self._identity_index[key] = repository_id
        return candidate

    def _is_own_repository_name(self, repository_name: str) -> bool:
        """Return whether a repository name identifies this workspace's own repository."""
        return slugify(repository_name) in self._own_repository_names()

    def _own_repository_names(self) -> set[str]:
        """Return slugs naming this product's own delivery repository.

        The workspace directory, the configured ``origin`` location and one hop from a
        local ``origin`` all name this product's repository; a reference naming any of
        them is a self-reference rather than a connection to another team.
        """
        if self._own_names is not None:
            return self._own_names
        names = {slugify(self.workspace.name)}
        status, stdout, _ = self._git("remote", "get-url", "origin")
        origin = stdout.strip() if status == 0 else ""
        if origin:
            _, origin_name, _ = classify_location(origin)
            names.add(slugify(origin_name))
            local = self._local_path_for_location(origin)
            if local is not None:
                hop_status, hop_out, _ = run_command(
                    ["git", "-C", str(local), "remote", "get-url", "origin"],
                    env_extra=GIT_READ_ENV,
                )
                if hop_status == 0 and hop_out.strip():
                    _, hop_name, _ = classify_location(hop_out.strip())
                    names.add(slugify(hop_name))
        self._own_names = {name for name in names if name and name != "unknown"}
        return self._own_names

    # -- filesystem and git helpers ----------------------------------------------------

    def _git(self, *args: str, cwd: Path | None = None) -> tuple[int, str, str]:
        """Run a read-only git command against ``cwd`` (the workspace by default)."""
        return run_command(
            ["git", "-C", str(cwd if cwd is not None else self.workspace), *args],
            env_extra=GIT_READ_ENV,
        )

    def _workspace_head_commit(self) -> str | None:
        """Return the workspace checkout's HEAD commit, or ``None`` when it has none."""
        if not self._workspace_head_resolved:
            self._workspace_head_resolved = True
            status, stdout, _ = self._git("rev-parse", "HEAD")
            self._workspace_head = stdout.strip() if status == 0 else None
        return self._workspace_head

    def _local_path_for_location(self, location: str) -> Path | None:
        """Resolve a location to a local directory when it is a path, else ``None``."""
        candidate = location.strip()
        if candidate.startswith("file://"):
            candidate = candidate[len("file://") :]
        elif "://" in candidate:
            return None
        elif ":" in candidate and "/" not in candidate.split(":", 1)[0]:
            return None
        if not candidate:
            return None
        path = Path(candidate)
        if not path.is_absolute():
            path = self.workspace / path
        try:
            resolved = path.resolve()
        except OSError:
            return None
        return resolved if resolved.is_dir() else None

    def _bounded_walk(
        self,
        root: Path,
        *,
        skip_top_level: frozenset[str] = frozenset(),
    ) -> list[Path]:
        """List entries under ``root`` to at most ``max_depth`` levels, sorted by path.

        Directories named in :data:`SKIP_DIR_NAMES` are reported but not descended into,
        unreadable directories are skipped, and the number of entries is capped at
        :data:`MAX_WALK_ENTRIES` so no traversal is unbounded.
        """
        found: list[Path] = []
        if self.max_depth < 1:
            return found
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack and len(found) < MAX_WALK_ENTRIES:
            current, depth = stack.pop()
            if depth >= self.max_depth:
                continue
            try:
                entries = sorted(current.iterdir(), key=lambda item: item.name)
            except OSError:
                continue
            for entry in entries:
                if len(found) >= MAX_WALK_ENTRIES:
                    break
                level = depth + 1
                if level == 1 and entry.name in skip_top_level:
                    continue
                found.append(entry)
                if entry.name in SKIP_DIR_NAMES:
                    continue
                try:
                    descend = entry.is_dir() and not entry.is_symlink()
                except OSError:
                    descend = False
                if descend:
                    stack.append((entry, level))
        found.sort(key=lambda item: item.as_posix())
        return found

    def _git_checkout_roots(self, root: Path, *, skip_top_level: frozenset[str]) -> list[Path]:
        """Return git checkout roots at or under ``root``, bounded by ``max_depth``."""
        roots: list[Path] = []
        if (root / ".git").exists():
            roots.append(root)
        for entry in self._bounded_walk(root, skip_top_level=skip_top_level):
            if entry.name == ".git":
                parent = entry.parent
                if parent not in roots:
                    roots.append(parent)
        roots.sort(key=lambda item: item.as_posix())
        return roots

    def _admissible_mount_roots(self, rung: str) -> list[Path]:
        """Return local mount roots a peer handoff could live under, filtered and logged.

        Pseudo filesystems, the host temp area, container-engine storage and
        non-directory bind mounts are dropped; the probe's outcome is recorded under
        ``rung``, which is the rung that asked for the mount table.
        """
        if self._mount_roots is not None:
            return self._mount_roots
        shape = "findmnt -rno TARGET,FSTYPE"
        status, stdout, stderr = run_command(["findmnt", "-rno", "TARGET,FSTYPE"])
        if status != 0:
            self._mount_roots = []
            self._record(
                rung,
                shape,
                status,
                OUTCOME_ABSENT,
                f"mount table unavailable: {stderr.strip() or 'findmnt failed'}",
            )
            return self._mount_roots
        rows: list[tuple[str, str]] = []
        for line in stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                rows.append((parts[0], parts[1]))
        pseudo = excluded = non_directory = 0
        admissible: list[Path] = []
        for target, fstype in rows:
            lowered = fstype.lower()
            if (
                lowered in PSEUDO_FSTYPES
                or lowered.startswith("cgroup")
                or lowered.startswith("fuse.")
            ):
                pseudo += 1
                continue
            if is_excluded_mount_root(target):
                excluded += 1
                continue
            path = Path(target)
            try:
                if not path.is_dir():
                    non_directory += 1
                    continue
            except OSError:
                non_directory += 1
                continue
            admissible.append(path)
        admissible.sort()
        self._mount_roots = admissible
        self._record(
            rung,
            shape,
            0,
            OUTCOME_SUCCESS if admissible else OUTCOME_ABSENT,
            f"{len(rows)} mount targets listed; {pseudo} pseudo filesystems dropped; "
            f"{excluded} temp/engine/system roots excluded; {non_directory} non-directory "
            f"targets; {len(admissible)} admissible local roots",
        )
        return self._mount_roots

    # -- shared parsing helpers --------------------------------------------------------

    @staticmethod
    def _parse_remote_listing(text: str) -> list[tuple[str, str]]:
        """Return sorted, deduplicated ``(name, url)`` pairs from ``git remote -v`` output."""
        pairs: set[tuple[str, str]] = set()
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                pairs.add((parts[0], parts[1]))
        return sorted(pairs)

    @staticmethod
    def _parse_gitmodules(text: str) -> list[tuple[str, str]]:
        """Return ``(path, url)`` pairs declared in a ``.gitmodules`` file."""
        entries: list[tuple[str, str]] = []
        current: dict[str, str] = {}
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                if current.get("url"):
                    entries.append((current.get("path", ""), current["url"]))
                current = {}
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip().lower()
                if key in {"path", "url"}:
                    current[key] = value.strip()
        if current.get("url"):
            entries.append((current.get("path", ""), current["url"]))
        return entries

    @staticmethod
    def _looks_denied(stderr: str) -> bool:
        """Return whether a tool's error text reports refused access rather than absence."""
        lowered = stderr.lower()
        return any(
            marker in lowered
            for marker in (
                "permission denied",
                "authentication failed",
                "could not read from remote repository",
                "access denied",
                "not authorized",
            )
        )

    def _access_route_for(self, location: str | None) -> str:
        """Return the access route implied by a location's form."""
        if not location:
            return "clone"
        if location.lower().endswith(ARCHIVE_SUFFIXES):
            return "export"
        _, _, form = classify_location(location)
        if form in {"url", "scp"}:
            return "clone"
        return "local_worktree"

    def _admit_location(
        self,
        *,
        rung: str,
        location: str,
        evidence: str,
        repository_name: str | None = None,
        owning_team: str | None = None,
    ) -> Candidate | None:
        """Admit a candidate parsed out of a git location or a declared reference.

        The owning team comes from the location's namespace segment when the evidence
        gives one; a location without a namespace records ``owning_team`` as ``None``
        so the ownership gap stays visible rather than being filled by a guess.
        """
        sanitised = strip_userinfo(location.strip())
        namespace, parsed_name, _ = classify_location(sanitised)
        name = repository_name or parsed_name
        if not name:
            return None
        if self._is_own_repository_name(name):
            return None
        team = owning_team if owning_team is not None else namespace
        route = self._access_route_for(sanitised)
        return self._admit(
            rung=rung,
            repository_name=name,
            owning_team=team,
            remote_location=sanitised,
            access_route=route,
            evidence=evidence,
            identity=sanitised,
        )

    # -- rung R1: workspace-local git evidence -----------------------------------------

    def _workspace_remote_exclusion_evidence(self, url: str) -> str:
        """Explain why a remote of the workspace checkout is not a peer connection.

        Remotes configured on the workspace checkout describe where this product's own
        repository lives. When the remote resolves to a local repository the claim is
        verified against history and that verification is the recorded evidence.
        """
        head = self._workspace_head_commit()
        local = self._local_path_for_location(url)
        if local is not None and head:
            status, stdout, _ = run_command(
                ["git", "-C", str(local), "rev-parse", "HEAD"],
                env_extra=GIT_READ_ENV,
            )
            remote_head = stdout.strip() if status == 0 else ""
            if remote_head == head:
                return f"shares HEAD commit {head[:12]} with the workspace checkout"
            if remote_head:
                ancestor_status, _, _ = run_command(
                    [
                        "git",
                        "-C",
                        str(local),
                        "merge-base",
                        "--is-ancestor",
                        head,
                        remote_head,
                    ],
                    env_extra=GIT_READ_ENV,
                )
                if ancestor_status == 0:
                    return (
                        f"workspace HEAD {head[:12]} is an ancestor of the remote HEAD "
                        f"{remote_head[:12]}"
                    )
        return (
            "configured on this product's own checkout; no evidence attributes it to "
            "another team"
        )

    def _run_r1(self) -> RungResult:
        rung = "R1"
        before = len(self.candidates)
        denied = False
        own_remotes = 0
        peer_remotes = 0
        submodule_count = 0
        nested_count = 0

        status, stdout, _ = self._git("rev-parse", "--is-inside-work-tree")
        is_checkout = status == 0 and stdout.strip() == "true"
        self._record(
            rung,
            "git -C <workspace> rev-parse --is-inside-work-tree",
            status,
            OUTCOME_SUCCESS if is_checkout else OUTCOME_ABSENT,
            f"workspace is a git checkout: {is_checkout}",
        )

        if is_checkout:
            status, stdout, stderr = self._git("remote", "-v")
            remotes = self._parse_remote_listing(stdout) if status == 0 else []
            denied = denied or (status != 0 and self._looks_denied(stderr))
            self._record(
                rung,
                "git -C <workspace> remote -v",
                status,
                OUTCOME_SUCCESS if remotes else OUTCOME_ABSENT,
                (
                    f"{len(remotes)} remote(s) configured on the workspace checkout"
                    if status == 0
                    else f"git remote query failed: {stderr.strip() or 'no detail'}"
                ),
            )
            # Remotes of the workspace checkout are this product's own delivery
            # locations, never a peer team's repository, so each is excluded with the
            # evidence that established the exclusion.
            for name, url in remotes:
                own_remotes += 1
                self._record(
                    rung,
                    f"git -C <workspace> remote -v [{name}]",
                    0,
                    OUTCOME_ABSENT,
                    "excluded as this workspace's own repository: "
                    f"{self._workspace_remote_exclusion_evidence(url)}",
                )

            status, stdout, _ = self._git("config", "--get-regexp", r"^url\.")
            rules = [line for line in stdout.splitlines() if line.strip()]
            self._record(
                rung,
                "git -C <workspace> config --get-regexp '^url\\.'",
                status,
                OUTCOME_SUCCESS if rules else OUTCOME_ABSENT,
                (
                    f"{len(rules)} url.<base>.insteadOf rewrite(s) configured; rewrite "
                    "bases not echoed because they may carry userinfo"
                    if rules
                    else "no url.<base>.insteadOf rewrites configured"
                ),
            )

            status, stdout, _ = self._git("submodule", "status")
            entries = [line for line in stdout.splitlines() if line.strip()]
            submodule_count = len(entries)
            self._record(
                rung,
                "git -C <workspace> submodule status",
                status,
                OUTCOME_SUCCESS if entries else OUTCOME_ABSENT,
                f"{submodule_count} submodule(s) recorded in the workspace checkout",
            )

        gitmodules = self.workspace / ".gitmodules"
        declared: list[tuple[str, str]] = []
        if gitmodules.is_file():
            declared = self._parse_gitmodules(gitmodules.read_text("utf-8", "replace"))
        self._record(
            rung,
            "read <workspace>/.gitmodules",
            0,
            OUTCOME_SUCCESS if declared else OUTCOME_ABSENT,
            (
                f"{len(declared)} submodule declaration(s) in .gitmodules"
                if gitmodules.is_file()
                else ".gitmodules absent"
            ),
        )
        for submodule_path, url in declared:
            admitted = self._admit_location(
                rung=rung,
                location=url,
                evidence=(
                    "git submodule declaration in .gitmodules at "
                    f"'{submodule_path or 'unnamed'}'"
                ),
            )
            if admitted is not None:
                peer_remotes += 1

        checkouts = [
            root
            for root in self._git_checkout_roots(
                self.workspace, skip_top_level=WORKSPACE_SCAN_SKIP
            )
            if root != self.workspace
        ]
        nested_count = len(checkouts)
        self._record(
            rung,
            f"bounded walk of <workspace> depth={self.max_depth} for nested git checkouts",
            0,
            OUTCOME_SUCCESS if checkouts else OUTCOME_ABSENT,
            f"{nested_count} nested git checkout(s) found inside the workspace",
        )
        for checkout in checkouts:
            relative = self._relative(checkout)
            peer_remotes += self._admit_checkout(
                rung,
                checkout,
                location=relative,
                phrase=f"checkout {relative} inside the workspace",
            )

        admitted_count = len(self.candidates) - before
        if admitted_count:
            outcome = OUTCOME_SUCCESS
        elif denied:
            outcome = OUTCOME_DENIED
        else:
            outcome = OUTCOME_ABSENT
        detail = (
            f"workspace checkout={is_checkout}; {own_remotes} own-repository remote(s) excluded; "
            f"{peer_remotes} peer remote(s) admitted; {submodule_count} submodule(s); "
            f"{nested_count} nested checkout(s)"
        )
        return RungResult(
            rung,
            (
                "git -C <workspace> rev-parse --is-inside-work-tree; git -C <workspace> "
                "remote -v; git -C <workspace> config --get-regexp '^url\\.'; git -C "
                f"<workspace> submodule status; .gitmodules; bounded walk depth={self.max_depth} "
                "for nested checkouts"
            ),
            outcome,
            admitted_count,
            detail,
        )

    def _is_external_checkout(self, checkout: Path, rung: str, phrase: str) -> bool:
        """Return whether a checkout found outside R1's scope is a separate peer repository.

        A checkout that is this workspace, contains it, or lies inside it is not a peer
        handoff: the workspace's own repository is excluded by the own-repository rule, and
        checkouts inside the workspace are R1's evidence, so admitting either here would
        admit ourselves or count one handoff twice.
        """
        try:
            resolved = checkout.resolve()
        except OSError:
            return False
        if resolved == self.workspace:
            reason = "is this workspace itself, whose own repository is excluded"
        elif resolved in self.workspace.parents:
            reason = "contains this workspace and is not a separate peer repository"
        elif self.workspace in resolved.parents:
            reason = "lies inside this workspace and is covered by rung R1"
        else:
            return True
        self._record(
            rung,
            f"git checkout candidate at {phrase}",
            0,
            OUTCOME_ABSENT,
            f"{phrase} {reason}",
        )
        return False

    def _admit_checkout(
        self,
        rung: str,
        checkout: Path,
        *,
        location: str,
        phrase: str,
    ) -> int:
        """Admit the peer evidence one git checkout carries; return candidates admitted.

        A checkout's remotes are the richer evidence because they name the owning
        organisation; a checkout with no remote is itself the handoff the workspace holds.
        """
        before = len(self.candidates)
        status, stdout, _ = self._git("remote", "-v", cwd=checkout)
        remotes = self._parse_remote_listing(stdout) if status == 0 else []
        self._record(
            rung,
            f"git -C <{phrase}> remote -v",
            status,
            OUTCOME_SUCCESS if remotes else OUTCOME_ABSENT,
            f"{len(remotes)} remote(s) in the checkout at {phrase}",
        )
        if remotes:
            for name, url in remotes:
                self._admit_location(
                    rung=rung,
                    location=url,
                    evidence=f"git remote '{name}' of the checkout at {phrase}",
                )
        elif self._is_own_repository_name(checkout.name):
            self._record(
                rung,
                f"checkout at {phrase}",
                0,
                OUTCOME_ABSENT,
                f"{phrase} is named as this workspace's own repository; excluded",
            )
        else:
            self._admit(
                rung=rung,
                repository_name=checkout.name,
                owning_team=None,
                remote_location=location,
                access_route="local_worktree",
                evidence=f"git checkout at {phrase}, with no remote configured",
                identity=f"checkout:{location}",
            )
        return len(self.candidates) - before

    # -- rung R2: declared relationships held in workspace files -----------------------

    def _is_declared_relationship_file(self, path: Path) -> bool:
        """Return whether ``path`` is one of the files R2 reads for declared relationships."""
        try:
            relative = path.relative_to(self.workspace)
        except ValueError:
            return False
        name = relative.name
        if any(pattern.search(name) for pattern in R2_NAME_PATTERNS):
            return True
        parts = relative.parts
        if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
            return True
        if name in {".gitlab-ci.yml", "Jenkinsfile"}:
            return True
        if (
            len(parts) >= 2
            and parts[0] == "docs"
            and path.suffix.lower() in {".md", ".markdown", ".rst", ".adoc"}
        ):
            return True
        return False

    def _declared_relationship_files(self) -> list[Path]:
        """Select the declared-relationship files of the workspace within the scan ceiling."""
        selected: list[Path] = []
        for entry in self._bounded_walk(self.workspace, skip_top_level=WORKSPACE_SCAN_SKIP):
            try:
                if not entry.is_file() or entry.stat().st_size > MAX_SCAN_FILE_BYTES:
                    continue
            except OSError:
                continue
            if self._is_declared_relationship_file(entry):
                selected.append(entry)
        return selected

    @staticmethod
    def _classify_reference(text: str) -> str | None:
        """Name the reference shape of a matched string, or ``None`` when it is not one."""
        stripped = text.strip()
        if stripped.startswith("git@"):
            return "git-scp-reference"
        if stripped.startswith("ssh://"):
            return "ssh-url-reference"
        if re.match(r"^https?://", stripped):
            return "https-url-reference"
        if re.match(r"^repository:\s*\S+/\S+", stripped):
            return "declared-repository-field"
        return None

    def _scan_with_rg(
        self, rg: str, files: Sequence[Path]
    ) -> tuple[list[tuple[str, int, str, str]], int] | None:
        """Scan ``files`` with ripgrep's JSON output; ``None`` when rg cannot be trusted.

        The file list comes from the same bounded walk the Python scan uses, so the
        accelerator cannot change which files are searched. Any rg failure falls back to
        the Python scan, which is the reference behaviour.
        """
        relative_by_path = {
            str(path): path.relative_to(self.workspace).as_posix() for path in files
        }
        references: list[tuple[str, int, str, str]] = []
        for start in range(0, len(files), RG_BATCH_SIZE):
            batch = [str(path) for path in files[start : start + RG_BATCH_SIZE]]
            command = [rg, "--json", "--no-heading", "--no-ignore", "--text", "--color", "never"]
            for pattern in R2_REFERENCE_PATTERNS:
                command.extend(["-e", pattern])
            command.extend(batch)
            status, stdout, _ = run_command(command, timeout=COMMAND_TIMEOUT_SECONDS * 3)
            if status not in (0, 1):
                return None
            for line in stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    return None
                if payload.get("type") != "match":
                    continue
                data = payload.get("data") or {}
                path_field = data.get("path") or {}
                path_text = path_field.get("text") if isinstance(path_field, dict) else None
                relative = relative_by_path.get(str(path_text))
                if relative is None:
                    continue
                line_number = int(data.get("line_number") or 0)
                for submatch in data.get("submatches") or []:
                    match_text = str((submatch.get("match") or {}).get("text") or "")
                    kind = self._classify_reference(match_text)
                    if kind:
                        references.append((relative, line_number, kind, match_text))
        return references, (0 if references else 1)

    def _scan_with_python(self, files: Sequence[Path]) -> list[tuple[str, int, str, str]]:
        """Scan ``files`` line by line with the standard library."""
        compiled = [re.compile(pattern) for pattern in R2_REFERENCE_PATTERNS]
        references: list[tuple[str, int, str, str]] = []
        for path in files:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue
            relative = path.relative_to(self.workspace).as_posix()
            text = data.decode("utf-8", "replace")
            if path.suffix.lower() in MARKDOWN_SUFFIXES:
                text = mask_markdown_code(text)
            for line_number, line in enumerate(text.splitlines(), start=1):
                if len(line) > MAX_SCAN_LINE_LENGTH:
                    line = line[:MAX_SCAN_LINE_LENGTH]
                for pattern in compiled:
                    for match in pattern.finditer(line):
                        kind = self._classify_reference(match.group(0))
                        if kind:
                            references.append((relative, line_number, kind, match.group(0)))
        return references

    def _scan_references(
        self, files: Sequence[Path]
    ) -> tuple[list[tuple[str, int, str, str]], str, int]:
        """Return ``(references, engine_used, exit_status)`` for the given files.

        Markdown prose is always scanned by the Python pass so the code-example masking
        applies to it; every other file goes through ripgrep when it is available and
        through the Python pass otherwise.
        """
        if not files:
            return [], "no files to scan", 0
        prose = [path for path in files if path.suffix.lower() in MARKDOWN_SUFFIXES]
        code_files = [path for path in files if path.suffix.lower() not in MARKDOWN_SUFFIXES]
        references: list[tuple[str, int, str, str]] = list(self._scan_with_python(prose))
        engines = ["markdown-masked python scan"] if prose else []
        status = 0
        if code_files:
            rg = shutil.which("rg")
            accelerated = self._scan_with_rg(rg, code_files) if rg else None
            if accelerated is not None:
                found, status = accelerated
                references.extend(found)
                engines.append("ripgrep")
            else:
                references.extend(self._scan_with_python(code_files))
                engines.append("python scan")
        unique = sorted(set(references))[:MAX_REFERENCES]
        return unique, " + ".join(engines) if engines else "no files to scan", status

    def _admit_reference(
        self,
        *,
        rung: str,
        relative: str,
        line_number: int,
        kind: str,
        reference: str,
    ) -> Candidate | None:
        """Admit a candidate from one declared reference, or record why it was excluded."""
        text = reference.strip().rstrip(TRAILING_PUNCTUATION)
        evidence = f"declared reference in {relative}:{line_number} ({kind})"
        if kind == "declared-repository-field":
            value = re.sub(r"^repository:\s*", "", text).strip().strip("/")
            segments = [segment for segment in value.split("/") if segment]
            if len(segments) < 2:
                return None
            repository_name = segments[-1]
            namespace = "/".join(segments[:-1])
            if self._is_own_repository_name(repository_name):
                self._record(
                    rung,
                    f"reference in {relative}:{line_number}",
                    0,
                    OUTCOME_ABSENT,
                    "reference names this workspace's own repository; excluded",
                )
                return None
            return self._admit(
                rung=rung,
                repository_name=repository_name,
                owning_team=namespace,
                remote_location=None,
                access_route="clone",
                evidence=(
                    f"{evidence}; the field states no location, so the organisation is "
                    "the only ownership evidence"
                ),
                identity=f"declared:{slugify(namespace)}/{slugify(repository_name)}",
            )
        admitted = self._admit_location(
            rung=rung,
            location=text,
            evidence=evidence,
        )
        if admitted is None:
            _, name, _ = classify_location(strip_userinfo(text))
            if name and self._is_own_repository_name(name):
                self._record(
                    rung,
                    f"reference in {relative}:{line_number}",
                    0,
                    OUTCOME_ABSENT,
                    "reference names this workspace's own repository; excluded",
                )
        return admitted

    def _run_r2(self) -> RungResult:
        rung = "R2"
        before = len(self.candidates)
        files = self._declared_relationship_files()
        self._record(
            rung,
            f"bounded walk of <workspace> depth={self.max_depth} for declared-relationship files",
            0,
            OUTCOME_SUCCESS if files else OUTCOME_ABSENT,
            f"{len(files)} declared-relationship file(s) selected",
        )
        references, engine, exit_status = self._scan_references(files)
        self._record(
            rung,
            f"reference scan of {len(files)} declared-relationship file(s) ({engine})",
            exit_status,
            OUTCOME_SUCCESS if references else OUTCOME_ABSENT,
            f"{len(references)} repository reference(s) found",
        )
        for relative, line_number, kind, reference in references:
            self._admit_reference(
                rung=rung,
                relative=relative,
                line_number=line_number,
                kind=kind,
                reference=reference,
            )
        admitted_count = len(self.candidates) - before
        detail = (
            f"{len(files)} declared-relationship file(s) scanned using {engine}; "
            f"{len(references)} reference(s); {admitted_count} candidate(s) admitted"
        )
        return RungResult(
            rung,
            (
                f"bounded walk depth={self.max_depth} over declared-relationship files; "
                "reference scan for git@host:, ssh://, https?://<host>/<path>.git and "
                "repository: <org>/<repo>"
            ),
            OUTCOME_SUCCESS if admitted_count else OUTCOME_ABSENT,
            admitted_count,
            detail,
        )

    # -- rung R3: local mounts and handoffs --------------------------------------------

    def _run_r3(self) -> RungResult:
        rung = "R3"
        before = len(self.candidates)
        roots = self._admissible_mount_roots(rung)
        checkouts_found = 0
        for index, root in enumerate(roots, start=1):
            label = f"mount-{index}"
            checkouts = self._git_checkout_roots(root, skip_top_level=frozenset())
            checkouts_found += len(checkouts)
            self._record(
                rung,
                f"bounded listing of {label} depth={self.max_depth} for git checkouts",
                0,
                OUTCOME_SUCCESS if checkouts else OUTCOME_ABSENT,
                f"{len(checkouts)} git checkout(s) under {label}",
            )
            for checkout in checkouts:
                if not self._is_external_checkout(checkout, rung, f"under {label}"):
                    continue
                self._admit_checkout(
                    rung,
                    checkout,
                    location=str(checkout),
                    phrase=f"under {label}",
                )

        # Environment variable names are inspected; the value of a checkout-shaped
        # variable is used only as the path it names and is never rendered into the
        # inventory, the log or stdout.
        variable_names = sorted(name for name in os.environ if is_checkout_shaped_name(name))
        self._record(
            rung,
            "scan of environment variable names for checkout-shaped names (values not recorded)",
            0,
            OUTCOME_SUCCESS if variable_names else OUTCOME_ABSENT,
            f"{len(variable_names)} checkout-shaped environment variable name(s)"
            + (f": {', '.join(variable_names)}" if variable_names else ""),
        )
        for name in variable_names:
            value = os.environ.get(name, "")
            if not value:
                continue
            try:
                directory = Path(value).expanduser()
                if not directory.is_dir():
                    continue
                resolved = directory.resolve()
            except OSError:
                continue
            checkouts = self._git_checkout_roots(resolved, skip_top_level=frozenset())
            self._record(
                rung,
                f"bounded listing of the path named by {name} depth={self.max_depth}",
                0,
                OUTCOME_SUCCESS if checkouts else OUTCOME_ABSENT,
                f"{len(checkouts)} git checkout(s) under the path named by {name}",
            )
            for checkout in checkouts:
                if not self._is_external_checkout(
                    checkout, rung, f"named by environment variable {name}"
                ):
                    continue
                self._admit_checkout(
                    rung,
                    checkout,
                    location=str(checkout),
                    phrase=f"named by environment variable {name}",
                )

        admitted_count = len(self.candidates) - before
        detail = (
            f"{len(roots)} admissible local mount root(s); {checkouts_found} checkout(s) under "
            f"them; {len(variable_names)} checkout-shaped environment variable name(s); "
            f"{admitted_count} candidate(s) admitted"
        )
        return RungResult(
            rung,
            (
                "findmnt -rno TARGET,FSTYPE; bounded listing of each admissible local mount "
                f"root depth={self.max_depth}; scan of environment variable names for "
                "checkout-shaped names"
            ),
            OUTCOME_SUCCESS if admitted_count else OUTCOME_ABSENT,
            admitted_count,
            detail,
        )

    # -- rung R4: peer-supplied exports already present --------------------------------

    @staticmethod
    def _archive_repository_name(filename: str) -> str:
        """Return the repository name an export archive's filename states."""
        lowered = filename.lower()
        for suffix in sorted(ARCHIVE_SUFFIXES, key=len, reverse=True):
            if lowered.endswith(suffix):
                stem = filename[: len(filename) - len(suffix)]
                return stem or filename
        return filename

    def _find_archives(self, root: Path, *, skip_top_level: frozenset[str]) -> list[Path]:
        """Return export archives at or under ``root`` within the walk bounds."""
        archives: list[Path] = []
        for entry in self._bounded_walk(root, skip_top_level=skip_top_level):
            if not entry.name.lower().endswith(ARCHIVE_SUFFIXES):
                continue
            try:
                if entry.is_file():
                    archives.append(entry)
            except OSError:
                continue
        return archives

    def _run_r4(self) -> RungResult:
        rung = "R4"
        before = len(self.candidates)
        workspace_archives = self._find_archives(
            self.workspace, skip_top_level=WORKSPACE_SCAN_SKIP
        )
        self._record(
            rung,
            f"bounded search of <workspace> depth={self.max_depth} for export archives",
            0,
            OUTCOME_SUCCESS if workspace_archives else OUTCOME_ABSENT,
            f"{len(workspace_archives)} export archive(s) in the workspace",
        )
        for archive in workspace_archives:
            relative = self._relative(archive)
            self._admit(
                rung=rung,
                repository_name=self._archive_repository_name(archive.name),
                owning_team=None,
                remote_location=relative,
                access_route="export",
                evidence=f"peer-supplied export archive '{relative}' present in the workspace",
                identity=f"export:{relative}",
            )
        mounts = self._admissible_mount_roots(rung)
        for index, root in enumerate(mounts, start=1):
            label = f"mount-{index}"
            archives = self._find_archives(root, skip_top_level=frozenset())
            self._record(
                rung,
                f"bounded search of {label} depth={self.max_depth} for export archives",
                0,
                OUTCOME_SUCCESS if archives else OUTCOME_ABSENT,
                f"{len(archives)} export archive(s) under {label}",
            )
            for archive in archives:
                self._admit(
                    rung=rung,
                    repository_name=self._archive_repository_name(archive.name),
                    owning_team=None,
                    remote_location=str(archive),
                    access_route="export",
                    evidence=f"export archive '{archive.name}' present under {label}",
                    identity=f"export:{archive}",
                )
        admitted_count = len(self.candidates) - before
        detail = (
            f"{len(workspace_archives)} export archive(s) in the workspace; {len(mounts)} "
            f"admissible local mount root(s) searched; {admitted_count} candidate(s) admitted; "
            "nothing extracted at discovery"
        )
        return RungResult(
            rung,
            (
                f"bounded search depth={self.max_depth} of <workspace> and admissible local "
                "mount roots for " + ", ".join(ARCHIVE_SUFFIXES)
            ),
            OUTCOME_SUCCESS if admitted_count else OUTCOME_ABSENT,
            admitted_count,
            detail,
        )

    # -- rung R5: a version-control host, using a credential already held --------------

    @staticmethod
    def _credential_host(variable_name: str) -> str | None:
        """Infer the version-control host a credential-shaped variable name refers to.

        Returns ``None`` when the host cannot be determined from the name alone: no host
        discovery has not named is probed, and an Azure credential needs an organisation
        that a variable name does not carry.
        """
        upper = variable_name.upper()
        if "GITHUB" in upper or upper.startswith("GH_"):
            return "github"
        if "GITLAB" in upper:
            return "gitlab"
        if "BITBUCKET" in upper:
            return "bitbucket"
        return None

    @staticmethod
    def _normalise_host_listing(host: str, payload: Any) -> list[dict[str, Any]]:
        """Normalise a host's repository listing into sorted, credential-free records."""
        if isinstance(payload, list):
            items: list[Any] = payload
        elif isinstance(payload, dict) and isinstance(payload.get("values"), list):
            items = payload["values"]
        else:
            items = []
        records: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if host == "github":
                full_name = str(item.get("full_name") or "")
                owner_field = item.get("owner")
                owner = owner_field.get("login") if isinstance(owner_field, dict) else None
                clone_url = item.get("clone_url") or item.get("html_url") or ""
                archived = bool(item.get("archived"))
                fork = bool(item.get("fork"))
            elif host == "gitlab":
                full_name = str(item.get("path_with_namespace") or "")
                owner = full_name.rsplit("/", 1)[0] if "/" in full_name else None
                clone_url = item.get("http_url_to_repo") or ""
                archived = bool(item.get("archived"))
                fork = bool(item.get("forked_from_project"))
            else:
                full_name = str(item.get("full_name") or "")
                owner_field = item.get("owner")
                owner = (
                    owner_field.get("username") or owner_field.get("nickname")
                    if isinstance(owner_field, dict)
                    else None
                )
                links = item.get("links") if isinstance(item.get("links"), dict) else {}
                clones = links.get("clone") if isinstance(links.get("clone"), list) else []
                clone_url = ""
                for entry in clones:
                    if isinstance(entry, dict) and str(entry.get("name")) == "https":
                        clone_url = str(entry.get("href") or "")
                        break
                archived = False
                fork = bool(item.get("parent"))
            if not full_name:
                continue
            records.append(
                {
                    "full_name": full_name,
                    "owner": owner,
                    "clone_url": strip_userinfo(str(clone_url)),
                    "archived": archived,
                    "fork": fork,
                }
            )
        records.sort(key=lambda record: record["full_name"])
        return records[:MAX_LISTED_CANDIDATES]

    def _fetch_host_listing(
        self, host: str, variable_name: str
    ) -> tuple[str, int, str, list[dict[str, Any]]]:
        """Perform one read-only GET against ``host``'s repository listing endpoint.

        The credential's value is placed in the request header only; it is never logged,
        returned or recorded. Returns ``(outcome, exit_status, detail, records)``.
        """
        token = os.environ.get(variable_name, "")
        if not token:
            return OUTCOME_NO_CREDENTIAL, -1, f"{variable_name} is set but empty", []
        endpoints: dict[str, tuple[str, dict[str, str]]] = {
            "github": (
                "https://api.github.com/user/repos?per_page=100&sort=full_name",
                {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            ),
            "gitlab": (
                "https://gitlab.com/api/v4/projects?membership=true&simple=true&per_page=100",
                {"PRIVATE-TOKEN": token},
            ),
            "bitbucket": (
                "https://api.bitbucket.org/2.0/repositories?role=member&pagelen=100",
                {"Authorization": f"Bearer {token}"},
            ),
        }
        url, headers = endpoints[host]
        headers["User-Agent"] = "repo-review-discovery"
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
                status = int(getattr(response, "status", 0) or 0)
                body = response.read(MAX_LISTING_BYTES)
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            outcome = OUTCOME_DENIED if code in (401, 403) else OUTCOME_ABSENT
            return outcome, -1, f"listing endpoint returned HTTP {code}", []
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return (
                OUTCOME_ABSENT,
                -1,
                f"listing endpoint unreachable: {type(exc).__name__}",
                [],
            )
        try:
            payload = json.loads(body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return OUTCOME_ABSENT, status, "listing response was not JSON", []
        records = self._normalise_host_listing(host, payload)
        if not records:
            return OUTCOME_ABSENT, status, f"{host} listing returned no repositories", []
        return (
            OUTCOME_SUCCESS,
            status,
            f"{len(records)} repositories listed by {host} for the credential in {variable_name}",
            records,
        )

    def _run_r5(self) -> RungResult:
        rung = "R5"
        before = len(self.candidates)
        variable_names = sorted(name for name in os.environ if CREDENTIAL_NAME_RE.search(name))
        self.credential_scope = {
            "present": bool(variable_names),
            "variable_names": variable_names,
            "claimed_scope": "none",
        }
        self._record(
            rung,
            "scan of environment variable names for credential-shaped names (values never read)",
            0,
            OUTCOME_SUCCESS if variable_names else OUTCOME_NO_CREDENTIAL,
            (
                f"{len(variable_names)} credential-shaped environment variable name(s): "
                f"{', '.join(variable_names)}"
                if variable_names
                else "no credential-shaped environment variable name present"
            ),
        )
        shape = (
            "scan of environment variable names for credential-shaped names; single "
            "read-only GET to the named host's repository listing endpoint"
        )
        if not variable_names:
            return RungResult(
                rung,
                shape,
                OUTCOME_NO_CREDENTIAL,
                0,
                "no credential-shaped environment variable name present; no host contacted",
            )
        host: str | None = None
        chosen: str | None = None
        for name in variable_names:
            candidate_host = self._credential_host(name)
            if candidate_host:
                host, chosen = candidate_host, name
                break
        if host is None or chosen is None:
            detail = (
                f"{len(variable_names)} credential-shaped name(s), none naming a host whose "
                "listing endpoint is known; no host contacted"
            )
            self._record(
                rung,
                "host inference from credential-shaped variable names",
                0,
                OUTCOME_UNSUPPORTED,
                detail,
            )
            return RungResult(rung, shape, OUTCOME_UNSUPPORTED, 0, detail)
        outcome, exit_status, detail, records = self._fetch_host_listing(host, chosen)
        self._record(
            rung,
            f"single read-only GET to the {host} repository listing endpoint",
            exit_status,
            outcome,
            detail,
        )
        if outcome == OUTCOME_SUCCESS:
            self.credential_scope["claimed_scope"] = (
                f"repositories visible to the credential in {chosen} on {host}"
            )
            for record in records:
                full_name = record["full_name"]
                owner = record["owner"] or (
                    full_name.rsplit("/", 1)[0] if "/" in full_name else None
                )
                self._admit(
                    rung=rung,
                    repository_name=full_name.rsplit("/", 1)[-1],
                    owning_team=owner,
                    remote_location=record["clone_url"] or None,
                    access_route="clone",
                    evidence=(
                        f"{host} repository listing returned '{full_name}' for credential "
                        f"variable {chosen}"
                    ),
                    identity=record["clone_url"] or full_name,
                    archived=record["archived"],
                    fork=record["fork"],
                )
        admitted_count = len(self.candidates) - before
        summary = (
            f"{len(variable_names)} credential-shaped name(s); host={host}; "
            f"{admitted_count} candidate(s) admitted"
        )
        return RungResult(
            rung,
            shape,
            OUTCOME_SUCCESS if admitted_count else outcome,
            admitted_count,
            summary if admitted_count else f"{outcome}: {detail}",
        )


# --------------------------------------------------------------------------------------
# Output writers
# --------------------------------------------------------------------------------------


def write_discovery_json(path: Path, payload: dict[str, Any]) -> None:
    """Write the discovery document as UTF-8 JSON with two-space indentation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def write_discovery_log(path: Path, rows: Sequence[LogRow]) -> None:
    """Rewrite the discovery log: the six-column header, then one row per probe."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["\t".join(LOG_COLUMNS)]
    for row in rows:
        lines.append(
            "\t".join(
                (
                    row.rung,
                    sanitise_field(row.command_shape),
                    str(int(row.exit_status)),
                    row.outcome,
                    sanitise_field(row.detail),
                    row.attempted_at,
                )
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


# --------------------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------------------


def default_workspace() -> Path:
    """Return the repository root: the directory holding this tool's ``tools`` folder."""
    return Path(__file__).resolve().parents[1]


def parse_rungs(spec: str) -> list[str]:
    """Parse a comma-separated rung list into a sorted, de-duplicated list of rung ids."""
    names = [part.strip().upper() for part in spec.split(",") if part.strip()]
    if not names:
        raise ValueError(f"no rungs given; valid rungs are {', '.join(ALL_RUNGS)}")
    unknown = sorted({name for name in names if name not in ALL_RUNGS})
    if unknown:
        raise ValueError(
            f"unknown rung(s) {', '.join(unknown)}; valid rungs are {', '.join(ALL_RUNGS)}"
        )
    return sorted(set(names))


def resolve_output_path(raw: str, workspace: Path) -> Path:
    """Resolve an output argument: absolute paths stay, relative ones join the workspace."""
    path = Path(raw).expanduser()
    return path if path.is_absolute() else workspace / path


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser: every flag, default and exit code is described."""
    parser = argparse.ArgumentParser(
        prog="discover_connected_repositories.py",
        description=(
            "Discover the repositories connected to other teams from evidence and write the "
            "candidate inventory plus the probe log. Read-only toward everything it inspects: "
            "read-only git commands, filesystem reads, and at most one read-only HTTP GET."
        ),
        epilog=(
            "Rungs: R1 workspace-local git evidence; R2 declared relationships in workspace "
            "files; R3 local mounts and handoffs; R4 peer-supplied export archives; R5 a "
            "version-control host reached with a credential the run already holds.\n"
            "Rung outcomes: success, absent, denied, no_credential, unsupported. Zero "
            "admitted candidates is a successful discovery.\n"
            "Exit codes: 0 discovery completed (including zero candidates); 2 internal error "
            "(bad argument, unknown rung, unwritable output)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--workspace",
        default=None,
        metavar="PATH",
        help="workspace root to inspect (default: the repository root containing this tool)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        metavar="N",
        help=(
            "maximum traversal depth for every walk and listing "
            f"(default: {DEFAULT_MAX_DEPTH}; zero disables directory walks)"
        ),
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        metavar="PATH",
        help=f"candidate inventory to write (default: {DEFAULT_OUT}, relative to the workspace)",
    )
    parser.add_argument(
        "--log",
        default=DEFAULT_LOG,
        metavar="PATH",
        help=f"probe log to write (default: {DEFAULT_LOG}, relative to the workspace)",
    )
    parser.add_argument(
        "--rungs",
        default=",".join(ALL_RUNGS),
        metavar="LIST",
        help=(
            "comma-separated rungs to attempt in order "
            f"(default: {','.join(ALL_RUNGS)}; an unknown rung exits 2)"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run discovery and write the two output files; return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    workspace = (
        Path(args.workspace).expanduser().resolve() if args.workspace else default_workspace()
    )
    if not workspace.is_dir():
        print(f"error: workspace is not a directory: {args.workspace}", file=sys.stderr)
        return 2
    if args.max_depth < 0:
        print("error: --max-depth must be zero or greater", file=sys.stderr)
        return 2
    try:
        rungs = parse_rungs(args.rungs)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        discovery = Discovery(workspace, max_depth=args.max_depth, rungs=rungs)
        payload = discovery.run()
        write_discovery_json(resolve_output_path(args.out, workspace), payload)
        write_discovery_log(resolve_output_path(args.log, workspace), discovery.log_rows)
    except OSError as exc:
        print(f"error: could not write discovery output: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # an internal error must exit 2, never a traceback
        print(f"error: discovery failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for entry in payload["rungs"]:
        print(
            f"{entry['rung']} outcome={entry['outcome']} "
            f"candidates={entry['candidates_found']} detail={entry['detail']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
