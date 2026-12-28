#!/usr/bin/env python3
"""The single completion gate for the consolidated review.

Component 5 of the consolidated-review acquisition pipeline and stage S6, with
stage S0 (``--preflight``) as its other mode.  The check list below is the
authoritative definition of "done": when this gate exits 0 the review is
internally consistent, evidenced and free of secret material.

Read-only guarantee
-------------------
Nothing here writes into ``corpus/``, ``review/``, ``tools/`` or ``tests/``.  The
only write is the optional ``--report <json>`` path, which is refused when it
resolves inside any of those directories.  No function edits the review's prose,
repairs a provenance record or redacts a file in place: a defect is reported and
the stage that produced it is re-run.  No network request is made.

Interface contract
------------------
``python3 tools/verify_deliverables.py [--preflight] [--strict | --no-strict]
[--report <json>]``.  The workspace root is the parent of this file's directory;
no path outside it is accepted or emitted.  Defects print one per line as
``<repository-root-relative path>: <reason>``, naming the file, the line number
and -- for a redaction finding -- the rule id.  A defect line never carries a
matched secret value or any function of one.

Exit codes
----------
``0`` every check passed; ``1`` at least one fatal defect was found; ``2``
internal error: an unreadable manifest, an unusable workspace root or an
unexpected exception.

Checks, in the fixed order they run
-----------------------------------
1. ``schema``                 manifest, discovery record, retrieval-attempts log,
                              discovery log and ``_provenance.json`` against the
                              provenance schema.
2. ``bijection``              corpus files and manifest artefacts correspond
                              one-for-one; no orphan file, no missing file.
3. ``cross-references``       the rendered review carries its eight sections in
                              order, names every discovered repository, and its
                              gaps register agrees with the attempts log.
4. ``secret-sweep``           every file under ``corpus/`` and ``review/``
                              re-screened through ``tools/redact.py``.
5. ``gitignore``              no landed path and no review path is matched by a
                              ``.gitignore`` rule, and every rule is root-anchored.
6. ``sanitisation-email``     no e-mail address in ``review/``; no git-author
                              identity or repository-host noreply address in
                              ``corpus/``.
7. ``sanitisation-paths``     no absolute path outside the workspace in
                              ``review/``; no workspace path and no harness
                              job-directory name in ``corpus/``.
8. ``sanitisation-platform``  no platform-internal marker and no ``[bot]``
                              identity in ``corpus/`` or ``review/``.
9. ``tool-floors``            git >= 2.40, python >= 3.11, tar and sha256sum
                              present.

Under ``--no-strict`` only ``bijection``, ``secret-sweep`` and ``gitignore`` stay
fatal; the other checks are reported as warnings and do not fail the run.
``--strict`` is the default.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    # tools/ carries no package marker, so the sibling redactor is resolved by
    # path rather than by package import.
    sys.path.insert(0, str(_TOOLS_DIR))

import redact  # noqa: E402  (must follow the sys.path insertion above)

SCHEMA_VERSION = "1"

MANIFEST_REL = "review/provenance/manifest.json"
DISCOVERY_REL = "review/provenance/discovery.json"
ATTEMPTS_REL = "review/provenance/retrieval-attempts.tsv"
DISCOVERY_LOG_REL = "review/provenance/discovery-log.tsv"
REVIEW_REL = "review/consolidated-review.md"
REVIEW_DIR_REL = "review"
CORPUS_DIR_REL = "corpus"
GITIGNORE_REL = ".gitignore"

# Environment findings are reported against this tool's own path, so every
# defect line keeps the `<path>: <reason>` shape.
TOOL_REL = "tools/verify_deliverables.py"

# Directories this tool must never write into: `--report` is refused there.
PROTECTED_DIRS: tuple[str, ...] = (CORPUS_DIR_REL, REVIEW_DIR_REL, "tools", "tests")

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

ACCESS_ROUTES: tuple[str, ...] = (
    "local_worktree",
    "clone",
    "archive_endpoint",
    "export",
    "derived",
)

DISCOVERY_RUNGS: tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5")
ATTEMPT_RUNGS: tuple[str, ...] = ("L1", "L2", "L3", "L4", "L5", "L6", "L7")

# Closed vocabulary of the retrieval-attempts ledger.  `not_reachable` is a gap
# reason derived from these outcomes, never an outcome of its own.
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

# Outcomes one discovery rung records in discovery.json and its log.
DISCOVERY_RUNG_OUTCOMES: tuple[str, ...] = (
    "success",
    "absent",
    "denied",
    "no_credential",
    "unsupported",
)

# Outcomes that make an attempt a recorded gap.  A literal `not_reachable` is
# accepted here in case the ladder ever writes it, but a repository reaches the
# `not_reachable` gap reason through the derivation in :func:`_gap_reason`.
GAP_OUTCOMES: frozenset[str] = frozenset(set(ATTEMPT_OUTCOMES) - {"success"}) | {
    "not_reachable"
}

GAP_RESOURCE_KINDS: tuple[str, ...] = (
    "repository",
    "artefact_class",
    "single_artefact",
)

GAP_REASONS: tuple[str, ...] = (
    "not_discovered",
    "not_reachable",
    "denied",
    "absent",
    "unparsed",
    "not_converted",
    "not_supplied",
    "oversize",
    "exceeds_screening_ceiling",
)

GAP_STATUSES: tuple[str, ...] = ("blocked", "partial", "escalated")

REPOSITORY_FIELDS: tuple[str, ...] = (
    "repository_id",
    "repository_name",
    "owning_team",
    "remote_location",
    "connection_evidence",
    "discovery_rung",
    "access_route",
    "revision",
    "tree_oid",
    "archived",
    "fork",
    "read_only",
    "write_permitted",
    "licence_files",
    "retrieved_at",
    "tool_versions",
    "counts",
)

# Optional on a repository record; the ownership register reads it.
REPOSITORY_OPTIONAL_FIELDS: tuple[str, ...] = ("snapshot_commit_at",)

ARTEFACT_FIELDS: tuple[str, ...] = (
    "repository_id",
    "path",
    "artefact_class",
    "landing",
    "corpus_path",
    "size_bytes",
    "blob_oid",
    "sha256",
    "normalised_digest",
    "citation",
    "redaction_count",
    "notes",
)

# A redaction record carries these five fields and no others: any further field
# could hold a value or a digest of one.
REDACTION_FIELDS: frozenset[str] = frozenset(
    {"repository_id", "path", "line", "rule_id", "placeholder"}
)

UNRESOLVED_FIELDS: tuple[str, ...] = (
    "repository_id",
    "path",
    "key",
    "source_kind",
)

DISCOVERY_TOP_LEVEL: tuple[str, ...] = (
    "as_of",
    "rungs",
    "candidates",
    "credential_scope",
)

RUNG_FIELDS: tuple[str, ...] = (
    "rung",
    "command_shape",
    "outcome",
    "candidates_found",
    "detail",
)

CREDENTIAL_SCOPE_FIELDS: tuple[str, ...] = (
    "present",
    "variable_names",
    "claimed_scope",
)

ATTEMPTS_HEADER: tuple[str, ...] = (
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

DISCOVERY_LOG_HEADER: tuple[str, ...] = (
    "rung",
    "command_shape",
    "exit_status",
    "outcome",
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

SECTION_HEADINGS: tuple[str, ...] = (
    "Scope and Method",
    "Corpus Inventory",
    "Per-Repository Chapters",
    "Cross-Repository Registers",
    "Gaps Register",
    "What This Review Cannot Conclude",
    "Conclusions and Recommended Actions",
    "Reproducing This Review",
)

# Landing-gate ceilings owned by the peer-material boundary: 256 KiB for an
# ordinary artefact, 1 MiB for a lock file or dependency manifest.
DEFAULT_MAX_FILE_BYTES: int = 262_144
DEFAULT_MAX_LOCKFILE_BYTES: int = 1_048_576

# Same fixed set the collector uses for the larger ceiling.
DEPENDENCY_MANIFEST_NAMES: frozenset[str] = frozenset(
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

LOCK_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?<![a-z])lock(?:[-_.]|$)|[-_.]lock(?![a-z])"
)

GIT_VERSION_FLOOR: tuple[int, int] = (2, 40)
PYTHON_VERSION_FLOOR: tuple[int, int] = (3, 11)

# Tools whose presence the preflight enforces.  The absent optional tools are
# substituted by standard-library code and are never a defect.
REQUIRED_TOOLS: tuple[str, ...] = ("git", "tar", "sha256sum")
OPTIONAL_TOOLS: tuple[str, ...] = (
    "rg",
    "jq",
    "yq",
    "gitleaks",
    "trufflehog",
    "pandoc",
)
OPTIONAL_TOOL_ROLE: dict[str, str] = {
    "rg": "accelerator only; the Python scan is the reference behaviour",
    "jq": "replaced by json from the standard library",
    "yq": "replaced by the shallow YAML extraction in tools/collect_artefacts.py",
    "gitleaks": "replaced by tools/redact.py",
    "trufflehog": "replaced by tools/redact.py",
    "pandoc": "replaced by direct markdown rendering",
}

REPOSITORY_ID_RE: re.Pattern[str] = re.compile(
    r"^[a-z0-9]+(-[a-z0-9]+)*/[a-z0-9]+(-[a-z0-9]+)*$"
)
RULE_ID_RE: re.Pattern[str] = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
RFC3339_UTC_RE: re.Pattern[str] = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)
VARIABLE_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
REMOTE_USERINFO_RE: re.Pattern[str] = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/\s]*@"
)
EMAIL_RE: re.Pattern[str] = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
GIT_IDENTITY_RE: re.Pattern[str] = re.compile(r"<[\w.+-]+@[\w-]+\.[\w.-]+>")
NOREPLY_RE: re.Pattern[str] = re.compile(r"noreply@|users\.noreply\.github\.com")
ABS_PATH_RE: re.Pattern[str] = re.compile(
    r"/(?:tmp|home|Users|var|etc|opt|usr|mnt|srv)/\S+"
)
JOB_DIR_RE: re.Pattern[str] = re.compile(r"\bpi-\d+-[0-9a-f]+\b")
BOT_RE: re.Pattern[str] = re.compile(r"\[bot\]")
RUNG_TOKEN_RE: re.Pattern[str] = re.compile(r"\bL[1-7]\b")
HEADING_NUMBER_RE: re.Pattern[str] = re.compile(r"^\d+(?:\.\d+)*\.?\s+")
VERSION_NUMBER_RE: re.Pattern[str] = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
TABLE_DIVIDER_RE: re.Pattern[str] = re.compile(r"^:?-{2,}:?$")

# Case-insensitive tokens that must never reach the deliverable.  Extend this
# tuple when another platform-internal name has to be kept out.
PLATFORM_MARKERS: tuple[str, ...] = ("blitzy",)

# Checks that remain fatal under --no-strict.
ALWAYS_FATAL: frozenset[str] = frozenset({"bijection", "secret-sweep", "gitignore"})

Defect = tuple[str, str]


class InternalError(Exception):
    """Raised when the gate cannot run at all: exit code 2."""


@dataclass
class Check:
    """One named check and the defects it found.

    Attributes:
        name: Stable check identifier reported in the JSON report.
        fatal: Whether a defect in this check fails the run under ``--no-strict``.
        defects: ``(path, reason)`` pairs; sorted and deduplicated on output.
    """

    name: str
    fatal: bool
    defects: list[Defect] = field(default_factory=list)

    def add(self, path: str, reason: str) -> None:
        """Record one defect against a root-relative path."""
        self.defects.append((path, reason))

    def sorted_defects(self) -> list[Defect]:
        """Return the defects deduplicated and ordered by ``(path, reason)``."""
        return sorted(set(self.defects))

    def defect_lines(self) -> list[str]:
        """Return the defects rendered as ``<path>: <reason>`` lines."""
        return [f"{path}: {reason}" for path, reason in self.sorted_defects()]


# ---------------------------------------------------------------------------
# Workspace access
# ---------------------------------------------------------------------------


def workspace_root() -> Path:
    """Return the workspace root: the parent of this file's directory.

    Arguments:
        None.

    Returns:
        The resolved workspace root.

    Raises:
        InternalError: The root is not a directory.

    Touches the filesystem (one ``stat``); never the network.
    """
    root = Path(__file__).resolve().parents[1]
    if not root.is_dir():
        raise InternalError(f"workspace root is not a directory: {root}")
    return root


def _files_under(root: Path, rel_dir: str) -> list[tuple[str, Path]]:
    """Return every file under ``rel_dir``, ordered by root-relative path.

    Arguments:
        root: Workspace root.
        rel_dir: Root-relative directory to walk; a missing directory yields ``[]``.

    Returns:
        ``(root-relative posix path, absolute path)`` pairs sorted by path.

    Raises:
        Nothing.

    Touches the filesystem; never the network.
    """
    base = root / rel_dir
    if not base.is_dir():
        return []
    found: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            found.append((path.relative_to(root).as_posix(), path))
    found.sort(key=lambda item: item[0])
    return found


def _lenient_text(path: Path) -> str:
    """Return a file's bytes as text without ever failing on invalid UTF-8.

    Arguments:
        path: File to read.

    Returns:
        The text with undecodable bytes preserved as surrogates, so a scan sees
        every line of a peer artefact that is not valid UTF-8.

    Raises:
        OSError: The file cannot be read.

    Touches the filesystem; never the network.
    """
    return path.read_bytes().decode("utf-8", errors="surrogateescape")


class Gate:
    """Loads the workspace's provenance documents once and shares them by check.

    Every document is read lazily and memoised, so a load failure is reported by
    the schema check once and the later checks read the same result.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self._json: dict[str, tuple[Any | None, list[Defect]]] = {}
        self._tsv: dict[str, tuple[list[dict[str, str]], list[Defect]]] = {}
        self._text: dict[str, tuple[str | None, list[Defect]]] = {}

    # -- documents ---------------------------------------------------------

    def text(self, rel: str) -> tuple[str | None, list[Defect]]:
        """Return one document's UTF-8 text, or the defect that prevented it."""
        if rel not in self._text:
            self._text[rel] = self._read_text(rel)
        return self._text[rel]

    def _read_text(self, rel: str) -> tuple[str | None, list[Defect]]:
        path = self.root / rel
        if not path.is_file():
            return None, [(rel, "file is missing")]
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise InternalError(f"{rel}: cannot be read: {exc}") from exc
        try:
            return data.decode("utf-8"), []
        except UnicodeDecodeError as exc:
            return None, [
                (rel, f"is not valid UTF-8 (first bad byte at offset {exc.start})")
            ]

    def json_document(self, rel: str) -> tuple[Any | None, list[Defect]]:
        """Return one parsed JSON document, or the defect that prevented it."""
        if rel not in self._json:
            text, defects = self.text(rel)
            if text is None:
                self._json[rel] = (None, list(defects))
            else:
                try:
                    self._json[rel] = (json.loads(text), [])
                except json.JSONDecodeError as exc:
                    self._json[rel] = (
                        None,
                        [
                            (
                                rel,
                                "is not valid JSON: "
                                f"{exc.msg} (line {exc.lineno}, column {exc.colno})",
                            )
                        ],
                    )
        return self._json[rel]

    def tsv_document(
        self, rel: str, header: Sequence[str]
    ) -> tuple[list[dict[str, str]], list[Defect]]:
        """Return the rows of one tab-separated ledger and its header defects.

        A row whose field count differs from the header is reported and dropped;
        every other row comes back keyed by the header names.
        """
        if rel in self._tsv:
            return self._tsv[rel]
        defects: list[Defect] = []
        rows: list[dict[str, str]] = []
        text, text_defects = self.text(rel)
        result: tuple[list[dict[str, str]], list[Defect]]
        if text is None:
            result = ([], list(text_defects))
        else:
            lines = text.splitlines()
            if not lines:
                result = ([], [(rel, "file is empty; its header row is missing")])
            elif tuple(lines[0].split("\t")) != tuple(header):
                expected = "\t".join(header)
                defects.append(
                    (rel, f"header is not the expected columns {expected!r}")
                )
                result = ([], defects)
            else:
                for number, line in enumerate(lines[1:], start=2):
                    cells = line.split("\t")
                    if len(cells) != len(header):
                        defects.append(
                            (
                                rel,
                                f"line {number} has {len(cells)} field(s), "
                                f"expected {len(header)}",
                            )
                        )
                        continue
                    rows.append(dict(zip(header, cells)))
                result = (rows, defects)
        self._tsv[rel] = result
        return result

    # -- typed accessors ---------------------------------------------------

    def manifest(self) -> dict[str, Any] | None:
        """Return the manifest object, or ``None`` when it is unusable."""
        document, _defects = self.json_document(MANIFEST_REL)
        return document if isinstance(document, dict) else None

    def manifest_list(self, key: str) -> list[Any]:
        """Return one manifest array, or ``[]`` when it is absent or not a list."""
        document = self.manifest()
        if document is None:
            return []
        value = document.get(key)
        return list(value) if isinstance(value, list) else []

    def manifest_repositories(self) -> list[dict[str, Any]]:
        """Return the manifest's repository records that are JSON objects."""
        return [
            row for row in self.manifest_list("repositories") if isinstance(row, dict)
        ]

    def manifest_artefacts(self) -> list[dict[str, Any]]:
        """Return the manifest's artefact records that are JSON objects."""
        return [row for row in self.manifest_list("artefacts") if isinstance(row, dict)]

    def discovery(self) -> dict[str, Any] | None:
        """Return the discovery record, or ``None`` when it is unusable."""
        document, _defects = self.json_document(DISCOVERY_REL)
        return document if isinstance(document, dict) else None

    def candidates(self) -> list[dict[str, Any]]:
        """Return the discovery record's admitted candidates."""
        document = self.discovery()
        if document is None:
            return []
        value = document.get("candidates")
        if not isinstance(value, list):
            return []
        return [row for row in value if isinstance(row, dict)]

    def attempts(self) -> list[dict[str, str]]:
        """Return the retrieval-attempts rows."""
        rows, _defects = self.tsv_document(ATTEMPTS_REL, ATTEMPTS_HEADER)
        return rows

    def discovery_log(self) -> list[dict[str, str]]:
        """Return the discovery-log rows."""
        rows, _defects = self.tsv_document(DISCOVERY_LOG_REL, DISCOVERY_LOG_HEADER)
        return rows

    def deliverable_files(self) -> list[tuple[str, Path]]:
        """Return every file under ``corpus/`` and ``review/``, sorted by path."""
        found = _files_under(self.root, CORPUS_DIR_REL) + _files_under(
            self.root, REVIEW_DIR_REL
        )
        found.sort(key=lambda item: item[0])
        return found


# ---------------------------------------------------------------------------
# Stage S0: preflight -- tool presence and version floors only
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolProbe:
    """One tool's presence and version as probed from the runtime.

    Attributes:
        name: Executable name, or ``python`` for the running interpreter.
        required: Whether a missing tool or unmet floor fails the preflight.
        present: Whether the tool was found on ``PATH``.
        version: Version number the tool reported, or ``None``.
        minimum: Minimum accepted version, or ``None`` when presence is enough.
        note: What the tool is for, or what substitutes for it.
    """

    name: str
    required: bool
    present: bool
    version: str | None
    minimum: str | None
    note: str


def _dotted(parts: Sequence[int]) -> str:
    """Return a version floor as a dotted string."""
    return ".".join(str(part) for part in parts)


def _version_tuple(version: str) -> tuple[int, ...]:
    """Return the numeric components of a dotted version string.

    Arguments:
        version: A version such as ``"2.43.0"``.

    Returns:
        The leading integer components as a tuple; parsing stops at the first
        component that does not start with a digit.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    parts: list[int] = []
    for piece in version.split("."):
        digits = re.match(r"\d+", piece)
        if digits is None:
            break
        parts.append(int(digits.group(0)))
    return tuple(parts)


def _reported_version(argv: Sequence[str]) -> str | None:
    """Return the version number a tool prints, or ``None``.

    Arguments:
        argv: Command and flag that prints the version, e.g. ``["git", "--version"]``.

    Returns:
        The first ``x.y`` or ``x.y.z`` number in the tool's output, or ``None``
        when the tool is absent or printed nothing that looks like a version.

    Raises:
        Nothing: a tool that cannot run is reported as giving no version.

    Runs one subprocess; no other filesystem or network access.
    """
    if shutil.which(argv[0]) is None:
        return None
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            shell=False,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = VERSION_NUMBER_RE.search(f"{completed.stdout}\n{completed.stderr}")
    return match.group(0) if match else None


def probe_tools() -> list[ToolProbe]:
    """Probe every required and optional tool, in a fixed order.

    Arguments:
        None.

    Returns:
        Probes ordered required-first, then by tool name, so the preflight report
        is identical on every run.

    Raises:
        Nothing.

    Touches the filesystem and spawns one subprocess per present tool.
    """
    probes: list[ToolProbe] = []
    for name in REQUIRED_TOOLS:
        present = shutil.which(name) is not None
        activity = _reported_version([name, "--version"]) if present else None
        minimum = _dotted(GIT_VERSION_FLOOR) if name == "git" else None
        probes.append(ToolProbe(name, True, present, activity, minimum, "required"))
    probes.append(
        ToolProbe(
            "python",
            True,
            True,
            platform_python_version(),
            _dotted(PYTHON_VERSION_FLOOR),
            "required",
        )
    )
    for name in OPTIONAL_TOOLS:
        present = shutil.which(name) is not None
        activity = _reported_version([name, "--version"]) if present else None
        probes.append(
            ToolProbe(name, False, present, activity, None, OPTIONAL_TOOL_ROLE[name])
        )
    probes.sort(key=lambda probe: (not probe.required, probe.name))
    return probes


def platform_python_version() -> str:
    """Return the running interpreter's version as ``major.minor.micro``."""
    info = sys.version_info
    return f"{info.major}.{info.minor}.{info.micro}"


def preflight_defects(probes: Sequence[ToolProbe]) -> list[Defect]:
    """Return the preflight defects: a missing required tool or an unmet floor.

    Arguments:
        probes: Probes returned by :func:`probe_tools`.

    Returns:
        ``(path, reason)`` pairs; an optional tool's absence is never a defect.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    defects: list[Defect] = []
    for probe in probes:
        if not probe.required:
            continue
        if not probe.present:
            defects.append((TOOL_REL, f"{probe.name} is not on PATH (required)"))
            continue
        if probe.minimum is None:
            continue
        if probe.version is None:
            defects.append(
                (
                    TOOL_REL,
                    f"{probe.name} reported no version (minimum {probe.minimum})",
                )
            )
            continue
        floor = _version_tuple(probe.minimum)
        found = _version_tuple(probe.version)
        if found[: len(floor)] < floor:
            defects.append(
                (
                    TOOL_REL,
                    f"{probe.name} {probe.version} is below the required floor "
                    f"{probe.minimum}",
                )
            )
    return defects


def preflight_lines(probes: Sequence[ToolProbe]) -> list[str]:
    """Return the deterministic preflight report lines.

    Arguments:
        probes: Probes returned by :func:`probe_tools`.

    Returns:
        One header line, one line per tool and one summary line.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    lines = ["tool       required present version  minimum note"]
    for probe in probes:
        lines.append(
            f"{probe.name:<10} {'yes' if probe.required else 'no':<8} "
            f"{'yes' if probe.present else 'no':<7} "
            f"{(probe.version or '-'):<8} {(probe.minimum or '-'):<7} {probe.note}"
        )
    required = sum(1 for probe in probes if probe.required)
    satisfied = required - len(preflight_defects(probes))
    absent_optional = sum(
        1 for probe in probes if not probe.required and not probe.present
    )
    lines.append(
        f"preflight: {satisfied} of {required} required tool(s) satisfied; "
        f"{absent_optional} optional tool(s) absent, each with a standard-library "
        "substitute"
    )
    return lines



# ---------------------------------------------------------------------------
# Check 1: provenance schema
# ---------------------------------------------------------------------------

# Repository fields `_provenance.json` must agree with the manifest record on.
# Tool versions and counts are excluded: they are refreshed on a re-run.
PROVENANCE_MATCH_FIELDS: tuple[str, ...] = (
    "repository_id",
    "repository_name",
    "owning_team",
    "remote_location",
    "connection_evidence",
    "discovery_rung",
    "access_route",
    "revision",
    "tree_oid",
    "archived",
    "fork",
    "read_only",
    "write_permitted",
    "licence_files",
)


def _non_empty_string(value: Any) -> bool:
    """Return whether ``value`` is a string with at least one non-space character."""
    return isinstance(value, str) and bool(value.strip())


def _is_int(value: Any) -> bool:
    """Return whether ``value`` is an integer and not a boolean."""
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_rfc3339_utc(value: Any) -> bool:
    """Return whether ``value`` is an RFC 3339 UTC timestamp terminated by ``Z``."""
    if not isinstance(value, str) or RFC3339_UTC_RE.match(value) is None:
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def landing_ceiling(path: str) -> int:
    """Return the landing-gate ceiling in bytes for one repository-relative path.

    The predicate mirrors ``collect_artefacts.is_lockfile_or_dependency_manifest``
    so the gate and the collector cannot disagree about which artefacts hold the
    1 MiB lock-file ceiling.

    Arguments:
        path: Repository-relative artefact path.

    Returns:
        ``DEFAULT_MAX_LOCKFILE_BYTES`` for a lock file or dependency manifest,
        ``DEFAULT_MAX_FILE_BYTES`` for any other artefact.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name in DEPENDENCY_MANIFEST_NAMES:
        return DEFAULT_MAX_LOCKFILE_BYTES
    if name.endswith(".lock") or name.endswith("lockfile"):
        return DEFAULT_MAX_LOCKFILE_BYTES
    if LOCK_TOKEN_RE.search(name) is not None:
        return DEFAULT_MAX_LOCKFILE_BYTES
    if name.startswith("build.gradle") or name.startswith("settings.gradle"):
        return DEFAULT_MAX_LOCKFILE_BYTES
    for prefix in ("requirements", "constraints"):
        if name.startswith(prefix) and name.endswith(".txt"):
            return DEFAULT_MAX_LOCKFILE_BYTES
    return DEFAULT_MAX_FILE_BYTES


def _repository_defects(index: int, record: Any) -> list[Defect]:
    """Return the schema defects of one manifest repository record."""
    if not isinstance(record, Mapping):
        return [(MANIFEST_REL, f"repositories[{index}] is not an object")]
    defects: list[Defect] = []
    repository_id = record.get("repository_id")
    label = (
        repository_id if _non_empty_string(repository_id) else f"repositories[{index}]"
    )
    for name in REPOSITORY_FIELDS:
        if name not in record:
            defects.append(
                (MANIFEST_REL, f"repository {label} is missing field '{name}'")
            )
    if not (isinstance(repository_id, str) and REPOSITORY_ID_RE.match(repository_id)):
        defects.append(
            (
                MANIFEST_REL,
                f"repository {label}: repository_id is not a "
                "<team-slug>/<repository-slug> slug",
            )
        )
    if record.get("read_only") is not True:
        defects.append((MANIFEST_REL, f"repository {label}: read_only must be true"))
    if record.get("write_permitted") is not False:
        defects.append(
            (MANIFEST_REL, f"repository {label}: write_permitted must be false")
        )
    access_route = record.get("access_route")
    if access_route not in ACCESS_ROUTES:
        defects.append(
            (
                MANIFEST_REL,
                f"repository {label}: access_route {access_route!r} is not one of "
                f"{', '.join(ACCESS_ROUTES)}",
            )
        )
    discovery_rung = record.get("discovery_rung")
    if discovery_rung not in DISCOVERY_RUNGS:
        defects.append(
            (
                MANIFEST_REL,
                f"repository {label}: discovery_rung {discovery_rung!r} is not one "
                f"of {', '.join(DISCOVERY_RUNGS)}",
            )
        )
    evidence = record.get("connection_evidence")
    if not isinstance(evidence, list) or not evidence:
        defects.append(
            (
                MANIFEST_REL,
                f"repository {label}: connection_evidence must be a non-empty list; "
                "a row without evidence is not admitted",
            )
        )
    for name in ("archived", "fork"):
        if name in record and not isinstance(record.get(name), bool):
            defects.append(
                (MANIFEST_REL, f"repository {label}: '{name}' must be a boolean")
            )
    for name in (
        "owning_team",
        "remote_location",
        "revision",
        "tree_oid",
        "retrieved_at",
        *REPOSITORY_OPTIONAL_FIELDS,
    ):
        if name in record and record.get(name) is not None:
            if not isinstance(record.get(name), str):
                defects.append(
                    (
                        MANIFEST_REL,
                        f"repository {label}: '{name}' must be a string or null",
                    )
                )
    if "licence_files" in record and not isinstance(record.get("licence_files"), list):
        defects.append(
            (MANIFEST_REL, f"repository {label}: 'licence_files' must be a list")
        )
    if "tool_versions" in record and not isinstance(
        record.get("tool_versions"), Mapping
    ):
        defects.append(
            (MANIFEST_REL, f"repository {label}: 'tool_versions' must be an object")
        )
    if "counts" in record and not isinstance(record.get("counts"), Mapping):
        defects.append(
            (MANIFEST_REL, f"repository {label}: 'counts' must be an object")
        )
    remote = record.get("remote_location")
    if isinstance(remote, str) and REMOTE_USERINFO_RE.match(remote):
        defects.append(
            (
                MANIFEST_REL,
                f"repository {label}: remote_location carries URL userinfo, which must "
                "be stripped before recording",
            )
        )
    return defects


def _artefact_defects(index: int, record: Any) -> list[Defect]:
    """Return the schema defects of one manifest artefact record."""
    if not isinstance(record, Mapping):
        return [(MANIFEST_REL, f"artefacts[{index}] is not an object")]
    defects: list[Defect] = []
    repository_id = record.get("repository_id")
    path = record.get("path")
    if _non_empty_string(repository_id) and _non_empty_string(path):
        label = f"{repository_id}:{path}"
    else:
        label = f"artefacts[{index}]"
    for name in ARTEFACT_FIELDS:
        if name not in record:
            defects.append(
                (MANIFEST_REL, f"artefact {label} is missing field '{name}'")
            )
    artefact_class = record.get("artefact_class")
    if artefact_class not in ARTEFACT_CLASSES:
        defects.append(
            (
                MANIFEST_REL,
                f"artefact {label}: artefact_class {artefact_class!r} is not one of "
                f"{', '.join(ARTEFACT_CLASSES)}",
            )
        )
    landing = record.get("landing")
    if landing not in LANDING_VALUES:
        defects.append(
            (
                MANIFEST_REL,
                f"artefact {label}: landing {landing!r} is not one of "
                f"{', '.join(LANDING_VALUES)}",
            )
        )
    if landing in ("filelist_only", "not_retrieved") and not _non_empty_string(
        record.get("notes")
    ):
        defects.append(
            (
                MANIFEST_REL,
                f"artefact {label}: landing '{landing}' carries no notes reason",
            )
        )
    corpus_path = record.get("corpus_path")
    if landing in ("verbatim", "excerpt"):
        if not _non_empty_string(corpus_path):
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {label}: landing '{landing}' must set a corpus_path",
                )
            )
        elif _non_empty_string(repository_id) and _non_empty_string(path):
            subdirectory = "files" if landing == "verbatim" else "excerpts"
            prefix = f"{CORPUS_DIR_REL}/{repository_id}/{subdirectory}/"
            if not str(corpus_path).startswith(prefix):
                defects.append(
                    (
                        MANIFEST_REL,
                        f"artefact {label}: corpus_path {corpus_path!r} is not under "
                        f"{prefix}",
                    )
                )
    elif corpus_path not in (None, ""):
        defects.append(
            (
                MANIFEST_REL,
                f"artefact {label}: landing '{landing}' must not record a corpus_path",
            )
        )
    if landing == "verbatim":
        size = record.get("size_bytes")
        ceiling = landing_ceiling(str(path) if _non_empty_string(path) else "")
        if not _is_int(size):
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {label}: a verbatim artefact must record an integer "
                    "size_bytes",
                )
            )
        elif size > ceiling:
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {label}: {size} bytes is above the {ceiling}-byte "
                    "ceiling for its class",
                )
            )
    if "size_bytes" in record:
        size = record.get("size_bytes")
        if size is not None and not _is_int(size):
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {label}: 'size_bytes' must be an integer or null",
                )
            )
    for name in ("blob_oid", "sha256", "normalised_digest", "corpus_path", "notes"):
        if name in record and record.get(name) is not None:
            if not isinstance(record.get(name), str):
                defects.append(
                    (
                        MANIFEST_REL,
                        f"artefact {label}: '{name}' must be a string or null",
                    )
                )
    if "citation" in record and not isinstance(record.get("citation"), list):
        defects.append((MANIFEST_REL, f"artefact {label}: 'citation' must be a list"))
    if "redaction_count" in record:
        count = record.get("redaction_count")
        if not _is_int(count) or count < 0:
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {label}: 'redaction_count' must be a "
                    "non-negative integer",
                )
            )
    return defects


def _redaction_defects(index: int, record: Any) -> list[Defect]:
    """Return the schema defects of one manifest redaction record.

    The field set is closed: a record carrying any further field could hold a
    matched value or a digest of one, which the review must never retain.
    """
    if not isinstance(record, Mapping):
        return [(MANIFEST_REL, f"redactions[{index}] is not an object")]
    defects: list[Defect] = []
    keys = set(record)
    missing = sorted(REDACTION_FIELDS - keys)
    extra = sorted(keys - REDACTION_FIELDS)
    if missing:
        defects.append(
            (
                MANIFEST_REL,
                f"redactions[{index}] is missing field(s) {', '.join(missing)}",
            )
        )
    if extra:
        defects.append(
            (
                MANIFEST_REL,
                f"redactions[{index}] carries unexpected field(s) {', '.join(extra)}; "
                "a redaction record holds no value and no function of one",
            )
        )
    rule_id = record.get("rule_id")
    if not (isinstance(rule_id, str) and RULE_ID_RE.match(rule_id)):
        defects.append(
            (
                MANIFEST_REL,
                f"redactions[{index}]: rule_id is not a kebab-case identifier",
            )
        )
    else:
        placeholder = record.get("placeholder")
        if placeholder != redact.PLACEHOLDER_TEMPLATE.format(rule_id=rule_id):
            defects.append(
                (
                    MANIFEST_REL,
                    f"redactions[{index}]: placeholder does not match rule_id "
                    f"{rule_id!r}",
                )
            )
    if "line" in record and (not _is_int(record.get("line")) or record.get("line") < 1):
        defects.append(
            (MANIFEST_REL, f"redactions[{index}]: 'line' must be a positive integer")
        )
    for name in ("repository_id", "path"):
        if name in record and not _non_empty_string(record.get(name)):
            defects.append(
                (
                    MANIFEST_REL,
                    f"redactions[{index}]: '{name}' must be a non-empty string",
                )
            )
    return defects


def _unresolved_defects(index: int, record: Any) -> list[Defect]:
    """Return the schema defects of one unresolved-external-configuration record."""
    if not isinstance(record, Mapping):
        return [(MANIFEST_REL, f"unresolved_external_config[{index}] is not an object")]
    defects: list[Defect] = []
    for name in UNRESOLVED_FIELDS:
        if name not in record:
            defects.append(
                (
                    MANIFEST_REL,
                    f"unresolved_external_config[{index}] is missing field '{name}'",
                )
            )
        elif not _non_empty_string(record.get(name)):
            defects.append(
                (
                    MANIFEST_REL,
                    f"unresolved_external_config[{index}]: '{name}' must be a "
                    "non-empty string",
                )
            )
    return defects


def _manifest_defects(manifest: Mapping[str, Any]) -> list[Defect]:
    """Return the schema defects of the manifest document."""
    defects: list[Defect] = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        defects.append(
            (
                MANIFEST_REL,
                f"schema_version is {manifest.get('schema_version')!r}, expected "
                f"{SCHEMA_VERSION!r}",
            )
        )
    if not _non_empty_string(manifest.get("generated_at")):
        defects.append((MANIFEST_REL, "generated_at is missing or not a string"))
    for key in (
        "repositories",
        "artefacts",
        "redactions",
        "unresolved_external_config",
    ):
        if not isinstance(manifest.get(key), list):
            defects.append(
                (MANIFEST_REL, f"top-level field '{key}' is missing or not a list")
            )
    repositories = manifest.get("repositories")
    if isinstance(repositories, list):
        for index, record in enumerate(repositories):
            defects.extend(_repository_defects(index, record))
    artefacts = manifest.get("artefacts")
    if isinstance(artefacts, list):
        for index, record in enumerate(artefacts):
            defects.extend(_artefact_defects(index, record))
    redactions = manifest.get("redactions")
    if isinstance(redactions, list):
        for index, record in enumerate(redactions):
            defects.extend(_redaction_defects(index, record))
    unresolved = manifest.get("unresolved_external_config")
    if isinstance(unresolved, list):
        for index, record in enumerate(unresolved):
            defects.extend(_unresolved_defects(index, record))
    return defects


def _discovery_defects(gate: Gate) -> list[Defect]:
    """Return the schema defects of the discovery record."""
    defects: list[Defect] = []
    document, load_defects = gate.json_document(DISCOVERY_REL)
    defects.extend(load_defects)
    if document is None:
        return defects
    if not isinstance(document, dict):
        defects.append(
            (
                DISCOVERY_REL,
                f"document is a JSON {type(document).__name__}, expected an object",
            )
        )
        return defects
    keys = set(document)
    for name in DISCOVERY_TOP_LEVEL:
        if name not in keys:
            defects.append((DISCOVERY_REL, f"top-level field '{name}' is missing"))
    for name in sorted(keys - set(DISCOVERY_TOP_LEVEL)):
        defects.append((DISCOVERY_REL, f"unexpected top-level field '{name}'"))
    if not _valid_rfc3339_utc(document.get("as_of")):
        defects.append(
            (DISCOVERY_REL, "as_of is not an RFC 3339 UTC timestamp ending in 'Z'")
        )
    defects.extend(_discovery_rungs_defects(document))
    defects.extend(_discovery_candidates_defects(document))
    defects.extend(_credential_scope_defects(document))
    return defects


def _discovery_rungs_defects(document: Mapping[str, Any]) -> list[Defect]:
    """Return the defects of the ``rungs`` array of the discovery record."""
    defects: list[Defect] = []
    rungs = document.get("rungs")
    if not isinstance(rungs, list):
        defects.append((DISCOVERY_REL, "rungs is missing or not a list"))
        return defects
    seen: list[str] = []
    for index, entry in enumerate(rungs):
        if not isinstance(entry, dict):
            defects.append((DISCOVERY_REL, f"rungs[{index}] is not an object"))
            continue
        rung_id = entry.get("rung")
        label = rung_id if _non_empty_string(rung_id) else f"rungs[{index}]"
        for name in RUNG_FIELDS:
            if name not in entry:
                defects.append(
                    (DISCOVERY_REL, f"rung {label} is missing field '{name}'")
                )
        if rung_id not in DISCOVERY_RUNGS:
            defects.append(
                (
                    DISCOVERY_REL,
                    f"rung {label}: rung is not one of {', '.join(DISCOVERY_RUNGS)}",
                )
            )
        elif str(rung_id) in seen:
            defects.append(
                (DISCOVERY_REL, f"rung {label} is recorded more than once")
            )
        else:
            seen.append(str(rung_id))
        if entry.get("outcome") not in DISCOVERY_RUNG_OUTCOMES:
            defects.append(
                (
                    DISCOVERY_REL,
                    f"rung {label}: outcome {entry.get('outcome')!r} is not one of "
                    f"{', '.join(DISCOVERY_RUNG_OUTCOMES)}",
                )
            )
        if "candidates_found" in entry and not _is_int(entry.get("candidates_found")):
            defects.append(
                (DISCOVERY_REL, f"rung {label}: candidates_found must be an integer")
            )
        if "detail" in entry and not isinstance(entry.get("detail"), str):
            defects.append((DISCOVERY_REL, f"rung {label}: detail must be a string"))
    for name in DISCOVERY_RUNGS:
        if name not in seen:
            defects.append(
                (DISCOVERY_REL, f"rung {name} has no recorded outcome")
            )
    return defects


def _discovery_candidates_defects(document: Mapping[str, Any]) -> list[Defect]:
    """Return the defects of the ``candidates`` array of the discovery record."""
    defects: list[Defect] = []
    candidates = document.get("candidates")
    if not isinstance(candidates, list):
        defects.append((DISCOVERY_REL, "candidates is missing or not a list"))
        return defects
    for index, entry in enumerate(candidates):
        if not isinstance(entry, dict):
            defects.append((DISCOVERY_REL, f"candidates[{index}] is not an object"))
            continue
        repository_id = entry.get("repository_id")
        label = (
            repository_id
            if _non_empty_string(repository_id)
            else f"candidates[{index}]"
        )
        for name in REPOSITORY_FIELDS:
            if name not in entry:
                defects.append(
                    (DISCOVERY_REL, f"candidate {label} is missing field '{name}'")
                )
        if not (
            isinstance(repository_id, str) and REPOSITORY_ID_RE.match(repository_id)
        ):
            defects.append(
                (
                    DISCOVERY_REL,
                    f"candidate {label}: repository_id is not a "
                    "<team-slug>/<repository-slug> slug",
                )
            )
        evidence = entry.get("connection_evidence")
        if not isinstance(evidence, list) or not evidence:
            defects.append(
                (
                    DISCOVERY_REL,
                    f"candidate {label}: connection_evidence must be a non-empty "
                    "list; a row without evidence is not admitted",
                )
            )
        if entry.get("discovery_rung") not in DISCOVERY_RUNGS:
            defects.append(
                (
                    DISCOVERY_REL,
                    f"candidate {label}: discovery_rung must be one of "
                    f"{', '.join(DISCOVERY_RUNGS)}",
                )
            )
        if entry.get("access_route") not in ACCESS_ROUTES:
            defects.append(
                (
                    DISCOVERY_REL,
                    f"candidate {label}: access_route must be one of "
                    f"{', '.join(ACCESS_ROUTES)}",
                )
            )
        if entry.get("read_only") is not True:
            defects.append(
                (DISCOVERY_REL, f"candidate {label}: read_only must be true")
            )
        if entry.get("write_permitted") is not False:
            defects.append(
                (DISCOVERY_REL, f"candidate {label}: write_permitted must be false")
            )
        remote = entry.get("remote_location")
        if isinstance(remote, str) and REMOTE_USERINFO_RE.match(remote):
            defects.append(
                (
                    DISCOVERY_REL,
                    f"candidate {label}: remote_location carries URL userinfo, which "
                    "must be stripped before recording",
                )
            )
    return defects


def _credential_scope_defects(document: Mapping[str, Any]) -> list[Defect]:
    """Return the defects of the discovery record's credential scope.

    Only variable *names* may be recorded; an entry that is not a name is
    reported without being echoed, because it may be a credential value.
    """
    defects: list[Defect] = []
    scope = document.get("credential_scope")
    if not isinstance(scope, dict):
        defects.append(
            (DISCOVERY_REL, "credential_scope is missing or not an object")
        )
        return defects
    for name in CREDENTIAL_SCOPE_FIELDS:
        if name not in scope:
            defects.append(
                (DISCOVERY_REL, f"credential_scope is missing field '{name}'")
            )
    if "present" in scope and not isinstance(scope.get("present"), bool):
        defects.append(
            (DISCOVERY_REL, "credential_scope.present must be a boolean")
        )
    names = scope.get("variable_names")
    if not isinstance(names, list):
        defects.append(
            (DISCOVERY_REL, "credential_scope.variable_names must be a list")
        )
    else:
        for entry in names:
            if (
                not isinstance(entry, str)
                or VARIABLE_NAME_RE.match(entry) is None
                or len(entry) > 64
            ):
                defects.append(
                    (
                        DISCOVERY_REL,
                        "credential_scope.variable_names carries an entry that is not "
                        "a variable name; only names may be recorded",
                    )
                )
    if "claimed_scope" in scope and not isinstance(scope.get("claimed_scope"), str):
        defects.append(
            (DISCOVERY_REL, "credential_scope.claimed_scope must be a string")
        )
    return defects


def _attempt_defects(gate: Gate) -> list[Defect]:
    """Return the schema defects of the retrieval-attempts ledger."""
    defects: list[Defect] = []
    rows, load_defects = gate.tsv_document(ATTEMPTS_REL, ATTEMPTS_HEADER)
    defects.extend(load_defects)
    for row in rows:
        attempt_id = row.get("attempt_id") or "?"
        if not _non_empty_string(row.get("attempt_id")):
            defects.append((ATTEMPTS_REL, "an attempt row carries no attempt_id"))
        if not _non_empty_string(row.get("repository_id")):
            defects.append(
                (ATTEMPTS_REL, f"attempt {attempt_id}: repository_id is empty")
            )
        if not _non_empty_string(row.get("resource")):
            defects.append((ATTEMPTS_REL, f"attempt {attempt_id}: resource is empty"))
        rung = row.get("rung")
        if rung not in ATTEMPT_RUNGS:
            defects.append(
                (
                    ATTEMPTS_REL,
                    f"attempt {attempt_id}: rung {rung!r} is not one of "
                    f"{', '.join(ATTEMPT_RUNGS)}",
                )
            )
        outcome = row.get("outcome")
        if outcome not in ATTEMPT_OUTCOMES:
            defects.append(
                (
                    ATTEMPTS_REL,
                    f"attempt {attempt_id}: outcome {outcome!r} is not one of "
                    f"{', '.join(ATTEMPT_OUTCOMES)}",
                )
            )
        if not _non_empty_string(row.get("credential_source")):
            defects.append(
                (
                    ATTEMPTS_REL,
                    f"attempt {attempt_id}: credential_source is empty; use 'none'",
                )
            )
        byte_count = row.get("bytes") or ""
        if not byte_count.isdigit():
            defects.append(
                (
                    ATTEMPTS_REL,
                    f"attempt {attempt_id}: bytes {byte_count!r} is not a "
                    "non-negative integer",
                )
            )
        if not _valid_rfc3339_utc(row.get("attempted_at")):
            defects.append(
                (
                    ATTEMPTS_REL,
                    f"attempt {attempt_id}: attempted_at is not an RFC 3339 UTC "
                    "timestamp ending in 'Z'",
                )
            )
    return defects


def _discovery_log_defects(gate: Gate) -> list[Defect]:
    """Return the schema defects of the discovery log and its agreement.

    The log holds one row per probe attempted, so a rung may appear many times;
    what is required is that every rung appears at all and that a rung's final
    logged outcome equals the outcome recorded for it in the discovery record.
    """
    defects: list[Defect] = []
    rows, load_defects = gate.tsv_document(DISCOVERY_LOG_REL, DISCOVERY_LOG_HEADER)
    defects.extend(load_defects)
    if not rows and load_defects:
        return defects
    final: dict[str, str] = {}
    seen: set[str] = set()
    for number, row in enumerate(rows, start=2):
        rung = row.get("rung")
        if rung not in DISCOVERY_RUNGS:
            defects.append(
                (
                    DISCOVERY_LOG_REL,
                    f"line {number}: rung {rung!r} is not one of "
                    f"{', '.join(DISCOVERY_RUNGS)}",
                )
            )
        else:
            seen.add(str(rung))
            final[str(rung)] = str(row.get("outcome") or "")
        status = (row.get("exit_status") or "").strip()
        if re.match(r"^-?\d+$", status) is None:
            defects.append(
                (
                    DISCOVERY_LOG_REL,
                    f"line {number}: exit_status {status!r} is not an integer",
                )
            )
        outcome = row.get("outcome")
        if outcome not in DISCOVERY_RUNG_OUTCOMES:
            defects.append(
                (
                    DISCOVERY_LOG_REL,
                    f"line {number}: outcome {outcome!r} is not one of "
                    f"{', '.join(DISCOVERY_RUNG_OUTCOMES)}",
                )
            )
        if not _valid_rfc3339_utc(row.get("attempted_at")):
            defects.append(
                (
                    DISCOVERY_LOG_REL,
                    f"line {number}: attempted_at is not an RFC 3339 UTC timestamp "
                    "ending in 'Z'",
                )
            )
    for name in DISCOVERY_RUNGS:
        if name not in seen:
            defects.append((DISCOVERY_LOG_REL, f"rung {name} has no logged probe"))
    document = gate.discovery()
    if document is None:
        return defects
    rungs = document.get("rungs")
    if not isinstance(rungs, list):
        return defects
    for entry in rungs:
        if not isinstance(entry, dict):
            continue
        rung = entry.get("rung")
        if not isinstance(rung, str) or rung not in final:
            continue
        if final[rung] != entry.get("outcome"):
            defects.append(
                (
                    DISCOVERY_LOG_REL,
                    f"rung {rung}: its final logged outcome {final[rung]!r} does not "
                    f"match the outcome {entry.get('outcome')!r} recorded in "
                    f"{DISCOVERY_REL}",
                )
            )
    return defects


def _provenance_copy_defects(gate: Gate) -> list[Defect]:
    """Return the defects of each ``_provenance.json`` against its manifest record."""
    defects: list[Defect] = []
    for record in gate.manifest_repositories():
        repository_id = record.get("repository_id")
        if not _non_empty_string(repository_id):
            continue
        rel = f"{CORPUS_DIR_REL}/{repository_id}/_provenance.json"
        if not (gate.root / rel).is_file():
            continue  # presence is the bijection check's concern
        document, load_defects = gate.json_document(rel)
        if load_defects:
            defects.extend(load_defects)
            continue
        if not isinstance(document, dict):
            defects.append((rel, "is not a JSON object"))
            continue
        for name in REPOSITORY_FIELDS:
            if name not in document:
                defects.append((rel, f"is missing field '{name}'"))
            elif name in PROVENANCE_MATCH_FIELDS and (
                document.get(name) != record.get(name)
            ):
                defects.append(
                    (
                        rel,
                        f"field '{name}' does not match the manifest repository record",
                    )
                )
    return defects


def check_schema(gate: Gate) -> list[Defect]:
    """Validate every provenance document against the schema of AAP 0.7.2.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        Nothing.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    manifest, load_defects = gate.json_document(MANIFEST_REL)
    defects.extend(load_defects)
    if manifest is not None and not isinstance(manifest, dict):
        defects.append(
            (
                MANIFEST_REL,
                f"document is a JSON {type(manifest).__name__}, expected an object",
            )
        )
    elif isinstance(manifest, dict):
        defects.extend(_manifest_defects(manifest))
    defects.extend(_discovery_defects(gate))
    defects.extend(_attempt_defects(gate))
    defects.extend(_discovery_log_defects(gate))
    defects.extend(_provenance_copy_defects(gate))
    return defects



# ---------------------------------------------------------------------------
# Check 2: corpus <-> manifest bijection
# ---------------------------------------------------------------------------

PROVENANCE_COPY_NAME = "_provenance.json"
INVENTORY_DIR_NAME = "_inventory"
FILELIST_NAME = "filelist.tsv"
FILES_DIR_NAME = "files"
EXCERPTS_DIR_NAME = "excerpts"


def _inside_root(root: Path, path: Path) -> bool:
    """Return whether ``path`` resolves inside ``root``.

    Arguments:
        root: Workspace root.
        path: Path to test.

    Returns:
        ``True`` when the resolved path stays inside the resolved root.

    Raises:
        Nothing.

    Touches the filesystem; never the network.
    """
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def _filelist_header_defects(gate: Gate, path: Path) -> list[Defect]:
    """Return a defect when ``filelist.tsv`` does not open with its fixed header."""
    rel = path.relative_to(gate.root).as_posix()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InternalError(f"{rel}: cannot be read: {exc}") from exc
    first = text.splitlines()[0] if text.splitlines() else ""
    if tuple(first.split("\t")) != FILELIST_HEADER:
        expected = "\t".join(FILELIST_HEADER)
        return [(rel, f"header is not the expected columns {expected!r}")]
    return []


def _repository_directory_defects(
    gate: Gate, repo_dir: Path
) -> tuple[list[Defect], set[str], set[str]]:
    """Validate one repository directory's declared metadata and landed files.

    Arguments:
        gate: Workspace accessor.
        repo_dir: The ``corpus/<team-slug>/<repository-slug>`` directory.

    Returns:
        ``(defects, paths under files/, corpus-relative excerpt paths)``.

    Raises:
        InternalError: A declared metadata file cannot be read.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    files_found: set[str] = set()
    excerpts_found: set[str] = set()
    repo_rel = repo_dir.relative_to(gate.root).as_posix()

    copy_rel = f"{repo_rel}/{PROVENANCE_COPY_NAME}"
    if not (repo_dir / PROVENANCE_COPY_NAME).is_file():
        defects.append((copy_rel, "declared metadata is missing"))
    filelist_rel = f"{repo_rel}/{INVENTORY_DIR_NAME}/{FILELIST_NAME}"
    filelist = repo_dir / INVENTORY_DIR_NAME / FILELIST_NAME
    if not filelist.is_file():
        defects.append((filelist_rel, "declared metadata is missing"))
    else:
        defects.extend(_filelist_header_defects(gate, filelist))

    for entry in sorted(repo_dir.iterdir()):
        rel = entry.relative_to(gate.root).as_posix()
        if entry.is_dir():
            if entry.name == INVENTORY_DIR_NAME:
                for inner in sorted(entry.iterdir()):
                    if inner.is_file() and inner.name == FILELIST_NAME:
                        continue
                    defects.append(
                        (
                            inner.relative_to(gate.root).as_posix(),
                            "orphan entry in the declared _inventory directory",
                        )
                    )
            elif entry.name == FILES_DIR_NAME:
                for relpath, path in _files_under(gate.root, rel):
                    if not _inside_root(gate.root, path):
                        defects.append(
                            (relpath, "landed file resolves outside the workspace")
                        )
                        continue
                    files_found.add(relpath[len(rel) + 1 :])
            elif entry.name == EXCERPTS_DIR_NAME:
                for relpath, path in _files_under(gate.root, rel):
                    if not _inside_root(gate.root, path):
                        defects.append(
                            (relpath, "landed excerpt resolves outside the workspace")
                        )
                        continue
                    excerpts_found.add(relpath)
            else:
                defects.append((rel, "orphan directory under corpus/"))
        elif entry.name == PROVENANCE_COPY_NAME:
            continue
        else:
            defects.append((rel, "orphan file under corpus/"))
    return defects, files_found, excerpts_found


def check_bijection(gate: Gate) -> list[Defect]:
    """Check that corpus files and manifest artefacts correspond one-for-one.

    Declared metadata -- ``_provenance.json`` and ``_inventory/filelist.tsv`` --
    is required in every repository directory and excluded from the artefact
    comparison, as is the ``_inventory/`` directory itself.  Anything else under
    ``corpus/`` is an orphan.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        Nothing.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    records = gate.manifest_repositories()
    artefacts = gate.manifest_artefacts()
    repository_ids = {
        str(record.get("repository_id"))
        for record in records
        if _non_empty_string(record.get("repository_id"))
    }

    expected_files: dict[str, dict[str, str]] = {}
    expected_excerpts: dict[str, set[str]] = {}
    for record in artefacts:
        repository_id = record.get("repository_id")
        path = record.get("path")
        landing = record.get("landing")
        if not _non_empty_string(repository_id) or not _non_empty_string(path):
            continue
        if repository_id not in repository_ids:
            defects.append(
                (
                    MANIFEST_REL,
                    f"artefact {repository_id}:{path} names a repository the manifest "
                    "does not record",
                )
            )
            continue
        corpus_path = record.get("corpus_path")
        if landing == "verbatim":
            expected_path = f"{CORPUS_DIR_REL}/{repository_id}/{FILES_DIR_NAME}/{path}"
            expected_files.setdefault(str(repository_id), {})[str(path)] = expected_path
            if _non_empty_string(corpus_path) and corpus_path != expected_path:
                defects.append(
                    (
                        expected_path,
                        f"verbatim artefact {repository_id}:{path} records corpus_path "
                        f"{corpus_path!r}, expected this path",
                    )
                )
        elif landing == "excerpt" and _non_empty_string(corpus_path):
            expected_excerpts.setdefault(str(repository_id), set()).add(
                str(corpus_path)
            )

    present_repositories: set[str] = set()
    files_present: dict[str, set[str]] = {}
    excerpts_present: dict[str, set[str]] = {}
    corpus_dir = gate.root / CORPUS_DIR_REL
    if corpus_dir.exists() and not corpus_dir.is_dir():
        defects.append((CORPUS_DIR_REL, "corpus root is not a directory"))
    elif corpus_dir.is_dir():
        for team_entry in sorted(corpus_dir.iterdir()):
            team_rel = team_entry.relative_to(gate.root).as_posix()
            if not team_entry.is_dir():
                defects.append((team_rel, "orphan file at the corpus team level"))
                continue
            for repo_entry in sorted(team_entry.iterdir()):
                repo_rel = repo_entry.relative_to(gate.root).as_posix()
                if not repo_entry.is_dir():
                    defects.append(
                        (repo_rel, "orphan file at the corpus repository level")
                    )
                    continue
                repository_id = f"{team_entry.name}/{repo_entry.name}"
                if repository_id not in repository_ids:
                    defects.append(
                        (
                            repo_rel,
                            "repository directory has no repository record in the "
                            "manifest",
                        )
                    )
                    continue
                present_repositories.add(repository_id)
                found_defects, found_files, found_excerpts = (
                    _repository_directory_defects(gate, repo_entry)
                )
                defects.extend(found_defects)
                files_present[repository_id] = found_files
                excerpts_present[repository_id] = found_excerpts

    for repository_id, expected in sorted(expected_files.items()):
        found = files_present.get(repository_id, set())
        for path in sorted(expected):
            if path in found:
                continue
            defects.append(
                (
                    expected[path],
                    f"verbatim artefact {repository_id}:{path} has no landed file",
                )
            )
        for path in sorted(found - set(expected)):
            defects.append(
                (
                    f"{CORPUS_DIR_REL}/{repository_id}/{FILES_DIR_NAME}/{path}",
                    "orphan file with no verbatim artefact in the manifest",
                )
            )
    for repository_id, expected_excerpt_paths in sorted(expected_excerpts.items()):
        found = excerpts_present.get(repository_id, set())
        for corpus_path in sorted(expected_excerpt_paths):
            if corpus_path in found:
                continue
            defects.append(
                (
                    corpus_path,
                    f"excerpt artefact of {repository_id} has no landed excerpt there",
                )
            )
        for corpus_path in sorted(found - expected_excerpt_paths):
            defects.append(
                (
                    corpus_path,
                    "orphan excerpt with no excerpt artefact in the manifest",
                )
            )

    recorded_gap = {
        str(row.get("repository_id"))
        for row in gate.attempts()
        if _non_empty_string(row.get("repository_id"))
        and (row.get("outcome") or "") != "success"
    }
    for repository_id in sorted(repository_ids):
        if repository_id in present_repositories:
            continue
        if repository_id in recorded_gap:
            continue
        defects.append(
            (
                f"{CORPUS_DIR_REL}/{repository_id}",
                "repository record has no corpus directory and "
                f"{ATTEMPTS_REL} records no gap that would explain the absence",
            )
        )
    return defects


# ---------------------------------------------------------------------------
# Check 3: repository and gap cross-checks against the rendered review
# ---------------------------------------------------------------------------


def _markdown_h2_titles(text: str) -> list[str]:
    """Return the normalised titles of a markdown document's second-level headings."""
    titles: list[str] = []
    for line in text.splitlines():
        if not line.startswith("## "):
            continue
        title = line[3:].strip().rstrip("#").strip()
        titles.append(HEADING_NUMBER_RE.sub("", title, count=1).strip())
    return titles


def _section_defects(text: str) -> list[Defect]:
    """Return the defects of the review's section presence and order."""
    lowered = [title.lower() for title in _markdown_h2_titles(text)]
    positions: dict[str, int | None] = {}
    for heading in SECTION_HEADINGS:
        needle = heading.lower()
        positions[heading] = next(
            (index for index, title in enumerate(lowered) if title.startswith(needle)),
            None,
        )
    defects: list[Defect] = []
    for heading in SECTION_HEADINGS:
        if positions[heading] is None:
            defects.append((REVIEW_REL, f"section '{heading}' is missing"))
    previous = -1
    previous_heading = ""
    for heading in SECTION_HEADINGS:
        position = positions[heading]
        if position is None:
            continue
        if position < previous:
            defects.append(
                (REVIEW_REL, f"section '{heading}' appears before '{previous_heading}'")
            )
            continue
        previous = position
        previous_heading = heading
    return defects


def _gaps_section_lines(text: str) -> list[str]:
    """Return the lines of the review's Gaps Register section."""
    lines = text.splitlines()
    start: int | None = None
    for index, line in enumerate(lines):
        if line.startswith("## "):
            title = HEADING_NUMBER_RE.sub("", line[3:].strip(), count=1).strip()
            if title.lower().startswith("gaps register"):
                start = index + 1
                break
    if start is None:
        return []
    collected: list[str] = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        collected.append(line)
    return collected


def _markdown_cells(line: str) -> list[str]:
    """Split one markdown table row into stripped cells, honouring an escaped pipe."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    marker = "\x00"
    guarded = stripped.replace("\\|", marker)
    return [cell.replace(marker, "|").strip() for cell in guarded.split("|")]


def _parse_gaps_table(
    lines: Sequence[str],
) -> tuple[list[dict[str, str]], list[Defect]]:
    """Parse the gaps register table into rows keyed by its header cells."""
    defects: list[Defect] = []
    header: list[str] | None = None
    rows: list[dict[str, str]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("|"):
            if header is not None:
                break
            continue
        cells = _markdown_cells(stripped)
        if header is None:
            if "gap_id" in cells:
                header = cells
            continue
        if all(TABLE_DIVIDER_RE.match(cell) for cell in cells if cell):
            continue
        if len(cells) != len(header):
            defects.append(
                (
                    REVIEW_REL,
                    f"a gaps-register row has {len(cells)} cell(s), expected "
                    f"{len(header)}",
                )
            )
            continue
        rows.append(dict(zip(header, cells)))
    if header is None:
        defects.append((REVIEW_REL, "the gaps register has no table header"))
    return rows, defects


def _gap_reason(
    repository_id: str, resource: str, outcomes: Sequence[str], has_request: bool
) -> str:
    """Return the gap reason the attempt outcomes establish.

    The derivation mirrors ``build_review._gap_reason`` so the gate and the
    renderer cannot disagree: an unreachable repository is recognised through
    ``denied``, ``not_found``, ``unsupported``, ``absent``, ``no_credential`` or
    ``no_route`` on its ``repository`` resource, not only through a literal
    ``not_reachable`` outcome.

    Arguments:
        repository_id: Repository the rows belong to, or ``estate``.
        resource: ``repository``, an artefact class or a single artefact path.
        outcomes: The outcomes recorded for that group of rows.
        has_request: Whether the group holds an L6 request for the resource.

    Returns:
        One of :data:`GAP_REASONS`.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if repository_id == "estate":
        return "not_discovered"
    for terminal in (
        "exceeds_screening_ceiling",
        "oversize",
        "unparsed",
        "not_converted",
    ):
        if terminal in outcomes:
            return terminal
    if "denied" in outcomes:
        return "denied"
    if "not_reachable" in outcomes:
        return "not_reachable"
    if resource != "repository" and resource not in ARTEFACT_CLASSES:
        if "absent" in outcomes or "not_found" in outcomes:
            return "absent"
        if any(
            outcome in outcomes
            for outcome in ("no_route", "no_credential", "unsupported")
        ):
            return "absent"
        if has_request:
            return "not_supplied"
        return "absent"
    if any(
        outcome in outcomes for outcome in ("absent", "not_found", "unsupported")
    ):
        return "not_reachable"
    if any(outcome in outcomes for outcome in ("no_route", "no_credential")):
        return "not_reachable"
    if has_request:
        return "not_supplied"
    return "not_reachable"


def _normalise_label(value: Any) -> str:
    """Return a gaps-register resource label with all whitespace removed."""
    return "".join(str(value or "").split())


def _expected_gap_rows(
    attempt_rows: Sequence[Mapping[str, str]]
) -> dict[tuple[str, str], str]:
    """Return the gaps the attempts ledger implies, keyed by (label, reason).

    Arguments:
        attempt_rows: Rows of ``review/provenance/retrieval-attempts.tsv``.

    Returns:
        ``{(resource label, reason): repository_id}`` for every resource the
        ledger records without a successful attempt.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    grouped: dict[tuple[str, str], list[Mapping[str, str]]] = {}
    for row in attempt_rows:
        repository_id = str(row.get("repository_id") or "").strip()
        resource = str(row.get("resource") or "").strip()
        if not repository_id or not resource:
            continue
        grouped.setdefault((repository_id, resource), []).append(row)
    gaps: dict[tuple[str, str], str] = {}
    for (repository_id, resource), rows in grouped.items():
        outcomes = [str(row.get("outcome") or "") for row in rows]
        if "success" in outcomes:
            continue
        if not any(outcome in GAP_OUTCOMES for outcome in outcomes):
            continue
        has_request = any(
            str(row.get("rung") or "") == "L6"
            or str(row.get("method") or "") == "request"
            for row in rows
        )
        reason = _gap_reason(repository_id, resource, outcomes, has_request)
        label = (
            repository_id
            if resource == "repository"
            else f"{repository_id}:{resource}"
        )
        gaps[(label, reason)] = repository_id
    return gaps


def _gap_row_defects(rows: Sequence[Mapping[str, str]]) -> list[Defect]:
    """Return the schema defects of the rendered gaps-register rows."""
    defects: list[Defect] = []
    for row in rows:
        gap_id = row.get("gap_id") or "?"
        if not _non_empty_string(row.get("gap_id")):
            defects.append((REVIEW_REL, "a gaps-register row carries no gap_id"))
        if row.get("resource_kind") not in GAP_RESOURCE_KINDS:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap {gap_id}: resource_kind {row.get('resource_kind')!r} is not "
                    f"one of {', '.join(GAP_RESOURCE_KINDS)}",
                )
            )
        if row.get("reason") not in GAP_REASONS:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap {gap_id}: reason {row.get('reason')!r} is not one of "
                    f"{', '.join(GAP_REASONS)}",
                )
            )
        if row.get("status") not in GAP_STATUSES:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap {gap_id}: status {row.get('status')!r} is not one of "
                    f"{', '.join(GAP_STATUSES)}",
                )
            )
        alternatives = row.get("alternatives_attempted") or ""
        if RUNG_TOKEN_RE.search(alternatives) is None:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap {gap_id}: alternatives_attempted names no attempted rung",
                )
            )
        for name in ("impact_on_findings", "resolution_route"):
            if not _non_empty_string(row.get(name)):
                defects.append((REVIEW_REL, f"gap {gap_id}: '{name}' is empty"))
    return defects


def check_cross_references(gate: Gate) -> list[Defect]:
    """Check the review's sections, repository coverage and gaps register.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        Nothing.

    Touches the filesystem; never the network.
    """
    text, text_defects = gate.text(REVIEW_REL)
    if text is None:
        return list(text_defects)
    defects: list[Defect] = []
    defects.extend(_section_defects(text))

    recorded: set[str] = set()
    for record in gate.manifest_repositories():
        if _non_empty_string(record.get("repository_id")):
            recorded.add(str(record.get("repository_id")))
    for candidate in gate.candidates():
        if _non_empty_string(candidate.get("repository_id")):
            recorded.add(str(candidate.get("repository_id")))
    for repository_id in sorted(recorded):
        if repository_id not in text:
            defects.append(
                (
                    REVIEW_REL,
                    f"repository '{repository_id}' is recorded in the provenance "
                    "files but does not appear in the review",
                )
            )

    rows, table_defects = _parse_gaps_table(_gaps_section_lines(text))
    defects.extend(table_defects)
    defects.extend(_gap_row_defects(rows))

    attempts = gate.attempts()
    expected = _expected_gap_rows(attempts)
    rendered: dict[str, str] = {}
    for row in rows:
        label = _normalise_label(row.get("resource"))
        if label:
            rendered[label] = (row.get("reason") or "").strip()
    for (label, reason) in sorted(expected):
        actual = rendered.get(_normalise_label(label))
        if actual is None:
            defects.append(
                (
                    REVIEW_REL,
                    f"the gaps register has no row for the gap recorded in "
                    f"{ATTEMPTS_REL}: resource '{label}', reason '{reason}'",
                )
            )
        elif actual != reason:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap row '{label}' records reason '{actual}', but {ATTEMPTS_REL} "
                    f"derives '{reason}'",
                )
            )
    expected_labels = {_normalise_label(label) for label, _reason in expected}
    for row in rows:
        label = _normalise_label(row.get("resource"))
        if label and label not in expected_labels:
            defects.append(
                (
                    REVIEW_REL,
                    f"gap row {row.get('gap_id') or '?'} names resource "
                    f"{row.get('resource')!r}, which {ATTEMPTS_REL} records no gap for",
                )
            )

    artefact_repositories = {
        str(row.get("repository_id"))
        for row in gate.manifest_artefacts()
        if _non_empty_string(row.get("repository_id"))
    }
    gap_repositories: set[str] = set()
    for row in rows:
        label = (row.get("resource") or "").strip()
        if row.get("resource_kind") == "repository":
            gap_repositories.add(label)
        elif ":" in label:
            gap_repositories.add(label.split(":", 1)[0].strip())
    for repository_id in sorted(recorded):
        if repository_id in artefact_repositories or repository_id in gap_repositories:
            continue
        defects.append(
            (
                REVIEW_REL,
                f"repository '{repository_id}' has no artefact and no gap row; silence "
                "is not an outcome",
            )
        )

    known = recorded | {"estate"}
    for row in attempts:
        repository_id = str(row.get("repository_id") or "").strip()
        if not repository_id or repository_id in known:
            continue
        defects.append(
            (
                ATTEMPTS_REL,
                f"attempt {row.get('attempt_id') or '?'} names repository "
                f"'{repository_id}', which discovery did not admit and the manifest "
                "does not record",
            )
        )

    if (
        gate.manifest() is not None
        and gate.discovery() is not None
        and not gate.candidates()
        and not gate.manifest_repositories()
    ):
        if (gate.root / ATTEMPTS_REL).is_file() and not attempts:
            defects.append(
                (
                    ATTEMPTS_REL,
                    "discovery admitted no candidate and the ledger records no attempt "
                    "row for the missing repository set",
                )
            )
        if not rows:
            defects.append(
                (
                    REVIEW_REL,
                    "discovery admitted no repository and the gaps register records no "
                    "gap for the missing repository set",
                )
            )
    return defects


# ---------------------------------------------------------------------------
# Check 4: no secret survives -- the re-run sweep
# ---------------------------------------------------------------------------


def check_secret_sweep(gate: Gate) -> list[Defect]:
    """Re-screen every delivered file through the redaction gate.

    The pass is the identical one used at landing -- same rules, same entropy
    floor, same allowlist -- so a file the collector landed cannot produce a
    finding here unless it was changed afterwards.  A refusal while sweeping a
    file that is present on disk is itself a defect: a binary or oversize
    artefact must never have been landed.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        InternalError: A delivered file cannot be read at all.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    for rel, path in gate.deliverable_files():
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise InternalError(f"{rel}: cannot be read: {exc}") from exc
        try:
            _screened, findings = redact.redact_bytes(rel, data)
        except redact.RedactionRefused as exc:
            defects.append(
                (
                    rel,
                    f"cannot be screened by tools/redact.py: {exc.reason}; such an "
                    "artefact must never have been landed",
                )
            )
            continue
        for finding in findings:
            defects.append(
                (
                    rel,
                    f"line {finding.line}: secret-shaped content matching rule "
                    f"{finding.rule_id}",
                )
            )
    return defects


# ---------------------------------------------------------------------------
# Check 5: .gitignore matches no landed path
# ---------------------------------------------------------------------------


def _gitignore_rule_defects(gate: Gate) -> list[Defect]:
    """Return the defects of the ``.gitignore`` rules themselves."""
    text, text_defects = gate.text(GITIGNORE_REL)
    if text is None:
        return list(text_defects)
    defects: list[Defect] = []
    for number, line in enumerate(text.splitlines(), start=1):
        rule = line.strip()
        if not rule or rule.startswith("#"):
            continue
        candidate = rule[1:] if rule.startswith("!") else rule
        if not candidate.startswith("/"):
            defects.append(
                (
                    GITIGNORE_REL,
                    f"line {number}: rule {rule!r} is not root-anchored and could "
                    "match a landed path under corpus/ or review/",
                )
            )
    return defects


def git_ignore_status(gate: Gate, rel_path: str) -> str:
    """Return whether git's ignore rules match one repository-relative path.

    Arguments:
        gate: Workspace accessor; the command runs with the workspace root as
            its working directory.
        rel_path: Repository-root-relative path to test.

    Returns:
        ``"ignored"`` when a rule matches, ``"not_ignored"`` when none does, or
        ``"error: <detail>"`` when git could not answer.

    Raises:
        Nothing: a git failure is reported as an error verdict.

    Runs one ``git check-ignore --no-index`` subprocess with an argv list.
    """
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
    }
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        completed = subprocess.run(
            ["git", "check-ignore", "--no-index", "--", rel_path],
            cwd=str(gate.root),
            capture_output=True,
            text=True,
            shell=False,
            timeout=60,
            check=False,
            env=environment,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"error: {exc.__class__.__name__}"
    if completed.returncode == 0:
        return "ignored"
    if completed.returncode == 1:
        return "not_ignored"
    detail = (completed.stderr or "").strip().splitlines()
    return f"error: exit {completed.returncode}: {detail[0] if detail else 'no detail'}"


def check_gitignore(gate: Gate) -> list[Defect]:
    """Check that no landed or review path is matched by a ``.gitignore`` rule.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        Nothing.

    Touches the filesystem and runs ``git check-ignore --no-index``; never the
    network.
    """
    defects = _gitignore_rule_defects(gate)
    targets: list[str] = []
    for record in gate.manifest_artefacts():
        if record.get("landing") in ("verbatim", "excerpt"):
            corpus_path = record.get("corpus_path")
            if _non_empty_string(corpus_path):
                targets.append(str(corpus_path))
    for rel, _path in _files_under(gate.root, REVIEW_DIR_REL):
        targets.append(rel)
    targets.extend(
        [REVIEW_REL, MANIFEST_REL, DISCOVERY_REL, ATTEMPTS_REL, DISCOVERY_LOG_REL]
    )
    for rel_path in sorted(set(targets)):
        verdict = git_ignore_status(gate, rel_path)
        if verdict == "ignored":
            defects.append(
                (
                    rel_path,
                    "is matched by a .gitignore rule, so the commit would drop "
                    "evidence the manifest records as landed",
                )
            )
        elif verdict.startswith("error: "):
            defects.append(
                (
                    GITIGNORE_REL,
                    f"git check-ignore could not evaluate {rel_path}: "
                    f"{verdict[len('error: '):]}",
                )
            )
            break
    return defects



# ---------------------------------------------------------------------------
# Checks 6-8: output sanitisation
# ---------------------------------------------------------------------------


def _scan_lines(rel: str, path: Path) -> list[tuple[int, str]]:
    """Return ``(line number, line)`` for one file, without failing on bad UTF-8."""
    try:
        text = _lenient_text(path)
    except OSError as exc:
        raise InternalError(f"{rel}: cannot be read: {exc}") from exc
    return list(enumerate(text.splitlines(), start=1))


def check_sanitisation_email(gate: Gate) -> list[Defect]:
    """Check the deliverable for author e-mail addresses and git identities.

    The reading this gate holds: ``review/`` -- the review document and its
    provenance -- must be free of any e-mail-shaped string, because no author
    identity of any kind belongs in the deliverable.  Inside ``corpus/`` a peer
    repository's own configuration may legitimately hold a contact address, so
    only the git-author identity shape (``Name <local@domain>``) and
    repository-host noreply addresses are defects there.  The address itself is
    never printed: a defect names the file and the line only.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        InternalError: A delivered file cannot be read at all.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    for rel, path in _files_under(gate.root, REVIEW_DIR_REL):
        for number, line in _scan_lines(rel, path):
            if EMAIL_RE.search(line) is not None:
                defects.append((rel, f"line {number}: e-mail-shaped string"))
    for rel, path in _files_under(gate.root, CORPUS_DIR_REL):
        for number, line in _scan_lines(rel, path):
            if GIT_IDENTITY_RE.search(line) is not None:
                defects.append(
                    (rel, f"line {number}: git-author identity ('name <address>')")
                )
            if NOREPLY_RE.search(line) is not None:
                defects.append(
                    (rel, f"line {number}: repository-host noreply address")
                )
    return defects


def check_sanitisation_paths(gate: Gate) -> list[Defect]:
    """Check the deliverable for absolute paths and harness job-directory names.

    ``review/`` is scanned for an absolute path prefix, for the workspace's own
    absolute path and for a harness job-directory name.  ``corpus/`` is scanned
    only for the workspace's own path and the job-directory name: a peer script
    carrying a shebang such as ``#!/usr/bin/env`` is not a defect.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        InternalError: A delivered file cannot be read at all.

    Touches the filesystem; never the network.
    """
    root_text = str(gate.root)
    defects: list[Defect] = []
    for rel, path in _files_under(gate.root, REVIEW_DIR_REL):
        for number, line in _scan_lines(rel, path):
            if ABS_PATH_RE.search(line) is not None:
                defects.append(
                    (rel, f"line {number}: absolute path outside the workspace")
                )
            if root_text in line:
                defects.append(
                    (rel, f"line {number}: the workspace's own absolute path")
                )
            if JOB_DIR_RE.search(line) is not None:
                defects.append((rel, f"line {number}: harness job-directory name"))
    for rel, path in _files_under(gate.root, CORPUS_DIR_REL):
        for number, line in _scan_lines(rel, path):
            if root_text in line:
                defects.append(
                    (rel, f"line {number}: the workspace's own absolute path")
                )
            if JOB_DIR_RE.search(line) is not None:
                defects.append((rel, f"line {number}: harness job-directory name"))
    return defects


def check_sanitisation_platform(gate: Gate) -> list[Defect]:
    """Check the deliverable for platform-internal references and bot identities.

    :data:`PLATFORM_MARKERS` is matched case-insensitively and is extendable: add
    a token to that tuple when another internal name has to be kept out.

    Arguments:
        gate: Workspace accessor.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        InternalError: A delivered file cannot be read at all.

    Touches the filesystem; never the network.
    """
    defects: list[Defect] = []
    for rel, path in gate.deliverable_files():
        for number, line in _scan_lines(rel, path):
            lowered = line.lower()
            if any(marker in lowered for marker in PLATFORM_MARKERS):
                defects.append(
                    (rel, f"line {number}: contains a platform-internal marker")
                )
            if BOT_RE.search(line) is not None:
                defects.append(
                    (rel, f"line {number}: git bot identity token '[bot]'")
                )
    return defects


# ---------------------------------------------------------------------------
# Check 9: tool floors
# ---------------------------------------------------------------------------


def check_tool_floors() -> list[Defect]:
    """Re-check the runtime tool floors that the review's method depends on.

    Arguments:
        None.

    Returns:
        ``(path, reason)`` defect pairs.

    Raises:
        Nothing.

    Spawns the version probes; never the network.
    """
    probes = {probe.name: probe for probe in probe_tools()}
    defects: list[Defect] = []
    for name, floor in (("git", GIT_VERSION_FLOOR), ("python", PYTHON_VERSION_FLOOR)):
        probe = probes.get(name)
        if probe is None:
            defects.append((TOOL_REL, f"{name} was not probed"))
            continue
        if not probe.present:
            defects.append(
                (TOOL_REL, f"{name} is not on PATH (required >= {_dotted(floor)})")
            )
            continue
        if probe.version is None:
            defects.append(
                (TOOL_REL, f"{name} reported no version (minimum {_dotted(floor)})")
            )
            continue
        if _version_tuple(probe.version)[: len(floor)] < floor:
            defects.append(
                (
                    TOOL_REL,
                    f"{name} {probe.version} is below the required floor "
                    f"{_dotted(floor)}",
                )
            )
    for name in ("tar", "sha256sum"):
        probe = probes.get(name)
        if probe is not None and not probe.present:
            defects.append((TOOL_REL, f"{name} is not on PATH (required)"))
    return defects


# ---------------------------------------------------------------------------
# Running the gate and reporting
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    """Return the current UTC time as an RFC 3339 timestamp ending in ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_checks(root: Path) -> list[Check]:
    """Run every check in its fixed order and return the results.

    Arguments:
        root: Workspace root.

    Returns:
        One :class:`Check` per entry of the fixed check order.

    Raises:
        InternalError: A delivered file cannot be read at all.

    Touches the filesystem and runs read-only subprocesses; never the network.
    """
    gate = Gate(root)
    ordered: list[tuple[str, Callable[[], list[Defect]]]] = [
        ("schema", lambda: check_schema(gate)),
        ("bijection", lambda: check_bijection(gate)),
        ("cross-references", lambda: check_cross_references(gate)),
        ("secret-sweep", lambda: check_secret_sweep(gate)),
        ("gitignore", lambda: check_gitignore(gate)),
        ("sanitisation-email", lambda: check_sanitisation_email(gate)),
        ("sanitisation-paths", lambda: check_sanitisation_paths(gate)),
        ("sanitisation-platform", lambda: check_sanitisation_platform(gate)),
        ("tool-floors", check_tool_floors),
    ]
    return [
        Check(name=name, fatal=name in ALWAYS_FATAL, defects=runner())
        for name, runner in ordered
    ]


def build_report(
    checks: Sequence[Check], *, strict: bool, preflight: bool
) -> dict[str, Any]:
    """Return the JSON report payload for one run.

    Arguments:
        checks: The checks that ran, in order.
        strict: Whether every failed check is fatal.
        preflight: Whether this was a preflight run.

    Returns:
        ``{"generated_at", "strict", "preflight", "checks", "defect_count"}``,
        where each check carries ``name``, ``passed``, ``defect_count`` and
        ``defects``.  No field holds a matched secret value or any function of
        one.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    entries: list[dict[str, Any]] = []
    total = 0
    for check in checks:
        lines = check.defect_lines()
        total += len(lines)
        entries.append(
            {
                "name": check.name,
                "passed": not lines,
                "defect_count": len(lines),
                "defects": lines,
            }
        )
    return {
        "generated_at": _utc_now(),
        "strict": strict,
        "preflight": preflight,
        "checks": entries,
        "defect_count": total,
    }


def _print_defects(checks: Sequence[Check], strict: bool) -> int:
    """Print the defect lines and return 1 when the run fails, else 0.

    Arguments:
        checks: The checks that ran.
        strict: When true every defect is fatal; when false only the checks in
            :data:`ALWAYS_FATAL` are, and the rest print as warnings.

    Returns:
        ``1`` when a fatal defect was found, otherwise ``0``.

    Raises:
        Nothing.

    Writes to stdout only.
    """
    failed = False
    for check in checks:
        lines = check.defect_lines()
        if not lines:
            continue
        fatal = strict or check.fatal
        if fatal:
            failed = True
        for line in lines:
            print(line if fatal else f"warning: {line}")
    return 1 if failed else 0


def _write_report(
    report_argument: str | None, payload: Mapping[str, Any], root: Path
) -> None:
    """Write the JSON report when ``--report`` was given.

    Arguments:
        report_argument: The ``--report`` value, or ``None``.
        payload: The report payload.
        root: Workspace root, used to refuse a protected directory.

    Returns:
        Nothing.

    Raises:
        InternalError: The path resolves inside ``corpus/``, ``review/``,
            ``tools/`` or ``tests/``, or the file cannot be written.

    Touches the filesystem only for that one write; never the network.
    """
    if not report_argument:
        return
    target = Path(report_argument)
    if not target.is_absolute():
        target = Path.cwd() / target
    for name in PROTECTED_DIRS:
        try:
            target.resolve().relative_to((root / name).resolve())
        except ValueError:
            continue
        raise InternalError(
            f"{report_argument}: refusing to write the report inside {name}/"
        )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        raise InternalError(
            f"{report_argument}: the report cannot be written: {exc}"
        ) from exc


def _run_gate(root: Path, args: argparse.Namespace) -> int:
    """Run every check, print the outcome and write the optional report."""
    checks = run_checks(root)
    _write_report(
        args.report, build_report(checks, strict=args.strict, preflight=False), root
    )
    status = _print_defects(checks, args.strict)
    if status == 0:
        print(f"OK: {len(checks)} checks passed, 0 defects.")
        return 0
    fatal = sum(
        1
        for check in checks
        if check.defect_lines() and (args.strict or check.fatal)
    )
    total = sum(len(check.defect_lines()) for check in checks)
    print(
        f"{total} defect(s) in {fatal} fatal check(s) of {len(checks)}; exit 1.",
        file=sys.stderr,
    )
    return 1


def _run_preflight(root: Path, args: argparse.Namespace) -> int:
    """Probe the runtime tools, print the table and write the optional report."""
    probes = probe_tools()
    check = Check(name="preflight", fatal=True, defects=preflight_defects(probes))
    for line in preflight_lines(probes):
        print(line)
    lines = check.defect_lines()
    for line in lines:
        print(line)
    _write_report(
        args.report, build_report([check], strict=args.strict, preflight=True), root
    )
    if lines:
        print(f"{len(lines)} preflight defect(s); exit 1.", file=sys.stderr)
        return 1
    print("OK: preflight satisfied, 0 defects.")
    return 0


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------

_CLI_EPILOG = """\
exit codes:
  0  every check passed
  1  at least one fatal defect was found; each prints as <path>: <reason>
  2  internal error: an unreadable manifest, an unusable workspace root or an
     unexpected exception

the workspace root is the parent of this file's directory.  corpus/, review/
and .gitignore are resolved against it, and no path outside it is accepted or
emitted.  A defect line names the file, the line number and -- for a redaction
finding -- the rule id, never a matched secret value or a function of one.
"""

_CLI_DESCRIPTION = """\
The single completion gate for the consolidated review: the check list is the
authoritative definition of done.  Checks run in this fixed order -- schema,
bijection, cross-references, secret-sweep, gitignore, sanitisation-email,
sanitisation-paths, sanitisation-platform, tool-floors.
"""


def build_parser() -> argparse.ArgumentParser:
    """Return the argument parser for the gate's command line.

    Arguments:
        None.

    Returns:
        A parser carrying the module's documented flags.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    parser = argparse.ArgumentParser(
        prog="verify_deliverables.py",
        description=_CLI_DESCRIPTION,
        epilog=_CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help=(
            "stage S0: check tool presence and version floors only (git >= 2.40, "
            "python >= 3.11, tar and sha256sum present; rg optional).  No "
            "repository artefact is read.  Exits 0 when the floors are met, 1 "
            "listing the shortfall.  Defect class: incomplete runtime tooling."
        ),
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--strict",
        dest="strict",
        action="store_true",
        default=True,
        help=(
            "default: every failed check is a defect and the exit is 1.  "
            "Defect class: any."
        ),
    )
    group.add_argument(
        "--no-strict",
        dest="strict",
        action="store_false",
        help=(
            "only the corpus<->manifest bijection, the secret sweep and the "
            ".gitignore check remain fatal; the other checks print as warnings "
            "and do not fail the run.  Defect class: inconsistent corpus or "
            "exposed secret."
        ),
    )
    parser.add_argument(
        "--report",
        metavar="JSON",
        default=None,
        help=(
            "write the machine-readable report to this path, relative to the "
            "current directory or absolute.  A path inside corpus/, review/, "
            "tools/ or tests/ is refused.  Defect class: none; the report "
            "carries name, passed, defect_count and defects per check and never "
            "a secret value."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the gate and return its exit code.

    Arguments:
        argv: Command-line arguments; ``None`` reads ``sys.argv[1:]``.

    Returns:
        ``0`` clean, ``1`` defects found, ``2`` internal error.

    Raises:
        Nothing: every failure is turned into an exit code, because the exit
        code is this tool's contract.

    Touches the filesystem and runs read-only subprocesses; never the network.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        root = workspace_root()
        if args.preflight:
            return _run_preflight(root, args)
        return _run_gate(root, args)
    except InternalError as exc:
        print(f"internal error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - the exit code is the contract
        print(
            f"internal error: {exc.__class__.__name__}: {exc}",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

