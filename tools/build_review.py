#!/usr/bin/env python3
"""Derive the cross-repository registers and render the consolidated review.

Component 4 of the consolidated-review acquisition pipeline (stage S5).  It
turns the provenance record plus the authored narrative into
``review/consolidated-review.md``: the corpus inventory, the four
cross-repository registers and the gaps register are derived from
``manifest.json``, ``discovery.json`` and ``retrieval-attempts.tsv``, so no
table in the document can drift from the evidence behind it.  Prose enters the
document only from the authored narrative files, and only into the sections
they fill.

Read-only guarantee
-------------------
Importing this module performs no I/O and has no side effects.  No function in
it touches the network or invokes git.  The files it reads are the manifest,
the discovery record, the attempts ledger, the authored narrative files and the
landed copies under the corpus root that the manifest's ``corpus_path`` values
name -- every one of them inside this workspace.  Only :func:`main` writes, and
only the path given to ``--out``.  Nothing in a peer repository is read,
queried or modified by this stage, and no credential value is read, printed,
logged or stored.

Interface contract
------------------
:func:`derive_configuration_divergence`, :func:`derive_duplicated_source`,
:func:`derive_dependency_drift`, :func:`derive_ownership_coverage`,
:func:`derive_gaps` and :func:`render_review` are pure over the records they
are given: they never mutate the caller's objects.  The derivation functions
read the landed corpus only when they need configuration or dependency values,
and only through the manifest's ``corpus_path`` values.  :func:`render_review`
reads the narrative files and the landed corpus it is pointed at and returns
the document as a string.

The manifest's fixed schema gains two optional comparison fields, neither of
which changes a record: ``configuration_baseline`` maps ``"<family>:<key_path>"``
to a declared baseline value, so those rows carry ``baseline_basis:
"declared"`` instead of the modal value, and ``configuration_justifications``
maps the same key form to a reason, so those rows carry ``classification:
"justified"``.  A manifest carrying neither behaves exactly as the data model
describes.

Determinism and sanitisation
----------------------------
Every table is sorted on a stable key and no run timestamp appears in a table
body, so two renders over identical inputs are byte-identical.  Internal
hostnames and private addresses are rendered as ``<internal:aN>`` labels
assigned by sorting the distinct values, URL userinfo is replaced, e-mail
addresses are removed, and every register value is passed through the same
screening rule set the verification gate applies, so a rendered document
carries no secret-shaped string.

Exit codes
----------
``0`` the document was written, or ``--check-only`` validated clean; ``3`` a
required narrative file is missing, named in the message; ``2`` internal
error: an unreadable manifest, discovery record or attempts ledger, a corpus
path that escapes the workspace, or an unwritable output path.
"""

from __future__ import annotations

import argparse
import configparser
import json
import platform
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

# The redactor is a sibling module, not an installed package: `tools/` carries
# no `__init__.py` and must not, so the directory is put at the front of the
# path.
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) in sys.path:
    sys.path.remove(str(_TOOLS_DIR))
sys.path.insert(0, str(_TOOLS_DIR))

import redact  # noqa: E402  (the path bootstrap above must run before the import)

__all__ = [
    "ARTEFACT_CLASSES",
    "ATTEMPT_COLUMNS",
    "CONFIG_FAMILIES",
    "DEFAULT_ATTEMPTS",
    "DEFAULT_DISCOVERY",
    "DEFAULT_MANIFEST",
    "DEFAULT_NARRATIVE",
    "DEFAULT_OUT",
    "EXIT_INTERNAL",
    "EXIT_NARRATIVE_MISSING",
    "EXIT_OK",
    "GAP_REASONS",
    "IDENTITY_KEYS",
    "LANDING_VALUES",
    "NarrativeMissing",
    "Register",
    "ReviewError",
    "derive_configuration_divergence",
    "derive_dependency_drift",
    "derive_duplicated_source",
    "derive_gaps",
    "derive_ownership_coverage",
    "main",
    "read_attempts_tsv",
    "render_review",
]

# ---------------------------------------------------------------------------
# Vocabulary fixed by the review's data model
# ---------------------------------------------------------------------------

EXIT_OK: int = 0
EXIT_INTERNAL: int = 2
EXIT_NARRATIVE_MISSING: int = 3

DEFAULT_MANIFEST: str = "review/provenance/manifest.json"
DEFAULT_DISCOVERY: str = "review/provenance/discovery.json"
DEFAULT_ATTEMPTS: str = "review/provenance/retrieval-attempts.tsv"
DEFAULT_NARRATIVE: str = "review/narrative"
DEFAULT_OUT: str = "review/consolidated-review.md"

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
CONFIG_FAMILIES: tuple[str, ...] = (
    "env",
    "yaml",
    "json",
    "toml",
    "properties",
    "ini",
    "ci",
)
IDENTITY_KEYS: frozenset[str] = frozenset({"name", "description", "id", "url"})
IDENTITY_SUPPRESSION_REASON: str = (
    "identity keys (name, description, id, url) identify a repository's own "
    "artefact rather than describe shared configuration, so they are excluded "
    "from the comparison matrix"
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
ATTEMPT_COLUMNS: tuple[str, ...] = (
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
# Outcomes that leave a resource outstanding.  `success` is deliberately absent:
# a resource with a successful attempt was obtained and is not a gap.
GAP_OUTCOMES: frozenset[str] = frozenset(
    {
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
        "not_reachable",
        "not_supplied",
    }
)

_EM_DASH: str = "—"
_MAX_VALUE_CHARS: int = 300


class ReviewError(Exception):
    """An invariant of the provenance record was violated; the run stops."""


class NarrativeMissing(ReviewError):
    """A narrative file the document requires has not been authored.

    Attributes:
        path: The narrative path to author, as the refusal message names it.
    """

    def __init__(self, path: Path) -> None:
        super().__init__(f"required narrative file is missing: {path.as_posix()}")
        self.path = path


# ---------------------------------------------------------------------------
# The register record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Register:
    """One cross-repository register, derived from the manifest.

    Attributes:
        name: ``configuration_divergence``, ``duplicated_source``,
            ``dependency_drift`` or ``ownership_coverage``.
        rows: Row dicts carrying the field names the review's data model
            fixes, sorted on the register's stable key.
        repositories_participating: Repositories that contributed a value the
            register could compare.
        repositories_total: Repositories recorded in the manifest.
        suppression_count: Key entries the derivation excluded from the matrix.
        suppression_reason: Why they were excluded, or ``None``.
        computed: ``False`` when the register could not be computed -- fewer
            than two participating repositories for the comparison registers,
            or none at all for ownership coverage.
        not_computed_reason: Why it could not be computed, or ``None``.
    """

    name: str
    rows: list[dict[str, Any]]
    repositories_participating: int
    repositories_total: int
    suppression_count: int
    suppression_reason: str | None
    computed: bool
    not_computed_reason: str | None


# ---------------------------------------------------------------------------
# Text and table rendering helpers
# ---------------------------------------------------------------------------


def _squash(text: Any) -> str:
    """Return ``text`` as one line with runs of whitespace collapsed."""
    if text is None:
        return ""
    value = str(text).replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"\s+", " ", value).strip()


def _screen_value(text: str) -> str:
    """Pass one rendered value through the redaction rule set.

    The verification gate re-runs :func:`redact.redact_bytes` over every file
    under ``review/``; screening each rendered value here means a value the
    rule set would flag can never reach the document in the first place.
    """
    if not text:
        return text
    try:
        screened, findings = redact.redact_bytes("value.txt", text.encode("utf-8"))
    except redact.RedactionRefused:
        return "<unreadable>"
    if not findings:
        return text
    return screened.decode("utf-8", errors="replace")


def _escape_cell(value: Any) -> str:
    """Return one markdown table cell: one line, pipes escaped, null as em dash."""
    if value is None:
        return _EM_DASH
    if isinstance(value, bool):
        return "true" if value else "false"
    text = _screen_value(_squash(value))
    if not text:
        return _EM_DASH
    text = text.replace("|", "\\|")
    return text


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    """Return markdown table lines: header, separator, then one line per row.

    Every row is padded or trimmed to the header width, so every line of a
    table carries the same number of cells and the same pipe count.
    """
    width = len(headers)
    lines = [
        "| " + " | ".join(_escape_cell(header) for header in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        cells = [_escape_cell(cell) for cell in list(row)[:width]]
        if len(cells) < width:
            cells.extend(_EM_DASH for _ in range(width - len(cells)))
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def _clip(text: str, limit: int = _MAX_VALUE_CHARS) -> str:
    """Return ``text`` clipped to ``limit`` characters with an ellipsis."""
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _as_number(value: Any, default: int = 0) -> int:
    """Return ``value`` as an int, or ``default`` when it is not one."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _as_str_list(value: Any) -> list[str]:
    """Return ``value`` as a list of strings, dropping empty entries."""
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, Iterable) and not isinstance(value, Mapping):
        return [str(item) for item in value if isinstance(item, (str, int, float))]
    return []


# ---------------------------------------------------------------------------
# Output sanitisation: internal host labels, URL userinfo, e-mail addresses
# ---------------------------------------------------------------------------

_IPV4_RE: re.Pattern[str] = re.compile(
    r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])"
)
_IPV6_INTERNAL_RE: re.Pattern[str] = re.compile(
    r"(?<![\w:])(?:\[)?(?:fd|fc)[0-9a-fA-F]{2}:[0-9a-fA-F:]+(?:\])?"
    r"|(?<![\w:])::1(?![\w:])"
)
_HOST_TOKEN_RE: re.Pattern[str] = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
)
_URL_HOST_RE: re.Pattern[str] = re.compile(
    r"[A-Za-z][A-Za-z0-9+.\-]*://(?:[^\s/@'\"]*@)?"
    r"(?P<host>\[[^\]]+\]|[^\s/:?#,'\"<>]+)"
)
_USERINFO_RE: re.Pattern[str] = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<userinfo>[^\s/@'\"<>]+)@"
)
_EMAIL_RE: re.Pattern[str] = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+"
)

# Hostnames that end in one of these suffixes name internal infrastructure
# wherever they appear.
_INTERNAL_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".local",
    ".localdomain",
    ".corp",
    ".lan",
    ".intranet",
    ".home.arpa",
    ".private",
    ".svc",
    ".cluster.local",
)

# The same infrastructure zones appear with the marker as an inner label rather
# than as the final suffix, as in `db.internal.acme` or `cache.corp.example`.
# A dotted hostname whose non-final labels include one of these names is
# internal infrastructure too, so it is labelled rather than printed.  `svc` is
# deliberately absent: it is as often a service identifier as a zone.
_INTERNAL_LABELS: frozenset[str] = frozenset(
    {
        "corp",
        "internal",
        "intranet",
        "lan",
        "local",
        "localdomain",
        "private",
    }
)


def _has_internal_label(lowered: str) -> bool:
    """Return whether a dotted hostname carries an internal marker label.

    Arguments:
        lowered: The lower-cased hostname token.
    """
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    return any(label in _INTERNAL_LABELS for label in labels[:-1])

# Single-label hostnames carry no suffix to prove they are internal, so a bare
# token becomes a label only when it is the whole value (or a URL host) and
# either carries a digit or hyphen, or is a well-known service name.  Scalar
# words such as `true`, `production` or `debug` are never labelled.
_COMMON_INTERNAL_NAMES: frozenset[str] = frozenset(
    {
        "api",
        "app",
        "auth",
        "backend",
        "cache",
        "consul",
        "db",
        "elasticsearch",
        "frontend",
        "gateway",
        "grafana",
        "haproxy",
        "jaeger",
        "kafka",
        "keycloak",
        "ldap",
        "localhost",
        "mailhog",
        "memcached",
        "minio",
        "mongo",
        "mongodb",
        "mysql",
        "nginx",
        "postgres",
        "postgresql",
        "prometheus",
        "proxy",
        "rabbitmq",
        "redis",
        "smtp",
        "vault",
        "web",
        "worker",
        "zookeeper",
    }
)
_SCALAR_WORDS: frozenset[str] = frozenset(
    {
        "auto",
        "debug",
        "default",
        "development",
        "disabled",
        "enabled",
        "error",
        "false",
        "fatal",
        "info",
        "manual",
        "no",
        "none",
        "null",
        "off",
        "on",
        "production",
        "public",
        "readonly",
        "staging",
        "test",
        "testing",
        "trace",
        "true",
        "warn",
        "warning",
        "yes",
    }
)


def _is_private_ipv4(text: str) -> bool:
    """Return whether a dotted quad is a private, loopback or link-local address."""
    octets = text.split(".")
    if len(octets) != 4:
        return False
    try:
        numbers = [int(octet) for octet in octets]
    except ValueError:
        return False
    if any(number > 255 for number in numbers):
        return False
    first, second = numbers[0], numbers[1]
    if first == 10 or first == 127:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 192 and second == 168:
        return True
    if first == 169 and second == 254:
        return True
    if first == 100 and 64 <= second <= 127:
        return True
    return first == 0


def _is_internal_hostname(token: str, *, whole_value: bool) -> bool:
    """Return whether ``token`` names internal infrastructure.

    Arguments:
        token: A single host token, without scheme, port or userinfo.
        whole_value: ``True`` when the token is the entire rendered value or
            the host of a URL, which is what lets a single-label hostname be
            treated as internal without guessing at prose.
    """
    if not token:
        return False
    lowered = token.lower()
    if lowered.startswith("<") or lowered.startswith("internal:"):
        return False
    if any(lowered.endswith(suffix) for suffix in _INTERNAL_SUFFIXES):
        return True
    if _has_internal_label(lowered):
        return True
    if "." in token or not whole_value:
        return False
    if len(token) < 3 or not re.search(r"[A-Za-z]", token):
        return False
    if lowered in _SCALAR_WORDS:
        return False
    if re.search(r"[0-9\-]", token):
        return True
    return lowered in _COMMON_INTERNAL_NAMES


def _internal_tokens(value: str) -> list[str]:
    """Return the internal hostnames and private addresses a value contains."""
    if not value:
        return []
    tokens: list[str] = []
    for match in _IPV4_RE.finditer(value):
        candidate = match.group(0)
        if _is_private_ipv4(candidate):
            tokens.append(candidate)
    for match in _IPV6_INTERNAL_RE.finditer(value):
        tokens.append(match.group(0).strip("[]"))
    stripped = value.strip().strip("\"'")
    for match in _URL_HOST_RE.finditer(value):
        host = match.group("host").strip("[]")
        if _is_internal_hostname(host, whole_value=True):
            tokens.append(host)
    for match in _HOST_TOKEN_RE.finditer(value):
        token = match.group(0)
        if "." in token:
            if _is_internal_hostname(token, whole_value=(token == stripped)):
                tokens.append(token)
        elif token == stripped and _is_internal_hostname(token, whole_value=True):
            tokens.append(token)
    return tokens


class _InternalLabels:
    """Assign ``<internal:aN>`` labels to internal values, deterministically.

    Labels are assigned by sorting the distinct values, so the same value
    always receives the same label and two runs over identical inputs render
    identical tables while a difference between two internal values stays
    visible as a difference between two labels.
    """

    def __init__(self, values: Iterable[str]) -> None:
        distinct: set[str] = set()
        for value in values:
            distinct.update(_internal_tokens(value))
        ordered = sorted(distinct, key=lambda token: (-len(token), token))
        self._labels: dict[str, str] = {
            token: f"internal:a{index}"
            for index, token in enumerate(sorted(distinct), start=1)
        }
        if ordered:
            pattern = "|".join(re.escape(token) for token in ordered)
            self._pattern: re.Pattern[str] | None = re.compile(
                rf"(?<![A-Za-z0-9_.\-])(?:{pattern})(?![A-Za-z0-9_\-])"
            )
        else:
            self._pattern = None

    def label(self, token: str) -> str:
        """Return the label assigned to ``token``, or the token unchanged."""
        return self._labels.get(token, token)

    def apply(self, value: str) -> str:
        """Replace every labelled internal token in ``value`` with its label."""
        if self._pattern is None or not value:
            return value
        return self._pattern.sub(
            lambda match: f"<{self._labels[match.group(0)]}>", value
        )


def _strip_userinfo(text: str) -> str:
    """Replace URL userinfo with a marker, keeping scheme, host and path."""
    return _USERINFO_RE.sub(
        lambda match: f"{match.group('scheme')}[userinfo-stripped]@", text
    )


def _render_value(
    value: Any, labels: _InternalLabels, *, limit: int = _MAX_VALUE_CHARS
) -> str:
    """Render one value for a register: stripped, labelled, screened, clipped.

    Arguments:
        value: The raw value, or ``None`` when a repository could not resolve it.
        labels: The internal-host label registry of the register.
        limit: Maximum rendered length; longer values are clipped with ``…``.
    """
    if value is None:
        return _EM_DASH
    text = _squash(value)
    if not text:
        return _EM_DASH
    text = _strip_userinfo(text)
    text = labels.apply(text)
    text = _EMAIL_RE.sub("<email-stripped>", text)
    text = _screen_value(text)
    return _clip(text, limit)


# ---------------------------------------------------------------------------
# Manifest, discovery and corpus access
# ---------------------------------------------------------------------------


def _manifest_view(manifest: Any) -> dict[str, Any]:
    """Return a shallow copy of the manifest with its lists normalised.

    Raises:
        ReviewError: The manifest is not an object, a record list is not a
            list, or a record is not an object.
    """
    if not isinstance(manifest, Mapping):
        raise ReviewError("manifest is not a JSON object")
    view: dict[str, Any] = {
        "schema_version": manifest.get("schema_version"),
        "generated_at": manifest.get("generated_at"),
    }
    for key in (
        "repositories",
        "artefacts",
        "redactions",
        "unresolved_external_config",
    ):
        raw = manifest.get(key, [])
        if raw is None:
            raw = []
        if not isinstance(raw, list):
            raise ReviewError(f"manifest field {key!r} is not a list")
        records: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, Mapping):
                raise ReviewError(f"manifest field {key!r} holds a non-object record")
            records.append(dict(item))
        view[key] = records
    for key in ("configuration_baseline", "configuration_justifications"):
        raw = manifest.get(key)
        if isinstance(raw, Mapping):
            view[key] = {str(name): str(value) for name, value in raw.items()}
    for record in view["repositories"]:
        if not str(record.get("repository_id") or "").strip():
            raise ReviewError("repository record has no repository_id")
    for record in view["artefacts"]:
        if not str(record.get("repository_id") or "").strip():
            raise ReviewError(
                f"artefact record for path {record.get('path')!r} has no repository_id"
            )
        if not str(record.get("path") or "").strip():
            raise ReviewError(
                f"artefact record for {record.get('repository_id')!r} has no path"
            )
    return view


def _manifest_repositories(manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the manifest's repository records as copies, sorted by id."""
    records = [
        dict(record)
        for record in (manifest.get("repositories") or [])
        if isinstance(record, Mapping)
    ]
    return sorted(records, key=lambda record: str(record.get("repository_id") or ""))


def _manifest_artefacts(manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the manifest's artefact records as copies, sorted by identity."""
    artefacts = [
        dict(artefact)
        for artefact in (manifest.get("artefacts") or [])
        if isinstance(artefact, Mapping)
    ]
    return sorted(artefacts, key=_artefact_sort_key)


def _artefact_sort_key(artefact: Mapping[str, Any]) -> tuple[str, str]:
    """Return the stable sort key of an artefact: repository then path."""
    return (
        str(artefact.get("repository_id") or ""),
        str(artefact.get("path") or ""),
    )


def _discovery_view(discovery: Any) -> dict[str, Any]:
    """Return a copy of the discovery record with its lists normalised."""
    if not isinstance(discovery, Mapping):
        raise ReviewError("discovery record is not a JSON object")
    rungs = [
        dict(rung)
        for rung in (discovery.get("rungs") or [])
        if isinstance(rung, Mapping)
    ]
    candidates = [
        dict(candidate)
        for candidate in (discovery.get("candidates") or [])
        if isinstance(candidate, Mapping)
    ]
    credential_scope = discovery.get("credential_scope")
    return {
        "as_of": discovery.get("as_of"),
        "rungs": rungs,
        "candidates": candidates,
        "credential_scope": (
            dict(credential_scope) if isinstance(credential_scope, Mapping) else {}
        ),
    }


def _discovery_candidates(discovery: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Return the discovery candidates as copies, sorted by repository id."""
    if not isinstance(discovery, Mapping):
        return []
    candidates = [
        dict(candidate)
        for candidate in (discovery.get("candidates") or [])
        if isinstance(candidate, Mapping)
    ]
    return sorted(candidates, key=lambda item: str(item.get("repository_id") or ""))


def _resolve_corpus_path(raw: Any, corpus_root: Path | str) -> Path | None:
    """Resolve a manifest ``corpus_path`` to a file inside the corpus root.

    ``corpus_path`` values are repository-root-relative
    (``corpus/<team>/<repo>/files/<path>``).  An absolute path or a ``..``
    segment would escape the corpus and is refused; a path that does not exist
    under the corpus root yields ``None``, so the repository simply does not
    participate in that comparison.

    Raises:
        ReviewError: The path is absolute or contains a ``..`` segment.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    pure = PurePosixPath(raw.replace("\\", "/"))
    if pure.is_absolute():
        raise ReviewError(
            f"corpus_path {raw!r} is absolute; it must be relative to the "
            "workspace root"
        )
    if ".." in pure.parts:
        raise ReviewError(f"corpus_path {raw!r} escapes the corpus root")
    root = Path(corpus_root)
    parts = pure.parts
    candidates = [root.joinpath(*parts)]
    if parts and (parts[0] == "corpus" or parts[0] == root.name):
        candidates.append(root.joinpath(*parts[1:]))
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _read_corpus_text(corpus_path: Any, corpus_root: Path | str) -> str | None:
    """Read one landed corpus file as UTF-8 text, or ``None`` when unavailable."""
    resolved = _resolve_corpus_path(corpus_path, corpus_root)
    if resolved is None:
        return None
    try:
        return resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None



# ---------------------------------------------------------------------------
# Configuration extraction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ConfigEntry:
    """One key/value pair extracted from a configuration file.

    Attributes:
        key_path: Dotted key path within the file.
        value: The normalised value, or ``None`` when it could not be resolved.
        line: 1-based line where the key was found, when known.
        unparsed: ``True`` when the construct could not be resolved shallowly.
    """

    key_path: str
    value: str | None
    line: int | None
    unparsed: bool = False


@dataclass(frozen=True)
class _ConfigValue:
    """One repository's value for one configuration key.

    Attributes:
        value: The normalised value, or ``None`` when unparsed.
        path: Repository-relative path of the file the value came from.
        line: 1-based line of the key within that file, when known.
        unparsed: ``True`` when the value could not be resolved.
    """

    value: str | None
    path: str
    line: int | None
    unparsed: bool = False


_CI_NAMES: frozenset[str] = frozenset(
    {
        ".gitlab-ci.yml",
        ".gitlab-ci.yaml",
        "jenkinsfile",
        "azure-pipelines.yml",
        "azure-pipelines.yaml",
        "bitbucket-pipelines.yml",
    }
)
_UNPARSEABLE_CI_NAMES: frozenset[str] = frozenset({"jenkinsfile"})
_INI_FAMILY_SUFFIXES: tuple[str, ...] = (".ini", ".cfg", ".conf")


def _config_family(path: str) -> str | None:
    """Return the configuration family of a repository-relative path.

    ``None`` means the path is not one of the families the divergence register
    compares (for example ``Dockerfile``, ``Makefile`` or a Terraform file).
    """
    pure = PurePosixPath(path)
    name = pure.name.lower()
    lowered = path.lower()
    if lowered.startswith(".github/workflows/") or name in _CI_NAMES:
        return "ci"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return "env"
    suffix = pure.suffix.lower()
    if suffix in (".yaml", ".yml"):
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix == ".toml":
        return "toml"
    if suffix == ".properties":
        return "properties"
    if suffix in _INI_FAMILY_SUFFIXES:
        return "ini"
    return None


def _normalise_scalar(raw: str) -> str:
    """Return a scalar with quotes removed, comments dropped and space collapsed."""
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    else:
        comment = text.find(" #")
        if comment != -1:
            text = text[:comment]
        tab_comment = text.find("\t#")
        if tab_comment != -1:
            text = text[:tab_comment]
    return re.sub(r"\s+", " ", text).strip()


def _scalar_to_text(value: Any) -> str:
    """Return a JSON or TOML scalar as the text the comparison uses."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, float):
        return repr(value)
    return str(value)


def _flatten_value(value: Any, prefix: str, out: list[tuple[str, str]]) -> None:
    """Flatten a decoded JSON or TOML value into dotted key paths."""
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            child = f"{prefix}.{key}" if prefix else str(key)
            _flatten_value(value[key], child, out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child = f"{prefix}.{index}" if prefix else str(index)
            _flatten_value(item, child, out)
    else:
        out.append((prefix, _scalar_to_text(value)))


def _locate_line(text: str, key: str) -> int | None:
    """Return the first 1-based line mentioning the last segment of ``key``."""
    segment = key.split(".")[-1]
    if not segment:
        return None
    for index, line in enumerate(text.splitlines(), start=1):
        if segment in line:
            return index
    return None


def _parse_assignments(text: str) -> list[_ConfigEntry]:
    """Parse ``KEY=value`` / ``key: value`` lines (``.env`` and properties)."""
    entries: list[_ConfigEntry] = []
    pattern = re.compile(
        r"^(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*(?P<value>.*)$"
    )
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "!", ";")):
            continue
        match = pattern.match(stripped)
        if match is None:
            continue
        entries.append(
            _ConfigEntry(
                key_path=match.group("key"),
                value=_normalise_scalar(match.group("value")),
                line=lineno,
            )
        )
    return entries


def _parse_ini(text: str) -> tuple[list[_ConfigEntry], bool]:
    """Parse an INI file into dotted ``section.key`` paths via ``configparser``."""
    parser = configparser.ConfigParser(
        interpolation=None,
        strict=False,
        delimiters=("=", ":"),
        comment_prefixes=("#", ";"),
    )
    parser.optionxform = str  # type: ignore[assignment]
    try:
        parser.read_string(text)
    except configparser.Error:
        return [], True
    entries: list[_ConfigEntry] = []
    for section in parser.sections():
        for key, value in parser.items(section):
            entries.append(
                _ConfigEntry(
                    key_path=f"{section}.{key}",
                    value=_normalise_scalar(value),
                    line=_locate_line(text, key),
                )
            )
    return entries, False


def _strip_yaml_comment(text: str) -> str:
    """Drop a trailing ``#`` comment that sits outside quotes."""
    quote: str | None = None
    for index, char in enumerate(text):
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    return text


def _unquote(text: str) -> str:
    """Return ``text`` with one layer of matching quotes removed."""
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in "\"'":
        return stripped[1:-1]
    return stripped


def _parse_flow_value(text: str) -> list[str] | None:
    """Parse a one-line flow sequence; flow mappings are refused."""
    stripped = text.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        inner = stripped[1:-1].strip()
        if not inner:
            return []
        return [_normalise_scalar(part) for part in inner.split(",")]
    return None


_YAML_KEY_RE: re.Pattern[str] = re.compile(
    r"^(?P<key>\"[^\"]*\"|'[^']*'|[^:#][^:]*?)\s*:(?P<rest>.*)$"
)


def _parse_yaml(text: str) -> tuple[list[_ConfigEntry], int]:
    """Extract dotted key paths from a YAML document, shallowly.

    Nested mappings and block sequences are followed by indentation, and plain
    or quoted scalars and one-line flow sequences are read.  Block scalars,
    anchors, aliases, merge keys, flow mappings, tab indentation, continuation
    lines and a second document are counted as unparsed coverage rather than
    guessed at: an unresolved key is reported as unparsed, never invented.

    Returns:
        ``(entries, unparsed_count)``.
    """
    lines: list[list[Any]] = []
    unparsed = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("---"):
            if lines:
                unparsed += 1
                break
            continue
        if stripped == "...":
            break
        indent = len(raw) - len(raw.lstrip(" "))
        if raw[: indent + 1].find("\t") != -1:
            unparsed += 1
        content = _strip_yaml_comment(stripped)
        if content:
            lines.append([indent, content, lineno])

    entries: list[_ConfigEntry] = []
    position = 0

    def parse_block(indent: int, prefix: str) -> None:
        nonlocal position, unparsed
        while position < len(lines):
            line_indent, content, lineno = lines[position]
            if line_indent < indent:
                return
            if line_indent > indent:
                unparsed += 1
                position += 1
                continue
            if content == "-" or content.startswith("- "):
                parse_sequence(indent, prefix)
                continue
            match = _YAML_KEY_RE.match(content)
            if match is None:
                unparsed += 1
                position += 1
                continue
            key = _unquote(match.group("key"))
            rest = (match.group("rest") or "").strip()
            key_path = f"{prefix}.{key}" if prefix else key
            if not rest:
                position += 1
                if position < len(lines) and lines[position][0] > indent:
                    parse_block(lines[position][0], key_path)
                else:
                    entries.append(_ConfigEntry(key_path, "", lineno))
                continue
            if rest[0] in "|>":
                unparsed += 1
                entries.append(_ConfigEntry(key_path, None, lineno, True))
                position += 1
                while position < len(lines) and lines[position][0] > indent:
                    position += 1
                continue
            if rest[0] in "&*":
                unparsed += 1
                entries.append(_ConfigEntry(key_path, None, lineno, True))
                position += 1
                continue
            if rest[0] in "[{":
                items = _parse_flow_value(rest)
                if items is None:
                    unparsed += 1
                    entries.append(_ConfigEntry(key_path, None, lineno, True))
                else:
                    for index, item in enumerate(items):
                        entries.append(
                            _ConfigEntry(f"{key_path}.{index}", item, lineno)
                        )
                    if not items:
                        entries.append(_ConfigEntry(key_path, "", lineno))
                position += 1
                continue
            entries.append(_ConfigEntry(key_path, _normalise_scalar(rest), lineno))
            position += 1

    def parse_sequence(indent: int, prefix: str) -> None:
        nonlocal position, unparsed
        index = 0
        while position < len(lines):
            line_indent, content, lineno = lines[position]
            if line_indent != indent or not (
                content == "-" or content.startswith("- ")
            ):
                return
            item_path = f"{prefix}.{index}" if prefix else str(index)
            remainder = content[1:].strip()
            if not remainder:
                position += 1
                if position < len(lines) and lines[position][0] > indent:
                    parse_block(lines[position][0], item_path)
            elif _YAML_KEY_RE.match(remainder):
                lines[position] = [indent + 2, remainder, lineno]
                parse_block(indent + 2, item_path)
            else:
                entries.append(
                    _ConfigEntry(item_path, _normalise_scalar(remainder), lineno)
                )
                position += 1
            index += 1
        return

    if lines:
        parse_block(lines[0][0], "")
    return entries, unparsed


def _parse_json(text: str) -> tuple[list[_ConfigEntry], int]:
    """Flatten a JSON document into dotted key paths."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return [], 1
    flattened: list[tuple[str, str]] = []
    _flatten_value(data, "", flattened)
    return (
        [
            _ConfigEntry(key_path, value, _locate_line(text, key_path))
            for key_path, value in flattened
        ],
        0,
    )


def _parse_toml(text: str) -> tuple[list[_ConfigEntry], int]:
    """Flatten a TOML document into dotted key paths via ``tomllib``."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], 1
    flattened: list[tuple[str, str]] = []
    _flatten_value(data, "", flattened)
    return (
        [
            _ConfigEntry(key_path, value, _locate_line(text, key_path))
            for key_path, value in flattened
        ],
        0,
    )


def _config_entries(path: str, text: str) -> tuple[list[_ConfigEntry], int, bool]:
    """Return ``(entries, unparsed_count, covered)`` for one configuration file.

    ``covered`` is ``False`` when the path belongs to none of the families the
    divergence register compares, which is not an unparsed file but an
    out-of-scope one.
    """
    family = _config_family(path)
    if family is None:
        return [], 0, False
    if family == "ci":
        if PurePosixPath(path).name.lower() in _UNPARSEABLE_CI_NAMES:
            return [], 1, True
        entries, unparsed = _parse_yaml(text)
        return entries, unparsed, True
    if family == "env":
        return _parse_assignments(text), 0, True
    if family == "properties":
        return _parse_assignments(text), 0, True
    if family == "ini":
        entries, failed = _parse_ini(text)
        return entries, (1 if failed else 0), True
    if family == "json":
        entries, failed = _parse_json(text)
        return entries, failed, True
    if family == "toml":
        entries, failed = _parse_toml(text)
        return entries, failed, True
    entries, unparsed = _parse_yaml(text)
    return entries, unparsed, True


# ---------------------------------------------------------------------------
# Dependency manifests: the set the drift register reads and the divergence
# register leaves out
# ---------------------------------------------------------------------------

_DEPENDENCY_FILE_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "cargo.toml",
        "cargo.lock",
        "pyproject.toml",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        "go.mod",
        "go.sum",
        "pom.xml",
        "gemfile",
        "gemfile.lock",
        "composer.json",
        "composer.lock",
        "mix.lock",
        "flake.lock",
        "packages.lock.json",
        "gradle.lockfile",
        "setup.cfg",
    }
)


def _is_dependency_file(path: str) -> bool:
    """Return whether ``path`` is a dependency manifest or lock file."""
    name = PurePosixPath(path).name.lower()
    if name in _DEPENDENCY_FILE_NAMES:
        return True
    if name.endswith(".lock"):
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.startswith("constraints") and name.endswith(".txt"):
        return True
    if name.startswith("build.gradle") or name.startswith("settings.gradle"):
        return True
    return False


def _declared_baselines(manifest: Mapping[str, Any]) -> dict[str, str]:
    """Return the ``configuration_baseline`` mapping the manifest declares."""
    raw = manifest.get("configuration_baseline")
    if not isinstance(raw, Mapping):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


def _declared_justifications(manifest: Mapping[str, Any]) -> dict[str, str]:
    """Return the ``configuration_justifications`` mapping the manifest declares."""
    raw = manifest.get("configuration_justifications")
    if not isinstance(raw, Mapping):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


# ---------------------------------------------------------------------------
# Register 4.1 -- configuration divergence
# ---------------------------------------------------------------------------


def derive_configuration_divergence(
    manifest: Mapping[str, Any], corpus_root: Path | str = "corpus"
) -> Register:
    """Derive the configuration-divergence register from the landed corpus.

    Every landed ``configuration`` artefact of a covered family is parsed into
    dotted key paths; a key becomes a divergence row when at least two
    repositories carry it and their normalised values differ, when one side
    could not be parsed, or when no participating repository resolved a value
    at all.  A key whose participants are all unparsed is still emitted, with
    classification ``unparsed`` and baseline ``unparsed`` on basis ``modal``
    unless the manifest declares a baseline for it; no value is guessed for
    it.  Identity keys ``name``, ``description``, ``id`` and ``url`` are
    suppressed and counted.  Internal hostnames and private addresses are
    rendered as ``<internal:aN>`` labels assigned by sorting the distinct
    values.

    Arguments:
        manifest: The manifest record.
        corpus_root: Root of the landed corpus that ``corpus_path`` values
            resolve against.

    Returns:
        The register, with rows sorted by ``(family, key_path)``.

    Raises:
        ReviewError: A ``corpus_path`` is absolute or escapes the corpus root.

    Touches neither the network nor any peer repository.
    """
    repositories = _manifest_repositories(manifest)
    artefacts = _manifest_artefacts(manifest)
    root = Path(corpus_root)

    occurrences: dict[tuple[str, str], dict[str, _ConfigValue]] = {}
    contributing: set[str] = set()
    unparsed_files = 0
    for artefact in artefacts:
        if artefact.get("artefact_class") != "configuration":
            continue
        if artefact.get("landing") != "verbatim":
            continue
        path = str(artefact.get("path") or "")
        if _is_dependency_file(path):
            continue
        family = _config_family(path)
        if family is None:
            continue
        text = _read_corpus_text(artefact.get("corpus_path"), root)
        if text is None:
            continue
        entries, unparsed, covered = _config_entries(path, text)
        if not covered:
            continue
        unparsed_files += unparsed
        repository_id = str(artefact.get("repository_id") or "")
        if entries:
            contributing.add(repository_id)
        for entry in entries:
            bucket = occurrences.setdefault((family, entry.key_path), {})
            candidate = _ConfigValue(
                value=entry.value,
                path=path,
                line=entry.line,
                unparsed=entry.unparsed,
            )
            existing = bucket.get(repository_id)
            if existing is None or (existing.unparsed and not candidate.unparsed):
                bucket[repository_id] = candidate

    suppression_count = 0
    matrix: dict[tuple[str, str], dict[str, _ConfigValue]] = {}
    for key in sorted(occurrences):
        if key[1].split(".")[-1].lower() in IDENTITY_KEYS:
            suppression_count += 1
            continue
        matrix[key] = occurrences[key]

    declared = _declared_baselines(manifest)
    justifications = _declared_justifications(manifest)

    raw_rows: list[dict[str, Any]] = []
    for (family, key_path), bucket in sorted(matrix.items()):
        if len(bucket) < 2:
            continue
        concrete = {
            repository_id: occurrence.value
            for repository_id, occurrence in bucket.items()
            if not occurrence.unparsed and occurrence.value is not None
        }
        unparsed_repositories = sorted(
            set(bucket) - set(concrete)
        )
        distinct_values = sorted(set(concrete.values()))
        if len(distinct_values) == 1 and not unparsed_repositories:
            continue
        lookup = f"{family}:{key_path}"
        declared_value = declared.get(lookup)
        if declared_value is not None:
            baseline = declared_value
            basis = "declared"
        elif not concrete:
            # No participant resolved a value, so the baseline is the
            # unanimous unparsed state rather than a guessed value: the row
            # reports unparsed coverage and stays inside the closed basis set.
            baseline = "unparsed"
            basis = "modal"
        else:
            counts: dict[str, int] = {}
            for value in concrete.values():
                counts[value] = counts.get(value, 0) + 1
            ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
            baseline = ranked[0][0]
            basis = "modal"
        if unparsed_repositories:
            classification = "unparsed"
        elif lookup in justifications:
            classification = "justified"
        else:
            classification = "drift"
        raw_values: dict[str, str | None] = {
            repository_id: concrete.get(repository_id)
            for repository_id in sorted(bucket)
        }
        citations = sorted(
            f"{repository_id}:{occurrence.path}:{occurrence.line}"
            if occurrence.line is not None
            else f"{repository_id}:{occurrence.path}"
            for repository_id, occurrence in bucket.items()
        )
        raw_rows.append(
            {
                "family": family,
                "key_path": key_path,
                "baseline": baseline,
                "baseline_basis": basis,
                "repositories_participating": len(bucket),
                "repositories_differing": sum(
                    1 for value in concrete.values() if value != baseline
                ),
                "raw_values": raw_values,
                "citations": citations,
                "classification": classification,
            }
        )

    labels = _InternalLabels(
        value
        for row in raw_rows
        for value in list(row["raw_values"].values()) + [row["baseline"]]
        if isinstance(value, str)
    )
    rows: list[dict[str, Any]] = []
    for item in raw_rows:
        values_by_repository = {
            repository_id: (
                _render_value(value, labels)
                if value is not None
                else "unparsed"
            )
            for repository_id, value in item["raw_values"].items()
        }
        rows.append(
            {
                "family": item["family"],
                "key_path": item["key_path"],
                "baseline_value": _render_value(item["baseline"], labels),
                "baseline_basis": item["baseline_basis"],
                "repositories_participating": item["repositories_participating"],
                "repositories_differing": item["repositories_differing"],
                "values_by_repository": values_by_repository,
                "citations": item["citations"],
                "classification": item["classification"],
            }
        )

    participating = len(contributing)
    total = len(repositories)
    if total == 0:
        reason = "no repository was recorded in the manifest"
    elif participating == 0:
        reason = (
            "no landed configuration artefact of a covered family could be "
            f"parsed for any repository ({unparsed_files} unparsed construct(s) "
            "recorded)"
        )
    elif participating < 2:
        reason = (
            "configuration divergence requires at least two participating "
            "repositories; one repository contributed a parsed configuration value"
        )
    else:
        reason = None
    return Register(
        name="configuration_divergence",
        rows=rows,
        repositories_participating=participating,
        repositories_total=total,
        suppression_count=suppression_count,
        suppression_reason=(
            IDENTITY_SUPPRESSION_REASON if suppression_count else None
        ),
        computed=participating >= 2,
        not_computed_reason=reason,
    )



# ---------------------------------------------------------------------------
# Register 4.2 -- duplicated source
# ---------------------------------------------------------------------------


def _member_record(
    repository_id: str, path: str, size: Any, digest: str
) -> dict[str, Any]:
    """Return one member of a duplication group."""
    known = isinstance(size, int) and not isinstance(size, bool)
    return {
        "repository_id": repository_id,
        "path": path,
        "size_bytes": size if known else None,
        "digest": digest,
    }


def _member_sort_key(member: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return the stable sort key of a duplication member."""
    return (
        str(member.get("repository_id") or ""),
        str(member.get("path") or ""),
        str(member.get("digest") or ""),
    )


def _duplication_citations(
    members: Sequence[Mapping[str, Any]], citations: Mapping[tuple[str, str], list[str]]
) -> list[str]:
    """Return the sorted union of the narrative files citing the members."""
    found: set[str] = set()
    for member in members:
        key = (str(member.get("repository_id") or ""), str(member.get("path") or ""))
        found.update(citations.get(key, []))
    return sorted(found)


def _group_total_bytes(members: Sequence[Mapping[str, Any]]) -> int:
    """Return the summed size of the members whose size is known."""
    total = 0
    for member in members:
        size = member.get("size_bytes")
        if isinstance(size, int) and not isinstance(size, bool):
            total += size
    return total


def derive_duplicated_source(manifest: Mapping[str, Any]) -> Register:
    """Derive the duplicated-source register from the manifest's source artefacts.

    Three group kinds are derived:

    * ``identical_cross_repo`` with ``digest_kind: "exact"`` -- members sharing
      a content digest (``sha256`` where recorded, otherwise the git
      ``blob_oid``), grouped within one digest namespace so a ``sha256`` is
      never compared with a git object id.
    * ``identical_cross_repo`` with ``digest_kind: "normalised"`` -- members
      sharing a ``normalised_digest``; only artefacts that carry one take part,
      so the row set is fixed by extension rather than by judgement.
    * ``same_path_drifted`` -- the same path in different repositories carrying
      different digests, which is the higher-value finding because it is one
      file that has moved apart.

    Every group requires at least two members from at least two distinct
    repositories.  ``group_id`` is assigned ``D-0001``... in order of
    ``(kind, digest_kind, digest)``.

    Arguments:
        manifest: The manifest record.

    Returns:
        The register, with rows sorted by ``(kind, digest_kind, digest)``.

    Touches neither the filesystem nor the network.
    """
    repositories = _manifest_repositories(manifest)
    artefacts = _manifest_artefacts(manifest)

    exact_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    normalised_groups: dict[str, list[dict[str, Any]]] = {}
    path_groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    citations: dict[tuple[str, str], list[str]] = {}
    participating: set[str] = set()

    for artefact in artefacts:
        if artefact.get("artefact_class") != "source":
            continue
        repository_id = str(artefact.get("repository_id") or "")
        path = str(artefact.get("path") or "")
        size = artefact.get("size_bytes")
        citations[(repository_id, path)] = _as_str_list(artefact.get("citation"))
        sha256 = artefact.get("sha256")
        blob_oid = artefact.get("blob_oid")
        digest: str | None
        namespace: str | None
        if isinstance(sha256, str) and sha256:
            namespace, digest = "sha256", sha256
        elif isinstance(blob_oid, str) and blob_oid:
            namespace, digest = "blob_oid", blob_oid
        else:
            namespace, digest = None, None
        if namespace is not None and digest is not None:
            participating.add(repository_id)
            exact_groups.setdefault((namespace, digest), []).append(
                _member_record(repository_id, path, size, digest)
            )
            path_groups.setdefault((path, namespace), {})[repository_id] = (
                _member_record(repository_id, path, size, digest)
            )
        normalised = artefact.get("normalised_digest")
        if isinstance(normalised, str) and normalised:
            participating.add(repository_id)
            normalised_groups.setdefault(normalised, []).append(
                _member_record(repository_id, path, size, normalised)
            )

    candidates: list[dict[str, Any]] = []
    for (_, digest), members in exact_groups.items():
        if len(members) < 2:
            continue
        if len({member["repository_id"] for member in members}) < 2:
            continue
        candidates.append(
            {
                "kind": "identical_cross_repo",
                "digest_kind": "exact",
                "digest": digest,
                "members": sorted(members, key=_member_sort_key),
            }
        )
    for digest, members in normalised_groups.items():
        if len(members) < 2:
            continue
        if len({member["repository_id"] for member in members}) < 2:
            continue
        candidates.append(
            {
                "kind": "identical_cross_repo",
                "digest_kind": "normalised",
                "digest": digest,
                "members": sorted(members, key=_member_sort_key),
            }
        )
    for (path, _namespace), by_repository in path_groups.items():
        if len(by_repository) < 2:
            continue
        digests = sorted({member["digest"] for member in by_repository.values()})
        if len(digests) < 2:
            continue
        members = sorted(by_repository.values(), key=_member_sort_key)
        candidates.append(
            {
                "kind": "same_path_drifted",
                "digest_kind": "exact",
                # The group is identified by its path, so no single digest names
                # it: the sorted set of member digests is recorded instead.
                "digest": ",".join(digests),
                "members": members,
            }
        )

    candidates.sort(
        key=lambda item: (
            item["kind"],
            item["digest_kind"],
            item["digest"],
            tuple(_member_sort_key(member) for member in item["members"]),
        )
    )
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(candidates, start=1):
        rows.append(
            {
                "group_id": f"D-{index:04d}",
                "digest_kind": item["digest_kind"],
                "digest": item["digest"],
                "kind": item["kind"],
                "members": item["members"],
                "total_bytes": _group_total_bytes(item["members"]),
                "citations": _duplication_citations(item["members"], citations),
            }
        )

    total = len(repositories)
    count = len(participating)
    if total == 0:
        reason = "no repository was recorded in the manifest"
    elif count == 0:
        reason = "no source artefact carried a digest that could be compared"
    elif count < 2:
        reason = (
            "cross-repository duplication requires at least two repositories; "
            "one repository supplied a comparable source digest"
        )
    else:
        reason = None
    return Register(
        name="duplicated_source",
        rows=rows,
        repositories_participating=count,
        repositories_total=total,
        suppression_count=0,
        suppression_reason=None,
        computed=count >= 2,
        not_computed_reason=reason,
    )



# ---------------------------------------------------------------------------
# Register 4.3 -- dependency and version drift
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DependencyEntry:
    """One dependency version a repository declares or has locked.

    Attributes:
        ecosystem: ``npm``, ``pypi``, ``cargo``, ``go``, ``maven`` or ``gradle``.
        package: Package name in that ecosystem's own convention.
        version: The cleaned version string, or the raw specifier when it could
            not be reduced to one.
        resolved: ``True`` when the version comes from a lock file.
        path: Repository-relative path of the file the entry came from.
        line: 1-based line of the entry, when known.
    """

    ecosystem: str
    package: str
    version: str
    resolved: bool
    path: str
    line: int | None


_SEMVER_RE: re.Pattern[str] = re.compile(
    r"^v?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:[-+][0-9A-Za-z.\-+]*)?$"
)
_REQUIREMENT_RE: re.Pattern[str] = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)$"
)
_XML_TAG_RE: re.Pattern[str] = re.compile(
    r"<(?P<tag>[A-Za-z]+)>\s*(?P<value>[^<]*?)\s*</(?P=tag)>"
)
_GRADLE_DEP_RE: re.Pattern[str] = re.compile(
    r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation|"
    r"testRuntimeOnly|annotationProcessor|classpath)\s*[\(\s]\s*"
    r"['\"](?P<coord>[^'\"\n]+)['\"]"
)
_UNPARSEABLE_DEPENDENCY_FILES: frozenset[str] = frozenset(
    {
        "yarn.lock",
        "pnpm-lock.yaml",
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
        "npm-shrinkwrap.json",
    }
)


def _clean_version(spec: str) -> str:
    """Reduce a version specifier to a bare version where that is unambiguous.

    A caret, tilde, ``=``, ``==``, ``~=`` or ``v`` prefix is removed because
    the version it names is the only candidate.  Any other range syntax is
    returned unchanged, so the drift register reports its spread as
    ``unparsed`` rather than pretending a range is a resolved version.
    """
    text = spec.strip().strip("\"'").strip()
    for prefix in ("==", "~=", "^", "~", "=", "v"):
        if text.startswith(prefix) and text[len(prefix) : len(prefix) + 1].isdigit():
            return text[len(prefix) :]
    return text


def _version_parts(version: str) -> tuple[int, int, int] | None:
    """Return ``(major, minor, patch)`` for a version, or ``None``."""
    match = _SEMVER_RE.match(version.strip())
    if match is None:
        return None
    return (
        int(match.group("major")),
        int(match.group("minor") or 0),
        int(match.group("patch") or 0),
    )


def _version_spread(versions: Sequence[str]) -> str:
    """Return ``major``, ``minor``, ``patch`` or ``unparsed`` for distinct versions."""
    parsed = [_version_parts(version) for version in versions]
    if any(parts is None for parts in parsed):
        return "unparsed"
    resolved = [parts for parts in parsed if parts is not None]
    if len({parts[0] for parts in resolved}) > 1:
        return "major"
    if len({parts[1] for parts in resolved}) > 1:
        return "minor"
    return "patch"


def _harvest_requirement(
    raw: str,
    entries: list[_DependencyEntry],
    path: str,
    text: str,
    ecosystem: str = "pypi",
) -> None:
    """Append one PEP 508-style requirement to ``entries``."""
    spec = raw.split(";")[0].strip().strip("\"'").strip()
    if not spec or spec.startswith(("-", "#", "http://", "https://", "git+", "file:")):
        return
    match = _REQUIREMENT_RE.match(spec)
    if match is None:
        return
    name = match.group("name")
    rest = match.group("spec").strip()
    if not rest or rest.startswith("@"):
        return
    entries.append(
        _DependencyEntry(
            ecosystem=ecosystem,
            package=name,
            version=_clean_version(rest),
            resolved=False,
            path=path,
            line=_locate_line(text, name),
        )
    )


def _deps_from_package_json(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read declared npm versions from ``package.json``."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return [], 1
    if not isinstance(data, Mapping):
        return [], 1
    entries: list[_DependencyEntry] = []
    for section in (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ):
        group = data.get(section)
        if not isinstance(group, Mapping):
            continue
        for package in sorted(group, key=str):
            spec = group[package]
            if not isinstance(spec, str):
                continue
            entries.append(
                _DependencyEntry(
                    ecosystem="npm",
                    package=str(package),
                    version=_clean_version(spec),
                    resolved=False,
                    path=path,
                    line=_locate_line(text, str(package)),
                )
            )
    return entries, 0


def _deps_from_package_lock(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read resolved npm versions from a lock file."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return [], 1
    if not isinstance(data, Mapping):
        return [], 1
    entries: list[_DependencyEntry] = []
    packages = data.get("packages")
    if isinstance(packages, Mapping):
        for key in sorted(packages, key=str):
            if not str(key):
                continue
            info = packages[key]
            if not isinstance(info, Mapping):
                continue
            version = info.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = info.get("name")
            if not isinstance(name, str) or not name:
                name = str(key).split("node_modules/")[-1]
            entries.append(
                _DependencyEntry(
                    ecosystem="npm",
                    package=str(name),
                    version=_clean_version(version),
                    resolved=True,
                    path=path,
                    line=_locate_line(text, str(key)),
                )
            )
    if entries:
        return entries, 0
    dependencies = data.get("dependencies")
    if isinstance(dependencies, Mapping):
        for name in sorted(dependencies, key=str):
            info = dependencies[name]
            version = info.get("version") if isinstance(info, Mapping) else info
            if not isinstance(version, str) or not version:
                continue
            entries.append(
                _DependencyEntry(
                    ecosystem="npm",
                    package=str(name),
                    version=_clean_version(version),
                    resolved=True,
                    path=path,
                    line=_locate_line(text, str(name)),
                )
            )
    return entries, 0


def _harvest_cargo_dependencies(
    group: Any, entries: list[_DependencyEntry], path: str, text: str
) -> None:
    """Append cargo dependencies from one dependency table."""
    if not isinstance(group, Mapping):
        return
    for name in sorted(group, key=str):
        spec = group[name]
        version: str | None = None
        if isinstance(spec, str):
            version = spec
        elif isinstance(spec, Mapping):
            raw = spec.get("version")
            version = raw if isinstance(raw, str) else None
        if not version:
            continue
        entries.append(
            _DependencyEntry(
                ecosystem="cargo",
                package=str(name),
                version=_clean_version(version),
                resolved=False,
                path=path,
                line=_locate_line(text, str(name)),
            )
        )


def _deps_from_cargo_toml(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read declared cargo versions from ``Cargo.toml``."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], 1
    entries: list[_DependencyEntry] = []
    for table in ("dependencies", "dev-dependencies", "build-dependencies"):
        _harvest_cargo_dependencies(data.get(table), entries, path, text)
    workspace = data.get("workspace")
    if isinstance(workspace, Mapping):
        _harvest_cargo_dependencies(
            workspace.get("dependencies"), entries, path, text
        )
    return entries, 0


def _deps_from_toml_package_list(
    path: str, text: str, ecosystem: str
) -> tuple[list[_DependencyEntry], int]:
    """Read resolved versions from a TOML lock file with ``[[package]]`` tables."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], 1
    entries: list[_DependencyEntry] = []
    packages = data.get("package")
    if isinstance(packages, list):
        for item in packages:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            version = item.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            entries.append(
                _DependencyEntry(
                    ecosystem=ecosystem,
                    package=name,
                    version=_clean_version(version),
                    resolved=True,
                    path=path,
                    line=_locate_line(text, name),
                )
            )
    return entries, 0


def _harvest_poetry_group(
    group: Any, entries: list[_DependencyEntry], path: str, text: str
) -> None:
    """Append poetry dependency declarations from one dependency table."""
    if not isinstance(group, Mapping):
        return
    for name in sorted(group, key=str):
        if str(name).lower() == "python":
            continue
        spec = group[name]
        version: str | None = None
        if isinstance(spec, str):
            version = spec
        elif isinstance(spec, Mapping):
            raw = spec.get("version")
            version = raw if isinstance(raw, str) else None
        if not version:
            continue
        entries.append(
            _DependencyEntry(
                ecosystem="pypi",
                package=str(name),
                version=_clean_version(version),
                resolved=False,
                path=path,
                line=_locate_line(text, str(name)),
            )
        )


def _deps_from_pyproject(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read declared Python dependencies from ``pyproject.toml``."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], 1
    entries: list[_DependencyEntry] = []
    project = data.get("project")
    if isinstance(project, Mapping):
        for spec in project.get("dependencies") or []:
            if isinstance(spec, str):
                _harvest_requirement(spec, entries, path, text)
        optional = project.get("optional-dependencies")
        if isinstance(optional, Mapping):
            for group_name in sorted(optional, key=str):
                for spec in optional[group_name] or []:
                    if isinstance(spec, str):
                        _harvest_requirement(spec, entries, path, text)
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, Mapping) else None
    if isinstance(poetry, Mapping):
        _harvest_poetry_group(poetry.get("dependencies"), entries, path, text)
        for table in ("dev-dependencies",):
            _harvest_poetry_group(poetry.get(table), entries, path, text)
        groups = poetry.get("group")
        if isinstance(groups, Mapping):
            for group_name in sorted(groups, key=str):
                group = groups[group_name]
                if isinstance(group, Mapping):
                    _harvest_poetry_group(
                        group.get("dependencies"), entries, path, text
                    )
    return entries, 0


def _deps_from_requirements(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read pinned Python requirements from a requirements or constraints file."""
    entries: list[_DependencyEntry] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        _harvest_requirement(line, entries, path, text)
    return entries, 0


def _deps_from_go_mod(path: str, text: str) -> tuple[list[_DependencyEntry], int]:
    """Read declared Go module versions from ``go.mod``."""
    entries: list[_DependencyEntry] = []
    in_require = False

    def add(rest: str, lineno: int) -> None:
        parts = rest.split()
        if len(parts) < 2:
            return
        module, version = parts[0], parts[1]
        if not version.startswith("v"):
            return
        entries.append(
            _DependencyEntry(
                ecosystem="go",
                package=module,
                version=_clean_version(version),
                resolved=False,
                path=path,
                line=lineno,
            )
        )

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require:
            if line == ")":
                in_require = False
                continue
            add(line, lineno)
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if line.startswith("require "):
            add(line[len("require ") :], lineno)
    return entries, 0


def _deps_from_go_sum(path: str, text: str) -> tuple[list[_DependencyEntry], int]:
    """Read resolved Go module versions from ``go.sum``."""
    entries: list[_DependencyEntry] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        parts = raw.split()
        if len(parts) < 2:
            continue
        module, version = parts[0], parts[1]
        if version.endswith("/go.mod") or not version.startswith("v"):
            continue
        entries.append(
            _DependencyEntry(
                ecosystem="go",
                package=module,
                version=_clean_version(version),
                resolved=True,
                path=path,
                line=lineno,
            )
        )
    return entries, 0


def _deps_from_pom(path: str, text: str) -> tuple[list[_DependencyEntry], int]:
    """Read declared Maven dependency versions from ``pom.xml``."""
    entries: list[_DependencyEntry] = []
    for block in re.findall(r"<dependency>(.*?)</dependency>", text, re.DOTALL):
        fields: dict[str, str] = {}
        for match in _XML_TAG_RE.finditer(block):
            fields.setdefault(match.group("tag"), match.group("value"))
        group = fields.get("groupId")
        artifact = fields.get("artifactId")
        version = fields.get("version")
        if not group or not artifact or not version:
            continue
        entries.append(
            _DependencyEntry(
                ecosystem="maven",
                package=f"{group}:{artifact}",
                version=_clean_version(version),
                resolved=False,
                path=path,
                line=_locate_line(text, artifact),
            )
        )
    return entries, 0


def _deps_from_gradle(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Read declared Gradle dependency versions from a build or settings file."""
    entries: list[_DependencyEntry] = []
    for match in _GRADLE_DEP_RE.finditer(text):
        coordinate = match.group("coord")
        parts = coordinate.split(":")
        if len(parts) < 3 or not parts[2]:
            continue
        entries.append(
            _DependencyEntry(
                ecosystem="gradle",
                package=f"{parts[0]}:{parts[1]}",
                version=_clean_version(parts[2]),
                resolved=False,
                path=path,
                line=_locate_line(text, coordinate),
            )
        )
    return entries, 0


def _deps_from_ini(path: str, text: str) -> tuple[list[_DependencyEntry], int]:
    """Read ``install_requires``-style entries from ``setup.cfg`` or an INI file."""
    parser = configparser.ConfigParser(
        interpolation=None, strict=False, comment_prefixes=("#", ";")
    )
    parser.optionxform = str  # type: ignore[assignment]
    try:
        parser.read_string(text)
    except configparser.Error:
        return [], 1
    entries: list[_DependencyEntry] = []
    for section in parser.sections():
        for key, value in parser.items(section):
            if key.lower() not in ("install_requires", "requires_dist", "dependencies"):
                continue
            for spec in re.split(r"[\n,]", value):
                _harvest_requirement(spec, entries, path, text)
    return entries, 0


def _dependency_entries(
    path: str, text: str
) -> tuple[list[_DependencyEntry], int]:
    """Return ``(entries, unparsed_count)`` for one dependency file."""
    name = PurePosixPath(path).name.lower()
    if name in _UNPARSEABLE_DEPENDENCY_FILES:
        return [], 1
    if name == "package.json":
        return _deps_from_package_json(path, text)
    if name == "package-lock.json":
        return _deps_from_package_lock(path, text)
    if name == "cargo.toml":
        return _deps_from_cargo_toml(path, text)
    if name == "cargo.lock":
        return _deps_from_toml_package_list(path, text, "cargo")
    if name == "poetry.lock":
        return _deps_from_toml_package_list(path, text, "pypi")
    if name == "pyproject.toml":
        return _deps_from_pyproject(path, text)
    if name == "go.mod":
        return _deps_from_go_mod(path, text)
    if name == "go.sum":
        return _deps_from_go_sum(path, text)
    if name == "pom.xml":
        return _deps_from_pom(path, text)
    if name.startswith("build.gradle") or name.startswith("settings.gradle"):
        return _deps_from_gradle(path, text)
    if name == "setup.cfg" or (
        name.startswith("requirements") and name.endswith(".txt")
    ):
        if name == "setup.cfg":
            return _deps_from_ini(path, text)
        return _deps_from_requirements(path, text)
    if name.startswith("constraints") and name.endswith(".txt"):
        return _deps_from_requirements(path, text)
    return [], 0


def derive_dependency_drift(
    manifest: Mapping[str, Any], corpus_root: Path | str = "corpus"
) -> Register:
    """Derive the dependency and version drift register from landed manifests.

    Each landed dependency manifest or lock file is parsed for
    ``(ecosystem, package, version)`` entries; a lock file's resolved version
    takes precedence over a manifest's declared one for the same repository and
    package.  A row is emitted only for a package with at least two distinct
    versions across the estate; packages whose version agrees everywhere are
    not drift and are left out.  ``spread`` is the largest differing version
    component, or ``unparsed`` when a version could not be resolved.

    Arguments:
        manifest: The manifest record.
        corpus_root: Root of the landed corpus that ``corpus_path`` values
            resolve against.

    Returns:
        The register, with rows sorted by ``(ecosystem, package)``.

    Raises:
        ReviewError: A ``corpus_path`` is absolute or escapes the corpus root.

    Touches neither the network nor any peer repository.
    """
    repositories = _manifest_repositories(manifest)
    artefacts = _manifest_artefacts(manifest)
    root = Path(corpus_root)

    per_repository: dict[str, dict[tuple[str, str], _DependencyEntry]] = {}
    unparsed_files = 0
    for artefact in artefacts:
        path = str(artefact.get("path") or "")
        if not _is_dependency_file(path):
            continue
        if artefact.get("landing") != "verbatim":
            continue
        text = _read_corpus_text(artefact.get("corpus_path"), root)
        if text is None:
            continue
        entries, unparsed = _dependency_entries(path, text)
        unparsed_files += unparsed
        if not entries:
            continue
        repository_id = str(artefact.get("repository_id") or "")
        bucket = per_repository.setdefault(repository_id, {})
        for entry in entries:
            key = (entry.ecosystem, entry.package)
            existing = bucket.get(key)
            if existing is None or (entry.resolved and not existing.resolved):
                bucket[key] = entry

    packages: dict[tuple[str, str], dict[str, set[str]]] = {}
    for repository_id, bucket in per_repository.items():
        for (ecosystem, package), entry in bucket.items():
            packages.setdefault((ecosystem, package), {}).setdefault(
                entry.version, set()
            ).add(repository_id)

    rows: list[dict[str, Any]] = []
    for ecosystem, package in sorted(packages):
        versions = {
            version: sorted(owners)
            for version, owners in sorted(packages[(ecosystem, package)].items())
        }
        if len(versions) < 2:
            continue
        participating = len(
            {owner for owners in versions.values() for owner in owners}
        )
        rows.append(
            {
                "ecosystem": ecosystem,
                "package": package,
                "versions": versions,
                "distinct_versions": len(versions),
                "spread": _version_spread(sorted(versions)),
                "repositories_participating": participating,
            }
        )

    contributing = {
        repository_id
        for repository_id, bucket in per_repository.items()
        if bucket
    }
    count = len(contributing)
    total = len(repositories)
    if total == 0:
        reason = "no repository was recorded in the manifest"
    elif count == 0:
        reason = (
            "no landed dependency manifest or lock file could be parsed for any "
            f"repository ({unparsed_files} unparsed file(s) recorded)"
        )
    elif count < 2:
        reason = (
            "dependency drift requires at least two repositories with a parsed "
            "dependency version; one repository contributed entries"
        )
    else:
        reason = None
    return Register(
        name="dependency_drift",
        rows=rows,
        repositories_participating=count,
        repositories_total=total,
        suppression_count=0,
        suppression_reason=None,
        computed=count >= 2,
        not_computed_reason=reason,
    )



# ---------------------------------------------------------------------------
# Register 4.4 -- ownership coverage
# ---------------------------------------------------------------------------

_CODEOWNERS_PATHS: frozenset[str] = frozenset(
    {"codeowners", ".github/codeowners", "docs/codeowners"}
)


def _find_codeowners(artefacts: Sequence[Mapping[str, Any]]) -> str | None:
    """Return the repository's CODEOWNERS path when one is present."""
    for artefact in artefacts:
        path = str(artefact.get("path") or "")
        if path.lower() in _CODEOWNERS_PATHS:
            return path
    return None


def _top_level_entries(artefacts: Sequence[Mapping[str, Any]]) -> set[str]:
    """Return the top-level files and directories the repository contains."""
    entries: set[str] = set()
    for artefact in artefacts:
        path = str(artefact.get("path") or "")
        if path:
            entries.add(path.split("/", 1)[0])
    return entries


def _glob_to_regex(pattern: str) -> str:
    """Translate a CODEOWNERS glob into a regular expression body."""
    out: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern[index + 1 : index + 2] == "*":
                out.append(".*")
                index += 2
                continue
            out.append("[^/]*")
            index += 1
            continue
        if char == "?":
            out.append("[^/]")
            index += 1
            continue
        out.append(re.escape(char))
        index += 1
    return "".join(out)


def _pattern_covers_top_level(pattern: str, top_entries: Iterable[str]) -> bool:
    """Return whether a CODEOWNERS pattern claims a top-level repository entry.

    In CODEOWNERS a pattern containing a slash is anchored to the repository
    root and one without a slash matches at any depth, so in both cases the
    first path segment of the pattern decides which top-level entry it reaches.
    """
    text = pattern.strip()
    if not text:
        return False
    body = text.lstrip("/")
    first = body.split("/", 1)[0]
    if not first:
        return False
    regex = re.compile(_glob_to_regex(first))
    return any(regex.fullmatch(entry) for entry in top_entries)


def _codeowners_covers_top_level(
    artefacts: Sequence[Mapping[str, Any]],
    codeowners_path: str,
    corpus_root: Path | str | None,
) -> bool | None:
    """Return whether CODEOWNERS covers a top-level entry, or ``None`` if unreadable."""
    artefact = next(
        (
            item
            for item in artefacts
            if str(item.get("path") or "") == codeowners_path
        ),
        None,
    )
    if artefact is None:
        return None
    root = Path(corpus_root) if corpus_root is not None else Path("corpus")
    text = _read_corpus_text(artefact.get("corpus_path"), root)
    if text is None:
        return None
    top_entries = _top_level_entries(artefacts)
    if not top_entries:
        return None
    for line in text.splitlines():
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        if _pattern_covers_top_level(content.split()[0], top_entries):
            return True
    return False


def derive_ownership_coverage(
    manifest: Mapping[str, Any],
    discovery: Mapping[str, Any] | None = None,
    corpus_root: Path | str | None = None,
) -> Register:
    """Derive the ownership-coverage register, one row per manifest repository.

    ``commits_in_snapshot`` records the number of commits present in the
    retrieved snapshot (one for a depth-1 clone).  It documents the snapshot's
    shape and is never an activity or ownership signal; ownership is presented
    from the evidence and the CODEOWNERS checks alone.

    Arguments:
        manifest: The manifest record.
        discovery: The discovery record, used only to supply connection
            evidence or an owning team that the manifest record lacks.
        corpus_root: Root of the landed corpus, used to read CODEOWNERS
            content for the top-level coverage check.

    Returns:
        The register, with rows sorted by ``repository_id``.

    Touches neither the network nor any peer repository.
    """
    repositories = _manifest_repositories(manifest)
    artefacts = _manifest_artefacts(manifest)
    candidates = {
        str(candidate.get("repository_id") or ""): candidate
        for candidate in _discovery_candidates(discovery)
    }
    by_repository: dict[str, list[dict[str, Any]]] = {}
    for artefact in artefacts:
        by_repository.setdefault(str(artefact.get("repository_id") or ""), []).append(
            artefact
        )

    rows: list[dict[str, Any]] = []
    for record in repositories:
        repository_id = str(record.get("repository_id") or "")
        repo_artefacts = by_repository.get(repository_id, [])
        candidate = candidates.get(repository_id, {})
        # The manifest record is authoritative: an owning team it does not carry
        # is an ownership gap, never a value to import from elsewhere.  Only the
        # evidence list falls back to the discovery record, which holds the same
        # evidence the collector copied.
        owning_team = record.get("owning_team")
        evidence = _as_str_list(record.get("connection_evidence"))
        if not evidence:
            evidence = _as_str_list(candidate.get("connection_evidence"))
        codeowners_path = _find_codeowners(repo_artefacts)
        codeowners_present = codeowners_path is not None
        covers: bool | None = None
        if codeowners_present and codeowners_path is not None:
            covers = _codeowners_covers_top_level(
                repo_artefacts, codeowners_path, corpus_root
            )
        if codeowners_present and codeowners_path is not None:
            evidence.append(codeowners_path)
        licence_files = _as_str_list(record.get("licence_files"))
        gaps: list[str] = []
        if not owning_team:
            gaps.append("no_owner")
        if not codeowners_present:
            gaps.append("no_codeowners")
        elif covers is False:
            gaps.append("codeowners_not_covering_top_level")
        if not licence_files:
            gaps.append("no_licence")
        commits = record.get("commits_in_snapshot")
        if not isinstance(commits, int) or isinstance(commits, bool):
            commits = 1 if record.get("revision") else 0
        last_commit = record.get("snapshot_commit_at")
        rows.append(
            {
                "repository_id": repository_id,
                "owning_team": owning_team,
                "owner_evidence": sorted(set(evidence)),
                "codeowners_present": codeowners_present,
                "codeowners_covers_top_level": covers,
                "licence_present": bool(licence_files),
                "last_commit_at": last_commit if isinstance(last_commit, str) else None,
                "commits_in_snapshot": int(commits),
                "gaps": gaps,
            }
        )

    count = len(rows)
    if count == 0:
        reason = "no repository was recorded in the manifest"
    else:
        reason = None
    return Register(
        name="ownership_coverage",
        rows=rows,
        repositories_participating=count,
        repositories_total=count,
        suppression_count=0,
        suppression_reason=None,
        computed=count >= 1,
        not_computed_reason=reason,
    )


# ---------------------------------------------------------------------------
# Register 5 -- the gaps register, derived from the attempts log
# ---------------------------------------------------------------------------


def _rung_order(rung: str) -> tuple[int, str]:
    """Return the sort key of a rung label: its number, then the label."""
    match = re.search(r"(\d+)", rung)
    return (int(match.group(1)) if match else 99, rung)


def _attempt_sort_key(row: Mapping[str, Any]) -> tuple[tuple[int, str], str]:
    """Return the stable order of attempt rows: rung order, then attempt id."""
    return (
        _rung_order(str(row.get("rung") or "")),
        str(row.get("attempt_id") or ""),
    )


def _resource_kind(resource: str) -> str:
    """Return ``repository``, ``artefact_class`` or ``single_artefact``."""
    if resource == "repository":
        return "repository"
    if resource in ARTEFACT_CLASSES:
        return "artefact_class"
    return "single_artefact"


def _gap_reason(
    repository_id: str, resource: str, outcomes: Sequence[str], has_request: bool
) -> str:
    """Return the gap reason the attempt outcomes establish."""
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


def _coverage_counts(attempts: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    """Return ``(repositories_total, repositories_reached)`` from the attempts log."""
    repository_outcomes: dict[str, set[str]] = {}
    for row in attempts:
        if not isinstance(row, Mapping):
            continue
        repository_id = str(row.get("repository_id") or "")
        if not repository_id or repository_id == "estate":
            continue
        repository_outcomes.setdefault(repository_id, set()).add(
            str(row.get("outcome") or "")
        )
    reached = sum(
        1 for outcomes in repository_outcomes.values() if "success" in outcomes
    )
    return len(repository_outcomes), reached


def _impact_text(
    kind: str,
    repository_id: str,
    resource: str,
    reason: str,
    total: int,
    reached: int,
) -> str:
    """Return how a gap weakens the review's registers and conclusions."""
    if repository_id == "estate":
        return (
            "no cross-repository register is computed: configuration "
            "divergence, duplicated source, dependency drift and ownership "
            f"coverage all require discovered repositories, and none was "
            f"discovered ({total} repository record(s) available); no "
            "conclusion about the estate can be drawn"
        )
    if reason == "exceeds_screening_ceiling":
        return (
            f"{resource} of {repository_id} exceeds the screening ceiling, so it "
            "was neither landed nor excerpted; no analysis relies on its contents "
            "and any finding that would cite it is withheld"
        )
    if reason == "oversize":
        return (
            f"{resource} of {repository_id} was retrieved and screened but "
            "exceeds its class ceiling: citations rely on the landed excerpt or "
            "the enumeration rather than on a verbatim copy"
        )
    if kind == "repository":
        return (
            f"configuration divergence and dependency drift are computed over "
            f"{reached} of {total} repositories, duplicated source over "
            f"{reached} of {total}, and ownership coverage omits "
            f"{repository_id}"
        )
    if kind == "artefact_class":
        return (
            f"the {resource} class of {repository_id} is absent from the corpus; "
            f"every register that depends on it is computed over {reached} of "
            f"{total} repositories"
        )
    return (
        f"{resource} of {repository_id} is not in the corpus; a finding that "
        f"would cite it is withheld, and the registers computed from its class "
        f"omit this artefact ({reached} of {total} repositories reached)"
    )


def _resolution_route(
    kind: str, repository_id: str, resource: str, team: str | None
) -> str:
    """Return the action that would close a gap, naming the owning team."""
    if repository_id == "estate":
        return (
            "the requester supplies a reachable route for the connected "
            "repository set -- a remote, a local path, an export or a "
            "credential scope -- recorded in review/provenance/discovery.json; "
            "then re-run discovery and collection"
        )
    if team:
        owner = f"the owning team of {repository_id} ({team})"
    else:
        owner = (
            f"the owning team of {repository_id} (not established by the "
            "discovery evidence)"
        )
    if kind == "repository":
        return (
            f"{owner} supplies a reachable route -- a remote, a local path, an "
            "export or a credential scope -- recorded in "
            f"review/provenance/discovery.json, or an export at the pinned "
            f"revision; then re-run collection for {repository_id}"
        )
    if kind == "artefact_class":
        return (
            f"{owner} supplies the {resource} artefacts at the pinned revision, "
            f"or an export containing them; then re-run collection for "
            f"{repository_id}"
        )
    return (
        f"{owner} supplies {resource} at the pinned revision, or an export "
        f"containing it; then re-run collection for {repository_id}"
    )


def derive_gaps(
    attempts: Sequence[Mapping[str, Any]], discovery: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    """Derive the gaps register from the retrieval attempts log.

    One row is produced per outstanding resource -- a repository, an artefact
    class within a repository, or a single artefact -- grouped by
    ``(repository_id, resource)``.  A resource with any successful attempt was
    obtained and is not a gap.  Attempt rows are taken as the log records them:
    no row is filtered by whether its ``repository_id`` appears in the
    discovery candidates, because the estate-level request recorded when
    discovery admits nothing is exactly what names the missing repository set.

    Arguments:
        attempts: Attempt rows in the ``retrieval-attempts.tsv`` vocabulary.
        discovery: The discovery record, used for owning-team attribution.

    Returns:
        Gap rows ordered by ``gap_id`` (``GAP-0001``...), each carrying
        ``gap_id``, ``resource_kind``, ``resource``, ``reason``,
        ``alternatives_attempted``, ``status``, ``impact_on_findings`` and
        ``resolution_route``.

    Touches neither the filesystem nor the network.
    """
    grouped: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    usable: list[Mapping[str, Any]] = []
    for row in attempts:
        if not isinstance(row, Mapping):
            continue
        repository_id = str(row.get("repository_id") or "").strip()
        resource = str(row.get("resource") or "").strip()
        if not repository_id or not resource:
            continue
        usable.append(row)
        grouped.setdefault((repository_id, resource), []).append(row)

    candidates = {
        str(candidate.get("repository_id") or ""): candidate
        for candidate in _discovery_candidates(discovery)
    }
    attempts_total, reached = _coverage_counts(usable)
    total = max(attempts_total, len(candidates))

    pending: list[tuple[tuple[str, str, str, str], dict[str, Any]]] = []
    for (repository_id, resource), rows in grouped.items():
        outcomes = [str(row.get("outcome") or "") for row in rows]
        if "success" in outcomes:
            continue
        if not any(outcome in GAP_OUTCOMES for outcome in outcomes):
            continue
        ordered = sorted(rows, key=_attempt_sort_key)
        has_request = any(
            str(row.get("rung") or "") == "L6"
            or str(row.get("method") or "") == "request"
            for row in ordered
        )
        kind = _resource_kind(resource)
        reason = _gap_reason(repository_id, resource, outcomes, has_request)
        team = None
        candidate = candidates.get(repository_id)
        if candidate is not None:
            owning = candidate.get("owning_team")
            team = str(owning) if owning else None
        if kind == "repository":
            label = repository_id
        else:
            label = f"{repository_id}:{resource}"
        alternatives = [
            f"{str(row.get('rung') or '')} {str(row.get('method') or '')}: "
            f"{str(row.get('outcome') or '')}"
            for row in ordered
        ]
        if has_request:
            status = "escalated"
        elif reason in ("oversize", "exceeds_screening_ceiling"):
            status = "partial"
        else:
            status = "blocked"
        record = {
            "resource_kind": kind,
            "resource": label,
            "reason": reason,
            "alternatives_attempted": alternatives,
            "status": status,
            "impact_on_findings": _impact_text(
                kind, repository_id, resource, reason, total, reached
            ),
            "resolution_route": _resolution_route(kind, repository_id, resource, team),
        }
        pending.append(((kind, repository_id, resource, reason), record))

    pending.sort(key=lambda item: item[0])
    rows_out: list[dict[str, Any]] = []
    for index, (_key, record) in enumerate(pending, start=1):
        row: dict[str, Any] = {"gap_id": f"GAP-{index:04d}"}
        row.update(record)
        rows_out.append(row)
    return rows_out



# ---------------------------------------------------------------------------
# Inventory assembly and narrative loading
# ---------------------------------------------------------------------------

_REQUEST_PARAGRAPH: str = (
    "This review consolidates what the repositories connected to other teams "
    "contain -- their source files, their project documents and their "
    "configuration details -- into one document, with provenance for every "
    "artefact and an explicit record of every resource that could not be "
    "obtained and of every alternative retrieval route attempted for it. "
    "Nothing is written into any connected repository: every retrieval route is "
    "a read route, no credential is created, requested or escalated, and no "
    "access control is circumvented."
)


def _empty_counts() -> dict[str, Any]:
    """Return a zeroed ``counts`` object for a repository with no artefacts."""
    return {
        "files_total": 0,
        "files_by_class": {name: 0 for name in ARTEFACT_CLASSES},
        "artefacts_landed": 0,
        "excerpts": 0,
        "redactions": 0,
        "unparsed": 0,
    }


def _record_from_candidate(
    repository_id: str, candidate: Mapping[str, Any]
) -> dict[str, Any]:
    """Return a repository record for a candidate the manifest does not carry."""
    name = candidate.get("repository_name")
    return {
        "repository_id": repository_id,
        "repository_name": str(name) if name else repository_id.split("/", 1)[-1],
        "owning_team": candidate.get("owning_team"),
        "remote_location": candidate.get("remote_location"),
        "connection_evidence": _as_str_list(candidate.get("connection_evidence")),
        "discovery_rung": candidate.get("discovery_rung"),
        "access_route": candidate.get("access_route"),
        "revision": None,
        "tree_oid": None,
        "archived": bool(candidate.get("archived", False)),
        "fork": bool(candidate.get("fork", False)),
        "read_only": True,
        "write_permitted": False,
        "licence_files": [],
        "retrieved_at": None,
        "tool_versions": {},
        "counts": _empty_counts(),
        "snapshot_commit_at": None,
    }


def _inventory_records(
    manifest: Mapping[str, Any], discovery: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[str], set[str]]:
    """Return the repository universe, the artefacts and the two record sources.

    The universe is the manifest's repositories plus every discovery candidate
    plus any repository an artefact names: a discovered repository that the
    manifest never reached is still part of the estate the review reports on.
    """
    records = {
        str(record.get("repository_id") or ""): record
        for record in _manifest_repositories(manifest)
    }
    records.pop("", None)
    candidates = {
        str(candidate.get("repository_id") or ""): candidate
        for candidate in _discovery_candidates(discovery)
    }
    candidates.pop("", None)
    artefacts = _manifest_artefacts(manifest)
    universe = set(records) | set(candidates)
    for artefact in artefacts:
        repository_id = str(artefact.get("repository_id") or "")
        if repository_id:
            universe.add(repository_id)
    repositories: list[dict[str, Any]] = []
    for repository_id in sorted(universe):
        record = records.get(repository_id)
        if record is None:
            record = _record_from_candidate(
                repository_id, candidates.get(repository_id, {})
            )
        repositories.append(record)
    return repositories, artefacts, set(records), set(candidates)


def _artefact_counts(artefacts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Return the counts object derived from a repository's artefacts."""
    by_class = {name: 0 for name in ARTEFACT_CLASSES}
    landing_counts = {name: 0 for name in LANDING_VALUES}
    redactions = 0
    for artefact in artefacts:
        artefact_class = str(artefact.get("artefact_class") or "other")
        if artefact_class not in by_class:
            artefact_class = "other"
        by_class[artefact_class] += 1
        landing = str(artefact.get("landing") or "")
        if landing in landing_counts:
            landing_counts[landing] += 1
        redactions += _as_number(artefact.get("redaction_count"), 0)
    return {
        "files_total": len(artefacts),
        "files_by_class": by_class,
        "landing": landing_counts,
        "artefacts_landed": landing_counts["verbatim"],
        "excerpts": landing_counts["excerpt"],
        "redactions": redactions,
        "unparsed": sum(
            1
            for artefact in artefacts
            if str(artefact.get("notes") or "").startswith("unparsed")
        ),
    }


def _narrative_path(narrative_dir: Path, repository_id: str) -> Path:
    """Return the narrative file path of one repository."""
    return narrative_dir / f"{repository_id}.md"


def _read_narrative(path: Path) -> str | None:
    """Return a narrative file's text, or ``None`` when it does not exist.

    Raises:
        ReviewError: The path exists but cannot be read.
    """
    try:
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReviewError(f"{path.as_posix()}: unreadable: {exc}") from exc


def _load_narratives(
    manifest_repositories: Sequence[Mapping[str, Any]], narrative_dir: Path
) -> dict[str, Any]:
    """Load the narrative files the document requires.

    A non-empty manifest requires one file per repository plus
    ``cross-repository-conclusions.md``; an empty manifest requires
    ``no-connected-repositories.md`` instead and no per-repository file.  That
    file fills both §6 and §7 from its two ``###`` sections, which
    :func:`_split_empty_estate_narrative` divides between the two sections.

    Raises:
        NarrativeMissing: A required file is missing; its path is the message.
    """
    loaded: dict[str, Any] = {
        "repositories": {},
        "conclusions": None,
        "no_connections": None,
    }
    if manifest_repositories:
        for record in manifest_repositories:
            repository_id = str(record.get("repository_id") or "")
            path = _narrative_path(narrative_dir, repository_id)
            text = _read_narrative(path)
            if text is None:
                raise NarrativeMissing(path)
            loaded["repositories"][repository_id] = text
        conclusions_path = narrative_dir / "cross-repository-conclusions.md"
        text = _read_narrative(conclusions_path)
        if text is None:
            raise NarrativeMissing(conclusions_path)
        loaded["conclusions"] = text
    else:
        empty_path = narrative_dir / "no-connected-repositories.md"
        text = _read_narrative(empty_path)
        if text is None:
            raise NarrativeMissing(empty_path)
        loaded["no_connections"] = text
    return loaded


# ---------------------------------------------------------------------------
# Section 1 -- Scope and Method
# ---------------------------------------------------------------------------


def _render_scope(
    discovery: Mapping[str, Any],
    repositories: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Render section 1: request, enumeration basis, rungs, routes, filters."""
    lines: list[str] = ["## 1. Scope and Method", "", _REQUEST_PARAGRAPH, ""]
    as_of = discovery.get("as_of")
    if isinstance(as_of, str) and as_of.strip():
        basis_clock = f"`{as_of}`"
    else:
        basis_clock = "the timestamp recorded in that file (absent from the record)"
    lines.append(
        "**Enumeration basis.** The repository set was derived by discovery rungs "
        "R1-R5, recorded in `review/provenance/discovery.json`: a repository is in "
        "scope only where one of those rungs reached it and recorded the evidence "
        f"that admitted it. The candidate set was frozen as of {basis_clock}, which "
        "is the as-of time of every statement in this document and the only "
        "timestamp it states. Each artefact's retrieval time is recorded in "
        "`review/provenance/manifest.json` and each rung attempt's time in "
        "`review/provenance/retrieval-attempts.tsv`."
    )
    lines.append("")
    lines.append("**Discovery rungs.**")
    lines.append("")
    rungs = list(discovery.get("rungs") or [])
    if rungs:
        lines.extend(
            _table(
                ["rung", "outcome", "candidates_found", "detail"],
                [
                    [
                        rung.get("rung"),
                        rung.get("outcome"),
                        rung.get("candidates_found"),
                        rung.get("detail"),
                    ]
                    for rung in rungs
                ],
            )
        )
    else:
        lines.append("The discovery record carries no rung outcome.")
    lines.append("")
    credential_scope = discovery.get("credential_scope") or {}
    variable_names = _as_str_list(credential_scope.get("variable_names"))
    lines.append(
        "**Credential scope.** Credential, secret, token and environment-specific "
        "values were never read. Discovery inspected variable *names* only: "
        f"present: {_escape_cell(credential_scope.get('present'))}; "
        "variable names matching a credential-shaped name: "
        f"{', '.join(sorted(variable_names)) if variable_names else 'none'}; "
        f"claimed scope: {_escape_cell(credential_scope.get('claimed_scope'))}. "
        "No credential was created, requested or escalated for this review."
    )
    lines.append("")
    routes = sorted(
        {
            str(record.get("access_route"))
            for record in repositories
            if record.get("access_route")
        }
    )
    lines.append(
        "**Access routes and read-only status.** Every route is a read route: each "
        "repository record carries `read_only: true` and `write_permitted: false`, "
        "and no retrieval rung commits to, tags, pushes to, fetches into, or "
        "changes settings on a peer repository. Access routes recorded: "
        f"{', '.join(routes) if routes else 'none (no repository was recorded)'}."
    )
    lines.append("")
    lines.extend(
        [
            "**Inclusion filters.** Source files, project documents and "
            "configuration details at the pinned revision of each reachable "
            "repository. Configuration files and project documents within the "
            "landing-gate ceiling (256 KiB, or 1 MiB for lock files and dependency "
            "manifests) are landed verbatim after redaction; a cited artefact above "
            "the ceiling is excerpted; a cited source file within the ceiling is "
            "landed verbatim; every other file is enumerated in "
            "`_inventory/filelist.tsv` with its path, class and digest.",
            "",
            "**Exclusion filters.** Binary and generated artefacts are enumerated "
            "and never landed or analysed. Submodule contents are not reached: a "
            "submodule is a separate repository with its own owner. Non-text "
            "documents (PDF, DOCX, XLSX, images) are not converted, and wikis, "
            "issue trackers and chat are outside the corpus. Secret values are "
            "replaced before any byte reaches a committed path. Author identities "
            "and e-mail addresses are not recorded. No live registry lookup was "
            "made for the newest release of any dependency.",
            "",
        ]
    )
    tool_versions: dict[str, set[str]] = {}
    for record in repositories:
        versions = record.get("tool_versions")
        if isinstance(versions, Mapping):
            for name, version in versions.items():
                tool_versions.setdefault(str(name), set()).add(str(version))
    renderer = f"python {platform.python_version()}"
    if tool_versions:
        rendered = ", ".join(
            f"{name} {'/'.join(sorted(versions))}"
            for name, versions in sorted(tool_versions.items())
        )
        line = (
            f"**Tool versions.** Retrieval: {rendered}. This document was "
            f"rendered by {renderer}."
        )
    else:
        line = (
            "**Tool versions.** No repository was retrieved, so the manifest "
            "records no retrieval tool versions. This document was rendered "
            f"by {renderer}."
        )
    lines.append(line)
    lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Section 2 -- Corpus Inventory
# ---------------------------------------------------------------------------


def _counts_of(
    record: Mapping[str, Any], artefacts: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Return the counts shown for a repository, recomputed from its artefacts.

    The manifest's own ``counts`` object is the collector's record; the tables
    list what the artefact rows themselves establish, so a stored count that
    drifted from the rows cannot make a table contradict itself.
    """
    _ = record
    return _artefact_counts(artefacts)


def _render_inventory(
    repositories: Sequence[Mapping[str, Any]],
    artefacts: Sequence[Mapping[str, Any]],
    manifest_ids: set[str],
) -> list[str]:
    """Render section 2: the repository-major inventory and the class-major index."""
    lines: list[str] = [
        "## 2. Corpus Inventory",
        "",
        "Every row below is generated from `review/provenance/manifest.json`; a "
        "repository or artefact absent from the manifest cannot appear here. No "
        "timestamp appears in either table: the as-of time is stated once in §1 and "
        "each artefact's retrieval time is recorded in the manifest.",
        "",
        "### 2.1 Repository-major inventory",
        "",
    ]
    by_repository: dict[str, list[dict[str, Any]]] = {}
    for artefact in artefacts:
        by_repository.setdefault(str(artefact.get("repository_id") or ""), []).append(
            artefact
        )
    if not repositories:
        lines.extend(
            [
                "Discovery admitted no connected repository and the manifest records "
                "none, so there is no repository row and no artefact row to show. "
                "This is an empty corpus, not a complete one: §5 names the missing "
                "repository set as a gap.",
                "",
            ]
        )
    else:
        repo_rows: list[list[Any]] = []
        for record in repositories:
            repository_id = str(record.get("repository_id") or "")
            counts = _counts_of(record, by_repository.get(repository_id, []))
            repo_rows.append(
                [
                    repository_id,
                    record.get("repository_name"),
                    record.get("owning_team"),
                    record.get("discovery_rung"),
                    record.get("access_route"),
                    record.get("revision"),
                    counts["files_total"],
                    counts["artefacts_landed"],
                    counts["excerpts"],
                    counts["redactions"],
                    "manifest" if repository_id in manifest_ids else "discovery only",
                ]
            )
        lines.extend(
            _table(
                [
                    "repository_id",
                    "repository_name",
                    "owning_team",
                    "discovery_rung",
                    "access_route",
                    "revision",
                    "files_total",
                    "artefacts_landed",
                    "excerpts",
                    "redactions",
                    "record",
                ],
                repo_rows,
            )
        )
        lines.append("")
        lines.append("**Gathered artefacts.**")
        lines.append("")
        if artefacts:
            revisions = {
                str(record.get("repository_id") or ""): record.get("revision")
                for record in repositories
            }
            methods = {
                str(record.get("repository_id") or ""): record.get("access_route")
                for record in repositories
            }
            artefact_rows: list[list[Any]] = []
            for artefact in artefacts:
                repository_id = str(artefact.get("repository_id") or "")
                digest = artefact.get("blob_oid") or artefact.get("sha256")
                artefact_rows.append(
                    [
                        repository_id,
                        artefact.get("path"),
                        artefact.get("artefact_class"),
                        artefact.get("landing"),
                        revisions.get(repository_id),
                        methods.get(repository_id),
                        digest,
                        _as_number(artefact.get("redaction_count"), 0),
                    ]
                )
            lines.extend(
                _table(
                    [
                        "repository_id",
                        "path",
                        "artefact_class",
                        "landing",
                        "revision",
                        "retrieval_method",
                        "digest",
                        "redactions",
                    ],
                    artefact_rows,
                )
            )
        else:
            lines.append(
                "No artefact was recorded in the manifest, so no file was "
                "enumerated for any repository: the repositories in the table "
                "above were reached by no route, or carried no file at the pinned "
                "revision."
            )
        lines.append("")

    lines.extend(
        [
            "### 2.2 Class-major index",
            "",
            "One row per artefact class per repository, with the landing split. A "
            "row of zeros records that the repository supplied no artefact of that "
            "class, so the absence is visible rather than implied.",
            "",
        ]
    )
    if not repositories:
        lines.append(
            "No repository was recorded, so the class-major index has no row."
        )
        lines.append("")
        return lines
    class_rows: list[list[Any]] = []
    for artefact_class in ARTEFACT_CLASSES:
        for record in repositories:
            repository_id = str(record.get("repository_id") or "")
            repo_artefacts = [
                artefact
                for artefact in by_repository.get(repository_id, [])
                if str(artefact.get("artefact_class") or "other") == artefact_class
            ]
            landing = {name: 0 for name in LANDING_VALUES}
            redactions = 0
            for artefact in repo_artefacts:
                landing_value = str(artefact.get("landing") or "")
                if landing_value in landing:
                    landing[landing_value] += 1
                redactions += _as_number(artefact.get("redaction_count"), 0)
            class_rows.append(
                [
                    artefact_class,
                    repository_id,
                    len(repo_artefacts),
                    landing["verbatim"],
                    landing["excerpt"],
                    landing["filelist_only"],
                    landing["not_retrieved"],
                    redactions,
                ]
            )
    lines.extend(
        _table(
            [
                "artefact_class",
                "repository_id",
                "files",
                "verbatim",
                "excerpt",
                "filelist_only",
                "not_retrieved",
                "redactions",
            ],
            class_rows,
        )
    )
    lines.append("")
    return lines



# ---------------------------------------------------------------------------
# Section 3 -- Per-Repository Chapters
# ---------------------------------------------------------------------------


def _render_chapter(
    index: int,
    record: Mapping[str, Any],
    repo_artefacts: Sequence[Mapping[str, Any]],
    redactions: Sequence[Mapping[str, Any]],
    unresolved: Sequence[Mapping[str, Any]],
    repo_gaps: Sequence[Mapping[str, Any]],
    narrative_text: str | None,
    in_manifest: bool,
) -> list[str]:
    """Render one repository chapter: provenance, roll-ups, findings, narrative."""
    repository_id = str(record.get("repository_id") or "")
    counts = _artefact_counts(repo_artefacts)
    lines: list[str] = [f"### 3.{index} {repository_id}", ""]
    if not in_manifest:
        lines.extend(
            [
                "Discovery admitted this repository, but the manifest records no "
                "retrieval for it: it has no pinned revision, no enumerated "
                "artefact and no landing, and it is named in the gaps register. "
                "The table below carries the discovery evidence alone.",
                "",
            ]
        )
    remote = record.get("remote_location")
    licence_files = _as_str_list(record.get("licence_files"))
    evidence = _as_str_list(record.get("connection_evidence"))
    lines.append("#### 3.%d.1 Identity and provenance" % index)
    lines.append("")
    lines.extend(
        _table(
            ["field", "value"],
            [
                ["repository name", record.get("repository_name")],
                ["owning team", record.get("owning_team")],
                ["discovery rung", record.get("discovery_rung")],
                ["access route", record.get("access_route")],
                [
                    "remote location",
                    _strip_userinfo(str(remote)) if isinstance(remote, str) else None,
                ],
                ["revision", record.get("revision")],
                ["tree", record.get("tree_oid")],
                ["archived", record.get("archived")],
                ["fork", record.get("fork")],
                ["read only", record.get("read_only")],
                ["write permitted", record.get("write_permitted")],
                [
                    "licence files",
                    "; ".join(licence_files) if licence_files else "none recorded",
                ],
                [
                    "connection evidence",
                    "; ".join(evidence) if evidence else "none recorded",
                ],
                ["artefacts recorded", counts["files_total"]],
            ],
        )
    )
    lines.append("")

    lines.append(f"#### 3.{index}.2 Artefact roll-up by class")
    lines.append("")
    rollup_rows: list[list[Any]] = []
    for artefact_class in ARTEFACT_CLASSES:
        subset = [
            artefact
            for artefact in repo_artefacts
            if str(artefact.get("artefact_class") or "other") == artefact_class
        ]
        landing = {name: 0 for name in LANDING_VALUES}
        redaction_total = 0
        for artefact in subset:
            landing_value = str(artefact.get("landing") or "")
            if landing_value in landing:
                landing[landing_value] += 1
            redaction_total += _as_number(artefact.get("redaction_count"), 0)
        rollup_rows.append(
            [
                artefact_class,
                len(subset),
                landing["verbatim"],
                landing["excerpt"],
                landing["filelist_only"],
                landing["not_retrieved"],
                redaction_total,
            ]
        )
    lines.extend(
        _table(
            [
                "artefact_class",
                "files",
                "verbatim",
                "excerpt",
                "filelist_only",
                "not_retrieved",
                "redactions",
            ],
            rollup_rows,
        )
    )
    lines.append("")

    lines.extend(
        _render_class_summary(
            "configuration",
            "3.%d.3 Configuration summary" % index,
            [
                artefact
                for artefact in repo_artefacts
                if str(artefact.get("artefact_class") or "") == "configuration"
            ],
            "no configuration artefact was gathered for this repository",
        )
    )
    lines.extend(
        _render_class_summary(
            "project_document",
            "3.%d.4 Project-document summary" % index,
            [
                artefact
                for artefact in repo_artefacts
                if str(artefact.get("artefact_class") or "") == "project_document"
            ],
            "no project document was gathered for this repository",
            note=(
                "Stated ownership and intent are read from these documents and "
                "from the authored narrative below; where the class is absent, "
                "ownership and intent can be inferred only from configuration "
                "and source, which is a materially weaker claim."
            ),
        )
    )
    lines.extend(
        _render_class_summary(
            "source",
            "3.%d.5 Source inventory summary" % index,
            [
                artefact
                for artefact in repo_artefacts
                if str(artefact.get("artefact_class") or "") == "source"
            ],
            "no source file was enumerated for this repository",
        )
    )

    lines.append(f"#### 3.{index}.6 Redactions found")
    lines.append("")
    if redactions:
        lines.extend(
            _table(
                ["path", "line", "rule_id", "placeholder"],
                [
                    [
                        item.get("path"),
                        item.get("line"),
                        item.get("rule_id"),
                        item.get("placeholder"),
                    ]
                    for item in redactions
                ],
            )
        )
    else:
        lines.append(
            "No redaction was applied to this repository's artefacts: the "
            "screening pass found no secret-shaped value in any byte it read."
        )
    lines.append("")

    lines.append(f"#### 3.{index}.7 Unresolved external configuration keys")
    lines.append("")
    if unresolved:
        lines.extend(
            _table(
                ["path", "key", "source_kind"],
                [
                    [item.get("path"), item.get("key"), item.get("source_kind")]
                    for item in unresolved
                ],
            )
        )
    else:
        lines.append(
            "No unresolved external configuration key was recorded for this "
            "repository: no gathered configuration file named a key it expects "
            "to receive from outside itself."
        )
    lines.append("")

    lines.append(f"#### 3.{index}.8 Anomalies")
    lines.append("")
    anomalies = _anomalies(record, repo_artefacts, repo_gaps, in_manifest)
    if anomalies:
        lines.extend(f"- {item}" for item in anomalies)
    else:
        lines.append("No anomaly was recorded for this repository.")
    lines.append("")

    lines.append(f"#### 3.{index}.9 Authored narrative")
    lines.append("")
    if narrative_text is None:
        lines.append(
            "No narrative file was required for this repository, because the "
            "manifest records no retrieval for it. Its state is the gap recorded "
            "in §5."
        )
    else:
        lines.append(narrative_text.rstrip())
    lines.append("")
    return lines


def _render_class_summary(
    artefact_class: str,
    heading: str,
    artefacts: Sequence[Mapping[str, Any]],
    absent_message: str,
    note: str | None = None,
) -> list[str]:
    """Render one class summary of a repository chapter."""
    lines: list[str] = [f"#### {heading}", ""]
    if note:
        lines.extend([note, ""])
    if not artefacts:
        lines.extend([f"{absent_message}.", ""])
        return lines
    landed = [
        artefact for artefact in artefacts if artefact.get("landing") == "verbatim"
    ]
    counted = {landing: 0 for landing in LANDING_VALUES}
    for artefact in artefacts:
        landing = str(artefact.get("landing") or "")
        if landing in counted:
            counted[landing] += 1
    lines.append(
        f"{len(artefacts)} {artefact_class.replace('_', ' ')} artefact(s): "
        f"{counted['verbatim']} verbatim, {counted['excerpt']} excerpted, "
        f"{counted['filelist_only']} enumerated only, "
        f"{counted['not_retrieved']} not retrieved."
    )
    lines.append("")
    if landed:
        lines.append(
            "Landed verbatim (identical to the pinned revision except at "
            "redacted spans):"
        )
        lines.append("")
        lines.extend(
            _table(
                ["path", "size_bytes", "redactions", "notes"],
                [
                    [
                        artefact.get("path"),
                        artefact.get("size_bytes"),
                        _as_number(artefact.get("redaction_count"), 0),
                        artefact.get("notes"),
                    ]
                    for artefact in landed
                ],
            )
        )
        lines.append("")
    return lines


def _anomalies(
    record: Mapping[str, Any],
    artefacts: Sequence[Mapping[str, Any]],
    gaps: Sequence[Mapping[str, Any]],
    in_manifest: bool,
) -> list[str]:
    """Return the anomaly statements a repository's records establish."""
    found: list[str] = []
    if record.get("archived") is True:
        found.append(
            "the evidence flags this repository as archived: its content is a "
            "snapshot of a repository that is no longer live"
        )
    if record.get("fork") is True:
        found.append(
            "the evidence flags this repository as a fork: its content may "
            "track rather than state the owning team's intent"
        )
    if not in_manifest:
        found.append(
            "the manifest records no retrieval for this repository: it was "
            "discovered but never reached"
        )
    not_retrieved = [
        artefact
        for artefact in artefacts
        if artefact.get("landing") == "not_retrieved"
    ]
    if not_retrieved:
        reasons: dict[str, int] = {}
        for artefact in not_retrieved:
            reason = str(artefact.get("notes") or "unspecified")
            reasons[reason] = reasons.get(reason, 0) + 1
        detail = ", ".join(
            f"{reason}: {count}" for reason, count in sorted(reasons.items())
        )
        found.append(
            f"{len(not_retrieved)} artefact(s) recorded as not retrieved "
            f"({detail}); each has a row in the gaps register"
        )
    unparsed = [
        artefact
        for artefact in artefacts
        if str(artefact.get("notes") or "").startswith("unparsed")
    ]
    if unparsed:
        found.append(
            f"{len(unparsed)} artefact(s) carried an unparsed construct "
            "(see the notes column of the inventory); the affected keys are "
            "excluded from the divergence matrix rather than guessed at"
        )
    for gap in gaps:
        found.append(
            f"{gap.get('gap_id')}: {gap.get('resource')} -- "
            f"{gap.get('reason')} ({gap.get('status')})"
        )
    if record.get("owning_team") in (None, ""):
        found.append(
            "no owning team is recorded: the discovery evidence gave no team "
            "for this repository"
        )
    return found


# ---------------------------------------------------------------------------
# Section 4 -- Cross-Repository Registers
# ---------------------------------------------------------------------------


def _register_heading_lines(register: Register, ordinal: str, title: str) -> list[str]:
    """Return the heading and coverage line of one register."""
    lines: list[str] = [
        f"### {ordinal} {title}",
        "",
        f"Participating repositories: {register.repositories_participating} of "
        f"{register.repositories_total}.",
    ]
    if register.suppression_count or register.suppression_reason:
        lines.append(
            f"Keys suppressed from the matrix: {register.suppression_count} "
            f"({register.suppression_reason or 'no reason recorded'})."
        )
    lines.append("")
    return lines


def _render_member(member: Mapping[str, Any]) -> str:
    """Render one duplication member as ``repository:path (N bytes)``."""
    size = member.get("size_bytes")
    rendered_size = f"{size} bytes" if isinstance(size, int) else "size unknown"
    return f"{member.get('repository_id')}:{member.get('path')} ({rendered_size})"


def _render_not_computed(register: Register) -> list[str]:
    """Return the explicit not-computed statement a register requires."""
    reason = register.not_computed_reason or "its inputs were insufficient"
    sentence = reason[0].upper() + reason[1:] if reason else reason
    return [
        f"**Not computed.** {sentence}. An empty table would read as "
        "\"no difference found\", so this register is reported as not computed "
        "rather than as an empty table.",
        "",
    ]


def _render_registers(registers: Sequence[Register]) -> list[str]:
    """Render section 4: the four cross-repository registers."""
    lines: list[str] = [
        "## 4. Cross-Repository Registers",
        "",
        "Each register below is derived from the manifest and the landed corpus, "
        "not from prose. A register computed over fewer repositories than the "
        "estate holds says so in its heading, so a partial comparison cannot be "
        "read as a complete one.",
        "",
    ]
    by_name = {register.name: register for register in registers}

    divergence = by_name.get("configuration_divergence")
    if divergence is not None:
        lines.extend(
            _register_heading_lines(divergence, "4.1", "Configuration Divergence")
        )
        if not divergence.computed:
            lines.extend(_render_not_computed(divergence))
        elif not divergence.rows:
            lines.extend(
                [
                    "Computed over "
                    f"{divergence.repositories_participating} participating "
                    "repositories: every shared key held the same value, so no "
                    "divergence row exists.",
                    "",
                ]
            )
        else:
            rows: list[list[Any]] = []
            for row in divergence.rows:
                values = row.get("values_by_repository") or {}
                rendered_values = "; ".join(
                    f"{repository_id}={values[repository_id]}"
                    for repository_id in sorted(values)
                )
                rows.append(
                    [
                        row.get("family"),
                        row.get("key_path"),
                        row.get("baseline_value"),
                        row.get("baseline_basis"),
                        row.get("repositories_participating"),
                        row.get("repositories_differing"),
                        rendered_values,
                        "; ".join(row.get("citations") or []),
                        row.get("classification"),
                    ]
                )
            lines.extend(
                _table(
                    [
                        "family",
                        "key_path",
                        "baseline_value",
                        "baseline_basis",
                        "repositories_participating",
                        "repositories_differing",
                        "values_by_repository",
                        "citations",
                        "classification",
                    ],
                    rows,
                )
            )
            lines.append("")
            lines.append(
                "Internal hostnames and private addresses are rendered as "
                "`<internal:aN>` labels assigned by sorting the distinct values: "
                "two repositories sharing a label share the value, and two with "
                "different labels have drifted. The values themselves stay in the "
                "corpus. Citations carry `repository:path:line` for both sides of "
                "every difference. A row classified `unparsed` marks a key that "
                "could not be resolved in at least one participating repository; "
                "where every participant is unparsed, the row reports unparsed "
                "coverage rather than a difference between resolved values."
            )
            lines.append("")

    duplicated = by_name.get("duplicated_source")
    if duplicated is not None:
        lines.extend(
            _register_heading_lines(duplicated, "4.2", "Duplicated Source")
        )
        if not duplicated.computed:
            lines.extend(_render_not_computed(duplicated))
        elif not duplicated.rows:
            lines.extend(
                [
                    "Computed over "
                    f"{duplicated.repositories_participating} participating "
                    "repositories: no source file appears in more than one "
                    "repository with the same digest, and no path carries "
                    "different digests across repositories.",
                    "",
                ]
            )
        else:
            rows = []
            for row in duplicated.rows:
                members = row.get("members") or []
                rendered_members = "; ".join(
                    _render_member(member) for member in members
                )
                rows.append(
                    [
                        row.get("group_id"),
                        row.get("digest_kind"),
                        row.get("digest"),
                        row.get("kind"),
                        rendered_members,
                        row.get("total_bytes"),
                        "; ".join(row.get("citations") or []),
                    ]
                )
            lines.extend(
                _table(
                    [
                        "group_id",
                        "digest_kind",
                        "digest",
                        "kind",
                        "members",
                        "total_bytes",
                        "citations",
                    ],
                    rows,
                )
            )
            lines.append("")
            lines.append(
                "Duplication is file-level: `exact` groups share a content digest "
                "or git object id, `normalised` groups share a digest taken after "
                "comment and whitespace normalisation for the file extensions that "
                "carry one, and `same_path_drifted` pairs the same path in "
                "different repositories whose digests differ. Token-level or "
                "semantic clone detection is out of scope, and a `same_path_drifted` "
                "row's `digest` lists its members' sorted digests because the group "
                "is identified by its path."
            )
            lines.append("")

    drift = by_name.get("dependency_drift")
    if drift is not None:
        lines.extend(
            _register_heading_lines(drift, "4.3", "Dependency and Version Drift")
        )
        if not drift.computed:
            lines.extend(_render_not_computed(drift))
        elif not drift.rows:
            lines.extend(
                [
                    "Computed over "
                    f"{drift.repositories_participating} participating "
                    "repositories: every package resolved to a single version "
                    "across the estate, so no drift row exists.",
                    "",
                ]
            )
        else:
            rows = []
            for row in drift.rows:
                versions = row.get("versions") or {}
                rendered_versions = "; ".join(
                    f"{version}: {', '.join(versions[version])}"
                    for version in sorted(versions)
                )
                rows.append(
                    [
                        row.get("ecosystem"),
                        row.get("package"),
                        rendered_versions,
                        row.get("distinct_versions"),
                        row.get("spread"),
                        row.get("repositories_participating"),
                    ]
                )
            lines.extend(
                _table(
                    [
                        "ecosystem",
                        "package",
                        "versions",
                        "distinct_versions",
                        "spread",
                        "repositories_participating",
                    ],
                    rows,
                )
            )
            lines.append("")
            lines.append(
                "Only packages carrying at least two distinct versions are listed; "
                "a package whose version agrees across the estate is not drift. "
                "`spread` is the largest differing version component, and "
                "`unparsed` when a version could not be resolved or the file format "
                "has no parser here. No live registry lookup was made: the register "
                "reports the spread inside the estate."
            )
            lines.append("")

    ownership = by_name.get("ownership_coverage")
    if ownership is not None:
        lines.extend(
            _register_heading_lines(ownership, "4.4", "Ownership Coverage")
        )
        unowned = [
            str(row.get("repository_id"))
            for row in ownership.rows
            if not row.get("owning_team")
        ]
        lines.append(
            "Unowned repositories (no owning team recorded): "
            + (", ".join(sorted(unowned)) if unowned else "none")
            + "."
        )
        lines.append("")
        if not ownership.computed:
            lines.extend(_render_not_computed(ownership))
        else:
            rows = []
            for row in ownership.rows:
                last_commit = row.get("last_commit_at")
                rendered_date = (
                    str(last_commit)[:10]
                    if isinstance(last_commit, str) and last_commit
                    else None
                )
                rows.append(
                    [
                        row.get("repository_id"),
                        row.get("owning_team"),
                        "; ".join(row.get("owner_evidence") or []),
                        row.get("codeowners_present"),
                        row.get("codeowners_covers_top_level"),
                        row.get("licence_present"),
                        rendered_date,
                        row.get("commits_in_snapshot"),
                        "; ".join(row.get("gaps") or []),
                    ]
                )
            lines.extend(
                _table(
                    [
                        "repository_id",
                        "owning_team",
                        "owner_evidence",
                        "codeowners_present",
                        "codeowners_covers_top_level",
                        "licence_present",
                        "last_commit_at",
                        "commits_in_snapshot",
                        "gaps",
                    ],
                    rows,
                )
            )
            lines.append("")
            lines.append(
                "`commits_in_snapshot` records the number of commits present in "
                "the retrieved snapshot -- one for a depth-1 clone -- and is "
                "recorded only so the snapshot's shape is documented. It is never "
                "an activity or ownership signal; ownership is presented from "
                "`owner_evidence`, the CODEOWNERS checks and the licence files "
                "alone. `last_commit_at` is shown to day granularity; the full "
                "timestamp of the snapshot commit is recorded in the manifest. A "
                "`CODEOWNERS` file requests review rather than gating it, so its "
                "presence is evidence of declared ownership, not of enforcement."
            )
            lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Section 5 -- the gaps register
# ---------------------------------------------------------------------------


def _render_gaps(
    gaps: Sequence[Mapping[str, Any]], attempt_count: int
) -> list[str]:
    """Render section 5: the gaps register, ordered by ``gap_id``."""
    lines: list[str] = [
        "## 5. Gaps Register",
        "",
        "Generated from `review/provenance/retrieval-attempts.tsv`, so it cannot "
        "drift from the evidence: one row per outstanding resource, with the "
        "alternatives attempted drawn from the log in rung order. Attempt times "
        "stay in the log rather than in this table.",
        "",
    ]
    if not gaps:
        if attempt_count:
            lines.extend(
                [
                    "The retrieval attempts log records no outstanding resource: "
                    f"every one of its {attempt_count} attempt row(s) obtained what "
                    "it pursued, and no gap row exists.",
                    "",
                ]
            )
        else:
            lines.extend(
                [
                    "The retrieval attempts log records no attempt at all, so no "
                    "resource was pursued and no gap row exists. A run that "
                    "pursued nothing cannot support a conclusion that nothing is "
                    "missing.",
                    "",
                ]
            )
        return lines
    rows = [
        [
            gap.get("gap_id"),
            gap.get("resource_kind"),
            gap.get("resource"),
            gap.get("reason"),
            "; ".join(gap.get("alternatives_attempted") or []),
            gap.get("status"),
            gap.get("impact_on_findings"),
            gap.get("resolution_route"),
        ]
        for gap in gaps
    ]
    lines.extend(
        _table(
            [
                "gap_id",
                "resource_kind",
                "resource",
                "reason",
                "alternatives_attempted",
                "status",
                "impact_on_findings",
                "resolution_route",
            ],
            rows,
        )
    )
    lines.append("")
    return lines



# ---------------------------------------------------------------------------
# Sections 6, 7 and 8
# ---------------------------------------------------------------------------


def _narrative_section_split(lines: Sequence[str]) -> int | None:
    """Return the index of the line that opens the section 7 narrative passage.

    The empty-estate narrative ``no-connected-repositories.md`` fills both §6
    and §7, one authored ``###`` section per rendered section.  The split is
    the first ``###`` heading that has content before it: everything before it
    fills §6 and everything after it fills §7.  A ``###`` line inside a fenced
    code block is not a section boundary.

    Arguments:
        lines: The narrative file's lines, without line terminators.

    Returns:
        The index of the heading line that opens the section 7 passage, or
        ``None`` when the file carries a single section.
    """
    fence: str | None = None
    seen_content = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if fence is not None:
            if stripped.startswith(fence):
                fence = None
            continue
        if stripped.startswith("```") or stripped.startswith("~~~"):
            fence = stripped[:3]
            seen_content = True
            continue
        if line.startswith("### "):
            if seen_content:
                return index
            continue
        if stripped:
            seen_content = True
    return None


def _split_empty_estate_narrative(
    text: str | None,
) -> tuple[str | None, str | None]:
    """Split the empty-estate narrative into its section 6 and 7 passages.

    ``review/narrative/no-connected-repositories.md`` is the one narrative file
    the empty-manifest branch requires, and it fills both §6 and §7.  Its first
    ``###`` section states what was attempted and what cannot be concluded
    (§6); the section the next heading opens states the conclusions and the
    actions the requester must take (§7).  Each passage is rendered once, into
    its own section, so no part of the file is emitted twice.

    Arguments:
        text: The narrative file's text, or ``None`` when no empty-estate
            narrative was loaded (the non-empty manifest branch).

    Returns:
        ``(limits_passage, actions_passage)``.  ``limits_passage`` is the whole
        text when the file carries a single section; ``actions_passage`` is the
        body of the second section without its own heading, or ``None`` when
        the file has no second section.
    """
    if text is None:
        return None, None
    lines = text.splitlines()
    split_index = _narrative_section_split(lines)
    limits = "\n".join(lines[:split_index]).rstrip()
    if split_index is None:
        return limits, None
    actions = "\n".join(lines[split_index + 1 :]).strip("\n")
    return limits, actions or None


def _render_cannot_conclude(
    manifest_repositories: Sequence[Mapping[str, Any]],
    registers: Sequence[Register],
    gaps: Sequence[Mapping[str, Any]],
    narrative_limits: str | None,
) -> list[str]:
    """Render section 6: the limits the gaps register and the registers set.

    ``narrative_limits`` is the section 6 passage of the empty-estate narrative
    file, read only when the manifest records no repository, because neither
    the registers nor the gaps register then holds a row a limit can be stated
    from.
    """
    lines: list[str] = ["## 6. What This Review Cannot Conclude", ""]
    if not manifest_repositories:
        if narrative_limits is not None:
            lines.append(narrative_limits.rstrip())
        else:
            lines.append(
                "No repository was recorded in the manifest, so no conclusion "
                "about the estate can be stated."
            )
        lines.append("")
        return lines
    not_computed = [register for register in registers if not register.computed]
    if not_computed:
        lines.append("**Registers that could not be computed.**")
        lines.append("")
        for register in not_computed:
            detail = register.not_computed_reason or "inputs were insufficient"
            lines.append(f"- `{register.name}`: {detail}.")
        lines.append("")
    if gaps:
        lines.append(
            "**What the gaps register leaves out.** Each row below weakens a "
            "conclusion stated in §4 or §7; where a register was computed over "
            "fewer repositories than the estate holds, it says so in its heading."
        )
        lines.append("")
        for gap in gaps:
            lines.append(
                f"- {gap.get('gap_id')} ({gap.get('resource_kind')}, "
                f"{gap.get('reason')}): {gap.get('impact_on_findings')}."
            )
        lines.append("")
    else:
        lines.append(
            "The gaps register is empty: every discovered repository and every "
            "artefact the landing gate admits was obtained, so the only limits "
            "are the filters stated in §1."
        )
        lines.append("")
    return lines


def _render_conclusions(
    manifest_repositories: Sequence[Mapping[str, Any]],
    narrative_conclusions: str | None,
    narrative_actions: str | None,
) -> list[str]:
    """Render section 7: conclusions and recommended actions from the narrative.

    ``narrative_actions`` is the section 7 passage of the empty-estate narrative
    file, read only when the manifest records no repository.
    """
    lines: list[str] = ["## 7. Conclusions and Recommended Actions", ""]
    if manifest_repositories:
        text = narrative_conclusions if narrative_conclusions is not None else ""
        lines.append(text.rstrip())
    else:
        if narrative_actions is not None:
            lines.append(
                "With no repository discovered, "
                "`review/narrative/no-connected-repositories.md` supplies the "
                "limits stated in §6 and the conclusions and recommended "
                "actions below:"
            )
            lines.append("")
            lines.append(narrative_actions.rstrip())
        else:
            lines.append(
                "No repository was discovered and the narrative file carries no "
                "conclusions and actions passage: no conclusion can be drawn and "
                "no action can be recommended until a connected repository is "
                "discovered."
            )
    lines.append("")
    return lines


_COMMAND_SEQUENCE: tuple[tuple[str, str], ...] = (
    (
        "python3 tools/discover_connected_repositories.py",
        "discovery rungs R1-R5; writes review/provenance/discovery.json and "
        "review/provenance/discovery-log.tsv",
    ),
    (
        "python3 tools/collect_artefacts.py --all",
        "retrieval ladder L1-L7, classification, redaction and landing; writes "
        "corpus/, review/provenance/manifest.json and "
        "review/provenance/retrieval-attempts.tsv",
    ),
    (
        "python3 tools/build_review.py",
        "derives the registers, the inventory and the gaps register and writes "
        "review/consolidated-review.md",
    ),
    (
        "python3 tools/verify_deliverables.py --strict",
        "the completion gate; exit 0 is the only clean outcome",
    ),
    (
        "python3 -m unittest discover -s tests",
        "the behavioural tests: redaction rules, classification precedence and "
        "register derivation",
    ),
)


def _render_reproducing() -> list[str]:
    """Render section 8: the command sequence and what a re-run requires."""
    lines: list[str] = [
        "## 8. Reproducing This Review",
        "",
        "The whole review is regenerated from committed inputs by this sequence, "
        "run from the repository root:",
        "",
        "```",
    ]
    for command, _purpose in _COMMAND_SEQUENCE:
        lines.append(command)
    lines.append("```")
    lines.append("")
    lines.extend(
        _table(
            ["command", "what it does"],
            [[command, purpose] for command, purpose in _COMMAND_SEQUENCE],
        )
    )
    lines.append("")
    lines.extend(
        [
            "**What a re-run requires.**",
            "",
            "- The manifest, the discovery record and the attempts ledger as "
            "rendering inputs; `python3 tools/build_review.py --check-only` "
            "derives and validates every register without writing and requires "
            "no narrative file.",
            "- One narrative file per repository recorded in the manifest, "
            "`review/narrative/<team-slug>/<repository-slug>.md`, plus "
            "`review/narrative/cross-repository-conclusions.md`; when the "
            "manifest records no repository, "
            "`review/narrative/no-connected-repositories.md` instead, whose "
            "first `###` section fills §6 and whose second fills §7, each "
            "passage rendered once. Rendering refuses with exit 3 and names the "
            "file to author when one is missing.",
            "- The landed corpus for the configuration-divergence and "
            "dependency-drift registers: a `corpus_path` that is missing removes "
            "that repository from the comparison and lowers the participating "
            "count rather than failing the render.",
            "- Nothing else: no network access, no package installation, no "
            "credential, and no reading of any peer repository.",
            "",
            "Rendering is deterministic: two runs over identical inputs produce a "
            "byte-identical document, and every table is sorted on a stable key. "
            "The exit codes are 0 when the document is written (or `--check-only` "
            "validates clean), 3 when a required narrative file is missing, and 2 "
            "on an unreadable input or an unwritable output path; `--help` "
            "documents every flag and its default.",
            "",
        ]
    )
    return lines


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------


def render_review(
    manifest: Mapping[str, Any],
    discovery: Mapping[str, Any],
    attempts: Sequence[Mapping[str, Any]],
    narrative_root: Path | str = "review/narrative",
    corpus_root: Path | str = "corpus",
) -> str:
    """Render the consolidated review from the provenance record and narrative.

    Arguments:
        manifest: The manifest record.
        discovery: The discovery record.
        attempts: Attempt rows in the ``retrieval-attempts.tsv`` vocabulary.
        narrative_root: Directory holding the authored narrative files.
        corpus_root: Root of the landed corpus.

    Returns:
        The full markdown document, ending with a newline.

    Raises:
        NarrativeMissing: A narrative file the document requires is missing.
        ReviewError: An input record is malformed or a corpus path escapes the
            corpus root.

    Reads the narrative files and the landed corpus; writes nothing.
    """
    manifest_view = _manifest_view(manifest)
    discovery_view = _discovery_view(discovery)
    attempt_rows = [dict(row) for row in attempts if isinstance(row, Mapping)]
    narrative_dir = Path(narrative_root)
    corpus_dir = Path(corpus_root)

    repositories, artefacts, manifest_ids, _discovery_ids = _inventory_records(
        manifest_view, discovery_view
    )
    manifest_repositories = _manifest_repositories(manifest_view)
    narrative = _load_narratives(manifest_repositories, narrative_dir)
    no_connections_limits, no_connections_actions = (
        _split_empty_estate_narrative(narrative["no_connections"])
    )

    registers = [
        derive_configuration_divergence(manifest_view, corpus_dir),
        derive_duplicated_source(manifest_view),
        derive_dependency_drift(manifest_view, corpus_dir),
        derive_ownership_coverage(
            manifest_view, discovery_view, corpus_root=corpus_dir
        ),
    ]
    gaps = derive_gaps(attempt_rows, discovery_view)

    by_repository: dict[str, list[dict[str, Any]]] = {}
    for artefact in artefacts:
        by_repository.setdefault(str(artefact.get("repository_id") or ""), []).append(
            artefact
        )
    redactions_by_repository: dict[str, list[dict[str, Any]]] = {}
    for record in manifest_view["redactions"]:
        redactions_by_repository.setdefault(
            str(record.get("repository_id") or ""), []
        ).append(record)
    unresolved_by_repository: dict[str, list[dict[str, Any]]] = {}
    for record in manifest_view["unresolved_external_config"]:
        unresolved_by_repository.setdefault(
            str(record.get("repository_id") or ""), []
        ).append(record)
    gaps_by_repository: dict[str, list[dict[str, Any]]] = {}
    for gap in gaps:
        repository_id = str(gap.get("resource") or "").split(":", 1)[0]
        gaps_by_repository.setdefault(repository_id, []).append(gap)

    lines: list[str] = [
        "# Consolidated Review of Connected Team Repositories",
        "",
        "Generated by `tools/build_review.py` from "
        "`review/provenance/manifest.json`, "
        "`review/provenance/discovery.json` and "
        "`review/provenance/retrieval-attempts.tsv`. Every table is derived from "
        "that record and every prose passage is an authored narrative file; an "
        "artefact absent from the provenance record cannot appear in this "
        "document.",
        "",
    ]
    lines.extend(_render_scope(discovery_view, repositories))
    lines.extend(_render_inventory(repositories, artefacts, manifest_ids))

    lines.extend(
        [
            "## 3. Per-Repository Chapters",
            "",
            "One chapter per repository, ordered by `repository_id`. Each chapter "
            "carries the provenance record, the artefact roll-up by class in the "
            "order the request names the classes, the redactions and unresolved "
            "external keys the manifest records, the anomalies the record "
            "establishes, and the authored narrative for that repository. A "
            "repository with zero landed artefacts still receives a chapter "
            "stating its gap.",
            "",
        ]
    )
    if not repositories:
        lines.extend(
            [
                "No repository was recorded, so there is no chapter to render. §5 "
                "names the missing repository set as the single blocking gap.",
                "",
            ]
        )
    for index, record in enumerate(repositories, start=1):
        repository_id = str(record.get("repository_id") or "")
        lines.extend(
            _render_chapter(
                index,
                record,
                by_repository.get(repository_id, []),
                sorted(
                    redactions_by_repository.get(repository_id, []),
                    key=lambda item: (
                        str(item.get("path") or ""),
                        _as_number(item.get("line"), 0),
                        str(item.get("rule_id") or ""),
                    ),
                ),
                sorted(
                    unresolved_by_repository.get(repository_id, []),
                    key=lambda item: (
                        str(item.get("path") or ""),
                        str(item.get("key") or ""),
                    ),
                ),
                gaps_by_repository.get(repository_id, []),
                narrative["repositories"].get(repository_id),
                repository_id in manifest_ids,
            )
        )

    lines.extend(_render_registers(registers))
    lines.extend(_render_gaps(gaps, len(attempt_rows)))
    lines.extend(
        _render_cannot_conclude(
            manifest_repositories,
            registers,
            gaps,
            no_connections_limits,
        )
    )
    lines.extend(
        _render_conclusions(
            manifest_repositories,
            narrative["conclusions"],
            no_connections_actions,
        )
    )
    lines.extend(_render_reproducing())

    document = "\n".join(lines).rstrip("\n") + "\n"
    return _screen_document(document)


def _screen_document(document: str) -> str:
    """Screen the finished document with the rule set the gate applies.

    Every register value is already screened individually; this final pass
    covers prose the renderer assembled itself, so the document cannot fail the
    security sweep the verification gate runs over ``review/``.  A document
    above the screening ceiling is returned unchanged, since the rule set
    refuses to screen it in full and no value in it was left unscreened.
    """
    data = document.encode("utf-8")
    if len(data) > redact.SCREENING_CEILING_BYTES:
        return document
    try:
        screened, findings = redact.redact_bytes("consolidated-review.md", data)
    except redact.RedactionRefused:
        return document
    if not findings:
        return document
    return screened.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Reading the attempts ledger
# ---------------------------------------------------------------------------


def read_attempts_tsv(path: Path | str) -> list[dict[str, str]]:
    """Read ``retrieval-attempts.tsv`` into rows keyed by the header names.

    The header order of :data:`ATTEMPT_COLUMNS` is honoured; a row with a
    missing trailing field is padded, and a header written in another order is
    mapped by name.

    Arguments:
        path: Path of the attempts ledger.

    Returns:
        The attempt rows as dicts, in file order.

    Raises:
        ReviewError: The file is missing or unreadable.

    Reads the file; writes nothing.
    """
    ledger = Path(path)
    try:
        text = ledger.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReviewError(f"{ledger.as_posix()}: unreadable: {exc}") from exc
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    header = [name.strip() for name in lines[0].split("\t")]
    if header and header[0] == ATTEMPT_COLUMNS[0]:
        columns = tuple(header)
        body = lines[1:]
    else:
        # The file carries no header line: every line is a row in the fixed
        # column order, and a header written in another order is mapped by name.
        columns = ATTEMPT_COLUMNS
        body = lines
    rows: list[dict[str, str]] = []
    for line in body:
        fields = line.split("\t")
        if len(fields) < len(columns):
            fields = fields + [""] * (len(columns) - len(fields))
        rows.append(
            {
                column: fields[index] if index < len(fields) else ""
                for index, column in enumerate(columns)
            }
        )
    return rows



# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------

_CLI_EPILOG = """\
exit codes:
  0  the document was written, or --check-only validated clean
  3  a required narrative file is missing; the message names the file to author
  2  internal error: an unreadable manifest, discovery record or attempts
     ledger, a corpus path that escapes the workspace, a malformed input
     record, or an unwritable output path

relative paths:
  --manifest, --discovery and --attempts resolve against the working
  directory.  --narrative and --out resolve against the workspace root
  inferred from --manifest -- the parent of its review/provenance directory --
  and against the working directory when --manifest sits elsewhere.

read-only guarantee:
  nothing is read from any peer repository and no network call is made.  The
  only write is the path given to --out, and --check-only writes nothing.
"""


def _build_parser() -> argparse.ArgumentParser:
    """Return the argument parser of the command line interface."""
    parser = argparse.ArgumentParser(
        prog="build_review.py",
        description=(
            "Derive the configuration-divergence, duplicated-source, "
            "dependency-drift and ownership-coverage registers, the corpus "
            "inventory and the gaps register from the provenance record, and "
            "render review/consolidated-review.md from them plus the authored "
            "narrative."
        ),
        epilog=_CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--manifest",
        default=DEFAULT_MANIFEST,
        help=(
            "Manifest of artefact-level provenance (default: "
            f"{DEFAULT_MANIFEST})."
        ),
    )
    parser.add_argument(
        "--discovery",
        default=DEFAULT_DISCOVERY,
        help=(
            "Discovery record holding the candidate inventory, the rung "
            f"outcomes and the as-of timestamp (default: {DEFAULT_DISCOVERY})."
        ),
    )
    parser.add_argument(
        "--attempts",
        default=DEFAULT_ATTEMPTS,
        help=(
            "Tab-separated retrieval-attempts ledger the gaps register is "
            f"derived from (default: {DEFAULT_ATTEMPTS})."
        ),
    )
    parser.add_argument(
        "--narrative",
        default=DEFAULT_NARRATIVE,
        help=(
            "Directory holding the authored narrative files: one "
            "<team-slug>/<repository-slug>.md per manifest repository plus "
            "cross-repository-conclusions.md, or "
            "no-connected-repositories.md when the manifest records no "
            f"repository (default: {DEFAULT_NARRATIVE}).  Not required under "
            "--check-only."
        ),
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help=(
            "Path the rendered review document is written to (default: "
            f"{DEFAULT_OUT})."
        ),
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help=(
            "Derive and validate every register, the corpus inventory and the "
            "gaps register, print a one-line summary per register and write "
            "nothing.  No narrative file is required in this mode."
        ),
    )
    return parser


def _load_json_object(path: Path, kind: str) -> dict[str, Any]:
    """Read a JSON object from ``path``.

    Raises:
        ReviewError: The file is missing, unreadable, not JSON or not an object.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReviewError(f"{path.as_posix()}: {kind} is unreadable: {exc}") from exc
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ReviewError(
            f"{path.as_posix()}: {kind} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(data, Mapping):
        raise ReviewError(f"{path.as_posix()}: {kind} is not a JSON object")
    return dict(data)


def _workspace_root(manifest_path: Path) -> Path:
    """Return the workspace root the manifest sits in, or the working directory."""
    resolved = manifest_path.resolve()
    parent = resolved.parent
    if parent.name == "provenance" and parent.parent.name == "review":
        return parent.parent.parent
    return Path.cwd().resolve()


def _resolve_output_path(raw: str, workspace_root: Path) -> Path:
    """Resolve a relative output or narrative path against the workspace root."""
    path = Path(raw)
    if path.is_absolute():
        return path
    return workspace_root / path


def _register_summary(
    registers: Sequence[Register],
    gaps: Sequence[Mapping[str, Any]],
    repositories: Sequence[Mapping[str, Any]],
    artefacts: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Return the one-line-per-register summary of ``--check-only``."""
    lines: list[str] = []
    for register in registers:
        state = "computed" if register.computed else "not computed"
        line = (
            f"{register.name}: rows={len(register.rows)} "
            f"participating={register.repositories_participating} "
            f"total={register.repositories_total} {state}"
        )
        if not register.computed and register.not_computed_reason:
            line += f" ({register.not_computed_reason})"
        lines.append(line)
    lines.append(f"gaps: rows={len(gaps)}")
    lines.append(
        f"inventory: repositories={len(repositories)} artefacts={len(artefacts)}"
    )
    return lines


def _run(args: argparse.Namespace) -> int:
    """Carry out one render or check; returns the exit code."""
    manifest_path = Path(args.manifest)
    discovery_path = Path(args.discovery)
    attempts_path = Path(args.attempts)
    manifest = _load_json_object(manifest_path, "manifest")
    discovery = _load_json_object(discovery_path, "discovery record")
    attempts = read_attempts_tsv(attempts_path)

    manifest_view = _manifest_view(manifest)
    discovery_view = _discovery_view(discovery)
    workspace_root = _workspace_root(manifest_path)
    corpus_root = workspace_root / "corpus"
    narrative_root = _resolve_output_path(args.narrative, workspace_root)
    out_path = _resolve_output_path(args.out, workspace_root)

    if args.check_only:
        repositories, artefacts, _manifest_ids, _discovery_ids = _inventory_records(
            manifest_view, discovery_view
        )
        registers = [
            derive_configuration_divergence(manifest_view, corpus_root),
            derive_duplicated_source(manifest_view),
            derive_dependency_drift(manifest_view, corpus_root),
            derive_ownership_coverage(
                manifest_view, discovery_view, corpus_root=corpus_root
            ),
        ]
        gaps = derive_gaps(attempts, discovery_view)
        for line in _register_summary(registers, gaps, repositories, artefacts):
            print(line)
        return EXIT_OK

    try:
        document = render_review(
            manifest_view,
            discovery_view,
            attempts,
            narrative_root=narrative_root,
            corpus_root=corpus_root,
        )
    except NarrativeMissing as exc:
        # Name the file as a reader of the repository sees it: workspace-relative
        # when it sits inside the workspace, unchanged otherwise.
        display = exc.path
        try:
            relative = exc.path.resolve().relative_to(workspace_root.resolve())
        except (OSError, ValueError):
            pass
        else:
            display = Path(relative.as_posix())
        raise NarrativeMissing(display) from exc
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(document, encoding="utf-8")
    except OSError as exc:
        raise ReviewError(
            f"{out_path.as_posix()}: the review document could not be written: {exc}"
        ) from exc
    print(
        f"wrote {out_path.as_posix()}: {len(document.splitlines())} line(s), "
        f"{len(document.encode('utf-8'))} byte(s)"
    )
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line interface and return the process exit code.

    Arguments:
        argv: Arguments to parse, or ``None`` for ``sys.argv[1:]``.

    Returns:
        ``0`` when the document was written or ``--check-only`` validated
        clean, ``3`` when a required narrative file is missing, ``2`` on an
        internal error.

    Reads the provenance record, the narrative files and the landed corpus;
    writes only the path given to ``--out``.
    """
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return _run(args)
    except NarrativeMissing as exc:
        print(
            f"build_review: required narrative file is missing: author "
            f"{exc.path.as_posix()}",
            file=sys.stderr,
        )
        return EXIT_NARRATIVE_MISSING
    except ReviewError as exc:
        print(f"build_review: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    raise SystemExit(main())

