#!/usr/bin/env python3
"""Screen gathered artefacts for secret values and replace them in place.

Component 3 of the consolidated-review acquisition pipeline.  ``redact_bytes``
turns one artefact's bytes into screened bytes: every matched secret value
becomes ``[REDACTED:<rule-id>]`` while the surrounding structure -- key,
header, scheme, user, host, database -- survives verbatim, so a finding stays
triageable.  The collector calls it before any byte is landed, and the
verification gate re-screens ``corpus/`` and ``review/`` with the same
functions.

Read-only guarantee
-------------------
Importing this module performs no I/O and has no side effects.  No function in
it touches the filesystem or the network.  Only :func:`main` reads the path
given to ``--input`` and writes the paths given to ``--output`` and
``--report``, and it refuses to write back over its own input, so this module
never modifies a file in place.

Interface contract
------------------
``redact_bytes(name, data)`` returns ``(redacted_bytes, findings)`` and raises
:class:`RedactionRefused` -- never truncating, never returning partial
output -- when the artefact cannot be screened in full: binary content (a NUL
byte in the first 8 KiB, or a known binary extension whose bytes are not
UTF-8), or content above ``SCREENING_CEILING_BYTES``.  Input that produces no
finding is returned byte-identical: line endings, whitespace and trailing
newlines are never normalised.

A replacement keeps the artefact's line structure.  A block whose span covers
several lines -- ``private-key-block`` alone today -- keeps every line break it
covered: the placeholder takes the block's first line and each further line the
span covered keeps its own terminator, so the artefact keeps its line count and
a line below the block stays at its own line number.  Excerpts are cut by line
number from the screened bytes, so a citation below such a block has to name
the same line in the source, in the landed copy and in that copy's excerpt.

No function of the secret value is retained
-------------------------------------------
A matched value is never printed, logged, returned, truncated or hashed.  A
finding carries the rule id, the line number and the placeholder only.  A
digest of a secret would be a confirmation oracle -- it lets anyone holding a
candidate value confirm it -- so nothing here computes one.

Idempotence
-----------
Redaction is idempotent.  A candidate is skipped when its span overlaps or sits
inside an existing ``[REDACTED:<rule-id>]`` placeholder, or when its captured
value matches ``PLACEHOLDER_PATTERN``.  The verification gate re-runs these
identical rules over ``corpus/`` and ``review/``, which legitimately contain
placeholders and ``rule_id`` keys; without that guard a second pass would
redact the redactor's own output.

Rule set
--------
``private-key-block``, ``aws-access-key-id``, ``google-api-key``,
``github-token``, ``gitlab-token``, ``sk-key``, ``slack-token``,
``bearer-token``, ``jwt``, ``uri-userinfo-password``, ``webhook-token-url`` and
``assignment-secret``.  Provider-prefix and structural rules are always
scanned; the assignment rule runs only on lines carrying a keyword from
``secret|token|key|passw|cred|auth|dsn|conn``.  A captured value is dropped
when it is allowlisted, below the Shannon entropy floor, already a placeholder,
or names where a secret lives instead of holding it -- a variable reference
(``$VAR``, ``${VAR}``, ``%VAR%``, ``{{ var }}``), an environment variable name
in SCREAMING_SNAKE_CASE, or a dotted config key path.  One syntax-complete
assignment pattern covers the ``.env``, YAML, JSON, TOML, properties, INI and
generic ``key = value`` / ``key: value`` forms, so classification by file
extension is not needed to reach them.  The assignment rule reads one line at
a time and takes an unquoted token as a value, so its precision boundary is
stated here: an unquoted value is redacted unless the token is cut or
followed by a parenthesis, which is what a call, an index or the tail of an
argument list in source code looks like --
``credential_source=sanitise_field(credential_source, 120)``,
``key=_artefact_sort_key)`` or ``token = os.environ.get(name)``.  A bare
scalar that merely begins inside ``[`` or ``{``, or ends before ``]`` or
``}``, is a flow-collection scalar and is redacted with its brackets kept.
A token that ends in ``:`` and is followed by more text on the line is read
as the key of a nested mapping rather than a value, so the value inside
``secrets: {api_key: <value>}`` is redacted from its own key.  A quoted
value keeps brackets too, because a password may legitimately contain them.

Exit codes (CLI)
----------------
``0`` the run completed, whether or not findings were produced; ``2`` the input
was unreadable, binary or above the screening ceiling, an output or report path
was unwritable, or the output path resolves to the input path.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "ALLOWLIST_TERMS",
    "ENTROPY_FLOOR",
    "PLACEHOLDER_PATTERN",
    "PLACEHOLDER_TEMPLATE",
    "SCREENING_CEILING_BYTES",
    "Redaction",
    "RedactionRefused",
    "redact_bytes",
    "screening_ceiling",
    "shannon_entropy",
]

# The screening ceiling is the largest landable artefact -- the 1 MiB lockfile
# ceiling of the peer-material boundary -- so every file the landing gate can
# admit is screened in full.  There is deliberately no smaller cap: anything
# unscreened must never reach a committed path.
SCREENING_CEILING_BYTES: int = 1_048_576

# Bits per character.  Real credentials of the covered families sit well above
# this floor; short or repetitive literals sit below it and are left alone.
ENTROPY_FLOOR: float = 3.5

ALLOWLIST_TERMS: tuple[str, ...] = (
    "example",
    "changeme",
    "dummy",
    "xxxx",
    "your-",
    "placeholder",
)

PLACEHOLDER_TEMPLATE: str = "[REDACTED:{rule_id}]"

PLACEHOLDER_PATTERN: re.Pattern[str] = re.compile(r"^\[REDACTED:[a-z0-9-]+\]$")

# Same shape, unanchored, for locating placeholders already present in text.
_PLACEHOLDER_SCAN_RE: re.Pattern[str] = re.compile(r"\[REDACTED:[a-z0-9-]+\]")

# Binary detection looks at the head of the artefact only, as the format
# requires: a NUL byte in the first 8 KiB marks the content binary.
_BINARY_SNIFF_BYTES: int = 8192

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
        ".jar",
        ".jpeg",
        ".jpg",
        ".mov",
        ".mp3",
        ".mp4",
        ".o",
        ".ogg",
        ".otf",
        ".pdf",
        ".png",
        ".ppt",
        ".pptx",
        ".pyc",
        ".rar",
        ".so",
        ".sqlite",
        ".tar",
        ".tgz",
        ".ttf",
        ".war",
        ".wav",
        ".webp",
        ".whl",
        ".woff",
        ".woff2",
        ".xls",
        ".xlsx",
        ".xz",
        ".zip",
    }
)


@dataclass(frozen=True)
class Redaction:
    """One replaced secret value, described without retaining it.

    Attributes:
        rule_id: Kebab-case identifier of the rule that matched.
        line: 1-based line number of the match in the screened input.
        placeholder: The literal ``[REDACTED:<rule-id>]`` written in its place.
    """

    rule_id: str
    line: int
    placeholder: str

    def as_record(self, repository_id: str, path: str) -> dict[str, object]:
        """Return the manifest redaction record for this finding.

        Arguments:
            repository_id: ``<team-slug>/<repository-slug>`` of the artefact.
            path: Repository-relative path of the artefact.

        Returns:
            ``{"repository_id", "path", "line", "rule_id", "placeholder"}``.
            No field holds, hashes or truncates the matched value.

        Raises:
            Nothing.

        Touches neither the filesystem nor the network.
        """
        return {
            "repository_id": repository_id,
            "path": path,
            "line": self.line,
            "rule_id": self.rule_id,
            "placeholder": self.placeholder,
        }


class RedactionRefused(Exception):
    """Raised when an artefact cannot be screened in full.

    Attributes:
        reason: One of ``"binary"``, ``"exceeds_screening_ceiling"`` or
            ``"unreadable"``.  The caller records the artefact as
            ``not_retrieved`` with this reason and never lands it.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of ``value`` in bits per character.

    Arguments:
        value: The candidate secret value.  An empty string yields ``0.0``.

    Returns:
        ``-sum(p * log2(p))`` over the character distribution of ``value``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def screening_ceiling() -> int:
    """Return the largest artefact, in bytes, that can be screened in full.

    Arguments:
        None.

    Returns:
        ``SCREENING_CEILING_BYTES``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    return SCREENING_CEILING_BYTES


# --------------------------------------------------------------------------
# Rule definitions
# --------------------------------------------------------------------------

# Keyword prefilter: the expensive assignment rule runs only on lines that
# carry one of these words, and only when the assignment's key carries one.
_KEYWORD_RE: re.Pattern[str] = re.compile(
    r"secret|token|key|passw|cred|auth|dsn|conn", re.IGNORECASE
)

# Values that name where a secret comes from rather than carrying it.  Angle
# brackets are included because documentation writes placeholders that way.
_VARIABLE_REFERENCE_RE: re.Pattern[str] = re.compile(
    r"^(?:"
    r"\$[A-Za-z_][A-Za-z0-9_]*"
    r"|\$\{[^{}]*\}"
    r"|\$\([^()]*\)"
    r"|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|\{\{[^{}]*\}\}"
    r"|<[^<>]*>"
    r")$"
)

# A value that names a setting rather than carrying one: an environment
# variable in SCREAMING_SNAKE_CASE, or a dotted config key path.  The review
# records external keys by name -- the manifest's unresolved-external-config
# records carry them in a field called "key" -- so treating those names as
# secrets would make the review's own provenance fail the secret sweep.
# Mixed-case, hex and base64 values, which carry no such shape, are unaffected.
_IDENTIFIER_REFERENCE_RE: re.Pattern[str] = re.compile(
    r"^(?:"
    r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
    r"|[a-z][a-z0-9_\-]*(?:\.[a-z0-9_\-]+)+"
    r")$"
)

_AWS_ACCESS_KEY_ID_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"
)

_GOOGLE_API_KEY_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"
)

_GITHUB_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r")"
    r"(?![A-Za-z0-9])"
)

_GITLAB_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"
)

_SK_KEY_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_\-])"
    r"(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{16,})"
    r"(?![A-Za-z0-9_\-])"
)

_SLACK_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_\-])xox[bp]-[A-Za-z0-9\-]{10,}(?![A-Za-z0-9\-])"
)

# RFC 7468: the whole block from its BEGIN line through its END line, so no key
# material survives the replacement.  DOTALL spans the body's line breaks,
# which the replacement writes back so the block keeps its line count.
_PRIVATE_KEY_BLOCK_RE: re.Pattern[str] = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----"
    r".*?"
    r"-----END (?P=label)-----",
    re.DOTALL,
)

_BEARER_TOKEN_RE: re.Pattern[str] = re.compile(
    r"\bBearer[ \t]+(?P<value>[A-Za-z0-9._~+/=\-]{16,})"
)

# RFC 7519: three dot-separated base64url segments anchored on the header's
# "eyJ".  The length floor lives in _is_jwt_value so short look-alikes pass.
_JWT_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_\-])"
    r"eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}"
    r"(?![A-Za-z0-9_\-])"
)
_JWT_MIN_LENGTH: int = 48

# RFC 3986 userinfo: only the password is replaced, so scheme, user, host and
# database survive and the finding stays triageable.
_URI_USERINFO_RE: re.Pattern[str] = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@\"'<>]*):"
    r"(?P<value>[^\s/@\"'<>]+)"
    r"@[^\s/\"'<>]"
)

# Webhook URLs carry their credential in the last path segment.  The lookahead
# forces the token to be that segment, which also keeps Discord-style numeric
# id segments from being taken for the token.
_WEBHOOK_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.\-]*://"
    r"[^\s\"'<>]*?(?:hooks?|webhooks?)[^\s\"'<>]*?/)"
    r"(?P<value>[A-Za-z0-9_\-]{16,})"
    r"(?=$|[\s\"'<>),;])"
)

# One pattern for every assignment shape in scope: .env, YAML, JSON, TOML,
# properties, INI and plain "key = value" text.  The key and the separator are
# outside the value group, so they survive verbatim.
#
# An unquoted value is a token that ends at whitespace, a clause separator or a
# collection bracket, and the trailing lookahead requires what follows it to be
# one of those: a token cut or followed by a parenthesis -- a call, an index or
# the tail of an argument list in source code, as in
# `credential_source=sanitise_field(credential_source, 120)`,
# `key=_artefact_sort_key)` or `token = os.environ.get(name)` -- is refused.
# A bracket outside the token is flow-collection syntax rather than part of
# the value: the opener is consumed outside the value group so
# `allowed_tokens: [<VALUE>, other]` keeps its `[`, and the token excludes
# every bracket so `secrets: {api_key: <VALUE>}` and `API_TOKEN=<VALUE>]` end
# at the bracket instead of swallowing it.  The quoted alternatives keep
# brackets, because a password may legitimately contain them.
#
# Two token shapes would otherwise eat the syntax that follows them.  A token
# ending in `:` that is followed by more text on the line is the key of a
# nested assignment, not a value: refusing it keeps `secrets: {api_key:
# <VALUE>}` matching from the inner key, where a match starting at the outer
# key would consume that key and its separator and leave the value unscanned
# -- the same reason a token may not be followed by optional blanks and then
# `:`.  A token ending in `:` at end of line or before a comment is a value
# and keeps matching, as in `DB_PASSWORD=<VALUE>:`.  And a token opening with
# `*` straight after a collection opener is a YAML alias or a Python unpack,
# as in `keywords = {**func.keywords, **keywords}`, not a credential literal.
# The token is possessive: a refused token has no shorter split that would
# pass, and without that the scan re-tries every length of a long token.
_ASSIGNMENT_RE: re.Pattern[str] = re.compile(
    r"""
    (?<![\w.\-/])
    (?P<quote>["']?)
    (?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)
    (?P=quote)
    [ \t]*(?::=|=>|=|:)[ \t]*
    (?:
        "(?P<value_double>(?:[^"\\\r\n]|\\.)*)"
      | '(?P<value_single>(?:[^'\\\r\n]|\\.)*)'
      | (?:[\[{][ \t]*(?!\*))?
        (?P<value_bare>[^\s,;#'"`\r\n()\[\]{}]++)
        (?:(?<!:)|(?=[ \t]*(?:$|\#)))(?=$|[\s,;#'"`\r\n\]}])(?![ \t]*:)
    )
    """,
    re.VERBOSE,
)


def _is_jwt_value(value: str) -> bool:
    """Return whether a JWT match is long enough to be one.

    Arguments:
        value: The matched three-segment string.

    Returns:
        ``True`` when the value reaches ``_JWT_MIN_LENGTH``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    return len(value) >= _JWT_MIN_LENGTH


def _is_concrete_value(value: str) -> bool:
    """Return whether a value carries a secret rather than naming one.

    Arguments:
        value: The captured value, quotes removed.

    Returns:
        ``True`` unless the value is a pure variable reference such as
        ``$VAR``, ``${VAR}``, ``%VAR%``, ``{{ var }}`` or ``<placeholder>``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    return _VARIABLE_REFERENCE_RE.match(value) is None


def _is_literal_secret_value(value: str) -> bool:
    """Return whether an assignment's value is a literal, not a name.

    Arguments:
        value: The captured value, quotes removed.

    Returns:
        ``False`` for a variable reference, for an environment variable name in
        SCREAMING_SNAKE_CASE and for a dotted config key path -- values that
        point at where a secret lives instead of holding it.  ``True``
        otherwise.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if not _is_concrete_value(value):
        return False
    return _IDENTIFIER_REFERENCE_RE.match(value) is None


def _assignment_key_matches(match: re.Match[str]) -> bool:
    """Return whether an assignment's key names a secret-bearing setting.

    Arguments:
        match: A match of ``_ASSIGNMENT_RE``.

    Returns:
        ``True`` when the key carries a keyword from ``_KEYWORD_RE``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    return _KEYWORD_RE.search(match.group("key")) is not None


@dataclass(frozen=True)
class _Rule:
    """One screening rule and the filters that decide whether it fires.

    Attributes:
        rule_id: Kebab-case identifier, also the string inside the placeholder.
        pattern: Compiled expression.
        value_groups: Named groups that may hold the secret value; the first
            participating one supplies both the replaced span and the value the
            filters see.  An empty tuple means the whole match is the value.
        prefilter: Substrings of which at least one must appear in the scoped
            text before the pattern is tried.  Every entry is a necessary
            condition of its pattern, so this only saves work.
        whole_text: Scan the whole text rather than line by line.
        needs_keyword: Skip lines lacking a keyword from ``_KEYWORD_RE``.
        entropy_check: Require ``ENTROPY_FLOOR`` over the captured value.
        allowlist_check: Drop values containing an ``ALLOWLIST_TERMS`` entry.
        match_filter: Extra per-match predicate.
        value_filter: Extra per-value predicate.
    """

    rule_id: str
    pattern: re.Pattern[str]
    value_groups: tuple[str, ...]
    prefilter: tuple[str, ...]
    whole_text: bool = False
    needs_keyword: bool = False
    entropy_check: bool = True
    allowlist_check: bool = True
    match_filter: Callable[[re.Match[str]], bool] | None = None
    value_filter: Callable[[str], bool] | None = None


# Priority order.  Provider-prefix and structural rules come first so the most
# specific rule id names the value; assignment-secret comes last, because its
# span usually contains a token another rule already claimed.  The private-key
# block is exempt from the entropy floor and the allowlist: its shape is
# unambiguous, while its body is arbitrary base64 that can contain any word.
_RULES: tuple[_Rule, ...] = (
    _Rule(
        rule_id="private-key-block",
        pattern=_PRIVATE_KEY_BLOCK_RE,
        value_groups=(),
        prefilter=("PRIVATE KEY",),
        whole_text=True,
        entropy_check=False,
        allowlist_check=False,
    ),
    _Rule(
        rule_id="aws-access-key-id",
        pattern=_AWS_ACCESS_KEY_ID_RE,
        value_groups=(),
        prefilter=("AKIA", "ASIA"),
    ),
    _Rule(
        rule_id="google-api-key",
        pattern=_GOOGLE_API_KEY_RE,
        value_groups=(),
        prefilter=("AIza",),
    ),
    _Rule(
        rule_id="github-token",
        pattern=_GITHUB_TOKEN_RE,
        value_groups=(),
        prefilter=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    _Rule(
        rule_id="gitlab-token",
        pattern=_GITLAB_TOKEN_RE,
        value_groups=(),
        prefilter=("glpat-",),
    ),
    _Rule(
        rule_id="sk-key",
        pattern=_SK_KEY_RE,
        value_groups=(),
        prefilter=("sk-", "sk_live_", "sk_test_"),
    ),
    _Rule(
        rule_id="slack-token",
        pattern=_SLACK_TOKEN_RE,
        value_groups=(),
        prefilter=("xox",),
    ),
    _Rule(
        rule_id="bearer-token",
        pattern=_BEARER_TOKEN_RE,
        value_groups=("value",),
        prefilter=("Bearer",),
    ),
    _Rule(
        rule_id="jwt",
        pattern=_JWT_RE,
        value_groups=(),
        prefilter=("eyJ",),
        value_filter=_is_jwt_value,
    ),
    _Rule(
        rule_id="uri-userinfo-password",
        pattern=_URI_USERINFO_RE,
        value_groups=("value",),
        prefilter=("://",),
        value_filter=_is_concrete_value,
    ),
    _Rule(
        rule_id="webhook-token-url",
        pattern=_WEBHOOK_TOKEN_RE,
        value_groups=("value",),
        prefilter=("hook",),
    ),
    _Rule(
        rule_id="assignment-secret",
        pattern=_ASSIGNMENT_RE,
        value_groups=("value_double", "value_single", "value_bare"),
        prefilter=("=", ":"),
        needs_keyword=True,
        match_filter=_assignment_key_matches,
        value_filter=_is_literal_secret_value,
    ),
)


# --------------------------------------------------------------------------
# Screening pipeline
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Candidate:
    """An accepted replacement, located in the original text.

    Attributes:
        start: Offset of the first replaced character.
        end: Offset one past the last replaced character.
        rule_id: Rule that claimed the span.
        line: 1-based line number of ``start`` in the original text.
    """

    start: int
    end: int
    rule_id: str
    line: int


def _located_value(
    match: re.Match[str], value_groups: tuple[str, ...]
) -> tuple[int, int, str] | None:
    """Return the ``(start, end, value)`` of a match's secret, if it has one.

    Arguments:
        match: A rule match.
        value_groups: Names of the groups that may hold the value; empty means
            the whole match.

    Returns:
        The offsets and the text of the first participating group, or ``None``
        when none participated.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if not value_groups:
        return match.start(), match.end(), match.group(0)
    for name in value_groups:
        if match.group(name) is None:
            continue
        return match.start(name), match.end(name), match.group(name)
    return None


def _iter_rule_matches(
    rule: _Rule, text: str
) -> Iterator[tuple[int, int, str]]:
    """Yield ``(start, end, value)`` for every match of ``rule`` in ``text``.

    Arguments:
        rule: The rule to apply.
        text: The whole decoded artefact.

    Returns:
        An iterator of absolute offsets and the captured value.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if rule.whole_text:
        if rule.prefilter and not any(n in text for n in rule.prefilter):
            return
        for match in rule.pattern.finditer(text):
            if rule.match_filter is not None and not rule.match_filter(match):
                continue
            located = _located_value(match, rule.value_groups)
            if located is not None:
                yield located
        return

    offset = 0
    for line in text.split("\n"):
        line_offset = offset
        offset += len(line) + 1
        if rule.needs_keyword and _KEYWORD_RE.search(line) is None:
            continue
        if rule.prefilter and not any(n in line for n in rule.prefilter):
            continue
        for match in rule.pattern.finditer(line):
            if rule.match_filter is not None and not rule.match_filter(match):
                continue
            located = _located_value(match, rule.value_groups)
            if located is None:
                continue
            start, end, value = located
            yield line_offset + start, line_offset + end, value


def _overlaps(
    start: int, end: int, spans: Sequence[tuple[int, int]]
) -> bool:
    """Return whether ``[start, end)`` shares a character with any span."""
    return any(start < other_end and other_start < end
               for other_start, other_end in spans)


def _is_acceptable(
    rule: _Rule,
    value: str,
    start: int,
    end: int,
    placeholder_spans: Sequence[tuple[int, int]],
) -> bool:
    """Return whether a candidate value should be replaced.

    Arguments:
        rule: The rule that matched.
        value: The captured value.
        start: Start offset of the replaced span.
        end: End offset of the replaced span.
        placeholder_spans: Spans of placeholders already in the text.

    Returns:
        ``False`` for an empty value, an existing placeholder, a span touching
        an existing placeholder, an allowlisted value, a value below the
        entropy floor, or a value its rule rejects.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if not value:
        return False
    if PLACEHOLDER_PATTERN.fullmatch(value):
        return False
    if _overlaps(start, end, placeholder_spans):
        return False
    if rule.allowlist_check:
        lowered = value.lower()
        if any(term in lowered for term in ALLOWLIST_TERMS):
            return False
    if rule.entropy_check and shannon_entropy(value) < ENTROPY_FLOOR:
        return False
    if rule.value_filter is not None and not rule.value_filter(value):
        return False
    return True


# Line breaks inside a replaced span, in either ending style, so the breaks a
# multi-line block covered are written back exactly as the source had them.
_LINE_BREAK_RE: re.Pattern[str] = re.compile(r"\r\n|[\r\n]")


def _replacement_text(text: str, candidate: _Candidate) -> str:
    """Return the text that takes the place of one accepted span.

    Arguments:
        text: The text the span was located in.
        candidate: The accepted span and the rule that claimed it.

    Returns:
        The ``[REDACTED:<rule-id>]`` placeholder followed by the line breaks
        the span covered, in order.  The placeholder therefore sits on the
        span's first line and every further line the span covered keeps its
        own terminator and any text that followed the span on it, so the
        artefact's line count and the line number of every line below the span
        are unchanged.  A span confined to one line yields the placeholder
        alone.  A block that ends the artefact on an unterminated last line
        closes with the placeholder as well, because that line has to keep
        content of its own to stay a line at all.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    placeholder = PLACEHOLDER_TEMPLATE.format(rule_id=candidate.rule_id)
    covered = text[candidate.start : candidate.end]
    breaks = "".join(
        match.group(0) for match in _LINE_BREAK_RE.finditer(covered)
    )
    unterminated_end = (
        candidate.end == len(text)
        and breaks != ""
        and not text.endswith(("\r", "\n"))
    )
    return placeholder + breaks + (placeholder if unterminated_end else "")


def _redact_text(text: str) -> tuple[str, list[Redaction]]:
    """Replace every accepted secret value in ``text`` with its placeholder.

    Arguments:
        text: The decoded artefact.

    Returns:
        The screened text -- identical to ``text`` when nothing was accepted --
        and the findings ordered by ``(line, rule_id)``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    placeholder_spans = [
        match.span() for match in _PLACEHOLDER_SCAN_RE.finditer(text)
    ]

    accepted: list[_Candidate] = []
    accepted_spans: list[tuple[int, int]] = []
    for rule in _RULES:
        for start, end, value in _iter_rule_matches(rule, text):
            if not _is_acceptable(
                rule, value, start, end, placeholder_spans
            ):
                continue
            if _overlaps(start, end, accepted_spans):
                continue
            accepted.append(
                _Candidate(
                    start=start,
                    end=end,
                    rule_id=rule.rule_id,
                    line=text.count("\n", 0, start) + 1,
                )
            )
            accepted_spans.append((start, end))

    if not accepted:
        return text, []

    accepted.sort(key=lambda candidate: candidate.start)
    parts: list[str] = []
    cursor = 0
    for candidate in accepted:
        parts.append(text[cursor : candidate.start])
        parts.append(_replacement_text(text, candidate))
        cursor = candidate.end
    parts.append(text[cursor:])

    seen: set[tuple[str, int]] = set()
    findings: list[Redaction] = []
    for candidate in sorted(accepted, key=lambda c: (c.line, c.rule_id)):
        key = (candidate.rule_id, candidate.line)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Redaction(
                rule_id=candidate.rule_id,
                line=candidate.line,
                placeholder=PLACEHOLDER_TEMPLATE.format(
                    rule_id=candidate.rule_id
                ),
            )
        )
    return "".join(parts), findings


def _binary_by_extension(name: str, raw: bytes) -> bool:
    """Return whether a binary-suffixed artefact holds non-text bytes.

    Arguments:
        name: The artefact path or filename, used for its suffix only.
        raw: The artefact bytes.

    Returns:
        ``True`` for a known binary suffix whose bytes are not valid UTF-8.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    if Path(name).suffix.lower() not in _BINARY_EXTENSIONS:
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def redact_bytes(name: str, data: bytes) -> tuple[bytes, list[Redaction]]:
    """Screen one artefact's bytes and replace secret values in place.

    Arguments:
        name: The artefact's path or filename, used for binary detection and
            for locating findings in reports.  It is never printed alongside a
            matched value.
        data: The artefact's bytes as retrieved.

    Returns:
        ``(redacted_bytes, findings)``.  Bytes with no finding come back
        byte-identical.  ``findings`` is ordered by ``(line, rule_id)`` and
        deduplicated on that pair.

    Raises:
        RedactionRefused: The artefact cannot be screened in full -- its bytes
            exceed ``SCREENING_CEILING_BYTES`` (reason
            ``"exceeds_screening_ceiling"``), or it is binary (reason
            ``"binary"``).  Refusal is decided before any replacement, and
            nothing is truncated.
        TypeError: ``data`` is not bytes.

    Deterministic: identical input yields identical bytes and findings.
    Touches neither the filesystem nor the network.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    raw = bytes(data)
    if len(raw) > SCREENING_CEILING_BYTES:
        raise RedactionRefused("exceeds_screening_ceiling")
    if b"\x00" in raw[:_BINARY_SNIFF_BYTES]:
        raise RedactionRefused("binary")
    if _binary_by_extension(name, raw):
        raise RedactionRefused("binary")

    text = raw.decode("utf-8", errors="surrogateescape")
    screened, findings = _redact_text(text)
    return screened.encode("utf-8", errors="surrogateescape"), findings



# --------------------------------------------------------------------------
# Command line interface
# --------------------------------------------------------------------------

_EXIT_OK: int = 0
_EXIT_REFUSED: int = 2

_CLI_EPILOG = """\
exit codes:
  0  the input was screened and the output written, whether or not any secret
     was found
  2  the input was unreadable, binary or above the screening ceiling, the
     output or report path was unwritable, or --output resolves to the --input
     path (this tool never writes in place)

output:
  With --output - the screened bytes are written to stdout and nothing else is
  printed there.  With --output PATH the bytes are written to PATH and stdout
  stays empty.  Input with no finding is written back byte-identical.

report:
  --report PATH writes a JSON object with keys "input", "bytes_in",
  "bytes_out", "screening_ceiling", "refused" (null or a reason) and
  "findings" (each {"rule_id", "line", "placeholder"}).  A matched secret
  value, or any digest of one, is never written anywhere.
"""


def _build_parser() -> argparse.ArgumentParser:
    """Return the argument parser for the command line interface.

    Arguments:
        None.

    Returns:
        A parser accepting ``--input``, ``--output`` and ``--report``.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    parser = argparse.ArgumentParser(
        prog="redact.py",
        description=(
            "Screen one artefact for secret values and replace each one with "
            "an opaque [REDACTED:<rule-id>] placeholder."
        ),
        epilog=_CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="PATH|-",
        help="Write the artefact to screen to PATH, or pass - to read stdin.",
    )
    parser.add_argument(
        "--output",
        required=True,
        metavar="PATH|-",
        help=(
            "Where the screened bytes go: a path, or - for stdout.  Must not "
            "resolve to the --input path."
        ),
    )
    parser.add_argument(
        "--report",
        default=None,
        metavar="PATH",
        help=(
            "Write a JSON summary of the run to PATH: input name, byte "
            "counts, screening ceiling, refusal reason and findings.  "
            "Default: no report is written."
        ),
    )
    return parser


def _report_payload(
    name: str,
    bytes_in: int,
    bytes_out: int,
    refused: str | None,
    findings: Sequence[Redaction],
) -> dict[str, object]:
    """Return the report object describing one run.

    Arguments:
        name: The input's name as reported (a path or ``<stdin>``).
        bytes_in: Size of the input in bytes.
        bytes_out: Size of the screened output in bytes; ``0`` on refusal.
        refused: Refusal reason, or ``None`` when screening completed.
        findings: Findings produced by the run.

    Returns:
        A JSON-serialisable dict carrying no matched value and no digest.

    Raises:
        Nothing.

    Touches neither the filesystem nor the network.
    """
    return {
        "input": name,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "screening_ceiling": SCREENING_CEILING_BYTES,
        "refused": refused,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "line": finding.line,
                "placeholder": finding.placeholder,
            }
            for finding in findings
        ],
    }


def _write_report(
    report_path: str | None, payload: dict[str, object]
) -> bool:
    """Write the run report, reporting failure on stderr.

    Arguments:
        report_path: Destination path, or ``None`` for no report.
        payload: The report object.

    Returns:
        ``True`` when no report was asked for or it was written, ``False``
        when the path could not be written.

    Raises:
        Nothing.

    Writes only the file named by ``report_path``; never touches the network.
    """
    if not report_path:
        return True
    try:
        Path(report_path).write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        print(
            f"redact: {report_path}: unwritable: {exc.strerror or exc}",
            file=sys.stderr,
        )
        return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line interface.

    Arguments:
        argv: Argument list; ``None`` reads ``sys.argv[1:]``.

    Returns:
        ``0`` when the input was screened and the output written, ``2`` when
        the run was refused.  Messages on stderr name a path and a reason and
        never a matched value.

    Raises:
        Nothing beyond argparse's own usage errors and :class:`SystemExit`.

    Reads the path given to ``--input`` (or stdin) and writes the paths named
    by ``--output`` and ``--report``; never touches the network, and never
    writes over its own input.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    input_arg: str = args.input
    output_arg: str = args.output
    report_arg: str | None = args.report

    if input_arg != "-" and output_arg != "-":
        try:
            input_target = Path(input_arg).resolve()
            same_target = Path(output_arg).resolve() == input_target
        except OSError:
            same_target = False
        if same_target:
            print(
                f"redact: refusing to write in place: {output_arg}",
                file=sys.stderr,
            )
            return _EXIT_REFUSED

    if input_arg == "-":
        name = "<stdin>"
        try:
            data = sys.stdin.buffer.read()
        except OSError as exc:
            print(
                f"redact: <stdin>: unreadable: {exc.strerror or exc}",
                file=sys.stderr,
            )
            _write_report(
                report_arg, _report_payload(name, 0, 0, "unreadable", [])
            )
            return _EXIT_REFUSED
    else:
        name = input_arg
        try:
            data = Path(input_arg).read_bytes()
        except OSError as exc:
            print(
                f"redact: {input_arg}: unreadable: {exc.strerror or exc}",
                file=sys.stderr,
            )
            _write_report(
                report_arg, _report_payload(name, 0, 0, "unreadable", [])
            )
            return _EXIT_REFUSED

    try:
        screened, findings = redact_bytes(name, data)
    except RedactionRefused as exc:
        print(
            f"redact: {name}: refused: {exc.reason}",
            file=sys.stderr,
        )
        _write_report(
            report_arg, _report_payload(name, len(data), 0, exc.reason, [])
        )
        return _EXIT_REFUSED

    if output_arg == "-":
        try:
            sys.stdout.buffer.write(screened)
            sys.stdout.buffer.flush()
        except OSError as exc:
            print(
                f"redact: <stdout>: unwritable: {exc.strerror or exc}",
                file=sys.stderr,
            )
            return _EXIT_REFUSED
    else:
        try:
            Path(output_arg).write_bytes(screened)
        except OSError as exc:
            print(
                f"redact: {output_arg}: unwritable: {exc.strerror or exc}",
                file=sys.stderr,
            )
            return _EXIT_REFUSED

    payload = _report_payload(name, len(data), len(screened), None, findings)
    if not _write_report(report_arg, payload):
        return _EXIT_REFUSED
    return _EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
