#!/usr/bin/env python3
"""Behavioural tests for ``tools/redact.py``.

Every redaction rule in the module's rule set is exercised twice: a fixture
that must match and be replaced by its ``[REDACTED:<rule-id>]`` placeholder,
and a near miss that must be left byte-identical.  The filters that decide
whether a matched value is a secret -- the Shannon-entropy floor, the
allowlist, variable and identifier references, the parenthesis boundary of an
unquoted value, existing placeholders -- are covered the same way.

Secret-shaped fixtures are assembled at run time from fragments, so no
committed file contains a secret-shaped literal.  Fragments a line-oriented
scan would join across quotes are split over separate lines for that reason, so
a search for a provider prefix, a key-block banner or a bearer value finds
nothing here.  Every must-match case also asserts the guarantees the module
makes: the value never survives in the screened bytes and never appears in a
finding, its placeholder or a manifest record.

Two fixtures are shaped differently from the illustrative fragments in the
plan, and the difference is recorded here rather than hidden behind a weaker
assertion:

* The AWS allowlist case the plan gives as ``AKIA`` + ``EXAMPLE`` +
  ``PLACEHOLDER`` is 22 characters, while the pattern fixes the body at exactly
  16 -- the trailing lookahead rejects a 17th alphanumeric.  The allowlist case
  therefore uses a 16-character body containing ``EXAMPLE``, which is the only
  shape in which the allowlist itself decides the outcome; the plan's longer
  literal is kept as a separate length near miss.
* ``Bearer `` + ``short`` is shorter than the rule's 16-character value floor,
  so it never reaches the entropy check.  A long, low-entropy value is the case
  that exercises the floor for that rule.

Run with ``python3 -m unittest discover -s tests`` from the repository root.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import redact  # noqa: E402

TOOL_PATH = REPO_ROOT / "tools" / "redact.py"


# ---------------------------------------------------------------------------
# Fixture fragments.  Values are joined at run time; none is a literal above.
# ---------------------------------------------------------------------------

def _join(*parts: str) -> str:
    """Return the concatenation of fragments that form one fixture value."""
    return "".join(parts)


AWS_ACCESS_KEY_ID = _join("AKIA", "Z7Q4", "M2X9", "P1R6", "T3W8")
AWS_SESSION_KEY_ID = _join("ASIA", "Q4M2", "X9P1", "R6T3", "W8Z7")
AWS_ALLOWLISTED_KEY_ID = _join("AKIA", "EXAMPLE", "123456789")
AWS_BODY_WITHOUT_PREFIX = _join("Z7Q4", "M2X9", "P1R6", "T3W8")
GOOGLE_API_KEY = _join("AIza", "SyC9x2Kq7", "Lm4Np8Rt3", "Vw6Yz1Ab5", "Cd0Ef2Gh")
GOOGLE_ALLOWLISTED_KEY = _join(
    "AIza", "example", "SyC9x2Kq7", "Lm4Np8Rt3", "Vw6Yz1Ab5", "C"
)
GITHUB_TOKEN = _join(
    "ghp_", "aB3dE5fG7", "hI9jK1lM3n", "OpQ5rS7tU9", "vW1xY3z5"
)
GITHUB_UNKNOWN_PREFIX = _join(
    "ghx_", "aB3dE5fG7", "hI9jK1lM3n", "OpQ5rS7tU9", "vW1xY3z5"
)
GITHUB_ALLOWLISTED_TOKEN = _join("ghp_", "example", "9Kx2Lm4Np6Qr8St")
GITLAB_TOKEN = _join("glpat-", "xK9mQ2pR7", "tV4wZ8nB3", "cF6hJ1")
SK_KEY = _join("sk_", "live_", "9fK2Lm4Np6", "Qr8St0Uv2Wx", "4Yz6Ab8C")
SK_DASH_KEY = _join("sk-", "Z7QR4TLM9XW2B6NPqRstUvWxYz12")
SLACK_BODY = _join("1234567890", "AbCdEfGhIj")
SLACK_TOKEN = _join("xox", "b-", SLACK_BODY)
SLACK_USER_TOKEN = _join("xox", "p-", SLACK_BODY)
SLACK_UNKNOWN_PREFIX = _join("xox", "z-", SLACK_BODY)
BEARER_TOKEN = _join(
    "t9Kx", "2Lm4", "Np6Q", "r8St", "0Uv2", "Wx4Y", "z6Ab", "8Cd"
)
JWT_HEADER = _join("eyJ", "hbGciOiJIUzI1NiIs", "InR5cCI6IkpXVCJ9")
JWT_PAYLOAD = _join(
    "eyJ", "zdWIiOiIxMjM0", "NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"
)
JWT_SIGNATURE = _join("SflKxwRJ", "SM6KKiJm", "_bWcLoJ5")
JWT_VALUE = _join(JWT_HEADER, ".", JWT_PAYLOAD, ".", JWT_SIGNATURE)
FOREIGN_JWT_HEADER = _join("XfJ", "hbGciOiJIUzI1NiIs", "InR5cCI6IkpXVCJ9")
FOREIGN_JWT_VALUE = _join(
    FOREIGN_JWT_HEADER, ".", JWT_PAYLOAD, ".", JWT_SIGNATURE
)
URI_PASSWORD = _join("Sup3r", "S3cret", "P4ssw0rd")
WEBHOOK_TOKEN = _join("Th8K", "b2Qm", "X9pR", "7tVw", "4zNc", "6yFj")
ASSIGNMENT_VALUE = _join("q8Vx", "2Nm5", "Kp7Rt", "4Wz9Ab")
ALLOWLIST_SUFFIX = _join("9Kx2L", "m4Np6", "Qr8St", "7UvW")
KEY_BODY = _join("MIIEow", "IBAAKCAQEA", "7Vx9Qm2Kp4Rt8Wz3")
PUBLIC_KEY_BODY = _join("MIIBIjAN", "BgkqhkiG9", "w0BAQEFAA", "OCAQ8A")


def private_key_banner(label: str) -> str:
    """Return the BEGIN line of an RFC 7468 block for ``label``."""
    return _join("-----BEGIN ", label, "-----")


def private_key_end(label: str) -> str:
    """Return the END line of an RFC 7468 block for ``label``."""
    return _join("-----END ", label, "-----")


def private_key_block(label: str) -> str:
    """Return an RFC 7468 private-key block for ``label``."""
    return _join(
        private_key_banner(label), "\n",
        KEY_BODY, "\n",
        private_key_end(label),
    )


def screen(
    text: str, name: str = "fixture.txt"
) -> tuple[str, list[redact.Redaction]]:
    """Redact ``text`` and return the decoded output and its findings."""
    screened, findings = redact.redact_bytes(name, text.encode("utf-8"))
    return screened.decode("utf-8"), findings


# One must-match fixture per rule id: (rule_id, text, matched value).  Used for
# the placeholder, leakage and idempotence checks, which have to hold for every
# rule the module ships rather than for a sample of them.
MUST_MATCH_FIXTURES: tuple[tuple[str, str, str], ...] = (
    (
        "private-key-block",
        _join("before\n", private_key_block("RSA PRIVATE KEY"), "\nafter\n"),
        KEY_BODY,
    ),
    (
        "aws-access-key-id",
        _join("aws_access_key_id = ", AWS_ACCESS_KEY_ID, "\n"),
        AWS_ACCESS_KEY_ID,
    ),
    (
        "google-api-key",
        _join("api_key=", GOOGLE_API_KEY, "\n"),
        GOOGLE_API_KEY,
    ),
    ("github-token", _join("GH_TOKEN=", GITHUB_TOKEN, "\n"), GITHUB_TOKEN),
    ("gitlab-token", _join("token: ", GITLAB_TOKEN, "\n"), GITLAB_TOKEN),
    ("sk-key", _join("STRIPE=", SK_KEY, "\n"), SK_KEY),
    ("slack-token", _join("SLACK=", SLACK_TOKEN, "\n"), SLACK_TOKEN),
    (
        "bearer-token",
        _join("Authorization: Bearer ", BEARER_TOKEN, "\n"),
        BEARER_TOKEN,
    ),
    ("jwt", _join("token=", JWT_VALUE, "\n"), JWT_VALUE),
    (
        "uri-userinfo-password",
        _join(
            "DATABASE_URL=postgres://svcuser:", URI_PASSWORD,
            "@db.internal:5432/app\n",
        ),
        URI_PASSWORD,
    ),
    (
        "webhook-token-url",
        _join(
            "WEBHOOK=https://hooks.slack.com/services/", "T00000", "/",
            "B00000", "/", WEBHOOK_TOKEN, "\n",
        ),
        WEBHOOK_TOKEN,
    ),
    (
        "assignment-secret",
        _join("DB_PASSWORD=", ASSIGNMENT_VALUE, "\n"),
        ASSIGNMENT_VALUE,
    ),
)


class RedactionTestCase(unittest.TestCase):
    """Shared assertions for a must-match and a must-not-match case."""

    def assertRedacted(
        self,
        text: str,
        value: str,
        rule_id: str,
        name: str = "fixture.txt",
    ) -> tuple[str, list[redact.Redaction]]:
        """Assert ``value`` is replaced by ``[REDACTED:<rule_id>]``."""
        screened, findings = screen(text, name)
        placeholder = redact.PLACEHOLDER_TEMPLATE.format(rule_id=rule_id)
        self.assertNotIn(value, screened)
        self.assertIn(placeholder, screened)
        self.assertIn(rule_id, [finding.rule_id for finding in findings])
        for finding in findings:
            self.assertEqual(
                finding.placeholder,
                redact.PLACEHOLDER_TEMPLATE.format(rule_id=finding.rule_id),
            )
            self.assertNotIn(value, finding.placeholder)
            self.assertNotIn(value, repr(finding))
            record = finding.as_record("team-a/repo-b", "conf/app.env")
            self.assertEqual(
                sorted(record),
                ["line", "path", "placeholder", "repository_id", "rule_id"],
            )
            self.assertNotIn(value, json.dumps(record, sort_keys=True))
        return screened, findings

    def assertUntouched(
        self, text: str, name: str = "fixture.txt"
    ) -> list[redact.Redaction]:
        """Assert no finding fires and the bytes come back identical."""
        screened, findings = screen(text, name)
        self.assertEqual(findings, [])
        self.assertEqual(screened, text)
        return findings


class TestProviderPrefixRules(RedactionTestCase):
    """Provider-prefixed key rules: a must-match and a near miss each."""

    def test_aws_access_key_id(self) -> None:
        screened, _ = self.assertRedacted(
            _join("aws_access_key_id = ", AWS_ACCESS_KEY_ID, "\n"),
            AWS_ACCESS_KEY_ID,
            "aws-access-key-id",
        )
        self.assertEqual(
            screened,
            "aws_access_key_id = [REDACTED:aws-access-key-id]\n",
        )

    def test_aws_session_key_id(self) -> None:
        self.assertRedacted(
            _join("key=", AWS_SESSION_KEY_ID, "\n"),
            AWS_SESSION_KEY_ID,
            "aws-access-key-id",
        )

    def test_aws_near_miss_lowercase_body(self) -> None:
        text = _join("value=", "AKIA", "z7q4m2x9p1r6t3w8", "\n")
        self.assertUntouched(text)

    def test_aws_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value=", "AKIA", "Z7Q4M2X9", "\n"))

    def test_aws_near_miss_allowlisted_body(self) -> None:
        self.assertEqual(len(AWS_ALLOWLISTED_KEY_ID), 20)
        self.assertGreaterEqual(
            redact.shannon_entropy(AWS_ALLOWLISTED_KEY_ID[4:]),
            redact.ENTROPY_FLOOR,
        )
        self.assertUntouched(_join("value=", AWS_ALLOWLISTED_KEY_ID, "\n"))

    def test_aws_near_miss_plan_example_length(self) -> None:
        # The plan's own allowlist example: 22 characters, rejected because the
        # pattern fixes the body at exactly 16 before the allowlist is reached.
        longer = _join("AKIA", "EXAMPLE", "PLACEHOLDER")
        self.assertEqual(len(longer), 22)
        self.assertUntouched(_join("value=", longer, "\n"))

    def test_aws_near_miss_body_without_prefix(self) -> None:
        self.assertEqual(len(AWS_BODY_WITHOUT_PREFIX), 16)
        self.assertUntouched(_join(AWS_BODY_WITHOUT_PREFIX, "\n"))

    def test_google_api_key(self) -> None:
        self.assertEqual(len(GOOGLE_API_KEY), 39)
        self.assertRedacted(
            _join("api_key=", GOOGLE_API_KEY, "\n"),
            GOOGLE_API_KEY,
            "google-api-key",
        )

    def test_google_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value=", "AIza", "SyC9x2Kq7", "\n"))

    def test_google_near_miss_allowlisted_key(self) -> None:
        self.assertEqual(len(GOOGLE_ALLOWLISTED_KEY), 39)
        self.assertGreaterEqual(
            redact.shannon_entropy(GOOGLE_ALLOWLISTED_KEY[4:]),
            redact.ENTROPY_FLOOR,
        )
        self.assertUntouched(_join("value=", GOOGLE_ALLOWLISTED_KEY, "\n"))

    def test_github_token(self) -> None:
        self.assertRedacted(
            _join("GH_TOKEN=", GITHUB_TOKEN, "\n"),
            GITHUB_TOKEN,
            "github-token",
        )

    def test_github_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value=", "ghp_", "shortABC", "\n"))

    def test_github_near_miss_unknown_prefix(self) -> None:
        # Bare text, so only the github rule can claim the value: the prefix
        # set is the rule's own, and an unknown one is not a github token.
        self.assertUntouched(_join("opaque ", GITHUB_UNKNOWN_PREFIX, "\n"))

    def test_github_near_miss_allowlisted_body(self) -> None:
        self.assertGreaterEqual(
            redact.shannon_entropy(GITHUB_ALLOWLISTED_TOKEN),
            redact.ENTROPY_FLOOR,
        )
        self.assertUntouched(
            _join("GH_TOKEN=", GITHUB_ALLOWLISTED_TOKEN, "\n")
        )

    def test_gitlab_token(self) -> None:
        self.assertRedacted(
            _join("token: ", GITLAB_TOKEN, "\n"),
            GITLAB_TOKEN,
            "gitlab-token",
        )

    def test_gitlab_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value: ", "glpat-", "tooShort", "\n"))

    def test_sk_key(self) -> None:
        self.assertRedacted(
            _join("STRIPE=", SK_KEY, "\n"),
            SK_KEY,
            "sk-key",
        )

    def test_sk_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("STRIPE=", "sk-", "short12345", "\n"))

    def test_sk_dash_key(self) -> None:
        screened, _ = self.assertRedacted(
            _join("STRIPE=", SK_DASH_KEY, "\n"),
            SK_DASH_KEY,
            "sk-key",
        )
        self.assertEqual(screened, "STRIPE=[REDACTED:sk-key]\n")

    def test_sk_near_miss_inside_ordinary_word(self) -> None:
        # The value clears the length and entropy floors, so the lookbehind is
        # the only thing keeping a word such as task-... out of the rule.
        self.assertGreaterEqual(
            redact.shannon_entropy(SK_DASH_KEY[3:]),
            redact.ENTROPY_FLOOR,
        )
        self.assertUntouched(_join("task-", SK_DASH_KEY[3:], "\n"))

    def test_slack_token(self) -> None:
        self.assertRedacted(
            _join("SLACK=", SLACK_TOKEN, "\n"),
            SLACK_TOKEN,
            "slack-token",
        )

    def test_slack_user_token(self) -> None:
        screened, _ = self.assertRedacted(
            _join("SLACK=", SLACK_USER_TOKEN, "\n"),
            SLACK_USER_TOKEN,
            "slack-token",
        )
        self.assertEqual(screened, "SLACK=[REDACTED:slack-token]\n")

    def test_slack_near_miss_unknown_prefix(self) -> None:
        self.assertUntouched(
            _join("SLACK=", SLACK_UNKNOWN_PREFIX, "\n")
        )

    def test_slack_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("SLACK=", "xox", "b-", "short", "\n"))


class TestStructuralRules(RedactionTestCase):
    """Structural rules: private keys, bearer tokens, JWTs, URIs, webhooks."""

    def test_private_key_block_rsa(self) -> None:
        block = private_key_block("RSA PRIVATE KEY")
        text = _join("before\n", block, "\nafter\n")
        screened, _ = self.assertRedacted(
            text, KEY_BODY, "private-key-block"
        )
        self.assertTrue(screened.startswith("before\n"))
        self.assertTrue(screened.endswith("\nafter\n"))
        self.assertEqual(
            screened,
            "before\n[REDACTED:private-key-block]\n\n\nafter\n",
        )

    def test_private_key_block_keeps_line_numbers(self) -> None:
        # The screened artefact has the source's line count, so a narrative
        # citation naming a line below the block still finds that line: the
        # placeholder takes the block's first line and its remaining lines stay
        # empty rather than collapsing.
        head = [f"head {n:02d}" for n in range(1, 10)]
        tail = [f"tail {n:02d}" for n in range(13, 61)]
        lines = [*head, private_key_block("RSA PRIVATE KEY"), *tail]
        text = "\n".join(lines) + "\n"
        screened, findings = self.assertRedacted(
            text, KEY_BODY, "private-key-block"
        )
        source_lines = text.splitlines()
        screened_lines = screened.splitlines()
        self.assertEqual(len(source_lines), 60)
        self.assertEqual(len(screened_lines), len(source_lines))
        self.assertEqual(screened_lines[:9], head)
        self.assertEqual(
            screened_lines[9:12],
            ["[REDACTED:private-key-block]", "", ""],
        )
        self.assertEqual(screened_lines[12:], tail)
        self.assertEqual(
            [(finding.rule_id, finding.line) for finding in findings],
            [("private-key-block", 10)],
        )

    def test_private_key_block_preserves_crlf_line_endings(self) -> None:
        # Line endings are never normalised: a block written with CRLF keeps
        # CRLF on the lines it covered.
        block = private_key_block("RSA PRIVATE KEY").replace("\n", "\r\n")
        text = _join("before\r\n", block, "\r\nafter\r\n")
        screened, _ = self.assertRedacted(
            text, KEY_BODY, "private-key-block"
        )
        self.assertEqual(
            screened,
            "before\r\n[REDACTED:private-key-block]\r\n\r\n\r\nafter\r\n",
        )

    def test_private_key_block_at_unterminated_end_keeps_lines(self) -> None:
        # A block that runs to the end of an artefact whose last line carries
        # no terminator still leaves the source's line count: its last line
        # closes with the placeholder, because an empty unterminated line is
        # not a line and a citation of it would fall past the end.
        text = _join("before\n", private_key_block("RSA PRIVATE KEY"))
        screened, _ = self.assertRedacted(
            text, KEY_BODY, "private-key-block"
        )
        self.assertEqual(len(text.splitlines()), 4)
        self.assertEqual(len(screened.splitlines()), 4)
        self.assertEqual(
            screened,
            "before\n[REDACTED:private-key-block]\n\n"
            "[REDACTED:private-key-block]",
        )

    def test_private_key_block_variants(self) -> None:
        for label in (
            "PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ):
            with self.subTest(label=label):
                self.assertRedacted(
                    private_key_block(label), KEY_BODY, "private-key-block"
                )

    def test_private_key_near_miss_unterminated(self) -> None:
        text = _join(
            private_key_banner("RSA PRIVATE KEY"), "\n", KEY_BODY, "\n"
        )
        self.assertUntouched(text)

    def test_private_key_near_miss_label_mismatch(self) -> None:
        text = _join(
            private_key_banner("RSA PRIVATE KEY"), "\n", KEY_BODY, "\n",
            private_key_end("EC PRIVATE KEY"),
        )
        self.assertUntouched(text)

    def test_private_key_near_miss_public_key_block(self) -> None:
        text = _join(
            private_key_banner("PUBLIC KEY"), "\n", PUBLIC_KEY_BODY, "\n",
            private_key_end("PUBLIC KEY"), "\n",
        )
        self.assertUntouched(text)

    def test_private_key_near_miss_prose_mention(self) -> None:
        self.assertUntouched(
            "The private key lives in the vault under ops/keys.\n"
        )

    def test_bearer_token(self) -> None:
        screened, _ = self.assertRedacted(
            _join("Authorization: Bearer ", BEARER_TOKEN, "\n"),
            BEARER_TOKEN,
            "bearer-token",
        )
        self.assertEqual(
            screened,
            "Authorization: Bearer [REDACTED:bearer-token]\n",
        )

    def test_bearer_near_miss_too_short(self) -> None:
        self.assertUntouched("Authorization: Bearer short\n")

    def test_bearer_near_miss_below_entropy_floor(self) -> None:
        # Long enough for the pattern, too repetitive for the entropy floor.
        value = "a" * 20
        self.assertLess(redact.shannon_entropy(value), redact.ENTROPY_FLOOR)
        self.assertUntouched(_join("Authorization: Bearer ", value, "\n"))

    def test_bearer_near_miss_prose_word(self) -> None:
        self.assertUntouched("The bearer of this note is unknown.\n")
        self.assertUntouched(
            _join("Bearer ", "authentication", " is required.\n")
        )

    def test_jwt(self) -> None:
        self.assertGreaterEqual(len(JWT_VALUE), 48)
        screened, _ = self.assertRedacted(
            _join("token=", JWT_VALUE, "\n"), JWT_VALUE, "jwt"
        )
        self.assertEqual(screened, "token=[REDACTED:jwt]\n")

    def test_jwt_near_miss_below_length_floor(self) -> None:
        short_jwt = _join("eyJ", "hbGciO", ".", "eyJ", "zdWIi", ".", "c2lnbmF0")
        self.assertLess(len(short_jwt), 48)
        self.assertUntouched(_join("value=", short_jwt, "\n"))

    def test_jwt_near_miss_foreign_header(self) -> None:
        # Same shape and length, but the header does not begin with eyJ.
        self.assertGreaterEqual(len(FOREIGN_JWT_VALUE), 48)
        self.assertUntouched(_join("header ", FOREIGN_JWT_VALUE, "\n"))

    def test_uri_userinfo_password(self) -> None:
        text = _join(
            "DATABASE_URL=postgres://svcuser:", URI_PASSWORD,
            "@db.internal:5432/app\n",
        )
        screened, findings = self.assertRedacted(
            text, URI_PASSWORD, "uri-userinfo-password"
        )
        self.assertEqual(
            screened,
            "DATABASE_URL=postgres://svcuser:"
            "[REDACTED:uri-userinfo-password]@db.internal:5432/app\n",
        )
        self.assertEqual(
            findings[0].as_record("team-a/repo-b", "conf/app.env")["line"], 1
        )

    def test_uri_near_miss_no_password(self) -> None:
        self.assertUntouched("postgres://svcuser@db.internal:5432/app\n")

    def test_uri_near_miss_no_userinfo(self) -> None:
        self.assertUntouched("postgres://db.internal:5432/app\n")

    def test_uri_near_miss_variable_reference(self) -> None:
        self.assertUntouched(
            _join(
                "postgres://svcuser:", "${", "DB_PASSWORD", "}",
                "@db.internal:5432/app\n",
            )
        )

    def test_webhook_token_url(self) -> None:
        url = _join(
            "https://hooks.slack.com/services/", "T00000", "/", "B00000",
            "/", WEBHOOK_TOKEN,
        )
        screened, _ = self.assertRedacted(
            _join("WEBHOOK=", url, "\n"), WEBHOOK_TOKEN, "webhook-token-url"
        )
        self.assertNotIn(WEBHOOK_TOKEN, screened)
        self.assertIn("hooks.slack.com", screened)

    def test_webhook_near_miss_short_token(self) -> None:
        self.assertUntouched(
            _join(
                "https://hooks.slack.com/services/", "T00000", "/",
                "B00000", "/", "short", "\n",
            )
        )

    def test_webhook_near_miss_plain_url(self) -> None:
        self.assertUntouched(
            "see https://example.test/docs for details\n"
        )


class TestAssignmentRule(RedactionTestCase):
    """The assignment rule across .env, YAML, JSON, TOML, properties and INI."""

    def test_env_assignment(self) -> None:
        screened, _ = self.assertRedacted(
            _join("DATABASE_PASSWORD=", ASSIGNMENT_VALUE, "\n"),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )
        self.assertEqual(
            screened, "DATABASE_PASSWORD=[REDACTED:assignment-secret]\n"
        )

    def test_yaml_assignment(self) -> None:
        screened, _ = self.assertRedacted(
            _join("api_key: ", ASSIGNMENT_VALUE, "\n"),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )
        self.assertEqual(screened, "api_key: [REDACTED:assignment-secret]\n")

    def test_json_assignment(self) -> None:
        screened, _ = self.assertRedacted(
            _join('  "auth_token": "', ASSIGNMENT_VALUE, '",\n'),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )
        self.assertEqual(
            screened, '  "auth_token": "[REDACTED:assignment-secret]",\n'
        )

    def test_toml_assignment(self) -> None:
        self.assertRedacted(
            _join("client_secret = '", ASSIGNMENT_VALUE, "'\n"),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )

    def test_properties_assignment(self) -> None:
        self.assertRedacted(
            _join("db.passwd: ", ASSIGNMENT_VALUE, "\n"),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )

    def test_ini_assignment(self) -> None:
        self.assertRedacted(
            _join("conn_string = ", ASSIGNMENT_VALUE, "\n"),
            ASSIGNMENT_VALUE,
            "assignment-secret",
        )

    def test_flow_collection_scalar(self) -> None:
        """A YAML flow-collection scalar is redacted, brackets kept."""
        cases = (
            (
                _join("allowed_tokens: [", ASSIGNMENT_VALUE, ", other]\n"),
                _join(
                    "allowed_tokens: [[REDACTED:assignment-secret]",
                    ", other]\n",
                ),
            ),
            (
                _join("secrets: {api_key: ", ASSIGNMENT_VALUE, "}\n"),
                _join(
                    "secrets: {api_key: ",
                    "[REDACTED:assignment-secret]}\n",
                ),
            ),
            (
                _join(
                    "environment: {DB_PASSWORD: ", ASSIGNMENT_VALUE,
                    ", DB_USER: app}\n",
                ),
                _join(
                    "environment: {DB_PASSWORD: ",
                    "[REDACTED:assignment-secret], DB_USER: app}\n",
                ),
            ),
            (
                _join("API_TOKEN=", ASSIGNMENT_VALUE, "]\n"),
                "API_TOKEN=[REDACTED:assignment-secret]]\n",
            ),
            (
                _join('secrets: {api_key: "', ASSIGNMENT_VALUE, '"}\n'),
                _join(
                    'secrets: {api_key: "',
                    '[REDACTED:assignment-secret]"}\n',
                ),
            ),
            (
                _join("allowed_tokens: [ ", ASSIGNMENT_VALUE, " ]\n"),
                "allowed_tokens: [ [REDACTED:assignment-secret] ]\n",
            ),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertGreaterEqual(
                    redact.shannon_entropy(ASSIGNMENT_VALUE),
                    redact.ENTROPY_FLOOR,
                )
                screened, _ = self.assertRedacted(
                    text, ASSIGNMENT_VALUE, "assignment-secret"
                )
                self.assertEqual(screened, expected)

    def test_colon_boundary(self) -> None:
        """A value ending in a colon redacts; a nested mapping's key does not.

        A token that ends in ``:`` and is followed by more text on the line is
        the key of a nested mapping, so the outer assignment leaves it for the
        inner key's own match; a token ending in ``:`` at end of line or before
        a comment is the value, and the colon goes with it.
        """
        cases = (
            (
                _join("DB_PASSWORD=", ASSIGNMENT_VALUE, ":\n"),
                "DB_PASSWORD=[REDACTED:assignment-secret]\n",
            ),
            (
                _join("api_key: ", ASSIGNMENT_VALUE, ": # note\n"),
                "api_key: [REDACTED:assignment-secret] # note\n",
            ),
            (
                _join("secrets: {api_key : ", ASSIGNMENT_VALUE, "}\n"),
                "secrets: {api_key : [REDACTED:assignment-secret]}\n",
            ),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                screened, _ = self.assertRedacted(
                    text, ASSIGNMENT_VALUE, "assignment-secret"
                )
                self.assertEqual(screened, expected)


    def test_quoted_keyword_argument_value(self) -> None:
        """A quoted keyword argument in source code is still redacted."""
        bracketed = _join("q8Vx", "2Nm5", "(", "Kp7Rt", "4Wz9Ab")
        cases = (
            ('client = Client(api_key="', '")\n', ASSIGNMENT_VALUE),
            ('client = Client(api_key="', '")\n', bracketed),
            ("conn = Connector(secret='", "')\n", ASSIGNMENT_VALUE),
        )
        for prefix, suffix, value in cases:
            with self.subTest(value=value):
                self.assertGreaterEqual(
                    redact.shannon_entropy(value), redact.ENTROPY_FLOOR
                )
                screened, _ = self.assertRedacted(
                    _join(prefix, value, suffix),
                    value,
                    "assignment-secret",
                )
                self.assertEqual(
                    screened,
                    _join(prefix, "[REDACTED:assignment-secret]", suffix),
                )

    def test_every_keyword_selects_the_assignment_rule(self) -> None:
        cases = (
            ("secret", "client_secret"),
            ("token", "refresh_token"),
            ("key", "api_key"),
            ("passw", "db_password"),
            ("cred", "db_credentials"),
            ("auth", "auth_header"),
            ("dsn", "sentry_dsn"),
            ("conn", "conn_string"),
        )
        for keyword, key in cases:
            with self.subTest(keyword=keyword):
                self.assertIn(keyword, key)
                self.assertGreaterEqual(
                    redact.shannon_entropy(ASSIGNMENT_VALUE),
                    redact.ENTROPY_FLOOR,
                )
                self.assertRedacted(
                    _join(key, " = ", ASSIGNMENT_VALUE, "\n"),
                    ASSIGNMENT_VALUE,
                    "assignment-secret",
                )

    def test_near_miss_key_without_keyword(self) -> None:
        self.assertUntouched(_join("app_name = ", ASSIGNMENT_VALUE, "\n"))

    def test_near_miss_region_high_entropy_value(self) -> None:
        # The value would clear the entropy floor; the key is what decides.
        self.assertGreaterEqual(
            redact.shannon_entropy(ASSIGNMENT_VALUE), redact.ENTROPY_FLOOR
        )
        self.assertUntouched(_join("region = ", ASSIGNMENT_VALUE, "\n"))

    def test_near_miss_variable_reference(self) -> None:
        self.assertUntouched(
            _join("DATABASE_PASSWORD=", "${", "DB_PASSWORD", "}\n")
        )

    def test_near_miss_identifier_reference(self) -> None:
        self.assertUntouched(
            _join("API_KEY=", "APP_", "SECRET_", "TOKEN_", "NAME\n")
        )

    def test_near_miss_dotted_config_key(self) -> None:
        self.assertUntouched("secret_key = app.config.secret\n")

    def test_near_miss_allowlisted_value(self) -> None:
        self.assertUntouched(
            _join("API_TOKEN=", "changeme", "-in-production-9f2\n")
        )

    def test_near_miss_below_entropy_floor(self) -> None:
        self.assertUntouched(_join("DB_PASSWORD=", "a" * 24, "\n"))

    def test_near_miss_source_code_expression(self) -> None:
        """Python call, index and argument syntax is code, not a secret.

        The captured text clears the entropy floor in every case; the
        parenthesis cutting or following the unquoted token is what decides.
        """
        shapes = (
            "credential_source=sanitise_field(credential_source, 120),\n",
            "report.external_keys = extract_external_config_keys(\n",
            "for artefact in sorted(artefacts, key=_artefact_sort_key):\n",
            'token = os.environ.get(variable_name, "")\n',
            "key = (candidate.rule_id, candidate.line)\n",
            "connection_evidence = sorted(set(self.connection_evidence))\n",
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertUntouched(shape)

    def test_near_miss_collection_unpack(self) -> None:
        """A Python unpack inside a collection is code, not a scalar.

        Each captured token clears the entropy floor, and the `{` would
        otherwise be consumed as a flow-collection opener; an unpack opening
        with `*` right inside a collection is what decides.
        """
        shapes = (
            "            keywords = {**func.keywords, **keywords}\n",
            "    tokens = {**opts.envValues, **overrides}\n",
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertUntouched(shape)


class TestRulePrecedence(RedactionTestCase):
    """The most specific rule names a value an assignment also covers."""

    def test_github_token_named_by_provider_rule(self) -> None:
        _, findings = self.assertRedacted(
            _join("GITHUB_TOKEN=", GITHUB_TOKEN, "\n"),
            GITHUB_TOKEN,
            "github-token",
        )
        self.assertEqual(
            [finding.rule_id for finding in findings], ["github-token"]
        )

    def test_aws_key_named_by_provider_rule(self) -> None:
        _, findings = self.assertRedacted(
            _join("aws_secret_access_key = ", AWS_ACCESS_KEY_ID, "\n"),
            AWS_ACCESS_KEY_ID,
            "aws-access-key-id",
        )
        self.assertEqual(
            [finding.rule_id for finding in findings], ["aws-access-key-id"]
        )


class TestGuarantees(RedactionTestCase):
    """Guarantees the module states: no value retained, idempotence, refusal."""

    def test_line_number_reported(self) -> None:
        text = _join(
            "first\n", "second\n", "DB_PASSWORD=", ASSIGNMENT_VALUE, "\n"
        )
        _, findings = screen(text)
        self.assertEqual([finding.line for finding in findings], [3])

    def test_no_value_in_findings_for_every_rule(self) -> None:
        cases = (
            (_join("id=", AWS_ACCESS_KEY_ID), AWS_ACCESS_KEY_ID),
            (_join("k=", GOOGLE_API_KEY), GOOGLE_API_KEY),
            (_join("t=", GITHUB_TOKEN), GITHUB_TOKEN),
            (_join("t=", SLACK_TOKEN), SLACK_TOKEN),
            (_join("Bearer ", BEARER_TOKEN), BEARER_TOKEN),
            (_join("t=", JWT_VALUE), JWT_VALUE),
            (_join("DB_PASSWORD=", ASSIGNMENT_VALUE), ASSIGNMENT_VALUE),
        )
        for text, value in cases:
            with self.subTest(value_kind=type(value).__name__, text=text[:12]):
                screened, findings = screen(text)
                self.assertTrue(findings)
                self.assertNotIn(value, screened)
                for finding in findings:
                    self.assertNotIn(value, repr(finding))

    def test_idempotent_second_pass(self) -> None:
        text = _join(
            "DB_PASSWORD=", ASSIGNMENT_VALUE, "\n",
            "token=", GITHUB_TOKEN, "\n",
            "url=postgres://u:", URI_PASSWORD, "@h:5432/d\n",
        )
        first, first_findings = redact.redact_bytes("a.env", text.encode())
        self.assertTrue(first_findings)
        second, second_findings = redact.redact_bytes("a.env", first)
        self.assertEqual(second_findings, [])
        self.assertEqual(second, first)

    def test_existing_placeholder_not_redacted_again(self) -> None:
        text = "DB_PASSWORD=[REDACTED:assignment-secret]\n"
        self.assertUntouched(text)

    def test_clean_bytes_returned_identical(self) -> None:
        clean = b"line one\r\nline two without newline"
        screened, findings = redact.redact_bytes("plain.txt", clean)
        self.assertEqual(findings, [])
        self.assertEqual(screened, clean)

    def test_non_utf8_text_round_trips(self) -> None:
        raw = b"caf\xe9 plain bytes\n"
        screened, findings = redact.redact_bytes("latin.txt", raw)
        self.assertEqual(findings, [])
        self.assertEqual(screened, raw)

    def test_placeholder_shape(self) -> None:
        self.assertEqual(
            redact.PLACEHOLDER_TEMPLATE.format(rule_id="jwt"),
            "[REDACTED:jwt]",
        )
        self.assertIsNotNone(redact.PLACEHOLDER_PATTERN.fullmatch("[REDACTED:jwt]"))

    def test_screening_ceiling_is_one_mib(self) -> None:
        self.assertEqual(redact.SCREENING_CEILING_BYTES, 1_048_576)
        self.assertEqual(redact.screening_ceiling(), 1_048_576)

    def test_entropy_floor_value(self) -> None:
        self.assertEqual(redact.ENTROPY_FLOOR, 3.5)
        self.assertEqual(redact.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(redact.shannon_entropy("ab"), 1.0)

    def test_allowlist_terms(self) -> None:
        for term in (
            "example", "changeme", "dummy", "xxxx", "your-", "placeholder"
        ):
            self.assertIn(term, redact.ALLOWLIST_TERMS)

    def test_binary_nul_refused(self) -> None:
        with self.assertRaises(redact.RedactionRefused) as caught:
            redact.redact_bytes("blob.dat", b"\x00\x01plain")
        self.assertEqual(caught.exception.reason, "binary")

    def test_binary_extension_refused(self) -> None:
        with self.assertRaises(redact.RedactionRefused) as caught:
            redact.redact_bytes("image.png", b"\xff\xfe\x00\x01")
        self.assertEqual(caught.exception.reason, "binary")

    def test_oversize_refused(self) -> None:
        oversize = b"a" * (redact.SCREENING_CEILING_BYTES + 1)
        with self.assertRaises(redact.RedactionRefused) as caught:
            redact.redact_bytes("huge.lock", oversize)
        self.assertEqual(caught.exception.reason, "exceeds_screening_ceiling")

    def test_non_bytes_rejected(self) -> None:
        with self.assertRaises(TypeError):
            redact.redact_bytes("x.txt", "text")  # type: ignore[arg-type]

    def test_deterministic(self) -> None:
        text = _join("token=", GITHUB_TOKEN, "\n")
        first = redact.redact_bytes("a.txt", text.encode())
        second = redact.redact_bytes("a.txt", text.encode())
        self.assertEqual(first, second)

    def test_no_digest_of_value_anywhere(self) -> None:
        _, findings = redact.redact_bytes(
            "a.env", _join("DB_PASSWORD=", ASSIGNMENT_VALUE).encode()
        )
        record = findings[0].as_record("team-a/repo-b", "a.env")
        self.assertEqual(len(record), 5)
        self.assertNotIn("sha", json.dumps(record))
        self.assertNotIn("digest", json.dumps(record))


class TestAllowlistAndPlaceholderContract(RedactionTestCase):
    """The allowlist, the entropy floor and the placeholder's shape."""

    def test_each_allowlist_term_suppresses_a_match(self) -> None:
        for term in redact.ALLOWLIST_TERMS:
            with self.subTest(term=term):
                value = _join(term, ALLOWLIST_SUFFIX)
                self.assertGreaterEqual(
                    redact.shannon_entropy(value), redact.ENTROPY_FLOOR
                )
                self.assertUntouched(_join("API_TOKEN=", value, "\n"))

    def test_low_entropy_values_pass_unredacted(self) -> None:
        for value in ("a" * 24, "abab" * 8):
            with self.subTest(value=value[:6]):
                self.assertLess(
                    redact.shannon_entropy(value), redact.ENTROPY_FLOOR
                )
                self.assertUntouched(_join("DB_PASSWORD=", value, "\n"))

    def test_as_record_carries_exactly_the_five_fields(self) -> None:
        redaction = redact.Redaction(
            rule_id="assignment-secret",
            line=3,
            placeholder=redact.PLACEHOLDER_TEMPLATE.format(
                rule_id="assignment-secret"
            ),
        )
        self.assertEqual(
            redaction.as_record("team-alpha/service-one", "config/app.yaml"),
            {
                "repository_id": "team-alpha/service-one",
                "path": "config/app.yaml",
                "line": 3,
                "rule_id": "assignment-secret",
                "placeholder": "[REDACTED:assignment-secret]",
            },
        )

    def test_every_rule_produces_its_own_placeholder(self) -> None:
        for rule_id, text, _ in MUST_MATCH_FIXTURES:
            with self.subTest(rule_id=rule_id):
                _, findings = screen(text)
                self.assertTrue(findings)
                for finding in findings:
                    self.assertEqual(finding.rule_id, rule_id)
                    self.assertRegex(
                        finding.placeholder, redact.PLACEHOLDER_PATTERN
                    )


class TestRefusalBoundaries(RedactionTestCase):
    """Where screening stops: the ceiling, binary bytes, undecodable text."""

    def test_exactly_at_the_screening_ceiling_is_screened(self) -> None:
        raw = b"a" * redact.SCREENING_CEILING_BYTES
        self.assertEqual(len(raw), redact.screening_ceiling())
        screened, findings = redact.redact_bytes("exact.txt", raw)
        self.assertEqual(screened, raw)
        self.assertEqual(len(screened), redact.SCREENING_CEILING_BYTES)
        self.assertEqual(findings, [])

    def test_binary_extension_refused_without_a_nul_byte(self) -> None:
        with self.assertRaises(redact.RedactionRefused) as caught:
            redact.redact_bytes("image.png", b"\xff\xfe\x01\x02")
        self.assertEqual(caught.exception.reason, "binary")

    def test_binary_extension_holding_text_is_screened(self) -> None:
        text = _join("DB_PASSWORD=", ASSIGNMENT_VALUE, "\n")
        screened, findings = redact.redact_bytes("notes.png", text.encode())
        self.assertNotIn(ASSIGNMENT_VALUE.encode(), screened)
        self.assertEqual(
            [finding.rule_id for finding in findings], ["assignment-secret"]
        )

    def test_secret_in_undecodable_bytes_is_still_redacted(self) -> None:
        # Undecodable bytes are carried with surrogateescape rather than
        # refused: the server's bytes survive, the secret does not.
        raw = b"caf\xe9\n" + _join(
            "DB_PASSWORD=", ASSIGNMENT_VALUE, "\n"
        ).encode()
        screened, findings = redact.redact_bytes("latin1.env", raw)
        self.assertEqual(
            [finding.rule_id for finding in findings], ["assignment-secret"]
        )
        self.assertNotIn(ASSIGNMENT_VALUE.encode(), screened)
        self.assertTrue(screened.startswith(b"caf\xe9\n"))
        self.assertTrue(screened.endswith(b"[REDACTED:assignment-secret]\n"))


class TestNoValueLeakage(unittest.TestCase):
    """For every rule the value survives nowhere; a second pass is a no-op."""

    def test_value_survives_nowhere(self) -> None:
        for rule_id, text, value in MUST_MATCH_FIXTURES:
            with self.subTest(rule_id=rule_id):
                screened, findings = redact.redact_bytes(
                    "fixture.txt", text.encode("utf-8")
                )
                self.assertEqual(
                    [finding.rule_id for finding in findings], [rule_id]
                )
                self.assertNotIn(value.encode("utf-8"), screened)
                self.assertIn(
                    redact.PLACEHOLDER_TEMPLATE.format(
                        rule_id=rule_id
                    ).encode("utf-8"),
                    screened,
                )
                self.assertNotIn(value, repr(findings))
                records = [
                    finding.as_record(
                        "team-alpha/service-one", "config/app.yaml"
                    )
                    for finding in findings
                ]
                self.assertNotIn(value, json.dumps(records, sort_keys=True))

    def test_second_pass_finds_nothing(self) -> None:
        # The verification gate re-screens every committed file and requires
        # zero findings, so a placeholder must never re-match.
        for rule_id, text, _ in MUST_MATCH_FIXTURES:
            with self.subTest(rule_id=rule_id):
                first, first_findings = redact.redact_bytes(
                    "fixture.txt", text.encode("utf-8")
                )
                self.assertTrue(first_findings)
                second, second_findings = redact.redact_bytes(
                    "fixture.txt", first
                )
                self.assertEqual(second_findings, [])
                self.assertEqual(second, first)


class TestCommandLine(unittest.TestCase):
    """The ``--input``/``--output``/``--report`` interface and exit codes."""

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_redacts_file_to_file_with_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.env"
            target = root / "out.env"
            report = root / "report.json"
            source.write_bytes(
                _join("DB_PASSWORD=", ASSIGNMENT_VALUE, "\n").encode()
            )
            result = self._run(
                "--input", str(source),
                "--output", str(target),
                "--report", str(report),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            written = target.read_bytes()
            self.assertNotIn(ASSIGNMENT_VALUE.encode(), written)
            self.assertIn(
                b"[REDACTED:assignment-secret]", written
            )
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertIsNone(payload["refused"])
            self.assertEqual(payload["bytes_in"], len(source.read_bytes()))
            self.assertEqual(payload["bytes_out"], len(written))
            self.assertEqual(
                payload["screening_ceiling"], redact.SCREENING_CEILING_BYTES
            )
            self.assertEqual(
                sorted(payload["findings"][0]),
                ["line", "placeholder", "rule_id"],
            )
            text = report.read_text(encoding="utf-8") + result.stdout + result.stderr
            self.assertNotIn(ASSIGNMENT_VALUE, text)

    def test_cli_stdin_to_stdout(self) -> None:
        result = subprocess.run(
            [sys.executable, str(TOOL_PATH), "--input", "-", "--output", "-"],
            input=_join("token=", GITHUB_TOKEN, "\n").encode(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(GITHUB_TOKEN.encode(), result.stdout)
        self.assertIn(b"[REDACTED:github-token]", result.stdout)

    def test_cli_refuses_in_place_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "in.env"
            raw = _join("DB_PASSWORD=", ASSIGNMENT_VALUE, "\n").encode()
            source.write_bytes(raw)
            result = self._run(
                "--input", str(source), "--output", str(source)
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(source.read_bytes(), raw)

    def test_cli_refuses_binary_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "blob.bin"
            source.write_bytes(b"\x00\x01\x02")
            target = Path(tmp) / "out.txt"
            result = self._run(
                "--input", str(source), "--output", str(target)
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(target.exists())

    def test_cli_refuses_missing_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.txt"
            result = self._run(
                "--input", str(Path(tmp) / "absent.txt"),
                "--output", str(target),
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(target.exists())
            self.assertIn("unreadable", result.stderr)

    def test_cli_report_names_the_rule_without_the_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.env"
            target = root / "out.env"
            report = root / "report.json"
            source.write_bytes(
                _join("GH_TOKEN=", GITHUB_TOKEN, "\n").encode()
            )
            result = self._run(
                "--input", str(source),
                "--output", str(target),
                "--report", str(report),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(
                [finding["rule_id"] for finding in payload["findings"]],
                ["github-token"],
            )
            combined = (
                report.read_text(encoding="utf-8")
                + target.read_text(encoding="utf-8")
                + result.stdout
                + result.stderr
            )
            self.assertNotIn(GITHUB_TOKEN, combined)
            self.assertNotIn(GITHUB_TOKEN.encode(), target.read_bytes())

    def test_cli_help_lists_the_interface(self) -> None:
        result = self._run("--help")
        self.assertEqual(result.returncode, 0)
        for flag in ("--input", "--output", "--report"):
            self.assertIn(flag, result.stdout)


if __name__ == "__main__":
    unittest.main()
