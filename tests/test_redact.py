#!/usr/bin/env python3
"""Behavioural tests for ``tools/redact.py``.

Every redaction rule in the module's rule set is exercised twice: a fixture
that must match and be replaced by its ``[REDACTED:<rule-id>]`` placeholder,
and a near miss that must be left byte-identical.  The filters that decide
whether a matched value is a secret -- the Shannon-entropy floor, the
allowlist, variable and identifier references, existing placeholders -- are
covered the same way.

Secret-shaped fixtures are assembled at run time from fragments, so no
committed file contains a secret-shaped literal.  Every must-match case also
asserts the guarantees the module makes: the value never survives in the
screened bytes and never appears in a finding, its placeholder or a manifest
record.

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
GOOGLE_API_KEY = _join("AIza", "SyC9x2Kq7", "Lm4Np8Rt3", "Vw6Yz1Ab5", "Cd0Ef2Gh")
GITHUB_TOKEN = _join(
    "ghp_", "aB3dE5fG7", "hI9jK1lM3n", "OpQ5rS7tU9", "vW1xY3z5"
)
GITLAB_TOKEN = _join("glpat-", "xK9mQ2pR7", "tV4wZ8nB3", "cF6hJ1")
SK_KEY = _join("sk_", "live_", "9fK2Lm4Np6", "Qr8St0Uv2Wx", "4Yz6Ab8C")
SLACK_TOKEN = _join("xoxb-", "1234567890", "AbCdEfGhIj")
BEARER_TOKEN = _join(
    "t9Kx", "2Lm4", "Np6Q", "r8St", "0Uv2", "Wx4Y", "z6Ab", "8Cd"
)
JWT_HEADER = _join("eyJ", "hbGciOiJIUzI1NiIs", "InR5cCI6IkpXVCJ9")
JWT_PAYLOAD = _join(
    "eyJ", "zdWIiOiIxMjM0", "NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"
)
JWT_SIGNATURE = _join("SflKxwRJ", "SM6KKiJm", "_bWcLoJ5")
JWT_VALUE = _join(JWT_HEADER, ".", JWT_PAYLOAD, ".", JWT_SIGNATURE)
URI_PASSWORD = _join("Sup3r", "S3cret", "P4ssw0rd")
WEBHOOK_TOKEN = _join("Th8K", "b2Qm", "X9pR", "7tVw", "4zNc", "6yFj")
ASSIGNMENT_VALUE = _join("q8Vx", "2Nm5", "Kp7Rt", "4Wz9Ab")
KEY_BODY = _join("MIIEow", "IBAAKCAQEA", "7Vx9Qm2Kp4Rt8Wz3")


def private_key_block(label: str) -> str:
    """Return an RFC 7468 private-key block for ``label``."""
    return _join(
        "-----BEGIN ", label, "-----\n",
        KEY_BODY, "\n",
        "-----END ", label, "-----",
    )


def screen(
    text: str, name: str = "fixture.txt"
) -> tuple[str, list[redact.Redaction]]:
    """Redact ``text`` and return the decoded output and its findings."""
    screened, findings = redact.redact_bytes(name, text.encode("utf-8"))
    return screened.decode("utf-8"), findings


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

    def test_google_api_key(self) -> None:
        self.assertEqual(len(GOOGLE_API_KEY), 39)
        self.assertRedacted(
            _join("api_key=", GOOGLE_API_KEY, "\n"),
            GOOGLE_API_KEY,
            "google-api-key",
        )

    def test_google_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value=", "AIza", "SyC9x2Kq7", "\n"))

    def test_github_token(self) -> None:
        self.assertRedacted(
            _join("GH_TOKEN=", GITHUB_TOKEN, "\n"),
            GITHUB_TOKEN,
            "github-token",
        )

    def test_github_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("value=", "ghp_", "shortABC", "\n"))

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

    def test_slack_token(self) -> None:
        self.assertRedacted(
            _join("SLACK=", SLACK_TOKEN, "\n"),
            SLACK_TOKEN,
            "slack-token",
        )

    def test_slack_near_miss_too_short(self) -> None:
        self.assertUntouched(_join("SLACK=", "xoxb-", "short", "\n"))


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
            "before\n[REDACTED:private-key-block]\nafter\n",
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
            "-----BEGIN RSA ", "PRIVATE KEY-----\n", KEY_BODY, "\n"
        )
        self.assertUntouched(text)

    def test_private_key_near_miss_label_mismatch(self) -> None:
        text = _join(
            "-----BEGIN RSA ", "PRIVATE KEY-----\n", KEY_BODY, "\n",
            "-----END EC ", "PRIVATE KEY-----",
        )
        self.assertUntouched(text)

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

    def test_near_miss_key_without_keyword(self) -> None:
        self.assertUntouched(_join("app_name = ", ASSIGNMENT_VALUE, "\n"))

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
            result = self._run(
                "--input", str(Path(tmp) / "absent.txt"),
                "--output", str(Path(tmp) / "out.txt"),
            )
            self.assertEqual(result.returncode, 2)

    def test_cli_help_lists_the_interface(self) -> None:
        result = self._run("--help")
        self.assertEqual(result.returncode, 0)
        for flag in ("--input", "--output", "--report"):
            self.assertIn(flag, result.stdout)


if __name__ == "__main__":
    unittest.main()
