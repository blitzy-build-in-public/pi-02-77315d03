#!/usr/bin/env python3
"""Behavioural tests for the four derived registers and the gaps register.

``tools/build_review.py`` derives every table of the review's section 4 and
section 5 from the provenance record: configuration divergence, duplicated
source, dependency and version drift, ownership coverage, and the gaps register
built from the retrieval attempts ledger.  This module exercises those
derivations against four synthetic fixture workspaces under ``tests/fixtures/``
-- full coverage, reduced coverage, a source-only estate and an empty estate --
and asserts what the review's data model fixes for them: the row fields, the
participating-repository count, the identity-key suppression count and reason,
the explicit "not computed" statement, the ``same_path_drifted`` group kind, the
unparsed configuration rows, and byte-identical output across two derivations.

Fixture contract
----------------
The fixture workspaces are **derivation inputs only**.  None of them carries a
rendered ``review/consolidated-review.md``, none carries a ``.gitignore`` and
none is a git repository, so a ``tools/verify_deliverables.py --strict`` run
over a fixture root always reports defects: that gate applies to the deliverable
root (AAP section 0.7.1, component 5) and never to a fixture.  No test here may
expect a clean gate exit over a fixture root; the suite loads the fixtures only
into temporary copies and exercises the derive functions.  Each fixture also
carries ``review/provenance/discovery-log.tsv``, which this suite does not read.

Isolation
---------
Nothing under the repository's own ``review/provenance/`` or ``corpus/`` is read
or written: every test copies the fixture workspace it needs into a fresh
``tempfile.TemporaryDirectory`` before handing any path to a derive function, so
the suite passes before any discovery has run and leaves the repository
untouched.

Run with ``python3 -m unittest discover -s tests`` from the repository root.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# `tools/` carries no `__init__.py` and must not, so it is put on the path and
# the module under test is imported by its bare name.
TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_review  # noqa: E402  (the path bootstrap above must run first)

FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures"

# The identity keys the configuration-divergence matrix suppresses (AAP section
# 0.7.2): matched on the last segment of a dotted key path.
IDENTITY_SUFFIXES = ("name", "description", "id", "url")

# The two-repository fixture's configuration keys that the shallow YAML parser
# cannot resolve, with the line each sits on in both repositories' app.yaml.
UNPARSED_KEYS = (("defaults", 1), ("server.extends", 12))


class _FixtureWorkspace:
    """A temporary copy of one fixture workspace and its loaded records.

    The copy is made with :func:`shutil.copytree` into a temporary directory
    owned by this instance, so the fixture under ``tests/fixtures/`` is never
    written to and no derive function is ever pointed at a repository path.
    """

    def __init__(self, name: str) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="registers-fixture-")
        self.name = name
        self.root = Path(self._tmp.name) / name
        shutil.copytree(FIXTURE_ROOT / name, self.root)
        provenance = self.root / "review" / "provenance"
        self.manifest = json.loads(
            (provenance / "manifest.json").read_text(encoding="utf-8")
        )
        self.discovery = json.loads(
            (provenance / "discovery.json").read_text(encoding="utf-8")
        )
        self.attempts = build_review.read_attempts_tsv(
            provenance / "retrieval-attempts.tsv"
        )
        self.corpus = self.root / "corpus"

    def close(self) -> None:
        """Remove the temporary copy."""
        self._tmp.cleanup()

    def corpus_text(self, repository_id: str, relative_path: str) -> str:
        """Return the text of a landed corpus file of ``repository_id``."""
        return (
            self.corpus / repository_id / "files" / relative_path
        ).read_text(encoding="utf-8")


def materialise(test: unittest.TestCase, name: str) -> _FixtureWorkspace:
    """Copy the named fixture into a temporary directory for ``test``.

    The copy is removed when the test finishes, so a failing assertion cannot
    leave a fixture copy behind.
    """
    workspace = _FixtureWorkspace(name)
    test.addCleanup(workspace.close)
    return workspace


def render_register(register: build_review.Register) -> str:
    """Render one register through the module's own register renderer.

    ``build_review._render_registers`` is internal, but it is the code that
    turns a derived register into the review's table bytes, so the rendered
    assertions -- the "not computed" statement, the suppression line and the
    timestamp sweep -- read that output rather than a second copy of the table
    format.
    """
    return "\n".join(build_review._render_registers([register]))


def render_gaps(gaps: list[dict[str, object]], attempt_count: int) -> str:
    """Render the gaps register through the module's own renderer."""
    return "\n".join(build_review._render_gaps(gaps, attempt_count))


class TestConfigurationDivergence(unittest.TestCase):
    """Register 4.1 over the two-repository fixture workspace."""

    def setUp(self) -> None:
        self.workspace = materialise(self, "workspace_two_repos")
        self.register = build_review.derive_configuration_divergence(
            self.workspace.manifest, self.workspace.corpus
        )
        self.rows = {row["key_path"]: row for row in self.register.rows}

    def test_register_reports_both_repositories_participating(self):
        self.assertEqual(self.register.name, "configuration_divergence")
        self.assertEqual(self.register.repositories_participating, 2)
        self.assertEqual(self.register.repositories_total, 2)
        self.assertTrue(self.register.computed)
        self.assertIsNone(self.register.not_computed_reason)

    def test_row_set_is_exactly_the_six_keys_of_app_yaml(self):
        # Sorted on (family, key_path) by the module.  log.level, smtp_host and
        # db.name agree across the two repositories and produce no row.
        self.assertEqual(
            [row["key_path"] for row in self.register.rows],
            [
                "cache.host",
                "db.host",
                "defaults",
                "queue.host",
                "server.extends",
                "server.port",
            ],
        )

    def test_server_port_diverges_with_a_citation_on_each_side(self):
        row = self.rows["server.port"]
        self.assertEqual(row["family"], "yaml")
        self.assertEqual(
            row["values_by_repository"],
            {"team-alpha/service-one": "8080", "team-beta/service-two": "9090"},
        )
        self.assertEqual(row["repositories_participating"], 2)
        # `repositories_differing` counts the participants whose value differs
        # from the modal baseline (alpha's 8080), so exactly one side is counted.
        self.assertEqual(row["repositories_differing"], 1)
        self.assertEqual(row["classification"], "drift")
        for repository in ("team-alpha/service-one", "team-beta/service-two"):
            with self.subTest(repository=repository):
                self.assertTrue(
                    any(
                        citation.startswith(repository + ":config/app.yaml:")
                        for citation in row["citations"]
                    ),
                    f"no citation for {repository}: {row['citations']}",
                )
        self.assertEqual(
            row["citations"],
            [
                "team-alpha/service-one:config/app.yaml:11",
                "team-beta/service-two:config/app.yaml:11",
            ],
        )

    def test_identical_keys_produce_no_row(self):
        # log.level (info/info) and smtp_host (${SMTP_HOST} in both) agree, so
        # neither is a divergence.  db.name (orders/orders) agrees as well and
        # is in addition an identity key the matrix suppresses.
        for key_path in ("log.level", "db.name", "smtp_host"):
            with self.subTest(key_path=key_path):
                self.assertNotIn(key_path, self.rows)

    def test_no_row_is_keyed_on_an_identity_key(self):
        for row in self.register.rows:
            with self.subTest(key_path=row["key_path"]):
                self.assertNotIn(
                    row["key_path"].split(".")[-1].lower(), IDENTITY_SUFFIXES
                )

    def test_identity_suppression_is_counted_and_reasoned(self):
        # The module counts suppressed matrix entries, one per (family,
        # key_path) removed -- name, description, id, url and db.name, so five --
        # not one per repository occurrence of those keys.
        self.assertEqual(self.register.suppression_count, 5)
        self.assertIsNotNone(self.register.suppression_reason)
        self.assertIn("identity keys", self.register.suppression_reason or "")
        # The count and its reason are reported in the rendered register, not
        # applied silently.
        rendered = render_register(self.register)
        self.assertIn("Keys suppressed from the matrix: 5", rendered)
        self.assertIn("identity keys", rendered)

    def test_internal_hosts_render_as_stable_opaque_labels(self):
        for key_path in ("db.host", "queue.host", "cache.host"):
            with self.subTest(key_path=key_path):
                row = self.rows[key_path]
                self.assertEqual(row["classification"], "drift")
                self.assertEqual(row["repositories_participating"], 2)
                for value in row["values_by_repository"].values():
                    self.assertRegex(value, r"^<internal:a\d+>$")

    def test_private_addresses_render_as_labels_not_literals(self):
        row = self.rows["cache.host"]
        values = row["values_by_repository"]
        self.assertEqual(
            set(values), {"team-alpha/service-one", "team-beta/service-two"}
        )
        self.assertNotIn("10.10.0.5", values.values())
        self.assertNotIn("10.10.0.6", values.values())
        self.assertRegex(values["team-alpha/service-one"], r"^<internal:a\d+>$")
        self.assertRegex(values["team-beta/service-two"], r"^<internal:a\d+>$")

    def test_each_internal_value_keeps_one_label_across_keys(self):
        def label(key_path: str, repository_id: str) -> str:
            return self.rows[key_path]["values_by_repository"][repository_id]

        alpha_db = label("db.host", "team-alpha/service-one")
        alpha_queue = label("queue.host", "team-alpha/service-one")
        beta_db = label("db.host", "team-beta/service-two")
        beta_queue = label("queue.host", "team-beta/service-two")
        self.assertEqual(alpha_db, alpha_queue)
        self.assertEqual(beta_db, beta_queue)
        self.assertNotEqual(alpha_db, beta_db)
        # A different internal value takes a different label: alpha's cache
        # address is neither host's label.
        self.assertNotEqual(label("cache.host", "team-alpha/service-one"), alpha_db)

    def test_no_internal_value_is_printed_in_the_rendered_register(self):
        rendered = render_register(self.register)
        for literal in (
            "db.internal.alpha",
            "db.internal.beta",
            "10.10.0.5",
            "10.10.0.6",
        ):
            with self.subTest(literal=literal):
                self.assertNotIn(literal, rendered)

    def test_internal_values_stay_in_the_corpus_after_derivation(self):
        # The label is a rendering rule for the register only: the configuration
        # facts stay in the landed corpus, which is what lets a reader with the
        # corpus check a reported drift.
        text = self.workspace.corpus_text("team-alpha/service-one", "config/app.yaml")
        self.assertIn("db.internal.alpha", text)
        self.assertIn("10.10.0.5", text)

    def test_all_unparsed_keys_are_reported_as_unparsed_coverage(self):
        # The YAML anchor (`defaults: &defaults`, line 1) and the alias
        # (`extends: *defaults`, line 12) cannot be resolved shallowly.  Every
        # participant is unparsed for these keys, so the row reports unparsed
        # coverage and never a drift between guessed values.
        for key_path, line in UNPARSED_KEYS:
            with self.subTest(key_path=key_path):
                row = self.rows[key_path]
                self.assertEqual(row["classification"], "unparsed")
                self.assertEqual(row["baseline_value"], "unparsed")
                self.assertEqual(row["baseline_basis"], "modal")
                self.assertEqual(row["repositories_participating"], 2)
                self.assertEqual(row["repositories_differing"], 0)
                self.assertEqual(
                    row["values_by_repository"],
                    {
                        "team-alpha/service-one": "unparsed",
                        "team-beta/service-two": "unparsed",
                    },
                )
                self.assertEqual(
                    row["citations"],
                    [
                        f"team-alpha/service-one:config/app.yaml:{line}",
                        f"team-beta/service-two:config/app.yaml:{line}",
                    ],
                )


class TestDuplicatedSource(unittest.TestCase):
    """Register 4.2 over the two-repository fixture workspace."""

    def setUp(self) -> None:
        self.workspace = materialise(self, "workspace_two_repos")
        self.register = build_review.derive_duplicated_source(self.workspace.manifest)
        self.artefact_sizes = {
            (record["repository_id"], record["path"]): record["size_bytes"]
            for record in self.workspace.manifest["artefacts"]
        }

    def groups(self, kind: str, digest_kind: str | None = None) -> list[dict]:
        """Return the register's groups of ``kind``, optionally by digest kind."""
        return [
            row
            for row in self.register.rows
            if row["kind"] == kind
            and (digest_kind is None or row["digest_kind"] == digest_kind)
        ]

    def member_keys(self, group: dict) -> set[tuple[str, str]]:
        """Return the ``(repository_id, path)`` pairs of a group's members."""
        return {
            (member["repository_id"], member["path"]) for member in group["members"]
        }

    def manifest_total_bytes(self, group: dict) -> int:
        """Return the manifest-recorded sizes of ``group``'s members, summed."""
        return sum(
            self.artefact_sizes[(member["repository_id"], member["path"])]
            for member in group["members"]
        )

    def test_exact_group_pairs_shared_util_across_repositories(self):
        groups = self.groups("identical_cross_repo", "exact")
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(
            self.member_keys(group),
            {
                ("team-alpha/service-one", "src/shared_util.py"),
                ("team-beta/service-two", "src/shared_util.py"),
            },
        )
        self.assertEqual(
            group["digest"],
            "a964291ad32d94ec1b27eb18fea51d42a6f7b93ab4b74e5b39fdf7ff337123af",
        )
        self.assertEqual(group["total_bytes"], self.manifest_total_bytes(group))
        self.assertEqual(group["total_bytes"], 276)

    def test_normalised_group_covers_the_same_pair(self):
        # The module emits a normalised group as well as the exact one for a
        # pair of files that share both digests; both carry `digest_kind`.
        groups = self.groups("identical_cross_repo", "normalised")
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(
            self.member_keys(group),
            {
                ("team-alpha/service-one", "src/shared_util.py"),
                ("team-beta/service-two", "src/shared_util.py"),
            },
        )
        self.assertEqual(
            group["digest"],
            "b4bd4b0f4bb7ea14f477bb52766eba33f80d152028770ede52a1a86929402027",
        )
        self.assertEqual(group["total_bytes"], self.manifest_total_bytes(group))

    def test_same_path_drifted_is_its_own_group_kind(self):
        # The kind is the flag: `same_path_drifted` pairs one path whose digests
        # have parted company across repositories, which is the higher-value
        # finding and is never folded into `identical_cross_repo`.
        groups = self.groups("same_path_drifted")
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(
            {member["path"] for member in group["members"]}, {"src/handler.py"}
        )
        self.assertEqual(
            {member["repository_id"] for member in group["members"]},
            {"team-alpha/service-one", "team-beta/service-two"},
        )
        digests = sorted(member["digest"] for member in group["members"])
        self.assertEqual(len(set(digests)), 2)
        # The group is identified by its path, so its `digest` field carries the
        # sorted set of member digests.
        self.assertEqual(group["digest"], ",".join(digests))
        self.assertEqual(group["total_bytes"], self.manifest_total_bytes(group))
        self.assertEqual(group["total_bytes"], 312)

    def test_group_citations_name_the_narratives_of_both_repositories(self):
        expected = [
            "review/narrative/team-alpha/service-one.md",
            "review/narrative/team-beta/service-two.md",
        ]
        for row in self.register.rows:
            with self.subTest(group_id=row["group_id"]):
                self.assertEqual(row["citations"], expected)

    def test_every_group_has_two_members_from_two_repositories(self):
        for row in self.register.rows:
            with self.subTest(group_id=row["group_id"]):
                self.assertGreaterEqual(len(row["members"]), 2)
                repositories = {
                    member["repository_id"] for member in row["members"]
                }
                self.assertGreaterEqual(len(repositories), 2)

    def test_filelist_only_binary_forms_no_group(self):
        # assets/logo.png is a `filelist_only` binary in one repository only; it
        # carries no digest and cannot form a group.
        members = {
            (member["repository_id"], member["path"])
            for row in self.register.rows
            for member in row["members"]
        }
        self.assertNotIn(("team-alpha/service-one", "assets/logo.png"), members)
        self.assertFalse(any(path == "assets/logo.png" for _, path in members))

    def test_group_ids_are_assigned_in_sorted_order(self):
        self.assertEqual(
            [
                (row["group_id"], row["kind"], row["digest_kind"])
                for row in self.register.rows
            ],
            [
                ("D-0001", "identical_cross_repo", "exact"),
                ("D-0002", "identical_cross_repo", "normalised"),
                ("D-0003", "same_path_drifted", "exact"),
            ],
        )

    def test_register_reports_both_repositories_participating(self):
        self.assertEqual(self.register.name, "duplicated_source")
        self.assertEqual(self.register.repositories_participating, 2)
        self.assertEqual(self.register.repositories_total, 2)
        self.assertTrue(self.register.computed)
        self.assertIsNone(self.register.not_computed_reason)


class TestDependencyDrift(unittest.TestCase):
    """Register 4.3 over the two-repository fixture workspace."""

    def setUp(self) -> None:
        self.workspace = materialise(self, "workspace_two_repos")
        self.register = build_review.derive_dependency_drift(
            self.workspace.manifest, self.workspace.corpus
        )
        self.rows = {
            (row["ecosystem"], row["package"]): row for row in self.register.rows
        }

    def test_requests_row_reports_minor_spread_across_the_repositories(self):
        row = self.rows[("pypi", "requests")]
        self.assertEqual(
            row["versions"],
            {
                "2.31.0": ["team-alpha/service-one"],
                "2.32.3": ["team-beta/service-two"],
            },
        )
        self.assertEqual(row["distinct_versions"], 2)
        self.assertEqual(row["spread"], "minor")
        self.assertEqual(row["repositories_participating"], 2)

    def test_lodash_row_reports_patch_spread_across_the_repositories(self):
        row = self.rows[("npm", "lodash")]
        self.assertEqual(
            row["versions"],
            {
                "4.17.20": ["team-alpha/service-one"],
                "4.17.21": ["team-beta/service-two"],
            },
        )
        self.assertEqual(row["distinct_versions"], 2)
        self.assertEqual(row["spread"], "patch")
        self.assertEqual(row["repositories_participating"], 2)

    def test_package_with_one_version_across_the_estate_is_absent(self):
        # The module emits a row only for a package carrying at least two
        # distinct versions, so urllib3 (2.0.7 in both) has no row -- and no row
        # anywhere reports a single version, which is why `spread` can never be
        # `major` for a one-version package.
        self.assertNotIn(("pypi", "urllib3"), self.rows)
        self.assertFalse(any(row["package"] == "urllib3" for row in self.register.rows))
        for row in self.register.rows:
            with self.subTest(package=row["package"]):
                self.assertGreaterEqual(row["distinct_versions"], 2)
                self.assertNotEqual(
                    (row["distinct_versions"], row["spread"]), (1, "major")
                )

    def test_rows_follow_the_versions_the_corpus_declares(self):
        # A package is keyed by (ecosystem, package), so a package one ecosystem
        # declares and the other does not can never be paired into a row.
        declared: dict[tuple[str, str], dict[str, str]] = {}
        requirements = re.compile(r"^(?P<name>[A-Za-z0-9_.\-]+)==(?P<version>\S+)$")
        for repository in ("team-alpha/service-one", "team-beta/service-two"):
            text = self.workspace.corpus_text(repository, "requirements.txt")
            for line in text.splitlines():
                match = requirements.match(line.strip())
                if match is None:
                    continue
                key = ("pypi", match.group("name"))
                declared.setdefault(key, {})[repository] = match.group("version")
            package_json = json.loads(
                self.workspace.corpus_text(repository, "package.json")
            )
            for name, version in package_json.get("dependencies", {}).items():
                declared.setdefault(("npm", name), {})[repository] = version
        diverged = {
            key: versions
            for key, versions in declared.items()
            if len(set(versions.values())) >= 2
        }
        self.assertEqual(set(self.rows), set(diverged))
        for key, versions in diverged.items():
            with self.subTest(key=key):
                expected: dict[str, list[str]] = {}
                for repository, version in sorted(versions.items()):
                    expected.setdefault(version, []).append(repository)
                self.assertEqual(self.rows[key]["versions"], expected)

    def test_register_reports_its_participating_count(self):
        self.assertEqual(self.register.name, "dependency_drift")
        self.assertEqual(self.register.repositories_participating, 2)
        self.assertEqual(self.register.repositories_total, 2)
        self.assertTrue(self.register.computed)
        self.assertIsNone(self.register.not_computed_reason)


class TestOwnershipCoverage(unittest.TestCase):
    """Register 4.4 over the two-repository fixture workspace."""

    def setUp(self) -> None:
        self.workspace = materialise(self, "workspace_two_repos")
        self.register = build_review.derive_ownership_coverage(
            self.workspace.manifest, self.workspace.discovery, self.workspace.corpus
        )
        self.rows = {row["repository_id"]: row for row in self.register.rows}

    def test_owned_repository_with_codeowners_and_licence_has_no_gaps(self):
        row = self.rows["team-alpha/service-one"]
        self.assertEqual(row["owning_team"], "team-alpha")
        self.assertTrue(row["codeowners_present"])
        # The fixture's CODEOWNERS opens with a `*` rule, which claims every
        # top-level entry of the repository.
        self.assertTrue(row["codeowners_covers_top_level"])
        self.assertTrue(row["licence_present"])
        self.assertEqual(row["commits_in_snapshot"], 1)
        self.assertEqual(row["gaps"], [])
        self.assertIn("CODEOWNERS", row["owner_evidence"])
        self.assertIn(
            "configured git remote origin "
            "https://git.example.test/acme/service-one.git",
            row["owner_evidence"],
        )

    def test_repository_without_codeowners_or_licence_reports_both_gaps(self):
        row = self.rows["team-beta/service-two"]
        self.assertEqual(row["owning_team"], "team-beta")
        self.assertFalse(row["codeowners_present"])
        # The module reports `None` for the coverage check when no CODEOWNERS
        # file is present; `False` is reserved for a CODEOWNERS file that does
        # not claim any top-level entry.
        self.assertIsNone(row["codeowners_covers_top_level"])
        self.assertFalse(row["licence_present"])
        self.assertIn("no_codeowners", row["gaps"])
        self.assertIn("no_licence", row["gaps"])
        self.assertNotIn("no_owner", row["gaps"])

    def test_commits_in_snapshot_is_recorded_and_never_an_ownership_signal(self):
        alpha = self.rows["team-alpha/service-one"]
        beta = self.rows["team-beta/service-two"]
        # Both snapshots carry the same commit count from the fixture, yet one
        # repository is owned and the other has gaps: the count decides nothing.
        self.assertEqual(alpha["commits_in_snapshot"], 1)
        self.assertEqual(beta["commits_in_snapshot"], 1)
        self.assertEqual(alpha["gaps"], [])
        self.assertTrue(beta["gaps"])
        for row in self.register.rows:
            with self.subTest(repository_id=row["repository_id"]):
                self.assertFalse(
                    any("commit" in evidence for evidence in row["owner_evidence"])
                )
                self.assertFalse(
                    any("commit" in gap for gap in row["gaps"])
                )

    def test_register_reports_its_participating_count(self):
        self.assertEqual(self.register.name, "ownership_coverage")
        self.assertEqual(self.register.repositories_participating, 2)
        self.assertEqual(self.register.repositories_total, 2)
        self.assertTrue(self.register.computed)
        self.assertEqual(len(self.register.rows), 2)



class TestGapsRegister(unittest.TestCase):
    """Register 5, derived from the retrieval attempts ledgers."""

    def test_excerpted_artefact_produces_one_oversize_gap_row(self):
        workspace = materialise(self, "workspace_two_repos")
        gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
        self.assertEqual(len(gaps), 1)
        row = gaps[0]
        self.assertEqual(row["gap_id"], "GAP-0001")
        self.assertEqual(row["resource_kind"], "single_artefact")
        self.assertEqual(row["resource"], "team-alpha/service-one:docs/handbook.md")
        self.assertEqual(row["reason"], "oversize")
        # Retrieved and screened but above its class ceiling, so the artefact is
        # partially available: excerpted rather than landed verbatim.
        self.assertEqual(row["status"], "partial")
        # The alternatives are drawn from the ledger in the module's
        # "<rung> <method>: <outcome>" form, not retyped.
        self.assertEqual(row["alternatives_attempted"], ["L2 clone: oversize"])
        self.assertTrue(row["impact_on_findings"])
        self.assertTrue(row["resolution_route"])
        self.assertIn("team-alpha", row["resolution_route"])

    def test_artefact_notes_and_attempts_row_produce_one_gap_not_two(self):
        workspace = materialise(self, "workspace_two_repos")
        noted = [
            record
            for record in workspace.manifest["artefacts"]
            if record.get("notes") == "oversize"
        ]
        self.assertEqual(
            [(record["repository_id"], record["path"]) for record in noted],
            [("team-alpha/service-one", "docs/handbook.md")],
        )
        gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
        matching = [
            row for row in gaps if "docs/handbook.md" in str(row["resource"])
        ]
        self.assertEqual(len(matching), 1)

    def test_denied_repository_produces_an_escalated_gap_row(self):
        workspace = materialise(self, "workspace_three_repos_reduced")
        # The ledger carries the L6 recorded-request row, which is what turns
        # the gap from `blocked` into `escalated`.
        self.assertEqual(
            [row["attempt_id"] for row in workspace.attempts if row["rung"] == "L6"],
            ["ATT-0008"],
        )
        gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
        self.assertEqual(len(gaps), 1)
        row = gaps[0]
        self.assertEqual(row["gap_id"], "GAP-0001")
        self.assertEqual(row["resource_kind"], "repository")
        self.assertEqual(row["resource"], "team-gamma/service-three")
        self.assertEqual(row["reason"], "denied")
        self.assertEqual(row["status"], "escalated")
        self.assertEqual(
            row["alternatives_attempted"],
            [
                "L2 clone: denied",
                "L3 archive_endpoint: denied",
                "L4 export: absent",
                "L6 request: no_route",
            ],
        )
        self.assertIn(
            "configuration divergence and dependency drift are computed over "
            "2 of 3 repositories, duplicated source over 2 of 3, and ownership "
            "coverage omits team-gamma/service-three",
            row["impact_on_findings"],
        )
        self.assertIn("team-gamma", row["resolution_route"])

    def test_every_gap_row_lists_at_least_one_attempted_rung(self):
        for name in ("workspace_two_repos", "workspace_three_repos_reduced"):
            with self.subTest(fixture=name):
                workspace = materialise(self, name)
                gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
                self.assertTrue(gaps)
                for row in gaps:
                    self.assertTrue(row["alternatives_attempted"])
                    for alternative in row["alternatives_attempted"]:
                        self.assertRegex(alternative, r"^L\d+ \S+: \S+$")

    def test_gap_ids_are_assigned_in_order_and_the_register_is_sorted(self):
        # The module orders rows by (resource_kind, repository_id, resource,
        # reason) and numbers them from GAP-0001 in that order, so the register
        # is sorted on `gap_id` by construction.
        def attempt(index, repository_id, resource, outcome):
            return {
                "attempt_id": f"ATT-{index:04d}",
                "repository_id": repository_id,
                "resource": resource,
                "rung": "L2",
                "method": "clone",
                "interface": "git-upload-pack",
                "credential_source": "none",
                "outcome": outcome,
                "bytes": "0",
                "detail": "synthetic attempt row",
                "attempted_at": "2025-01-15T00:00:00Z",
            }

        attempts = [
            attempt(1, "team-alpha/service-one", "docs/handbook.md", "oversize"),
            attempt(2, "team-gamma/service-three", "repository", "denied"),
            attempt(3, "team-beta/service-two", "configuration", "denied"),
        ]
        gaps = build_review.derive_gaps(attempts, None)
        self.assertEqual(
            [(row["gap_id"], row["resource_kind"], row["resource"]) for row in gaps],
            [
                ("GAP-0001", "artefact_class", "team-beta/service-two:configuration"),
                ("GAP-0002", "repository", "team-gamma/service-three"),
                (
                    "GAP-0003",
                    "single_artefact",
                    "team-alpha/service-one:docs/handbook.md",
                ),
            ],
        )
        self.assertEqual(
            [row["gap_id"] for row in gaps],
            sorted(row["gap_id"] for row in gaps),
        )
        # A second derivation of the same ledger yields the same ids.
        self.assertEqual(
            build_review.derive_gaps(attempts, None), gaps
        )

    def test_attempts_without_an_outstanding_resource_yield_no_gap_rows(self):
        for name in ("workspace_source_only", "workspace_empty"):
            with self.subTest(fixture=name):
                workspace = materialise(self, name)
                gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
                self.assertEqual(gaps, [])
                # The rendered register states the absence instead of raising.
                table = render_gaps(gaps, len(workspace.attempts))
                self.assertIn("no gap row exists", table)


class TestNotComputed(unittest.TestCase):
    """Reduced coverage and the explicit "not computed" statement."""

    def derive(self, workspace: _FixtureWorkspace) -> list[build_review.Register]:
        """Derive the four registers from one fixture workspace."""
        manifest = workspace.manifest
        corpus = workspace.corpus
        return [
            build_review.derive_configuration_divergence(manifest, corpus),
            build_review.derive_duplicated_source(manifest),
            build_review.derive_dependency_drift(manifest, corpus),
            build_review.derive_ownership_coverage(
                manifest, workspace.discovery, corpus
            ),
        ]

    def test_reduced_estate_reports_two_of_three_participating(self):
        workspace = materialise(self, "workspace_three_repos_reduced")
        divergence, duplicated, drift, _ownership = self.derive(workspace)
        for register in (divergence, drift):
            with self.subTest(register=register.name):
                self.assertEqual(register.repositories_participating, 2)
                self.assertEqual(register.repositories_total, 3)
                self.assertTrue(register.computed)
        rendered = "\n".join(build_review._render_registers([divergence, drift]))
        self.assertEqual(rendered.count("Participating repositories: 2 of 3."), 2)
        self.assertNotIn("**Not computed.**", rendered)

    def test_register_with_no_source_digest_reports_not_computed(self):
        workspace = materialise(self, "workspace_three_repos_reduced")
        _divergence, duplicated, _drift, _ownership = self.derive(workspace)
        self.assertEqual(duplicated.repositories_participating, 0)
        self.assertEqual(duplicated.repositories_total, 3)
        self.assertFalse(duplicated.computed)
        self.assertEqual(duplicated.rows, [])
        self.assertIn("**Not computed.**", render_register(duplicated))

    def test_rows_of_a_reduced_register_carry_their_participating_count(self):
        workspace = materialise(self, "workspace_three_repos_reduced")
        divergence, _duplicated, drift, _ownership = self.derive(workspace)
        for register in (divergence, drift):
            with self.subTest(register=register.name):
                self.assertTrue(register.rows)
                for row in register.rows:
                    self.assertLess(
                        row["repositories_participating"],
                        register.repositories_total,
                    )
                    self.assertEqual(row["repositories_participating"], 2)

    def test_source_only_estate_marks_the_comparison_registers_not_computed(self):
        workspace = materialise(self, "workspace_source_only")
        divergence, duplicated, drift, ownership = self.derive(workspace)
        # Configuration divergence and dependency drift have no participating
        # repository at all.
        for register in (divergence, drift):
            with self.subTest(register=register.name):
                self.assertEqual(register.repositories_participating, 0)
                self.assertEqual(register.repositories_total, 1)
                self.assertFalse(register.computed)
                self.assertEqual(register.rows, [])
                self.assertTrue(register.not_computed_reason)
        # The module treats duplication with one participating repository as not
        # computed rather than as computed-with-zero-groups, because a
        # cross-repository register over one repository proves nothing.
        self.assertEqual(duplicated.repositories_participating, 1)
        self.assertEqual(duplicated.repositories_total, 1)
        self.assertFalse(duplicated.computed)
        self.assertEqual(duplicated.rows, [])
        self.assertIn("two repositories", duplicated.not_computed_reason or "")
        # Ownership coverage is computed over the one repository that exists.
        self.assertEqual(ownership.repositories_participating, 1)
        self.assertEqual(ownership.repositories_total, 1)
        self.assertTrue(ownership.computed)
        self.assertEqual(len(ownership.rows), 1)
        rendered = "\n".join(
            build_review._render_registers(
                [divergence, duplicated, drift, ownership]
            )
        )
        self.assertEqual(rendered.count("**Not computed.**"), 3)
        self.assertEqual(rendered.count("Participating repositories: 0 of 1."), 2)
        self.assertEqual(rendered.count("Participating repositories: 1 of 1."), 2)

    def test_empty_estate_marks_every_register_not_computed(self):
        workspace = materialise(self, "workspace_empty")
        registers = self.derive(workspace)
        self.assertEqual(len(registers), 4)
        for register in registers:
            with self.subTest(register=register.name):
                self.assertEqual(register.repositories_participating, 0)
                self.assertEqual(register.repositories_total, 0)
                self.assertFalse(register.computed)
                self.assertEqual(register.rows, [])
                self.assertEqual(
                    register.not_computed_reason,
                    "no repository was recorded in the manifest",
                )
        rendered = "\n".join(build_review._render_registers(registers))
        self.assertEqual(rendered.count("**Not computed.**"), 4)


class TestDeterminism(unittest.TestCase):
    """Two derivations of the same fixture are byte-identical (NFR-5)."""

    def derive_bundle(self, workspace: _FixtureWorkspace) -> dict[str, str]:
        """Derive every register and the gaps register with their rendered tables."""
        manifest = workspace.manifest
        corpus = workspace.corpus
        registers = [
            build_review.derive_configuration_divergence(manifest, corpus),
            build_review.derive_duplicated_source(manifest),
            build_review.derive_dependency_drift(manifest, corpus),
            build_review.derive_ownership_coverage(
                manifest, workspace.discovery, corpus
            ),
        ]
        gaps = build_review.derive_gaps(workspace.attempts, workspace.discovery)
        bundle = {
            "registers": "\n".join(build_review._render_registers(registers)),
            "gaps": json.dumps(gaps, sort_keys=True),
            "gaps_table": render_gaps(gaps, len(workspace.attempts)),
        }
        for register in registers:
            bundle[f"rows:{register.name}"] = json.dumps(
                register.rows, sort_keys=True
            )
        return bundle

    def normalise(self, text: str, workspace: _FixtureWorkspace) -> str:
        """Remove the temporary root from ``text`` so two copies are comparable."""
        return text.replace(str(workspace.root), "<workspace>")

    def test_two_derivations_of_one_fixture_are_byte_identical(self):
        first = materialise(self, "workspace_two_repos")
        second = materialise(self, "workspace_two_repos")
        self.assertNotEqual(first.root, second.root)
        left = self.derive_bundle(first)
        right = self.derive_bundle(second)
        self.assertEqual(set(left), set(right))
        for key in sorted(left):
            with self.subTest(key=key):
                self.assertEqual(
                    self.normalise(left[key], first),
                    self.normalise(right[key], second),
                )

    def test_repeated_derivation_of_one_workspace_is_byte_identical(self):
        workspace = materialise(self, "workspace_three_repos_reduced")
        self.assertEqual(
            self.derive_bundle(workspace), self.derive_bundle(workspace)
        )

    def test_no_timestamp_appears_in_a_derived_row_or_a_table_body(self):
        workspace = materialise(self, "workspace_two_repos")
        # The fixture carries timestamps, so their absence from the registers is
        # a property of the derivation and not of the input.
        self.assertIn("2025-01-15T00:00:00Z", json.dumps(workspace.manifest))
        self.assertTrue(
            any(
                "2025-01-15T00:00:00Z" in row["attempted_at"]
                for row in workspace.attempts
            )
        )
        bundle = self.derive_bundle(workspace)
        timestamp = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")
        date = re.compile(r"\d{4}-\d{2}-\d{2}")
        for key in ("registers", "gaps_table"):
            with self.subTest(key=key):
                self.assertIsNone(timestamp.search(bundle[key]))
                self.assertIsNone(date.search(bundle[key]))
        for key in sorted(bundle):
            if not key.startswith("rows:"):
                continue
            with self.subTest(key=key):
                self.assertIsNone(timestamp.search(bundle[key]))
                self.assertIsNone(date.search(bundle[key]))
        # Attempt times live in the ledger, not in the gaps table.
        self.assertNotIn("attempted_at", bundle["gaps_table"])


if __name__ == "__main__":
    unittest.main()

