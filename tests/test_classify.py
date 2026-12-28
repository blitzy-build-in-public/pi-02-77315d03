#!/usr/bin/env python3
"""Behavioural tests for artefact classification and the landing gate.

``tools/collect_artefacts.py`` fixes two tables that no two callers may read
differently: the classification precedence (``project_document``,
``configuration``, ``source``, ``binary``, ``other`` -- first match wins) and
the landing gate that turns a class, a size and a citation into ``verbatim``,
``excerpt``, ``filelist_only`` or ``not_retrieved``.  Every row of both tables
is exercised here against the outcome the review's data model mandates: the
class string, the landing value and the reason token carried in ``notes``.

The tests are pure: they call the module's importable functions with paths and
sizes built in memory, read nothing from ``corpus/`` or ``review/`` and write
nothing to disk.

Run with ``python3 -m unittest discover -s tests`` from the repository root.
"""

from __future__ import annotations

import hashlib
import sys
import unittest
from collections.abc import Sequence
from pathlib import Path

# `tools/` carries no `__init__.py` and must not, so it is put on the path and
# the two modules are imported by their bare names.
TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import collect_artefacts  # noqa: E402  (the path bootstrap above must run first)
import redact  # noqa: E402

SCREENING_CEILING = redact.SCREENING_CEILING_BYTES
GENERAL_CEILING = collect_artefacts.DEFAULT_MAX_FILE_BYTES
LOCKFILE_CEILING = collect_artefacts.DEFAULT_MAX_LOCKFILE_BYTES

# Length of content prefix the classifier sniffs for a NUL byte.
_SNIFF_WINDOW = 8192


class TestClassificationPrecedence(unittest.TestCase):
    """Classification order 1 to 5, first match wins, one path per method."""

    def classify(self, path: str, head: bytes | None = None) -> str:
        """Return the artefact class the collector assigns to ``path``."""
        return collect_artefacts.classify_artefact(path, head)

    # -- order 1: project_document -----------------------------------------

    def test_root_readme_md_is_project_document(self):
        self.assertEqual(self.classify("README.md"), "project_document")

    def test_docs_readme_md_is_project_document(self):
        self.assertEqual(self.classify("docs/README.md"), "project_document")

    def test_docs_makefile_is_project_document_not_configuration(self):
        self.assertEqual(self.classify("docs/Makefile"), "project_document")

    def test_docs_main_py_is_project_document_not_source(self):
        self.assertEqual(self.classify("docs/main.py"), "project_document")

    def test_readme_py_is_project_document_not_source(self):
        self.assertEqual(self.classify("README.py"), "project_document")

    def test_licence_file_is_project_document(self):
        self.assertEqual(self.classify("LICENSE"), "project_document")

    def test_notice_file_is_project_document(self):
        self.assertEqual(self.classify("NOTICE"), "project_document")

    def test_owners_file_is_project_document(self):
        self.assertEqual(self.classify("OWNERS"), "project_document")

    def test_codeowners_file_is_project_document(self):
        self.assertEqual(self.classify("CODEOWNERS"), "project_document")

    def test_markdown_with_nul_bytes_stays_project_document(self):
        self.assertEqual(
            self.classify("docs/notes.md", b"notes\x00still a document"),
            "project_document",
        )

    # -- order 2: configuration, none of which is source -------------------

    def test_makefile_is_configuration(self):
        self.assertEqual(self.classify("Makefile"), "configuration")

    def test_build_gradle_is_configuration(self):
        self.assertEqual(self.classify("build.gradle"), "configuration")

    def test_settings_gradle_is_configuration(self):
        self.assertEqual(self.classify("settings.gradle"), "configuration")

    def test_github_workflows_ci_yml_is_configuration(self):
        self.assertEqual(
            self.classify(".github/workflows/ci.yml"), "configuration"
        )

    def test_github_workflows_build_sh_is_configuration_not_source(self):
        self.assertEqual(
            self.classify(".github/workflows/build.sh"), "configuration"
        )

    def test_dockerfile_is_configuration(self):
        self.assertEqual(self.classify("Dockerfile"), "configuration")

    def test_dot_env_is_configuration(self):
        self.assertEqual(self.classify(".env"), "configuration")

    def test_dot_env_example_is_configuration(self):
        self.assertEqual(self.classify(".env.example"), "configuration")

    def test_pyproject_toml_is_configuration(self):
        self.assertEqual(self.classify("pyproject.toml"), "configuration")

    def test_config_app_yaml_is_configuration(self):
        self.assertEqual(self.classify("config/app.yaml"), "configuration")

    def test_config_app_yml_is_configuration(self):
        self.assertEqual(self.classify("config/app.yml"), "configuration")

    def test_requirements_dev_txt_is_configuration(self):
        self.assertEqual(
            self.classify("requirements-dev.txt"), "configuration"
        )

    def test_package_lock_json_is_configuration(self):
        self.assertEqual(
            self.classify("package-lock.json"), "configuration"
        )

    def test_go_sum_is_configuration(self):
        self.assertEqual(self.classify("go.sum"), "configuration")

    def test_dot_editorconfig_is_configuration(self):
        self.assertEqual(self.classify(".editorconfig"), "configuration")

    # -- order 3: source ---------------------------------------------------

    def test_main_py_is_source(self):
        self.assertEqual(self.classify("main.py"), "source")

    def test_app_ts_is_source(self):
        self.assertEqual(self.classify("app.ts"), "source")

    def test_component_tsx_is_source(self):
        self.assertEqual(self.classify("component.tsx"), "source")

    def test_service_go_is_source(self):
        self.assertEqual(self.classify("service.go"), "source")

    def test_main_java_is_source(self):
        self.assertEqual(self.classify("Main.java"), "source")

    def test_script_sh_is_source(self):
        self.assertEqual(self.classify("script.sh"), "source")

    def test_query_sql_is_source(self):
        self.assertEqual(self.classify("query.sql"), "source")

    def test_schema_proto_is_source(self):
        self.assertEqual(self.classify("schema.proto"), "source")

    def test_lib_rs_is_source(self):
        self.assertEqual(self.classify("lib.rs"), "source")

    # -- order 4: binary ---------------------------------------------------

    def test_nul_byte_makes_unclassified_path_binary(self):
        self.assertEqual(
            self.classify("data/sample.dat", b"\x00unreadable"), "binary"
        )

    def test_nul_byte_at_end_of_sniff_window_is_binary(self):
        head = b"a" * (_SNIFF_WINDOW - 1) + b"\x00"
        self.assertEqual(self.classify("data/sample.dat", head), "binary")

    def test_nul_byte_past_sniff_window_is_not_binary(self):
        head = b"a" * _SNIFF_WINDOW + b"\x00"
        self.assertEqual(self.classify("data/sample.dat", head), "other")

    def test_assets_logo_png_is_binary(self):
        self.assertEqual(self.classify("assets/logo.png"), "binary")

    def test_docs_spec_pdf_is_binary(self):
        # A known binary suffix is not a project document even under `docs/`:
        # a non-text document there is listed with class `binary` and never
        # landed, so the docs/ path rule must not claim it first.
        self.assertEqual(self.classify("docs/spec.pdf"), "binary")

    def test_bundle_tar_gz_is_binary(self):
        self.assertEqual(self.classify("bundle.tar.gz"), "binary")

    # -- order 5: other ----------------------------------------------------

    def test_notes_xyz_is_other(self):
        self.assertEqual(self.classify("notes.xyz"), "other")

    def test_data_sample_dat_without_nul_is_other(self):
        self.assertEqual(
            self.classify("data/sample.dat", b"plain text"), "other"
        )

    def test_fixture_jsonl_is_other(self):
        self.assertEqual(self.classify("fixture.jsonl"), "other")

    # -- the lock-file ceiling selector ------------------------------------

    def test_lockfile_or_dependency_manifest_is_true_for_lockfiles(self):
        for path in (
            "package-lock.json",
            "poetry.lock",
            "yarn.lock",
            "pnpm-lock.yaml",
            "go.sum",
            "Cargo.lock",
            "requirements.txt",
            "package.json",
            "pyproject.toml",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    collect_artefacts.is_lockfile_or_dependency_manifest(path)
                )

    def test_lockfile_or_dependency_manifest_is_false_otherwise(self):
        for path in ("config/app.yaml", "src/main.py"):
            with self.subTest(path=path):
                self.assertFalse(
                    collect_artefacts.is_lockfile_or_dependency_manifest(path)
                )


class TestLandingGate(unittest.TestCase):
    """The landing gate, one method per row, with the reason each row carries."""

    def decide(
        self,
        artefact_class: str,
        size_bytes: int | None,
        cited: bool,
        path: str,
        *,
        readable: bool = True,
    ) -> tuple[str, str | None]:
        """Return ``(landing, reason)`` the gate gives one artefact."""
        return collect_artefacts.decide_landing(
            artefact_class,
            size_bytes,
            cited,
            max_file_bytes=GENERAL_CEILING,
            max_lockfile_bytes=LOCKFILE_CEILING,
            readable=readable,
            path=path,
        )

    def test_ceilings_match_the_peer_material_boundary(self):
        self.assertEqual(GENERAL_CEILING, 262_144)
        self.assertEqual(LOCKFILE_CEILING, 1_048_576)
        self.assertEqual(SCREENING_CEILING, 1_048_576)

    # -- row 1: binary is never landed, whatever its size ------------------

    def test_binary_small_is_filelist_only_reason_binary(self):
        self.assertEqual(
            self.decide("binary", 10, False, "assets/logo.png"),
            ("filelist_only", "binary"),
        )

    def test_binary_above_screening_ceiling_stays_filelist_only(self):
        self.assertEqual(
            self.decide(
                "binary", SCREENING_CEILING + 1, True, "assets/logo.png"
            ),
            ("filelist_only", "binary"),
        )

    # -- row 2: above the screening ceiling nothing is landed --------------

    def test_configuration_above_screening_ceiling_is_not_retrieved(self):
        self.assertEqual(
            self.decide(
                "configuration", SCREENING_CEILING + 1, False, "config/app.yaml"
            ),
            ("not_retrieved", "exceeds_screening_ceiling"),
        )

    def test_project_document_above_screening_ceiling_is_not_retrieved(self):
        self.assertEqual(
            self.decide(
                "project_document",
                SCREENING_CEILING + 1,
                True,
                "docs/handbook.md",
            ),
            ("not_retrieved", "exceeds_screening_ceiling"),
        )

    def test_source_above_screening_ceiling_is_not_retrieved(self):
        self.assertEqual(
            self.decide(
                "source", SCREENING_CEILING + 1, True, "src/main.py"
            ),
            ("not_retrieved", "exceeds_screening_ceiling"),
        )

    def test_cited_oversize_document_above_screening_ceiling_is_refused(self):
        # Citation does not rescue a file the gate cannot screen in full.
        self.assertEqual(
            self.decide(
                "project_document",
                4 * SCREENING_CEILING,
                True,
                "docs/handbook.md",
            ),
            ("not_retrieved", "exceeds_screening_ceiling"),
        )

    def test_lockfile_above_screening_ceiling_is_not_retrieved(self):
        self.assertEqual(
            self.decide(
                "configuration",
                SCREENING_CEILING + 1,
                False,
                "package-lock.json",
            ),
            ("not_retrieved", "exceeds_screening_ceiling"),
        )

    # -- row 3: configuration and documents within their ceiling -----------

    def test_configuration_at_general_ceiling_is_verbatim(self):
        self.assertEqual(
            self.decide("configuration", GENERAL_CEILING, False, "config/app.yaml"),
            ("verbatim", None),
        )

    def test_project_document_at_general_ceiling_is_verbatim(self):
        self.assertEqual(
            self.decide(
                "project_document", GENERAL_CEILING, False, "docs/handbook.md"
            ),
            ("verbatim", None),
        )

    def test_lockfile_of_400_kib_is_verbatim_under_lockfile_ceiling(self):
        self.assertEqual(
            self.decide(
                "configuration", 409_600, False, "package-lock.json"
            ),
            ("verbatim", None),
        )

    def test_project_document_of_400_kib_exceeds_the_general_ceiling(self):
        self.assertEqual(
            self.decide(
                "project_document", 409_600, True, "docs/handbook.md"
            ),
            ("excerpt", "oversize"),
        )

    # -- row 4: above the ceiling and cited --------------------------------

    def test_cited_project_document_over_ceiling_is_excerpt_oversize(self):
        self.assertEqual(
            self.decide(
                "project_document",
                GENERAL_CEILING + 1,
                True,
                "docs/handbook.md",
            ),
            ("excerpt", "oversize"),
        )

    def test_cited_configuration_over_ceiling_is_excerpt_oversize(self):
        self.assertEqual(
            self.decide(
                "configuration", GENERAL_CEILING + 1, True, "config/app.yaml"
            ),
            ("excerpt", "oversize"),
        )

    # -- row 5: above the ceiling and not cited ----------------------------

    def test_uncited_project_document_over_ceiling_is_filelist_only(self):
        self.assertEqual(
            self.decide(
                "project_document",
                GENERAL_CEILING + 1,
                False,
                "docs/handbook.md",
            ),
            ("filelist_only", "oversize"),
        )

    def test_uncited_configuration_over_ceiling_is_filelist_only(self):
        self.assertEqual(
            self.decide(
                "configuration", GENERAL_CEILING + 1, False, "config/app.yaml"
            ),
            ("filelist_only", "oversize"),
        )

    # -- row 6 and row 7: source -------------------------------------------

    def test_cited_source_within_ceiling_is_verbatim(self):
        self.assertEqual(
            self.decide("source", 10_240, True, "src/main.py"),
            ("verbatim", None),
        )

    def test_cited_source_over_ceiling_is_filelist_only_oversize(self):
        self.assertEqual(
            self.decide("source", GENERAL_CEILING + 1, True, "src/main.py"),
            ("filelist_only", "oversize"),
        )

    def test_uncited_source_within_ceiling_is_filelist_only_not_cited(self):
        self.assertEqual(
            self.decide("source", 10_240, False, "src/main.py"),
            ("filelist_only", "not_cited"),
        )

    # -- row 8: content the screening pass could not read -------------------

    def test_unreadable_content_is_not_retrieved_reason_unreadable(self):
        self.assertEqual(
            self.decide(
                "configuration", 100, True, "config/app.yaml", readable=False
            ),
            ("not_retrieved", "unreadable"),
        )

    def test_unreadable_cited_document_is_not_retrieved_reason_unreadable(self):
        self.assertEqual(
            self.decide(
                "project_document",
                GENERAL_CEILING,
                True,
                "docs/handbook.md",
                readable=False,
            ),
            ("not_retrieved", "unreadable"),
        )

    # -- the screening ceiling is inclusive --------------------------------

    def test_lockfile_of_exactly_screening_ceiling_is_still_decided(self):
        self.assertEqual(
            self.decide(
                "configuration", SCREENING_CEILING, False, "package-lock.json"
            ),
            ("verbatim", None),
        )

    def test_cited_document_of_exactly_screening_ceiling_is_excerpt(self):
        self.assertEqual(
            self.decide(
                "project_document",
                SCREENING_CEILING,
                True,
                "docs/handbook.md",
            ),
            ("excerpt", "oversize"),
        )

    # -- the class the boundary never admits -------------------------------

    def test_other_class_is_never_landed(self):
        self.assertEqual(
            self.decide("other", 100, True, "notes.xyz"),
            ("filelist_only", "not_cited"),
        )

    def test_unknown_class_raises_value_error(self):
        with self.assertRaises(ValueError):
            collect_artefacts.decide_landing("nonsense", 100, False)


class TestSourceNormalisation(unittest.TestCase):
    """Comment and whitespace normalisation behind ``normalised_digest``.

    The steps are fixed: strip ``#`` and ``//`` line comments and ``/* */``
    block comments, drop Python docstring-only lines, drop blank lines,
    collapse whitespace runs to a single space and trim.  The kept lines are
    joined with a newline and the result ends with one -- the form the
    committed fixture manifests pin their ``normalised_digest`` values to, so
    a collection run over byte-identical content reproduces them.
    """

    # The 138 bytes of src/shared_util.py in the two-repository fixture corpus
    # and the digest that fixture manifest records for it, built here so the
    # test reads no corpus file.
    SHARED_UTIL = (
        "def clamp(value, low, high):\n"
        "    return max(low, min(high, value))\n"
        "\n"
        "\n"
        "def slugify(name):\n"
        '    return name.strip().lower().replace(" ", "-")\n'
    )
    SHARED_UTIL_DIGEST = (
        "b4bd4b0f4bb7ea14f477bb52766eba33f80d152028770ede52a1a86929402027"
    )

    # The 166 bytes of the team-alpha src/handler.py fixture artefact: a
    # docstring-only line, and the redaction placeholder its landed copy
    # carries.
    ALPHA_HANDLER = (
        '"""Order handler for service-one."""\n'
        "\n"
        'api_token = "[REDACTED:assignment-secret]"\n'
        "\n"
        "\n"
        "def handle(request):\n"
        '    return {"status": "ok", "path": request.get("path", "/")}\n'
    )
    ALPHA_HANDLER_DIGEST = (
        "0b52a90e715d4483a5df5b6eaf165fbc6095e2143eec0fed75da7b849ba2c30e"
    )

    def normalise(self, text: str) -> str:
        """Return ``text`` normalised as the collector normalises it."""
        return collect_artefacts.normalise_source_text(text)

    def test_kept_lines_are_joined_with_a_newline_and_end_with_one(self):
        self.assertEqual(
            self.normalise(
                "def slugify(name):\n"
                "    return name.strip().lower()\n"
            ),
            "def slugify(name):\nreturn name.strip().lower()\n",
        )

    def test_kept_lines_are_not_joined_with_a_space(self):
        result = self.normalise("first=1\nsecond=2\n")
        self.assertEqual(result, "first=1\nsecond=2\n")
        self.assertNotIn(" ", result)

    def test_blank_and_comment_only_lines_are_dropped(self):
        self.assertEqual(
            self.normalise(
                "\n"
                "# a leading comment\n"
                "value = 1  # and a trailing one\n"
                "\n"
                "\n"
            ),
            "value = 1\n",
        )

    def test_slash_line_comment_and_block_comment_are_removed(self):
        self.assertEqual(
            self.normalise(
                "/*\n"
                " * a block comment\n"
                " */\n"
                "var total = 0; // running total\n"
            ),
            "var total = 0;\n",
        )

    def test_docstring_only_lines_are_dropped(self):
        self.assertEqual(
            self.normalise(
                '"""Module docstring."""\n'
                "\n"
                "def handler():\n"
                "    return 1\n"
            ),
            "def handler():\nreturn 1\n",
        )

    def test_normalised_text_holds_no_blank_line_and_no_trailing_space(self):
        result = self.normalise(self.SHARED_UTIL)
        self.assertNotIn("\n\n", result)
        self.assertTrue(result.endswith("\n"))
        self.assertEqual(result, result.rstrip() + "\n")

    def test_digest_is_taken_over_the_normalised_lines(self):
        self.assertEqual(
            collect_artefacts.normalised_digest(
                "src/shared_util.py", self.SHARED_UTIL.encode("utf-8")
            ),
            self.SHARED_UTIL_DIGEST,
        )

    def test_digest_of_a_docstring_artefact_matches_its_pinned_value(self):
        self.assertEqual(
            collect_artefacts.normalised_digest(
                "src/handler.py", self.ALPHA_HANDLER.encode("utf-8")
            ),
            self.ALPHA_HANDLER_DIGEST,
        )

    def test_text_with_no_kept_line_normalises_to_the_empty_string(self):
        self.assertEqual(self.normalise("# only a comment\n\n"), "")
        self.assertEqual(
            collect_artefacts.normalised_digest(
                "src/empty.py", b"# nothing\n"
            ),
            hashlib.sha256(b"").hexdigest(),
        )

    def test_extension_outside_the_fixed_list_has_no_normalised_digest(self):
        self.assertIsNone(
            collect_artefacts.normalised_digest(
                "config/app.yaml", b"port: 8080\n"
            )
        )
        self.assertIsNone(
            collect_artefacts.normalised_digest("README.md", b"# Review\n")
        )


class TestExcerptRendering(unittest.TestCase):
    """The locator-headed excerpt, and the cited line range it is cut around.

    An excerpt carries a one-line locator header naming the repository, path
    and revision, which is what keeps it from being mistaken for a verbatim
    copy, and a body holding the passage the narrative cites -- the head of the
    file when no range is cited -- bounded by the excerpt line and byte caps.
    The header form and the body are the ones the two-repository fixture's
    landed excerpt of ``docs/handbook.md`` carries, built here so the test
    reads no corpus file; the 295 bytes and digest below are that excerpt
    file's own, while the fixture's manifest, filelist.tsv and ATT-0005 record
    the retrieved source document it was cut from.
    """

    # The four screened body lines of the fixture's docs/handbook.md excerpt,
    # the cited range that covers them, and the size and digest of the landed
    # excerpt file those lines render to.
    HANDBOOK_BODY = (
        "## Order intake\n"
        "\n"
        "Orders arrive on the `orders` queue and are written to the "
        "`orders` database.\n"
        "Runtime settings live in `config/app.yaml`; `SMTP_HOST` comes from "
        "the environment.\n"
    )
    HANDBOOK_REPOSITORY = "team-alpha/service-one"
    HANDBOOK_PATH = "docs/handbook.md"
    HANDBOOK_REVISION = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
    HANDBOOK_EXCERPT_SIZE = 295
    HANDBOOK_EXCERPT_DIGEST = (
        "4d13f1cba8bcbe89e48b6df99d4f62e0c9e4875229aa6b66bd94c501deac0b8a"
    )

    def excerpt(
        self, screened: bytes, cited_ranges: Sequence[tuple[int, int]] = ()
    ) -> str:
        """Return the excerpt the collector renders for the handbook path."""
        return collect_artefacts._render_excerpt(
            self.HANDBOOK_REPOSITORY,
            self.HANDBOOK_PATH,
            self.HANDBOOK_REVISION,
            screened,
            cited_ranges=cited_ranges,
        )

    def expected_header(self) -> str:
        """Return the one-line locator header the handbook path renders."""
        return (
            "Excerpt: repository=team-alpha/service-one "
            "path=docs/handbook.md "
            f"revision={self.HANDBOOK_REVISION}"
        )

    def header(self, rendered: str) -> str:
        """Return the locator header of a rendered excerpt."""
        return rendered.partition("\n\n")[0]

    def body(self, rendered: str) -> str:
        """Return the lines a rendered excerpt keeps below its header."""
        return rendered.partition("\n\n")[2]

    def test_pinned_handbook_excerpt_digest_is_reproduced(self):
        rendered = self.excerpt(
            self.HANDBOOK_BODY.encode("utf-8"), cited_ranges=[(1, 4)]
        )
        encoded = rendered.encode("utf-8")
        self.assertEqual(len(encoded), self.HANDBOOK_EXCERPT_SIZE)
        self.assertEqual(
            hashlib.sha256(encoded).hexdigest(),
            self.HANDBOOK_EXCERPT_DIGEST,
        )
        self.assertEqual(self.header(rendered), self.expected_header())
        self.assertEqual(self.body(rendered), self.HANDBOOK_BODY)

    def test_distant_cited_range_is_cut_and_the_head_is_absent(self):
        lines = [f"line {number:03d}" for number in range(1, 401)]
        rendered = self.excerpt(
            ("\n".join(lines) + "\n").encode("utf-8"),
            cited_ranges=[(250, 252)],
        )
        self.assertEqual(self.header(rendered), self.expected_header())
        self.assertEqual(
            self.body(rendered), "line 250\nline 251\nline 252\n"
        )
        self.assertNotIn("line 001", rendered)

    def test_head_is_cut_when_no_range_is_cited_or_it_lies_past_the_end(self):
        lines = [f"line {number:03d}" for number in range(1, 301)]
        screened = ("\n".join(lines) + "\n").encode("utf-8")
        for cited_ranges in ((), [(400, 402)]):
            with self.subTest(cited_ranges=cited_ranges):
                rendered = self.excerpt(screened, cited_ranges=cited_ranges)
                self.assertEqual(self.body(rendered).splitlines(), lines[:200])

    def test_head_fallback_stops_at_the_byte_cap(self):
        # 1000-byte lines cost 1001 bytes each with their newline, so 65 of
        # them fit under the 65,536-byte cap and the 66th is dropped.
        screened = ("\n".join(["x" * 1000] * 100) + "\n").encode("utf-8")
        body = self.body(self.excerpt(screened))
        self.assertEqual(len(body.splitlines()), 65)
        self.assertLessEqual(len(body.encode("utf-8")), 65_536)

    def test_citations_retain_the_line_ranges_they_name(self):
        text = (
            "The intake rule sits at "
            "team-alpha/service-one:docs/handbook.md:12-20. The port is "
            "pinned at `config/app.yaml:7`, and `docs/handbook.md:25` "
            "records the runtime keys.\n"
        )
        self.assertEqual(
            collect_artefacts._extract_citations(
                text,
                "team-alpha/service-one",
                {"docs/handbook.md", "config/app.yaml"},
                bare_paths_apply=True,
            ),
            {
                "docs/handbook.md": [(12, 20), (25, 25)],
                "config/app.yaml": [(7, 7)],
            },
        )

    def test_bare_cited_path_with_no_locator_carries_no_range(self):
        self.assertEqual(
            collect_artefacts._extract_citations(
                "The runtime keys are listed in `config/app.yaml`.\n",
                "team-alpha/service-one",
                {"config/app.yaml"},
                bare_paths_apply=True,
            ),
            {"config/app.yaml": []},
        )

    def test_locator_split_reads_single_lines_and_reversed_ranges(self):
        for citation, expected in (
            ("docs/handbook.md:12", ("docs/handbook.md", (12, 12))),
            ("docs/handbook.md:20-12", ("docs/handbook.md", (12, 20))),
            ("docs/handbook.md", ("docs/handbook.md", None)),
        ):
            with self.subTest(citation=citation):
                self.assertEqual(
                    collect_artefacts._split_locator(citation), expected
                )

    def test_locator_with_an_unusable_digit_run_is_not_a_range(self):
        # A digit run longer than the interpreter can parse as an integer is
        # left on the path rather than raising, so it cannot match a cited path.
        citation = "docs/handbook.md:" + "9" * 5_000
        self.assertEqual(
            collect_artefacts._split_locator(citation), (citation, None)
        )


if __name__ == "__main__":
    unittest.main()
