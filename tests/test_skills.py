"""Tests for the Agent Skills subsystem (discovery, validation, progressive disclosure)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from xterfusion.skills import (
    BUNDLED_SKILLS_DIR,
    SKILL_FILE_NAME,
    SkillRegistry,
    SkillSummary,
    SkillValidationError,
    extract_section,
    extract_sections,
    package_files,
    parse_skill_document,
    one_line,
)
from xterfusion.yamlmini import parse_frontmatter


BUNDLED_SKILLS = Path(__file__).resolve().parent.parent / "xterfusion" / "skillpacks"

REQUIRED_TOPICS = {
    "web-sqli-injection",
    "web-xss",
    "web-ssti",
    "auth-jwt-oauth",
    "ssrf-cloud-metadata",
    "file-upload-lfi-rce",
    "api-graphql-idor",
    "waf-cdn-bypass",
    "active-directory",
    "cloud-iam",
    "kubernetes-container",
    "binary-reverse-engineering",
    "mobile-apk",
    "forensics-stego",
    "osint-attack-surface",
    "source-dependency-hunting",
    "linux-privilege-escalation",
    "windows-privilege-escalation",
    "post-exploitation-tunneling",
    "credential-password-attacks",
    "reporting-verification",
    "ai-llm-app-attack",
    "redteam-opsec-rate-limits",
}


_VALID_TEMPLATE = """---
name: {name}
description: >-
  A focused, original test playbook for the demo package. It describes a repeatable
  workflow with a benign canary objective and verification evidence.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, curl
allowed-tools:
  - http_probe
  - curl
metadata:
  tags: [web, demo]
  version: "1.0"
  category: web
---
{body}
"""

_DEFAULT_BODY = """# Demo Playbook

Short introduction that explains the stop conditions and authorization boundary.

## 1. Baseline
```bash
http_probe(method="GET", path="/demo")
curl -i -sS https://target.example/demo
```

## 2. Confirmation
Send the paired request and record status, length and timing.

## 3. Evidence
Keep the request/response pair and a reproducible command.
"""


def _write_skill(base: Path, skill_id: str, text: str) -> Path:
    directory = base / skill_id
    directory.mkdir(parents=True)
    (directory / SKILL_FILE_NAME).write_text(text, encoding="utf-8")
    return directory


def _valid_text(
    name: str | None = None,
    *,
    description: str | None = None,
    body: str = _DEFAULT_BODY,
) -> str:
    text = _VALID_TEMPLATE.format(name=name or "demo-pack", body=body)
    if description is not None:
        default = (
            "A focused, original test playbook for the demo package. It describes a repeatable\n"
            "  workflow with a benign canary objective and verification evidence."
        )
        text = text.replace(default, description)
    return text


def _valid_pack(base: Path, skill_id: str = "demo-pack") -> Path:
    return _write_skill(base, skill_id, _valid_text(skill_id))


class TestFrontmatterParsing(unittest.TestCase):
    def test_parse_frontmatter_splits_document(self) -> None:
        data, body = parse_frontmatter(_valid_text())
        self.assertEqual(data["name"], "demo-pack")
        self.assertIn("test playbook", data["description"])
        self.assertEqual(data["metadata"]["tags"], ["web", "demo"])
        self.assertEqual(data["allowed-tools"], ["http_probe", "curl"])
        self.assertTrue(body.startswith("# Demo Playbook"))
        self.assertNotIn("---", body)

    def test_parse_skill_document_builds_summary(self) -> None:
        summary, body = parse_skill_document(_valid_text(), skill_id="demo-pack", path="/tmp/demo-pack")
        self.assertIsInstance(summary, SkillSummary)
        self.assertEqual(summary.id, "demo-pack")
        self.assertEqual(summary.name, "demo-pack")
        self.assertEqual(summary.tags, ["web", "demo"])
        self.assertEqual(summary.version, "1.0")
        self.assertEqual(summary.license, "Proprietary")
        self.assertEqual(summary.allowed_tools, ["http_probe", "curl"])
        self.assertEqual(summary.path, "/tmp/demo-pack")
        self.assertEqual(summary.sections, ["1. Baseline", "2. Confirmation", "3. Evidence"])
        self.assertTrue(body.strip())

    def test_allowed_tools_and_tags_accept_string_forms(self) -> None:
        text = """---
name: string-forms
description: A package whose list fields are expressed as scalar strings.
allowed-tools: http_probe, curl, nmap
metadata:
  tags: web, demo
---
# Body

## Only section
content
"""
        summary, _body = parse_skill_document(text, skill_id="string-forms")
        self.assertEqual(summary.allowed_tools, ["http_probe", "curl", "nmap"])
        self.assertEqual(summary.tags, ["web", "demo"])

    def test_unknown_frontmatter_keys_are_tolerated(self) -> None:
        text = _valid_text().replace(
            "license: Proprietary",
            "license: Proprietary\nfuture-key: something\nversion: 9",
        )
        summary, _body = parse_skill_document(text, skill_id="demo-pack")
        self.assertEqual(summary.id, "demo-pack")

    def test_missing_frontmatter_raises(self) -> None:
        with self.assertRaises(SkillValidationError):
            parse_skill_document("# no frontmatter\nbody\n", skill_id="demo-pack")

    def test_invalid_yaml_frontmatter_raises(self) -> None:
        with self.assertRaises(SkillValidationError):
            parse_skill_document("---\nname: &anchor demo\n---\nbody\n", skill_id="demo-pack")


class TestSectionHelpers(unittest.TestCase):
    def test_extract_sections_ignores_h3_and_closing_hashes(self) -> None:
        body = "# Title\n\n## First ##\ntext\n\n### nested\ntext\n\n## Second: Detail\ntext\n"
        self.assertEqual(extract_sections(body), ["First", "Second: Detail"])

    def test_extract_section_matches_case_insensitive_prefix(self) -> None:
        body = "# Title\n\n## Recon Phase\nrecon body\n\n## Exploit Phase\nexploit body\n"
        selected = extract_section(body, "recon")
        assert selected is not None
        self.assertTrue(selected.startswith("## Recon Phase"))
        self.assertIn("recon body", selected)
        self.assertNotIn("exploit body", selected)
        self.assertIsNone(extract_section(body, "missing"))

    def test_one_line_collapses_and_truncates(self) -> None:
        self.assertEqual(one_line("a\n  b\tc"), "a b c")
        self.assertEqual(len(one_line("x" * 50, 20)), 20)
        self.assertTrue(one_line("x" * 50, 20).endswith("..."))


class TestPackagedFiles(unittest.TestCase):
    def test_package_files_lists_relative_paths_and_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _valid_pack(Path(tmp))
            (pack / "scripts").mkdir()
            (pack / "scripts" / "probe.sh").write_text("#!/bin/sh\necho xf\n", encoding="utf-8")
            (pack / "references").mkdir()
            (pack / "references" / "notes.md").write_text("# notes\n", encoding="utf-8")
            (pack / "assets").mkdir()
            (pack / "assets" / "wordlist.txt").write_text("a\nb\n", encoding="utf-8")

            files = package_files(pack)
            by_path = {record["path"]: record for record in files}
            self.assertEqual(
                set(by_path),
                {"scripts/probe.sh", "references/notes.md", "assets/wordlist.txt"},
            )
            self.assertEqual(by_path["scripts/probe.sh"]["size"], len(b"#!/bin/sh\necho xf\n"))
            self.assertEqual(by_path["scripts/probe.sh"]["kind"], "script")
            self.assertEqual(by_path["references/notes.md"]["kind"], "reference")
            self.assertEqual(by_path["assets/wordlist.txt"]["kind"], "asset")
            self.assertEqual(by_path["scripts/probe.sh"]["name"], "probe.sh")

            scripts = package_files(pack, subdir="scripts")
            self.assertEqual([record["path"] for record in scripts], ["scripts/probe.sh"])


class TestBundledRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = SkillRegistry()

    def test_bundled_directory_is_repository_skillpacks(self) -> None:
        self.assertEqual(BUNDLED_SKILLS_DIR, BUNDLED_SKILLS)
        self.assertTrue(BUNDLED_SKILLS.is_dir())
        self.assertEqual(self.registry.bundled_dir, BUNDLED_SKILLS)

    def test_bundled_packs_load_without_errors(self) -> None:
        self.assertEqual(self.registry.errors, [])
        self.assertGreaterEqual(len(self.registry), 20)
        self.assertEqual(len(self.registry.ids()), len(set(self.registry.ids())))

    def test_required_topics_are_covered(self) -> None:
        missing = REQUIRED_TOPICS - set(self.registry.ids())
        self.assertEqual(missing, set(), f"missing bundled skill packs: {sorted(missing)}")

    def test_summaries_are_complete_and_consistent(self) -> None:
        for summary in self.registry.list():
            with self.subTest(skill=summary.id):
                self.assertEqual(summary.id, summary.name)
                self.assertTrue(summary.description)
                self.assertLessEqual(len(summary.description), 1024)
                self.assertTrue(summary.tags, "bundled packs must carry metadata.tags")
                self.assertTrue(summary.version, "bundled packs must carry metadata.version")
                self.assertTrue(summary.license)
                self.assertTrue(summary.sections)
                pack_dir = Path(summary.path)
                self.assertTrue(pack_dir.is_dir())
                self.assertEqual(pack_dir.name, summary.id)

    def test_bundled_skill_files_are_concise_playbooks(self) -> None:
        for summary in self.registry.list():
            with self.subTest(skill=summary.id):
                skill_file = Path(summary.path) / SKILL_FILE_NAME
                line_count = len(skill_file.read_text(encoding="utf-8").splitlines())
                self.assertGreaterEqual(line_count, 40)
                self.assertLessEqual(line_count, 120)
                self.assertGreaterEqual(len(self.registry.load(summary.id)["body"]), 2500)

    def test_get_is_case_insensitive_and_unknown_returns_none(self) -> None:
        summary = self.registry.get("WEB-SQLI-INJECTION")
        assert summary is not None
        self.assertEqual(summary.id, "web-sqli-injection")
        self.assertIsNone(self.registry.get("does-not-exist"))
        self.assertNotIn("does-not-exist", self.registry)

    def test_list_filters_by_tags(self) -> None:
        web = self.registry.list(tags=["web"])
        self.assertTrue(web)
        for summary in web:
            self.assertIn("web", summary.tags)
        cloud = self.registry.list(tags="cloud")
        self.assertIn("cloud-iam", {summary.id for summary in cloud})
        union = self.registry.list(tags=["cloud", "ai"])
        union_ids = {summary.id for summary in union}
        self.assertIn("cloud-iam", union_ids)
        self.assertIn("ai-llm-app-attack", union_ids)
        self.assertEqual(self.registry.list(tags=["no-such-tag"]), [])


class TestIndexRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = SkillRegistry()

    def test_index_has_one_line_per_skill(self) -> None:
        index = self.registry.render_index(max_chars=None)
        lines = index.splitlines()
        self.assertEqual(len(lines), len(self.registry))
        for line in lines:
            self.assertTrue(line.startswith("- "), line)
            skill_id, sep, description = line[2:].partition(": ")
            self.assertTrue(sep)
            self.assertIsNotNone(self.registry.get(skill_id))
            self.assertLessEqual(len(description), 100)

    def test_index_respects_budget_and_notes_truncation(self) -> None:
        full = self.registry.render_index(max_chars=None)
        for budget in (400, 250, 120):
            with self.subTest(budget=budget):
                index = self.registry.render_index(max_chars=budget)
                self.assertLessEqual(len(index), budget)
                self.assertIn("truncated", index.lower())

    def test_index_filtered_by_tags(self) -> None:
        web = self.registry.list(tags=["web"])
        index = self.registry.render_index(tags=["web"], max_chars=None)
        self.assertEqual(len(index.splitlines()), len(web))
        self.assertLess(len(index), len(self.registry.render_index(max_chars=None)))
        self.assertEqual(self.registry.render_index(tags=["no-such-tag"]), "")

    def test_index_not_truncated_under_budget(self) -> None:
        full = self.registry.render_index(max_chars=None)
        self.assertEqual(self.registry.render_index(max_chars=len(full) + 10), full)


class TestSearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = SkillRegistry()

    def test_search_ranks_known_skills(self) -> None:
        results = self.registry.search("sql injection")
        ids = [summary.id for summary in results]
        self.assertIn("web-sqli-injection", ids)
        self.assertEqual(ids[0], "web-sqli-injection")
        self.assertEqual(self.registry.search("graphql")[0].id, "api-graphql-idor")
        self.assertEqual(self.registry.search("kerberos")[0].id, "active-directory")

    def test_search_limit_and_empty_queries(self) -> None:
        results = self.registry.search("web", limit=3)
        self.assertLessEqual(len(results), 3)
        self.assertEqual(self.registry.search("web", limit=0), [])
        self.assertEqual(self.registry.search(""), [])
        self.assertEqual(self.registry.search("zzzz-no-such-term"), [])

    def test_search_is_case_insensitive(self) -> None:
        self.assertEqual(
            [summary.id for summary in self.registry.search("CLOUD")],
            [summary.id for summary in self.registry.search("cloud")],
        )


class TestLoad(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = SkillRegistry()

    def test_load_returns_documented_keys(self) -> None:
        payload = self.registry.load("web-sqli-injection")
        self.assertEqual(
            set(payload),
            {
                "id",
                "name",
                "description",
                "tags",
                "content",
                "body",
                "truncated",
                "sections",
                "scripts",
                "files",
            },
        )
        self.assertEqual(payload["id"], "web-sqli-injection")
        self.assertEqual(payload["name"], "web-sqli-injection")
        self.assertIsInstance(payload["tags"], list)
        self.assertFalse(payload["truncated"])
        self.assertEqual(payload["content"], payload["body"])
        self.assertTrue(payload["sections"])

    def test_load_selects_section_case_insensitively_by_prefix(self) -> None:
        loaded = self.registry.load("web-sqli-injection", section="timing")
        self.assertIn("## 4. Timing confirmation", loaded["content"])
        self.assertNotIn("## 1. Build the request baseline", loaded["content"])
        self.assertFalse(loaded["truncated"])

        upper = self.registry.load("web-sqli-injection", section="2. MAP EVERY INPUT")
        self.assertIn("## 2. Map every input", upper["content"])

    def test_load_unknown_section_falls_back_to_body(self) -> None:
        loaded = self.registry.load("web-sqli-injection", section="no such heading")
        self.assertEqual(loaded["content"], loaded["body"])

    def test_load_truncates_content_but_keeps_body(self) -> None:
        loaded = self.registry.load("web-sqli-injection", section="timing", max_chars=200)
        self.assertTrue(loaded["truncated"])
        self.assertLessEqual(len(loaded["content"]), 200)
        self.assertIn("truncated", loaded["content"].lower())
        self.assertGreater(len(loaded["body"]), 200)

    def test_load_missing_skill_raises_keyerror(self) -> None:
        with self.assertRaises(KeyError):
            self.registry.load("does-not-exist")
        with self.assertRaises(KeyError):
            self.registry.files("does-not-exist")

    def test_load_lists_package_files(self) -> None:
        files = self.registry.files("web-sqli-injection")
        scripts = self.registry.scripts("web-sqli-injection")
        references = self.registry.references("web-sqli-injection")
        self.assertEqual(files, [])
        self.assertEqual(scripts, [])
        self.assertEqual(references, [])


class TestUserOverride(unittest.TestCase):
    def test_user_pack_overrides_bundled_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as bundled_tmp, tempfile.TemporaryDirectory() as user_tmp:
            bundled = Path(bundled_tmp)
            user = Path(user_tmp)
            _valid_pack(bundled, "demo-pack")
            _write_skill(
                user,
                "demo-pack",
                _valid_text("demo-pack", description="User directory version of the demo package."),
            )
            registry = SkillRegistry(bundled_dir=bundled, user_dir=user)
            self.assertEqual(registry.errors, [])
            self.assertEqual(len(registry), 1)
            summary = registry.get("demo-pack")
            assert summary is not None
            self.assertEqual(summary.description, "User directory version of the demo package.")

    def test_user_pack_adds_new_ids(self) -> None:
        with tempfile.TemporaryDirectory() as bundled_tmp, tempfile.TemporaryDirectory() as user_tmp:
            bundled = Path(bundled_tmp)
            user = Path(user_tmp)
            _valid_pack(bundled, "demo-pack")
            _write_skill(user, "user-pack", _valid_text("user-pack"))
            registry = SkillRegistry(bundled_dir=bundled, user_dir=user)
            self.assertEqual(registry.errors, [])
            self.assertEqual(registry.ids(), ["demo-pack", "user-pack"])

    def test_reload_picks_up_new_packs(self) -> None:
        with tempfile.TemporaryDirectory() as bundled_tmp:
            bundled = Path(bundled_tmp)
            _valid_pack(bundled, "demo-pack")
            registry = SkillRegistry(bundled_dir=bundled)
            self.assertEqual(len(registry), 1)
            _write_skill(bundled, "second-pack", _valid_text("second-pack"))
            self.assertEqual(registry.reload(), 2)
            self.assertEqual(registry.ids(), ["demo-pack", "second-pack"])

    def test_missing_user_directory_is_tolerated(self) -> None:
        with tempfile.TemporaryDirectory() as bundled_tmp:
            bundled = Path(bundled_tmp)
            _valid_pack(bundled, "demo-pack")
            registry = SkillRegistry(bundled_dir=bundled, user_dir=bundled / "missing")
            self.assertEqual(registry.errors, [])
            self.assertEqual(len(registry), 1)


class TestValidationErrors(unittest.TestCase):
    def test_invalid_packs_are_reported_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp)
            _valid_pack(bundled, "good-pack")
            _write_skill(
                bundled,
                "no-description",
                "---\nname: no-description\nmetadata:\n  tags: [web]\n---\n# Body\n\n## Step\ntext\n",
            )
            _write_skill(
                bundled,
                "Bad_Name",
                "---\nname: Bad_Name\ndescription: invalid uppercase name\n---\n# Body\n\n## Step\ntext\n",
            )
            _write_skill(
                bundled,
                "mismatch-pack",
                _valid_text("different-name"),
            )
            _write_skill(
                bundled,
                "empty-body",
                "---\nname: empty-body\ndescription: body is empty\n---\n\n",
            )
            _write_skill(
                bundled,
                "broken-yaml",
                "---\nname: broken-yaml\ndescription: &anchor broken\n---\n# Body\n",
            )
            (bundled / "not-a-package").mkdir()
            (bundled / "not-a-package" / "README.md").write_text("ignored\n", encoding="utf-8")

            registry = SkillRegistry(bundled_dir=bundled)
            self.assertEqual(registry.ids(), ["good-pack"])
            self.assertGreaterEqual(len(registry.errors), 5)
            joined = "\n".join(registry.errors)
            for expected in (
                "no-description",
                "Bad_Name",
                "mismatch-pack",
                "empty-body",
                "broken-yaml",
            ):
                self.assertIn(expected, joined)
            self.assertIn("description", joined)
            self.assertIn("does not match", joined)
            self.assertIn("empty", joined)

    def test_name_directory_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_skill(Path(tmp), "pack-one", _valid_text("pack-two"))
            registry = SkillRegistry(bundled_dir=Path(tmp))
            self.assertEqual(registry.ids(), [])
            self.assertEqual(len(registry.errors), 1)
            self.assertIn("pack-one", registry.errors[0])
            self.assertIn("pack-two", registry.errors[0])

    def test_invalid_user_pack_does_not_override_valid_bundled(self) -> None:
        with tempfile.TemporaryDirectory() as bundled_tmp, tempfile.TemporaryDirectory() as user_tmp:
            bundled = Path(bundled_tmp)
            user = Path(user_tmp)
            _valid_pack(bundled, "demo-pack")
            _write_skill(
                user,
                "demo-pack",
                "---\nname: demo-pack\ndescription: broken user copy\n---\n\n",
            )
            registry = SkillRegistry(bundled_dir=bundled, user_dir=user)
            self.assertTrue(registry.errors)
            summary = registry.get("demo-pack")
            assert summary is not None
            self.assertIn("test playbook", summary.description)


if __name__ == "__main__":
    unittest.main()
