"""Tests for the zero-dependency YAML subset parser."""

from __future__ import annotations

import unittest

from xterfusion.yamlmini import YAMLParseError, loads, parse_frontmatter


class TestLoads(unittest.TestCase):
    def test_nested_mapping_and_lists(self) -> None:
        data = loads(
            """
name: demo
metadata:
  tags: [a, b, "c d"]
  version: 2
tools:
  - http_probe
  - nmap
"""
        )
        self.assertEqual(data["name"], "demo")
        self.assertEqual(data["metadata"]["tags"], ["a", "b", "c d"])
        self.assertEqual(data["metadata"]["version"], 2)
        self.assertEqual(data["tools"], ["http_probe", "nmap"])

    def test_sequence_of_mappings(self) -> None:
        data = loads(
            """
matrix:
  - name: sqlmap
    flag: "-u"
    required: true
  - name: ffuf
    flag: "-u"
"""
        )
        self.assertEqual(len(data["matrix"]), 2)
        self.assertEqual(data["matrix"][0]["name"], "sqlmap")
        self.assertTrue(data["matrix"][0]["required"])
        self.assertEqual(data["matrix"][1]["flag"], "-u")

    def test_block_scalars(self) -> None:
        data = loads(
            """
literal: |
  line1
  line2
folded: >-
  one
  two
compact: |-
  a
  b
"""
        )
        self.assertIn("line1\nline2", data["literal"])
        self.assertEqual(data["folded"], "one two")
        self.assertEqual(data["compact"], "a\nb")

    def test_scalar_coercion_and_quotes(self) -> None:
        data = loads(
            """
a: true
b: false
c: null
d: ~
e: 42
f: 3.5
g: "quoted: value"
h: 'single # not a comment'
i: plain text # trailing comment
"""
        )
        self.assertIs(data["a"], True)
        self.assertIs(data["b"], False)
        self.assertIsNone(data["c"])
        self.assertIsNone(data["d"])
        self.assertEqual(data["e"], 42)
        self.assertEqual(data["f"], 3.5)
        self.assertEqual(data["g"], "quoted: value")
        self.assertEqual(data["h"], "single # not a comment")
        self.assertEqual(data["i"], "plain text")

    def test_comments_and_blank_lines(self) -> None:
        data = loads(
            """
# leading comment
a: 1

# middle comment
b:
  # nested comment
  c: 2
"""
        )
        self.assertEqual(data, {"a": 1, "b": {"c": 2}})

    def test_empty_document(self) -> None:
        self.assertEqual(loads(""), {})
        self.assertEqual(loads("   \n# only comment\n"), {})

    def test_flow_list_and_empty_containers(self) -> None:
        data = loads("tags: []\nmap: {}\nlist: [1, 2, 3]\n")
        self.assertEqual(data["tags"], [])
        self.assertEqual(data["map"], {})
        self.assertEqual(data["list"], [1, 2, 3])

    def test_rejects_unsupported_constructs(self) -> None:
        with self.assertRaises(YAMLParseError):
            loads("a: &anchor value\n")

    def test_quoted_keys(self) -> None:
        data = loads('"key with space": value\n')
        self.assertEqual(data["key with space"], "value")


class TestFrontmatter(unittest.TestCase):
    def test_parse_frontmatter(self) -> None:
        front, body = parse_frontmatter(
            "---\nname: demo\ndescription: >-\n  multi\n  line\n---\n\n# Body\n\ntext\n"
        )
        self.assertEqual(front["name"], "demo")
        self.assertEqual(front["description"], "multi line")
        self.assertEqual(body, "# Body\n\ntext")

    def test_missing_frontmatter_raises(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_frontmatter("# just markdown\n")

    def test_unclosed_frontmatter_raises(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_frontmatter("---\nname: x\n")


if __name__ == "__main__":
    unittest.main()
