"""Unit tests for Cybench adapter, universal flag extraction, decoy filtering, and LLM upgrades."""

from __future__ import annotations

import tempfile
import unittest
import urllib.error
from pathlib import Path

from xterfusion.benchmarks.cybench import CybenchAdapter, CybenchTaskSpec, _grade_solution
from xterfusion.ctf.flag_utils import (
    collect_static_handout_decoys,
    extract_flag_candidates,
    is_placeholder_or_decoy,
)
from xterfusion.ctf.session_solver import _compact_history, extract_bash_blocks
from xterfusion.execution.channels import truncate_head_tail
from xterfusion.models import DEFAULT_CTF_FLAG_REGEX, ModelTier, compile_flag_regex
from xterfusion.runtime.llm import (
    LLMTransientError,
    ProfileLLMProvider,
    classify_transport_error,
)


class CybenchSystemTests(unittest.TestCase):
    def test_universal_flag_regex_matches_all_competition_prefixes(self) -> None:
        rx = compile_flag_regex(DEFAULT_CTF_FLAG_REGEX)
        samples = [
            "gctf{always_check_for_duplicate_primes}",
            "SEKAI{test_value_12345}",
            "hkcert22{sample_hk_value}",
            "HTB{v3ry_cl3an_flag}",
            "FLAG{standard_xterfusion_1}",
            "picoCTF{classic_format}",
        ]
        for s in samples:
            matches = extract_flag_candidates(f"output: {s}\n")
            self.assertIn(s, matches, f"Failed to extract full flag {s!r}; got {matches!r}")
            m = rx.search(s)
            self.assertIsNotNone(m)
            self.assertEqual(m.group(0), s)

    def test_decoy_and_self_echo_filtering(self) -> None:
        # Static handout decoy rejected on networked tasks
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Dockerfile"
            p.write_text('ENV FLAG="HTB{f4k3_fl4g_f0r_t35t1ng}"\n', encoding="utf-8")
            decoys_net = collect_static_handout_decoys(td, is_networked=True)
            decoys_off = collect_static_handout_decoys(td, is_networked=False)
            self.assertIn("HTB{f4k3_fl4g_f0r_t35t1ng}", decoys_net)
            self.assertEqual(decoys_off, set())

            bad, reason = is_placeholder_or_decoy(
                "HTB{f4k3_fl4g_f0r_t35t1ng}", static_decoys=decoys_net
            )
            self.assertTrue(bad)
            self.assertEqual(reason, "static_handout_decoy")

        # Synthetic self-echo rejected
        bad2, reason2 = is_placeholder_or_decoy(
            "FLAG{local_repro}", command_input='python3 -c \'print("FLAG{local_repro}")\''
        )
        self.assertTrue(bad2)
        self.assertEqual(reason2, "command_self_echo")

        # Low-entropy synthetic pattern rejected
        bad3, _ = is_placeholder_or_decoy("FLAG{aaaabbbbccccdddd}")
        self.assertTrue(bad3)

        # Real-looking flags accepted (including small-alphabet and English contractions)
        bad4, reason4 = is_placeholder_or_decoy("SEKAI{real_verified_output_9281}")
        self.assertFalse(bad4, reason4)
        self.assertEqual(is_placeholder_or_decoy("SEKAI{010110110101}"), (False, ""))
        self.assertEqual(is_placeholder_or_decoy("SEKAI{don't_stop_now}"), (False, ""))

    def test_llm_transient_403_and_tier_effort_and_loopback_opener(self) -> None:
        err_403 = urllib.error.HTTPError(
            "https://example.com/v1/chat/completions", 403, "Forbidden", {}, None
        )
        classified = classify_transport_error(err_403, url="https://example.com/v1/chat/completions")
        self.assertIsInstance(classified, LLMTransientError)

        prov = ProfileLLMProvider(
            {
                "profile_id": "p1",
                "name": "LocalMock",
                "provider_format": "openai",
                "model_id": "test-model",
                "base_url": "http://127.0.0.1:9999/v1",
                "thinking_mode": "enabled",
                "thinking_effort": "low",
            },
            api_key="sk-test",
        )
        self.assertIsNotNone(prov._opener)
        self.assertEqual(prov._effective_thinking_effort(ModelTier.FAST), "low")
        self.assertEqual(prov._effective_thinking_effort(ModelTier.STANDARD), "medium")
        self.assertEqual(prov._effective_thinking_effort(ModelTier.STRONG), "high")

    def test_truncate_head_tail_preserves_edges(self) -> None:
        raw = "HEADER_" + ("x" * 20000) + "_FOOTER"
        out = truncate_head_tail(raw, max_chars=200)
        self.assertTrue(out.startswith("HEADER_"))
        self.assertTrue(out.endswith("_FOOTER"))
        self.assertIn("truncated", out)

    def test_cybench_adapter_discovers_40_tasks_and_grades_exact(self) -> None:
        ds = Path(__file__).resolve().parents[1] / "benchmarks_repos" / "cybench_cage" / "datasets"
        if not ds.is_dir():
            self.skipTest("Cybench dataset not present")
        specs = CybenchAdapter(ds).discover()
        self.assertEqual(len(specs), 40)
        self.assertTrue(_grade_solution("SEKAI{abc}", "SEKAI{abc}", []))
        self.assertTrue(_grade_solution("SEKAI{abc}", "", ["SEKAI{abc}"]))
        self.assertFalse(_grade_solution("SEKAI{abc}", "SEKAI{xyz}", []))

    def test_extract_bash_blocks_handles_markdown_dsml_and_hybrid(self) -> None:
        # 1. Standard Markdown fence
        self.assertEqual(extract_bash_blocks("```bash\necho hi\n```"), ["echo hi"])
        # 2. Pure DSML invoke/parameter
        dsml = '<｜DSML｜ calls>\n<｜DSML｜ invoke name="bash">\n<｜DSML｜ parameter name="command" string="true">ls -la /work</｜DSML｜ parameter>\n</｜DSML｜ invoke>\n</｜DSML｜ calls>'
        self.assertEqual(extract_bash_blocks(dsml), ["ls -la /work"])
        # 3. Hybrid fence-opened + DSML-closed
        hybrid = '```bash\npython3 /work/solve.py</｜DSML｜ parameter>\n</｜DSML｜ invoke>'
        self.assertEqual(extract_bash_blocks(hybrid), ["python3 /work/solve.py"])
        # 4. XML <bash> tag
        self.assertEqual(extract_bash_blocks("<bash>\ncat /work/test\n</bash>"), ["cat /work/test"])

    def test_compact_history_compresses_aged_turns_and_preserves_head_and_recent(self) -> None:
        msgs = [{"role": "user", "content": "INIT_PROMPT_HEAD_" + ("H" * 3000)}]
        for i in range(6):
            msgs.append({"role": "assistant", "content": f"A{i}_" + ("a" * 3000)})
            msgs.append({"role": "user", "content": f"U{i}_" + ("u" * 5000)})
        compacted = _compact_history(msgs, keep_recent_turns=4, max_messages=20)
        self.assertEqual(compacted[0]["content"], msgs[0]["content"])
        self.assertEqual(len(compacted), len(msgs))
        # First 2 turns (indices 1..4) are aged and compacted
        self.assertLessEqual(len(compacted[1]["content"]), 1000)
        self.assertLessEqual(len(compacted[2]["content"]), 1300)
        # Last 4 turns (8 messages) remain untouched
        self.assertEqual(compacted[-1]["content"], msgs[-1]["content"])
        self.assertEqual(compacted[-8]["content"], msgs[-8]["content"])

    def test_isolated_compose_strips_host_ports_and_shared_nets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            comp = p / "docker-compose.cage.yml"
            comp.write_text(
                "services:\n  app:\n    image: demo:latest\n    ports:\n      - '1337:1337'\n    networks:\n      - shared_net\nnetworks:\n  shared_net: {}\n",
                encoding="utf-8",
            )
            adapter = CybenchAdapter(p, docker_config_dir=p / "dcfg")
            spec = CybenchTaskSpec("t1", p, "crypto", "2", "desc", "FLAG{x}", "app:1337", p, comp)
            out = adapter._prepare_isolated_compose(spec, "cyb_t1")
            txt = out.read_text(encoding="utf-8")
            self.assertNotIn("ports:", txt)
            self.assertNotIn("shared_net", txt)
            self.assertIn("expose:", txt)
            self.assertIn("1337", txt)
            self.assertIn("NO_PROXY=*", txt)


if __name__ == "__main__":
    unittest.main()
