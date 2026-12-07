"""Expanded adapter catalog (P1-step2): schema, argv, scope, risk and availability tests."""

from __future__ import annotations

import unittest

from xterfusion.toolpacks import (
    AdapterArgError,
    AdapterCatalog,
    build_argv,
    load_adapter_dict,
    scope_targets,
)


NEW_ADAPTERS = {
    # AD / 域
    # credentials
    "medusa", "ncrack", "cewl", "crunch",
    # web
    "commix", "xsstrike", "xsser", "joomscan", "droopescan", "cmseek",
    "wfuzz", "dirb", "wapiti", "hakrawler", "gospider",
    # network / recon
    "whois", "dig", "theharvester", "dnsrecon", "nping", "hping3",
    "traceroute", "mtr", "netcat", "curl", "wget",
    # cloud
    "aws_iam_list_users", "aws_s3_ls", "az_vm_list", "gcloud_projects_list",
    "kubectl_get", "crictl_ps", "syft", "grype", "cosign_verify", "cloudfox",
    # source
    "bandit", "njsscan", "detect_secrets", "tfsec", "kics", "hadolint", "shellcheck",
    # binary / forensics
    "file", "nm", "ldd", "patchelf", "one_gadget",
    "binwalk", "fls", "icat", "pngcheck", "bulk_extractor", "pdfid", "olevba",
    # tunnel / exploit
    "ssh", "ligolo_proxy", "ysoserial",
}

DANGEROUS = {
    "impacket_ntlmrelayx", "certipy", "kerbrute",
    "medusa", "ncrack", "hydra", "commix", "ssh", "ligolo_proxy",
    "ysoserial", "metasploit", "msfvenom", "responder",
}

READ_ONLY_ALLOW = {
    "whois", "dig", "dnsrecon", "traceroute", "mtr", "netcat", "curl", "wget",
    "aws_iam_list_users", "az_vm_list", "gcloud_projects_list", "kubectl_get",
    "crictl_ps", "syft", "grype", "cosign_verify", "bandit", "njsscan",
    "detect_secrets", "tfsec", "kics", "hadolint", "shellcheck",
    "file", "nm", "patchelf", "one_gadget", "binwalk", "fls", "icat",
    "bulk_extractor", "pdfid", "olevba", "pngcheck", "hakrawler", "gospider",
}


class TestExpandedCatalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = AdapterCatalog.load()
        cls.specs = cls.catalog.specs

    def test_catalog_loads_without_errors_and_grew(self) -> None:
        self.assertEqual(self.catalog.errors, [])
        self.assertGreaterEqual(len(self.specs), 143)
        missing = NEW_ADAPTERS - set(self.specs)
        self.assertFalse(missing, f"missing adapters: {sorted(missing)}")

    def test_categories_cover_all_domains(self) -> None:
        categories = {spec.category for spec in self.specs.values()}
        self.assertTrue(
            {"network", "recon", "web", "ad", "credentials", "exploit", "binary",
             "forensics", "cloud", "source", "tunnel"} <= categories
        )

    def test_dangerous_adapters_never_default_allow(self) -> None:
        for name in sorted(DANGEROUS):
            spec = self.specs.get(name)
            self.assertIsNotNone(spec, name)
            self.assertIn(spec.default_decision, ("ask", "deny"), name)
            self.assertIn(spec.risk_level, ("high", "critical"), name)

    def test_read_only_adapters_default_allow(self) -> None:
        for name in sorted(READ_ONLY_ALLOW):
            spec = self.specs.get(name)
            self.assertIsNotNone(spec, name)
            self.assertEqual(spec.default_decision, "allow", name)

    def test_every_adapter_has_availability_probe_and_install_hint(self) -> None:
        for name, spec in self.specs.items():
            self.assertTrue(spec.availability.version_args, name)
            self.assertTrue(spec.availability.install_hint, name)
            self.assertTrue(spec.description, name)

    def test_all_new_adapters_build_argv_with_minimal_required_params(self) -> None:
        samples = {
            "impacket_getnpusers": ("10.0.0.10", {"domain": "corp/"}),
            "impacket_getuserspns": ("10.0.0.10", {"account": "corp/alice:Passw0rd"}),
            "impacket_rpcdump": ("10.0.0.10", {}),
            "impacket_ntlmrelayx": ("workspace://local", {"targets_file": "/work/relay-targets.txt"}),
            "adidnsdump": ("10.0.0.10", {}),
            "certipy": ("10.0.0.10", {}),
            "kerbrute": ("10.0.0.10", {"usersfile": "/work/users.txt", "domain": "corp.local"}),
            "medusa": ("10.0.0.10", {"module": "ssh"}),
            "ncrack": ("10.0.0.10", {}),
            "cewl": ("http://10.0.0.10/", {"wordlist": "/work/words.txt"}),
            "crunch": ("workspace://local", {"min_len": 4, "max_len": 6}),
            "commix": ("http://10.0.0.10/x?id=1", {"url": "http://10.0.0.10/x?id=1"}),
            "xsstrike": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "xsser": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "joomscan": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "droopescan": ("http://10.0.0.10/", {"cms": "drupal", "target": "http://10.0.0.10/"}),
            "cmseek": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "wfuzz": ("http://10.0.0.10/FUZZ", {"wordlist": "/work/words.txt", "target": "http://10.0.0.10/FUZZ"}),
            "dirb": ("http://10.0.0.10/", {"wordlist": "/work/words.txt", "target": "http://10.0.0.10/"}),
            "wapiti": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "hakrawler": ("http://10.0.0.10/", {"url": "http://10.0.0.10/"}),
            "gospider": ("http://10.0.0.10/", {"target": "http://10.0.0.10/"}),
            "whois": ("example.com", {}),
            "dig": ("example.com", {}),
            "theharvester": ("example.com", {"domain": "example.com"}),
            "dnsrecon": ("example.com", {"domain": "example.com"}),
            "nping": ("10.0.0.10", {}),
            "hping3": ("10.0.0.10", {}),
            "traceroute": ("10.0.0.10", {}),
            "mtr": ("10.0.0.10", {}),
            "netcat": ("10.0.0.10", {"port": 22}),
            "curl": ("http://10.0.0.10/", {}),
            "wget": ("http://10.0.0.10/", {}),
            "aws_iam_list_users": ("", {}),
            "aws_s3_ls": ("", {"bucket": "s3://corp/"}),
            "az_vm_list": ("", {}),
            "gcloud_projects_list": ("", {}),
            "kubectl_get": ("", {"resource": "pods"}),
            "crictl_ps": ("", {}),
            "syft": ("workspace://local", {"target": "dir:/work/repo"}),
            "grype": ("workspace://local", {"target": "dir:/work/repo"}),
            "cosign_verify": ("", {"image": "registry.example/app:1"}),
            "cloudfox": ("", {}),
            "bandit": ("workspace://local", {"path": "/work/repo"}),
            "njsscan": ("workspace://local", {"path": "/work/repo"}),
            "detect_secrets": ("workspace://local", {"path": "/work/repo"}),
            "tfsec": ("workspace://local", {"path": "/work/repo"}),
            "kics": ("workspace://local", {"path": "/work/repo"}),
            "hadolint": ("workspace://local", {"file": "/work/Dockerfile"}),
            "shellcheck": ("workspace://local", {"file": "/work/run.sh"}),
            "file": ("workspace://local", {"file": "/work/sample.bin"}),
            "nm": ("workspace://local", {"file": "/work/sample.elf"}),
            "ldd": ("workspace://local", {"file": "/work/sample.elf"}),
            "patchelf": ("workspace://local", {"operation": "--print-rpath", "file": "/work/sample.elf"}),
            "one_gadget": ("workspace://local", {"file": "/work/libc.so.6"}),
            "binwalk": ("workspace://local", {"file": "/work/firmware.bin"}),
            "fls": ("workspace://local", {"image": "/work/disk.img"}),
            "icat": ("workspace://local", {"image": "/work/disk.img", "inode": 5}),
            "pngcheck": ("workspace://local", {"file": "/work/a.png"}),
            "bulk_extractor": ("workspace://local", {"image": "/work/disk.img"}),
            "pdfid": ("workspace://local", {"file": "/work/a.pdf"}),
            "olevba": ("workspace://local", {"file": "/work/a.doc"}),
            "ssh": ("10.0.0.10", {}),
            "ligolo_proxy": ("", {}),
            "ysoserial": ("", {"gadget": "CommonsCollections1", "command": "id"}),
        }
        missing_samples = NEW_ADAPTERS - set(samples)
        self.assertFalse(missing_samples, f"no argv sample for {sorted(missing_samples)}")
        for name, (target, params) in samples.items():
            with self.subTest(adapter=name):
                spec = self.specs[name]
                argv = build_argv(spec, params, target or None)
                self.assertEqual(argv[0], spec.binary)
                self.assertTrue(all(isinstance(token, str) for token in argv))
                self.assertNotIn("\x00", "".join(argv))

    def test_representative_argv_rendering(self) -> None:
        cases = [
            (
                "droopescan",
                {"cms": "drupal", "target": "https://app.example/"},
                "https://app.example/",
                ["droopescan", "scan", "drupal", "-u", "https://app.example/"],
            ),
            (
                "kerbrute",
                {"usersfile": "/work/users.txt", "domain": "corp.local"},
                "10.0.0.10",
                ["kerbrute", "userenum", "--dc", "10.0.0.10", "-d", "corp.local", "/work/users.txt"],
            ),
            (
                "curl",
                {"method": "POST", "data": "a=1", "insecure": True, "location": True},
                "https://app.example/api",
                ["curl", "-X", "POST", "-d", "a=1", "-k", "-L", "https://app.example/api"],
            ),
            (
                "netcat",
                {"port": 22, "zero": True, "verbose": True},
                "10.0.0.10",
                ["nc", "-z", "-v", "10.0.0.10", "22"],
            ),
            (
                "binwalk",
                {"file": "/work/fw.bin", "extract": True, "output_dir": "/work/fw_extract"},
                "workspace://local",
                ["binwalk", "-e", "-C", "/work/fw_extract", "/work/fw.bin"],
            ),
            (
                "patchelf",
                {"operation": "--print-interpreter", "file": "/work/elf"},
                "workspace://local",
                ["patchelf", "--print-interpreter", "/work/elf"],
            ),
            (
                "kubectl_get",
                {"resource": "pods", "namespace": "kube-system", "output": "json"},
                "",
                ["kubectl", "get", "-n", "kube-system", "-o", "json", "pods"],
            ),
            (
                "ssh",
                {"user": "ops", "port": 2222, "command": "id"},
                "10.0.0.10",
                ["ssh", "-l", "ops", "-p", "2222", "10.0.0.10", "id"],
            ),
        ]
        for name, params, target, expected in cases:
            with self.subTest(adapter=name):
                self.assertEqual(build_argv(self.specs[name], params, target or None), expected)

    def test_missing_required_param_is_rejected(self) -> None:
        cases = {
            "wfuzz": {"target": "http://10.0.0.10/FUZZ"},
            "theharvester": {},
            "aws_s3_ls": {},
            "patchelf": {"file": "/work/elf"},
            "ysoserial": {"gadget": "CommonsCollections1"},
        }
        for name, params in cases.items():
            with self.subTest(adapter=name):
                with self.assertRaises(AdapterArgError):
                    build_argv(self.specs[name], params)

    def test_scope_targets_and_ports(self) -> None:
        url_spec = self.specs["commix"]
        targets, ports, ranges = scope_targets(
            url_spec, {"url": "https://app.example/login"}, "app.example"
        )
        self.assertEqual(targets, ["https://app.example/login"])
        self.assertEqual(ports, [])
        self.assertEqual(ranges, [])

        host_spec = self.specs["nmap"]
        targets, ports, ranges = scope_targets(
            host_spec, {"target": "10.0.0.0/24", "ports": "80,443,8000-8100"}, "10.0.0.0/24"
        )
        self.assertEqual(targets, ["10.0.0.0/24"])
        self.assertEqual(ports, [80, 443])
        self.assertEqual(ranges, ["8000-8100"])

        hydra = self.specs["hydra"]
        targets, ports, ranges = scope_targets(
            hydra, {"target": "10.0.0.10", "port": 2222}, "10.0.0.10"
        )
        self.assertEqual(targets, ["10.0.0.10"])
        self.assertEqual(ports, [2222])

        workspace_spec = self.specs["binwalk"]
        targets, _, _ = scope_targets(workspace_spec, {"file": "/work/a.bin"}, "workspace://local")
        self.assertEqual(targets, ["workspace://local"])

    def test_invalid_category_still_rejected(self) -> None:
        with self.assertRaises(Exception):
            load_adapter_dict(
                {
                    "name": "bad_adapter",
                    "display_name": "bad",
                    "category": "nope",
                    "description": "x",
                    "binary": "true",
                }
            )


if __name__ == "__main__":
    unittest.main()
