import contextlib
from io import StringIO
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from build_routing import (
    ANTHROPIC_IPV4_CIDRS,
    ANTHROPIC_IPV6_BLOCK,
    CLAUDE_ECOSYSTEM_DOMAINS,
    CLIENT_FORMATS,
    audit_domains,
    build_rules,
    export_client_rules,
    main,
    unique_json_object,
    validate_rules,
)


ROOT = Path(__file__).resolve().parent


class DomainAuditTests(unittest.TestCase):
    def test_snapshot_counts_and_existing_rules_unchanged(self):
        before = list(CLAUDE_ECOSYSTEM_DOMAINS)
        output = StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["audit-domains"]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["snapshotDate"], "2026-12-13")
        self.assertEqual(report["source"], "bundled")
        self.assertIs(report["trafficVerified"], False)
        self.assertEqual(report["counts"], {"exact": 5, "parent": 4, "keyword": 0, "unlisted": 15})
        rows = {row["host"]: row for row in report["hosts"]}
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows["segment.com"]["match"], "exact")
        self.assertEqual(rows["goodstack.io"]["match"], "exact")
        self.assertEqual(rows["maps.claudeusercontent.com"]["match"], "parent")
        self.assertEqual(rows["help.goodstack.org"]["match"], "parent")
        self.assertEqual(sum(row["group"] == "integrations" for row in rows.values()), 12)
        self.assertEqual(before, CLAUDE_ECOSYSTEM_DOMAINS)

    def test_label_boundary_and_precedence_are_independent_of_entry_order(self):
        entries = ["keyword:map", "domain:laude.com", "domain:claudeusercontent.com",
                   "domain:maps.claudeusercontent.com", "keyword:pages"]
        report = audit_domains(entries)
        self.assertEqual(report, audit_domains(reversed(entries)))
        matches = {row["host"]: row["match"] for row in report["hosts"]}
        self.assertEqual(matches["assets.claude.com"], "unlisted")
        self.assertEqual(matches["maps.claudeusercontent.com"], "exact")
        self.assertEqual(matches["pages.claudeusercontent.com"], "parent")
        self.assertEqual(matches["mapsresources-pa.googleapis.com"], "keyword")

    def test_custom_list_is_read_only_and_not_disclosed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "personal-rules.txt"
            payload = b"\xef\xbb\xbf# example\r\n\r\ndomain:CLAUDE.COM.\r\ndomain:internal.invalid\r\nkeyword:private-tag"
            path.write_bytes(payload)
            output = StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(main(["audit-domains", "--domains-file", str(path)]), 0)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(list(path.parent.iterdir()), [path])
            for private in (path.name, "internal.invalid", "private-tag"):
                self.assertNotIn(private, output.getvalue())
            report = json.loads(output.getvalue())
            self.assertEqual(report["source"], "custom")
            self.assertEqual(report["counts"], {"exact": 0, "parent": 1, "keyword": 0, "unlisted": 23})

    def test_invalid_lists_stop_without_echoing_the_file_or_its_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "personal-rules.txt"
            for data in (None, b"# empty", b"\xff", b"domain:", b"keyword:", b"domain:private..invalid",
                         b"domain:valid.invalid\nhttps://private.invalid", b"keyword:private item"):
                with self.subTest(data=data):
                    if data is not None:
                        path.write_bytes(data)
                    errors = StringIO()
                    with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as raised:
                        main(["audit-domains", "--domains-file", str(path)])
                    self.assertEqual(raised.exception.code, 1)
                    self.assertIn("Error:", errors.getvalue())
                    self.assertNotIn("personal-rules", errors.getvalue())
                    self.assertNotIn("private", errors.getvalue())


class RoutingTests(unittest.TestCase):
    def test_default_order_and_coverage(self):
        rules = build_rules()
        self.assertEqual(rules[0]["domain"], ["geosite:private"])
        self.assertIn("100.64.0.0/10", rules[1]["ip"])
        direct_networks = [ipaddress.ip_network(value) for value in rules[1]["ip"]]
        for fake_ip_range in ("198.18.0.0/15", "fc00::/18"):
            fake_network = ipaddress.ip_network(fake_ip_range)
            self.assertFalse(any(network.overlaps(fake_network) for network in direct_networks))
        self.assertEqual(rules[2]["domain"], ["geosite:cn"])
        self.assertEqual(rules[3]["ip"], ["geoip:cn"])
        self.assertEqual((rules[-1]["outboundTag"], rules[-1]["port"]), ("proxy", "0-65535"))
        validate_rules(rules)

    def test_bundled_template_validates(self):
        template_path = ROOT / "routing-template.json"
        with contextlib.redirect_stdout(StringIO()):
            self.assertEqual(main(["validate", str(template_path)]), 0)

    def test_optional_external_rule_precedes_domestic(self):
        rules = build_rules(external_first_xray=True)
        self.assertEqual(rules[2]["domain"], ["geosite:geolocation-!cn"])
        self.assertEqual(rules[2]["outboundTag"], "proxy")
        self.assertEqual(rules[3]["domain"], ["geosite:cn"])
        validate_rules(rules, external_first_xray=True)
        with self.assertRaises(ValueError):
            validate_rules(rules)

    def test_global_proxy_mode_omits_domestic_split_tunnel(self):
        rules = build_rules(global_proxy=True)
        self.assertEqual(len(rules), 3)
        self.assertEqual([r["outboundTag"] for r in rules], ["direct", "direct", "proxy"])
        validate_rules(rules, global_proxy=True)
        with self.assertRaises(ValueError):
            validate_rules(rules)

    def test_claude_ecosystem_split_and_global_presets(self):
        split_rules = build_rules(claude_ecosystem=True)
        self.assertEqual(len(split_rules), 9)
        self.assertEqual((split_rules[0]["network"], split_rules[0]["port"], split_rules[0]["outboundTag"]), ("udp", "443", "block"))
        self.assertEqual(split_rules[1]["ip"], ANTHROPIC_IPV6_BLOCK)
        self.assertEqual(split_rules[1]["outboundTag"], "block")
        self.assertEqual(split_rules[2]["domain"], CLAUDE_ECOSYSTEM_DOMAINS)
        self.assertEqual(split_rules[2]["outboundTag"], "proxy")
        self.assertIn("domain:claudemcpcontent.com", split_rules[2]["domain"])
        self.assertNotIn("domain:claudemcpclient.com", split_rules[2]["domain"])
        for extra in (
            "domain:datadoghq-browser-agent.com",
            "domain:hexagon-analytics.com",
            "domain:segment.com",
            "domain:statsigapi.net",
            "domain:claude.site",
            "domain:cdnjs.cloudflare.com",
            "domain:cdn.jsdelivr.net",
            "domain:claude.fedstart.com",
            "domain:mcp.sentry.dev",
            "domain:goodstack.io",
            "domain:goodstack.org",
        ):
            self.assertIn(extra, split_rules[2]["domain"])
        self.assertEqual(split_rules[3]["ip"], ANTHROPIC_IPV4_CIDRS)
        self.assertEqual(split_rules[3]["outboundTag"], "proxy")
        self.assertEqual(split_rules[4]["domain"], ["geosite:private"])
        self.assertEqual(split_rules[-1]["outboundTag"], "proxy")
        validate_rules(split_rules, claude_ecosystem=True)
        with self.assertRaises(ValueError):
            validate_rules(split_rules)

        global_rules = build_rules(global_proxy=True, claude_ecosystem=True)
        self.assertEqual(len(global_rules), 7)
        self.assertEqual(
            [r["outboundTag"] for r in global_rules],
            ["block", "block", "proxy", "proxy", "direct", "direct", "proxy"],
        )
        validate_rules(global_rules, global_proxy=True, claude_ecosystem=True)

    def test_bundled_claude_presets_and_doh_output(self):
        split_preset = ROOT / "routing-claude-ecosystem.json"
        global_preset = ROOT / "routing-claude-global.json"
        with contextlib.redirect_stdout(StringIO()):
            self.assertEqual(main(["validate", str(split_preset), "--claude-ecosystem"]), 0)
        with contextlib.redirect_stdout(StringIO()):
            self.assertEqual(main(["validate", str(global_preset), "--global-proxy", "--claude-ecosystem"]), 0)
        buf = StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["print-doh-domains"]), 0)
        lines = [line.strip() for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(lines, CLAUDE_ECOSYSTEM_DOMAINS)

    def test_bundled_doh_domain_file_matches_ecosystem_list(self):
        lines = (ROOT / "claude-doh-domains.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, CLAUDE_ECOSYSTEM_DOMAINS)

    def test_cli_help_reports_current_domain_count(self):
        expected = f"{len(CLAUDE_ECOSYSTEM_DOMAINS)} Claude ecosystem domains"
        for argv in (["--help"], ["generate", "--help"]):
            buf = StringIO()
            with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
                main(argv)
            text = " ".join(buf.getvalue().split())
            self.assertIn(expected, text)
            self.assertNotIn("23 Claude", text)

    def test_unsafe_catch_all_is_rejected(self):
        rules = build_rules()
        rules[-1]["outboundTag"] = "direct"
        with self.assertRaises(ValueError):
            validate_rules(rules)

    def test_unexpected_filter_or_non_boolean_rule_fails(self):
        rules = build_rules()
        rules[-1]["inboundTag"] = ["http"]
        with self.assertRaises(ValueError):
            validate_rules(rules)
        rules = build_rules()
        rules[-1]["enabled"] = 1
        with self.assertRaises(ValueError):
            validate_rules(rules)

    def test_rule_order_is_validated(self):
        rules = build_rules()
        rules[0], rules[-1] = rules[-1], rules[0]
        with self.assertRaises(ValueError):
            validate_rules(rules)

    def test_duplicate_json_fields_are_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"outboundTag":"proxy","outboundTag":"direct"}', object_pairs_hook=unique_json_object)

    def test_cli_round_trip_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "routing.json"
            with contextlib.redirect_stdout(StringIO()), contextlib.redirect_stderr(StringIO()):
                self.assertEqual(main(["generate", str(path)]), 0)
                self.assertEqual(main(["validate", str(path)]), 0)
                data = path.read_bytes()
                with self.assertRaises(SystemExit) as raised:
                    main(["generate", str(path), "--external-first-xray"])
                self.assertEqual(raised.exception.code, 1)
                self.assertEqual(path.read_bytes(), data)

    def test_multi_client_export_formats_and_cli_no_overwrite(self):
        self.assertEqual(CLIENT_FORMATS, ("v2rayn", "v2rayng", "clash", "singbox"))
        v2n_text, v2n_ext = export_client_rules("v2rayn", claude_ecosystem=True)
        self.assertEqual(v2n_ext, ".json")
        self.assertEqual(v2n_text, (ROOT / "routing-claude-ecosystem.json").read_text(encoding="utf-8"))

        v2ng_text, v2ng_ext = export_client_rules("v2rayng", claude_ecosystem=True)
        self.assertEqual(v2ng_ext, ".json")
        self.assertEqual(v2ng_text, (ROOT / "mobile" / "android-v2rayng-claude-routing.json").read_text(encoding="utf-8"))

        clash_yaml, clash_ext = export_client_rules("clash", claude_ecosystem=True)
        self.assertEqual(clash_ext, ".yaml")
        self.assertIn("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", clash_yaml)
        self.assertIn("  - DOMAIN-SUFFIX,withpersona.com,PROXY", clash_yaml)
        self.assertIn("  - DOMAIN-KEYWORD,browser-intake,PROXY", clash_yaml)
        self.assertIn("  - IP-CIDR,160.79.104.0/21,PROXY,no-resolve", clash_yaml)
        self.assertIn("  - IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve", clash_yaml)
        self.assertIn("  - MATCH,PROXY", clash_yaml)
        self.assertLess(clash_yaml.index("DOMAIN-SUFFIX,claude.ai"), clash_yaml.index("IP-CIDR6,2607:6bc0::/48"))

        sb_text, sb_ext = export_client_rules("singbox", claude_ecosystem=True)
        self.assertEqual(sb_ext, ".json")
        sb_obj = json.loads(sb_text)
        self.assertEqual(sb_obj["route"]["final"], "proxy")
        self.assertEqual(sb_obj["route"]["rules"][0], {"network": "udp", "port": [443], "action": "reject"})
        self.assertIn("withpersona.com", sb_obj["route"]["rules"][1]["domain_suffix"])
        self.assertEqual(sb_obj["route"]["rules"][1]["domain_keyword"], ["browser-intake"])
        self.assertEqual(sb_obj["route"]["rules"][-1], {"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"})

        sb_global, _ = export_client_rules("singbox", global_proxy=True, claude_ecosystem=True)
        self.assertNotIn("geosite-cn", sb_global)

        with tempfile.TemporaryDirectory() as directory:
            out_path = Path(directory) / "clash.yaml"
            with contextlib.redirect_stdout(StringIO()), contextlib.redirect_stderr(StringIO()):
                self.assertEqual(main(["export-client", "--format", "clash", "--output", str(out_path)]), 0)
                self.assertEqual(out_path.read_text(encoding="utf-8"), clash_yaml)
                with self.assertRaises(SystemExit) as raised:
                    main(["export-client", "--format", "clash", "--output", str(out_path)])
                self.assertEqual(raised.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
