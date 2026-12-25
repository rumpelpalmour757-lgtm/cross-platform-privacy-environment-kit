#!/usr/bin/env python3
"""Generate or check v2rayN routing rules, or audit domain-list coverage offline."""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

from config_snapshot import SnapshotError, check_ancestors, checked_stat, local_path


# List the intended ranges explicitly. Broad reserved-range datasets can
# contain synthetic DNS ranges that must remain under the tunnel's control.
LOCAL_NETWORKS = [
    "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fd00::/8", "fe80::/10",
]

# Anthropic IPv6 prefixes that often return 502 over IPv4-only exits.
ANTHROPIC_IPV6_BLOCK = [
    "2607:6bc0::/48",
    "2607:6bc0:11::/48",
]

# Core Claude/Anthropic domains plus peripheral telemetry, verification,
# payment, support, and identity domains observed in client audits.
CLAUDE_ECOSYSTEM_DOMAINS = [
    "domain:claude.ai",
    "domain:claude.com",
    "domain:clau.de",
    "domain:anthropic.com",
    "domain:claudeusercontent.com",
    "domain:claudemcpcontent.com",
    "domain:modelcontextprotocol.io",
    "domain:sentry.io",
    "domain:datadoghq.com",
    "keyword:browser-intake",
    "domain:growthbook.io",
    "domain:segment.io",
    "domain:siftscience.com",
    "domain:usefathom.com",
    "domain:hcaptcha.com",
    "domain:challenges.cloudflare.com",
    "domain:recaptcha.net",
    "domain:stripe.com",
    "domain:stripe.network",
    "domain:stripecdn.com",
    "domain:intercom.io",
    "domain:intercomcdn.com",
    "domain:withpersona.com",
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
]

# Anthropic official IPv4 allocation (AS399358).
ANTHROPIC_IPV4_CIDRS = [
    "160.79.104.0/21",
]


# Public service hostnames for offline comparison only. No browsing history or rule changes.
AUDIT_DOMAIN_GROUPS = {
    "eligibility": ("goodstack.io", "help.goodstack.org"),
    "shared": ("datadoghq-browser-agent.com", "hexagon-analytics.com", "segment.com", "statsigapi.net"),
    "first_party": ("assets.claude.com", "maps.claudeusercontent.com", "pages.claudeusercontent.com"),
    "resources": ("mapsresources-pa.googleapis.com", "places.googleapis.com", "playwright.download.prss.microsoft.com"),
    "integrations": (
        "mcp.box.com", "mcp.dropbox.com", "mcp.figma.com", "mcp.notion.com", "mcp.slack.com",
        "mcp.linear.app", "mcp.atlassian.com", "mcp.asana.com", "mcp.strava.com",
        "services.functionhealth.com", "bedrock-mantle.us-east-1.api.aws", "resource.services.ai.azure.com",
    ),
}
MAX_DOMAIN_FILE_BYTES = 1024 * 1024
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _read_domain_entries(path):
    try:
        path = local_path(path)
        check_ancestors(path.parent)
        info = checked_stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DOMAIN_FILE_BYTES:
            raise ValueError
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise ValueError
            data = stream.read(MAX_DOMAIN_FILE_BYTES + 1)
        if len(data) > MAX_DOMAIN_FILE_BYTES:
            raise ValueError
        return data.decode("utf-8-sig").splitlines()
    except (OSError, RuntimeError, SnapshotError, ValueError):
        # Filesystem and decoder errors can include private paths or bytes.
        raise ValueError("Use a regular local UTF-8 domain list up to 1 MiB without links.") from None


def audit_domains(entries=None):
    """Compare fixed public hostnames to a static list. Never emit the supplied rules."""
    domains, keywords = set(), set()
    for line_no, line in enumerate(CLAUDE_ECOSYSTEM_DOMAINS if entries is None else entries, 1):
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        kind, _, value = line.partition(":")
        if kind == "domain":
            value = value.removesuffix(".")
            if len(value) <= 253 and all(DOMAIN_LABEL.fullmatch(label) for label in value.split(".")):
                domains.add(value)
                continue
        elif kind == "keyword" and re.fullmatch(r"[a-z0-9._-]{1,253}", value):
            keywords.add(value)
            continue
        raise ValueError(f"Expected domain:hostname or keyword:text at line {line_no}.")
    if not domains and not keywords:
        raise ValueError("The domain list has no entries.")

    counts = dict.fromkeys(("exact", "parent", "keyword", "unlisted"), 0)
    hosts = []
    for group, names in AUDIT_DOMAIN_GROUPS.items():
        for name in names:
            if name in domains:
                match = "exact"
            elif any(name.endswith("." + suffix) for suffix in domains):
                match = "parent"
            elif any(key in name for key in keywords):
                match = "keyword"
            else:
                match = "unlisted"
            counts[match] += 1
            hosts.append({"host": name, "group": group, "match": match})
    return {
        "snapshotDate": "2026-12-13",
        "source": "bundled" if entries is None else "custom",
        "trafficVerified": False,
        "counts": counts,
        "hosts": hosts,
    }


def ecosystem_prefix():
    """The ordered prefix shared by the packaged templates and refreshed previews."""
    rules = [
        {"remarks": "Block QUIC UDP 443", "network": "udp", "port": "443", "outboundTag": "block"},
        {"remarks": "Block Anthropic IPv6 (502 guard)", "ip": list(ANTHROPIC_IPV6_BLOCK), "outboundTag": "block"},
        {"remarks": "Claude and peripheral ecosystem", "domain": list(CLAUDE_ECOSYSTEM_DOMAINS), "outboundTag": "proxy"},
        {"remarks": "Anthropic IPv4 CIDR", "ip": list(ANTHROPIC_IPV4_CIDRS), "outboundTag": "proxy"},
    ]
    return [dict(rule, enabled=True) for rule in rules]


def build_rules(external_first_xray=False, global_proxy=False, claude_ecosystem=False):
    if external_first_xray and global_proxy:
        raise ValueError("Choose either --external-first-xray or --global-proxy, not both.")
    rules = [
        {"remarks": "Local domains", "domain": ["geosite:private"], "outboundTag": "direct"},
        {"remarks": "Local address ranges", "ip": list(LOCAL_NETWORKS), "outboundTag": "direct"},
    ]
    if not global_proxy:
        if external_first_xray:
            rules.append({
                "remarks": "External domain category",
                "domain": ["geosite:geolocation-!cn"],
                "outboundTag": "proxy",
            })
        rules.extend([
            {"remarks": "Domestic domains", "domain": ["geosite:cn"], "outboundTag": "direct"},
            {"remarks": "Domestic IP ranges", "ip": ["geoip:cn"], "outboundTag": "direct"},
        ])
    rules.append({"remarks": "Remaining traffic", "port": "0-65535", "outboundTag": "proxy"})
    prefix = ecosystem_prefix() if claude_ecosystem else []
    return prefix + [dict(rule, enabled=True) for rule in rules]


def validate_rules(rules, external_first_xray=False, global_proxy=False, claude_ecosystem=False):
    expected = build_rules(external_first_xray, global_proxy, claude_ecosystem=claude_ecosystem)
    if not isinstance(rules, list) or len(rules) != len(expected):
        raise ValueError(f"Expected one array containing exactly {len(expected)} rules.")
    for index, (actual, template) in enumerate(zip(rules, expected), start=1):
        if not isinstance(actual, dict) or actual.keys() != template.keys():
            raise ValueError(f"Rule {index} has missing, extra, or invalid fields.")
        if actual["enabled"] is not True:
            raise ValueError(f"Rule {index} must be enabled.")
        remarks = actual["remarks"]
        if not isinstance(remarks, str) or not remarks.strip() or not remarks.isprintable():
            raise ValueError(f"Rule {index} needs a single-line label.")
        if any(actual[key] != template[key] for key in template if key != "remarks"):
            raise ValueError(f"Rule {index} does not match its required destination, action, or order.")


CLIENT_FORMATS = ("v2rayn", "v2rayng", "clash", "singbox")


def _split_ecosystem_entries():
    domains = [item.split(":", 1)[1] for item in CLAUDE_ECOSYSTEM_DOMAINS if item.startswith("domain:")]
    keywords = [item.split(":", 1)[1] for item in CLAUDE_ECOSYSTEM_DOMAINS if item.startswith("keyword:")]
    return domains, keywords


def build_v2rayng_rules(external_first_xray=False, global_proxy=False, claude_ecosystem=True):
    """Build compact Android v2rayNG rule array (matches bundled mobile/8-rule layout in split+eco mode)."""
    if external_first_xray and global_proxy:
        raise ValueError("Choose either --external-first-xray or --global-proxy, not both.")
    rules = []
    if claude_ecosystem:
        # Domain proxy precedes Anthropic IPv6 IP block so IPOnDemand never blocks Claude domains.
        rules.extend([
            {"remarks": "Block QUIC", "network": "udp", "port": "443", "outboundTag": "block"},
            {"remarks": "Claude+Google", "domain": list(CLAUDE_ECOSYSTEM_DOMAINS) + ["geosite:google"], "outboundTag": "proxy"},
            {"remarks": "Anthropic v4", "ip": list(ANTHROPIC_IPV4_CIDRS), "outboundTag": "proxy"},
            {"remarks": "Anthropic v6", "ip": list(ANTHROPIC_IPV6_BLOCK), "outboundTag": "block"},
        ])
    rules.append({"remarks": "LAN IP", "ip": ["geoip:private", "100.64.0.0/10"], "outboundTag": "direct"})
    if global_proxy:
        rules.append({"remarks": "LAN Domain", "domain": ["geosite:private"], "outboundTag": "direct"})
    else:
        if external_first_xray:
            rules.extend([
                {"remarks": "LAN Domain", "domain": ["geosite:private"], "outboundTag": "direct"},
                {"remarks": "External Domain", "domain": ["geosite:geolocation-!cn"], "outboundTag": "proxy"},
                {"remarks": "CN Domain", "domain": ["geosite:cn"], "outboundTag": "direct"},
            ])
        else:
            rules.append({"remarks": "LAN+CN Domain", "domain": ["geosite:private", "geosite:cn"], "outboundTag": "direct"})
        rules.append({"remarks": "CN IP", "ip": ["geoip:cn"], "outboundTag": "direct"})
    rules.append({"remarks": "Proxy Fallback", "port": "0-65535", "outboundTag": "proxy"})
    return [dict(rule, enabled=True) for rule in rules]


def build_clash_yaml(external_first_xray=False, global_proxy=False, claude_ecosystem=True, proxy_group="PROXY"):
    """Render a deterministic Clash / Mihomo YAML `rules:` block without external YAML deps."""
    if external_first_xray and global_proxy:
        raise ValueError("Choose either --external-first-xray or --global-proxy, not both.")
    if not isinstance(proxy_group, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", proxy_group):
        raise ValueError("proxy_group must be 1-40 ASCII characters from [A-Za-z0-9._-].")
    domains, keywords = _split_ecosystem_entries()
    mode = "global" if global_proxy else ("external-first" if external_first_xray else "split-cn")
    lines = [
        f"# Clash / Mihomo routing snippet (mode: {mode}, claude_ecosystem: {str(bool(claude_ecosystem)).lower()})",
        f"# Replace {proxy_group} with your actual proxy group name if different.",
        "rules:",
    ]
    if claude_ecosystem:
        lines.append("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
        for dom in domains:
            lines.append(f"  - DOMAIN-SUFFIX,{dom},{proxy_group}")
        for kw in keywords:
            lines.append(f"  - DOMAIN-KEYWORD,{kw},{proxy_group}")
        for cidr in ANTHROPIC_IPV4_CIDRS:
            lines.append(f"  - IP-CIDR,{cidr},{proxy_group},no-resolve")
        for cidr6 in ANTHROPIC_IPV6_BLOCK:
            lines.append(f"  - IP-CIDR6,{cidr6},REJECT,no-resolve")
    lines.append("  - GEOSITE,private,DIRECT")
    for cidr in LOCAL_NETWORKS:
        rule_type = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        lines.append(f"  - {rule_type},{cidr},DIRECT,no-resolve")
    if not global_proxy:
        if external_first_xray:
            lines.append(f"  - GEOSITE,geolocation-!cn,{proxy_group}")
        lines.append("  - GEOSITE,cn,DIRECT")
        lines.append("  - GEOIP,CN,DIRECT,no-resolve")
    lines.append(f"  - MATCH,{proxy_group}")
    return "\n".join(lines) + "\n"


def build_singbox_route(external_first_xray=False, global_proxy=False, claude_ecosystem=True):
    """Build a Sing-box 1.11+ route configuration object using modern rule actions & rule_set tags."""
    if external_first_xray and global_proxy:
        raise ValueError("Choose either --external-first-xray or --global-proxy, not both.")
    domains, keywords = _split_ecosystem_entries()
    rules = []
    if claude_ecosystem:
        rules.append({"network": "udp", "port": [443], "action": "reject"})
        eco_rule = {"domain_suffix": domains}
        if keywords:
            eco_rule["domain_keyword"] = keywords
        eco_rule["outbound"] = "proxy"
        rules.append(eco_rule)
        rules.append({"ip_cidr": list(ANTHROPIC_IPV4_CIDRS), "outbound": "proxy"})
        rules.append({"ip_cidr": list(ANTHROPIC_IPV6_BLOCK), "action": "reject"})
    rules.append({"ip_cidr": list(LOCAL_NETWORKS), "outbound": "direct"})
    if not global_proxy:
        if external_first_xray:
            rules.append({"rule_set": ["geosite-geolocation-!cn"], "outbound": "proxy"})
        rules.append({"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"})
    return {"route": {"rules": rules, "final": "proxy"}}


def export_client_rules(client_format, *, external_first_xray=False, global_proxy=False, claude_ecosystem=True):
    """Export unified routing rules for v2rayn, v2rayng, clash (Mihomo), or singbox."""
    fmt = str(client_format or "").strip().lower()
    if fmt == "v2rayn":
        data = build_rules(external_first_xray, global_proxy, claude_ecosystem=claude_ecosystem)
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n", ".json"
    if fmt == "v2rayng":
        data = build_v2rayng_rules(external_first_xray, global_proxy, claude_ecosystem=claude_ecosystem)
        return json.dumps(data, ensure_ascii=True, separators=(",", ":")), ".json"
    if fmt == "clash":
        return build_clash_yaml(external_first_xray, global_proxy, claude_ecosystem=claude_ecosystem), ".yaml"
    if fmt == "singbox":
        data = build_singbox_route(external_first_xray, global_proxy, claude_ecosystem=claude_ecosystem)
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n", ".json"
    raise ValueError(f"Unsupported client format: {client_format}. Choose one of: {', '.join(CLIENT_FORMATS)}.")


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("A JSON object contains a duplicate field.")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    generate = actions.add_parser("generate", help="Write a new v2rayN rule-array file.")
    generate.add_argument("output", type=Path)
    validate = actions.add_parser("validate", help="Check a rule array against the package template.")
    validate.add_argument("input", type=Path)
    domain_count = len(CLAUDE_ECOSYSTEM_DOMAINS)
    actions.add_parser(
        "print-doh-domains",
        help=f"Print the {domain_count} Claude ecosystem domains for remote DoH pinning.",
    )
    audit = actions.add_parser(
        "audit-domains", help="Compare the five-client snapshot to a domain list offline (JSON).",
        description="Check static list membership only. Unlisted hosts do not imply traffic or a DNS leak.",
    )
    audit.add_argument("--domains-file", type=Path,
                       help="Local UTF-8 file with one domain: or keyword: per line (default: bundled list).")
    export_cmd = actions.add_parser(
        "export-client",
        help="Export unified rules for v2rayN, v2rayNG, Clash/Mihomo, or Sing-box.",
    )
    export_cmd.add_argument("--format", dest="client_format", choices=CLIENT_FORMATS, required=True,
                            help="Target proxy client format.")
    export_cmd.add_argument("--output", type=Path,
                            help="Optional new local file path to write (refuses overwrite). Prints to stdout if omitted.")
    export_mode = export_cmd.add_mutually_exclusive_group()
    export_mode.add_argument("--external-first-xray", action="store_true",
                             help="Prefer geolocation-!cn proxy before domestic direct rules.")
    export_mode.add_argument("--global-proxy", action="store_true",
                             help="Local-only direct exceptions; route all public traffic via proxy.")
    export_cmd.add_argument("--no-claude-ecosystem", action="store_true",
                            help=f"Omit the {domain_count}-item Claude ecosystem prefix and generate generic rules only.")
    for action in (generate, validate):
        mode_group = action.add_mutually_exclusive_group()
        mode_group.add_argument(
            "--external-first-xray", action="store_true",
            help="Use only with an Xray routing core whose geosite.dat includes geolocation-!cn.",
        )
        mode_group.add_argument(
            "--global-proxy", action="store_true",
            help="Local-only direct exceptions; route all public traffic via proxy (recommended with Kill Switch).",
        )
        action.add_argument(
            "--claude-ecosystem", action="store_true",
            help=(
                f"Prepend QUIC UDP/443 block, Anthropic IPv6 502 guard, {domain_count} Claude "
                "ecosystem domains, and 160.79.104.0/21 proxy rules."
            ),
        )
    args = parser.parse_args(argv)
    try:
        if args.action == "print-doh-domains":
            for item in CLAUDE_ECOSYSTEM_DOMAINS:
                print(item)
        elif args.action == "audit-domains":
            entries = _read_domain_entries(args.domains_file) if args.domains_file is not None else None
            print(json.dumps(audit_domains(entries), indent=2))
        elif args.action == "export-client":
            content, _ext = export_client_rules(
                args.client_format,
                external_first_xray=args.external_first_xray,
                global_proxy=args.global_proxy,
                claude_ecosystem=not args.no_claude_ecosystem,
            )
            if args.output is None:
                sys.stdout.write(content)
                if not content.endswith("\n"):
                    sys.stdout.write("\n")
            else:
                raw_out = local_path(args.output)
                if os.path.lexists(raw_out):
                    raise FileExistsError("Output already exists.")
                resolved_parent = local_path(raw_out.parent.resolve(strict=True))
                out_path = resolved_parent / raw_out.name
                if os.path.lexists(out_path):
                    raise FileExistsError("Output already exists.")
                with out_path.open("x", encoding="utf-8", newline="\n") as destination:
                    destination.write(content)
                print(f"Exported {args.client_format} routing rules. No client settings were applied.")
        elif args.action == "generate":
            raw_out = local_path(args.output)
            if os.path.lexists(raw_out):
                raise FileExistsError("Output already exists.")
            resolved_parent = local_path(raw_out.parent.resolve(strict=True))
            out_path = resolved_parent / raw_out.name
            if os.path.lexists(out_path):
                raise FileExistsError("Output already exists.")
            rules = build_rules(args.external_first_xray, args.global_proxy, claude_ecosystem=args.claude_ecosystem)
            with out_path.open("x", encoding="utf-8", newline="\n") as destination:
                json.dump(rules, destination, ensure_ascii=False, indent=2)
                destination.write("\n")
            print("Created a new routing template. No client settings were applied.")
        else:
            raw_in = local_path(args.input)
            checked_stat(raw_in)
            resolved_parent = local_path(raw_in.parent.resolve(strict=True))
            in_path = resolved_parent / raw_in.name
            info = checked_stat(in_path)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024:
                raise ValueError("Input must be a regular local file.")
            with in_path.open(encoding="utf-8-sig") as source:
                rules = json.load(source, object_pairs_hook=unique_json_object)
            validate_rules(rules, args.external_first_xray, args.global_proxy, claude_ecosystem=args.claude_ecosystem)
            print("Rule array matches the package template. Live routing was not tested.")
    except FileExistsError:
        parser.exit(1, "Error: choose a new output file. The existing file was left unchanged.\n")
    except (OSError, SnapshotError, UnicodeError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
