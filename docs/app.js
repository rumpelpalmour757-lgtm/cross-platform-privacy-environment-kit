(function () {
  "use strict";

  // 与 environment_report.py 的 KIT_VERSION 保持一致（test_public_release.py 会核对）。
  const KIT_VERSION = "0.8.4";

  /* ==================== 与 build_routing.py 严格同步的常量 ==================== */
  const LOCAL_NETWORKS = [
    "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fd00::/8", "fe80::/10"
  ];

  const ANTHROPIC_IPV6_BLOCK = [
    "2607:6bc0::/48",
    "2607:6bc0:11::/48"
  ];

  const ANTHROPIC_IPV4_CIDRS = [
    "160.79.104.0/21"
  ];

  const ECOSYSTEM_ITEMS = [
    { rule: "domain:claude.ai", cat: "核心业务" },
    { rule: "domain:claude.com", cat: "核心业务" },
    { rule: "domain:clau.de", cat: "核心业务" },
    { rule: "domain:anthropic.com", cat: "核心业务" },
    { rule: "domain:claudeusercontent.com", cat: "核心业务" },
    { rule: "domain:claudemcpcontent.com", cat: "核心业务" },
    { rule: "domain:modelcontextprotocol.io", cat: "核心业务" },
    { rule: "domain:sentry.io", cat: "观测遥测" },
    { rule: "domain:datadoghq.com", cat: "观测遥测" },
    { rule: "keyword:browser-intake", cat: "观测遥测" },
    { rule: "domain:growthbook.io", cat: "观测遥测" },
    { rule: "domain:segment.io", cat: "观测遥测" },
    { rule: "domain:siftscience.com", cat: "风控验证" },
    { rule: "domain:usefathom.com", cat: "观测遥测" },
    { rule: "domain:hcaptcha.com", cat: "风控验证" },
    { rule: "domain:challenges.cloudflare.com", cat: "风控验证" },
    { rule: "domain:recaptcha.net", cat: "风控验证" },
    { rule: "domain:stripe.com", cat: "支付客服" },
    { rule: "domain:stripe.network", cat: "支付客服" },
    { rule: "domain:stripecdn.com", cat: "支付客服" },
    { rule: "domain:intercom.io", cat: "支付客服" },
    { rule: "domain:intercomcdn.com", cat: "支付客服" },
    { rule: "domain:withpersona.com", cat: "身份核验" },
    { rule: "domain:datadoghq-browser-agent.com", cat: "观测遥测" },
    { rule: "domain:hexagon-analytics.com", cat: "风控验证" },
    { rule: "domain:segment.com", cat: "观测遥测" },
    { rule: "domain:statsigapi.net", cat: "观测遥测" },
    { rule: "domain:claude.site", cat: "Artifact CDN" },
    { rule: "domain:cdnjs.cloudflare.com", cat: "Artifact CDN" },
    { rule: "domain:cdn.jsdelivr.net", cat: "Artifact CDN" },
    { rule: "domain:claude.fedstart.com", cat: "核心业务" },
    { rule: "domain:mcp.sentry.dev", cat: "核心业务" },
    { rule: "domain:goodstack.io", cat: "身份核验" },
    { rule: "domain:goodstack.org", cat: "身份核验" }
  ];

  const CLAUDE_ECOSYSTEM_DOMAINS = ECOSYSTEM_ITEMS.map((item) => item.rule);

  function buildRoutingRules(opts) {
    const externalFirstXray = Boolean(opts.externalFirstXray);
    const globalProxy = Boolean(opts.globalProxy);
    const claudeEcosystem = Boolean(opts.claudeEcosystem);
    if (externalFirstXray && globalProxy) {
      throw new Error("externalFirstXray 与 globalProxy 不能同时启用");
    }
    const rules = [];
    if (claudeEcosystem) {
      rules.push(
        { remarks: "Block QUIC UDP 443", network: "udp", port: "443", outboundTag: "block" },
        { remarks: "Block Anthropic IPv6 (502 guard)", ip: [...ANTHROPIC_IPV6_BLOCK], outboundTag: "block" },
        { remarks: "Claude and peripheral ecosystem", domain: [...CLAUDE_ECOSYSTEM_DOMAINS], outboundTag: "proxy" },
        { remarks: "Anthropic IPv4 CIDR", ip: [...ANTHROPIC_IPV4_CIDRS], outboundTag: "proxy" }
      );
    }
    rules.push(
      { remarks: "Local domains", domain: ["geosite:private"], outboundTag: "direct" },
      { remarks: "Local address ranges", ip: [...LOCAL_NETWORKS], outboundTag: "direct" }
    );
    if (!globalProxy) {
      if (externalFirstXray) {
        rules.push({
          remarks: "External domain category",
          domain: ["geosite:geolocation-!cn"],
          outboundTag: "proxy"
        });
      }
      rules.push(
        { remarks: "Domestic domains", domain: ["geosite:cn"], outboundTag: "direct" },
        { remarks: "Domestic IP ranges", ip: ["geoip:cn"], outboundTag: "direct" }
      );
    }
    rules.push({ remarks: "Remaining traffic", port: "0-65535", outboundTag: "proxy" });
    return rules.map((rule) => Object.assign({}, rule, { enabled: true }));
  }

  const ROUTING_CLIENT_FORMATS = [
    { id: "v2rayn", label: "v2rayN（桌面 JSON）", ext: ".json", mime: "application/json;charset=utf-8" },
    { id: "v2rayng", label: "v2rayNG（安卓精简 JSON）", ext: ".json", mime: "application/json;charset=utf-8" },
    { id: "clash", label: "Clash / Mihomo（YAML）", ext: ".yaml", mime: "text/yaml;charset=utf-8" },
    { id: "singbox", label: "Sing-box（1.11+ JSON）", ext: ".json", mime: "application/json;charset=utf-8" }
  ];

  function splitEcosystemEntries() {
    const domains = CLAUDE_ECOSYSTEM_DOMAINS
      .filter((item) => item.startsWith("domain:"))
      .map((item) => item.slice("domain:".length));
    const keywords = CLAUDE_ECOSYSTEM_DOMAINS
      .filter((item) => item.startsWith("keyword:"))
      .map((item) => item.slice("keyword:".length));
    return { domains, keywords };
  }

  function buildV2rayngRules(opts) {
    const externalFirstXray = Boolean(opts.externalFirstXray);
    const globalProxy = Boolean(opts.globalProxy);
    const claudeEcosystem = opts.claudeEcosystem === undefined ? true : Boolean(opts.claudeEcosystem);
    if (externalFirstXray && globalProxy) {
      throw new Error("externalFirstXray 与 globalProxy 不能同时启用");
    }
    const rules = [];
    if (claudeEcosystem) {
      rules.push(
        { remarks: "Block QUIC", network: "udp", port: "443", outboundTag: "block" },
        { remarks: "Claude+Google", domain: [...CLAUDE_ECOSYSTEM_DOMAINS, "geosite:google"], outboundTag: "proxy" },
        { remarks: "Anthropic v4", ip: [...ANTHROPIC_IPV4_CIDRS], outboundTag: "proxy" },
        { remarks: "Anthropic v6", ip: [...ANTHROPIC_IPV6_BLOCK], outboundTag: "block" }
      );
    }
    rules.push({ remarks: "LAN IP", ip: ["geoip:private", "100.64.0.0/10"], outboundTag: "direct" });
    if (globalProxy) {
      rules.push({ remarks: "LAN Domain", domain: ["geosite:private"], outboundTag: "direct" });
    } else {
      if (externalFirstXray) {
        rules.push(
          { remarks: "LAN Domain", domain: ["geosite:private"], outboundTag: "direct" },
          { remarks: "External Domain", domain: ["geosite:geolocation-!cn"], outboundTag: "proxy" },
          { remarks: "CN Domain", domain: ["geosite:cn"], outboundTag: "direct" }
        );
      } else {
        rules.push({ remarks: "LAN+CN Domain", domain: ["geosite:private", "geosite:cn"], outboundTag: "direct" });
      }
      rules.push({ remarks: "CN IP", ip: ["geoip:cn"], outboundTag: "direct" });
    }
    rules.push({ remarks: "Proxy Fallback", port: "0-65535", outboundTag: "proxy" });
    return rules.map((rule) => Object.assign({}, rule, { enabled: true }));
  }

  function buildClashYaml(opts) {
    const externalFirstXray = Boolean(opts.externalFirstXray);
    const globalProxy = Boolean(opts.globalProxy);
    const claudeEcosystem = opts.claudeEcosystem === undefined ? true : Boolean(opts.claudeEcosystem);
    const proxyGroup = opts.proxyGroup || "PROXY";
    if (externalFirstXray && globalProxy) {
      throw new Error("externalFirstXray 与 globalProxy 不能同时启用");
    }
    const { domains, keywords } = splitEcosystemEntries();
    const mode = globalProxy ? "global" : (externalFirstXray ? "external-first" : "split-cn");
    const lines = [
      "# Clash / Mihomo routing snippet (mode: " + mode + ", claude_ecosystem: " + String(claudeEcosystem) + ")",
      "# Replace " + proxyGroup + " with your actual proxy group name if different.",
      "rules:"
    ];
    if (claudeEcosystem) {
      lines.push("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
      domains.forEach((dom) => lines.push("  - DOMAIN-SUFFIX," + dom + "," + proxyGroup));
      keywords.forEach((kw) => lines.push("  - DOMAIN-KEYWORD," + kw + "," + proxyGroup));
      ANTHROPIC_IPV4_CIDRS.forEach((cidr) => lines.push("  - IP-CIDR," + cidr + "," + proxyGroup + ",no-resolve"));
      ANTHROPIC_IPV6_BLOCK.forEach((cidr6) => lines.push("  - IP-CIDR6," + cidr6 + ",REJECT,no-resolve"));
    }
    lines.push("  - GEOSITE,private,DIRECT");
    LOCAL_NETWORKS.forEach((cidr) => {
      const ruleType = cidr.includes(":") ? "IP-CIDR6" : "IP-CIDR";
      lines.push("  - " + ruleType + "," + cidr + ",DIRECT,no-resolve");
    });
    if (!globalProxy) {
      if (externalFirstXray) {
        lines.push("  - GEOSITE,geolocation-!cn," + proxyGroup);
      }
      lines.push("  - GEOSITE,cn,DIRECT");
      lines.push("  - GEOIP,CN,DIRECT,no-resolve");
    }
    lines.push("  - MATCH," + proxyGroup);
    return lines.join("\n") + "\n";
  }

  function buildSingboxRoute(opts) {
    const externalFirstXray = Boolean(opts.externalFirstXray);
    const globalProxy = Boolean(opts.globalProxy);
    const claudeEcosystem = opts.claudeEcosystem === undefined ? true : Boolean(opts.claudeEcosystem);
    if (externalFirstXray && globalProxy) {
      throw new Error("externalFirstXray 与 globalProxy 不能同时启用");
    }
    const { domains, keywords } = splitEcosystemEntries();
    const rules = [];
    if (claudeEcosystem) {
      rules.push({ network: "udp", port: [443], action: "reject" });
      const ecoRule = { domain_suffix: domains };
      if (keywords.length) {
        ecoRule.domain_keyword = keywords;
      }
      ecoRule.outbound = "proxy";
      rules.push(ecoRule);
      rules.push({ ip_cidr: [...ANTHROPIC_IPV4_CIDRS], outbound: "proxy" });
      rules.push({ ip_cidr: [...ANTHROPIC_IPV6_BLOCK], action: "reject" });
    }
    rules.push({ ip_cidr: [...LOCAL_NETWORKS], outbound: "direct" });
    if (!globalProxy) {
      if (externalFirstXray) {
        rules.push({ rule_set: ["geosite-geolocation-!cn"], outbound: "proxy" });
      }
      rules.push({ rule_set: ["geosite-cn", "geoip-cn"], outbound: "direct" });
    }
    return { route: { rules, final: "proxy" } };
  }

  function exportClientRules(clientFormat, opts) {
    const fmt = String(clientFormat || "v2rayn").trim().toLowerCase();
    const options = opts || {};
    if (fmt === "v2rayn") {
      return { content: JSON.stringify(buildRoutingRules(options), null, 2) + "\n", ext: ".json" };
    }
    if (fmt === "v2rayng") {
      return { content: JSON.stringify(buildV2rayngRules(options)), ext: ".json" };
    }
    if (fmt === "clash") {
      return { content: buildClashYaml(options), ext: ".yaml" };
    }
    if (fmt === "singbox") {
      return { content: JSON.stringify(buildSingboxRoute(options), null, 2) + "\n", ext: ".json" };
    }
    throw new Error("Unsupported client format: " + clientFormat);
  }

  /* ==================== 与 build_kill_switch.py 严格同步的算法 ==================== */
  const KS_PREFIX = "CPPEK-KillSwitch-v1-";
  const DHCP_BROADCAST_INT = 0xffffffff;
  const NON_TCP_UDP_PROTOCOLS = [
    ["ExceptionProtoICMPv4", "ICMPv4"],
    ["ExceptionProtoIGMP", "2"],
    ["ExceptionProtoIPv4Encap", "4"],
    ["ExceptionProtoIPv6Encap", "41"],
    ["ExceptionProtoGRE", "47"],
    ["ExceptionProtoESP", "50"],
    ["ExceptionProtoAH", "51"],
    ["ExceptionProtoSCTP", "132"]
  ];
  // Python 的 str.isprintable() 判为不可打印的字符：控制、格式、代理、私用、未分配、行/段分隔符，以及普通空格以外的空白。
  const NON_PRINTABLE = /[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u;
  // PowerShell 把这几种弯单引号也当作单引号，放进生成的命令会弄乱引号，所以网页直接拒绝。
  const CURLY_SINGLE_QUOTES = /[‘’‚‛]/;

  function parseIpv4(raw) {
    const text = String(raw || "").trim();
    const parts = text.split(".");
    if (parts.length !== 4) {
      return null;
    }
    let value = 0;
    for (let i = 0; i < 4; i += 1) {
      if (!/^(0|[1-9]\d{0,2})$/.test(parts[i])) {
        return null;
      }
      const octet = Number(parts[i]);
      if (octet < 0 || octet > 255) {
        return null;
      }
      value = (value * 256) + octet;
    }
    return value;
  }

  function intToIpv4(num) {
    return [
      (num >>> 24) & 255,
      (num >>> 16) & 255,
      (num >>> 8) & 255,
      num & 255
    ].join(".");
  }

  function inCidr(ipInt, baseStr, prefixLen) {
    const base = parseIpv4(baseStr);
    const mask = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0);
    return ((ipInt & mask) >>> 0) === ((base & mask) >>> 0);
  }

  function isPrivateRfc1918(ipInt) {
    return (
      inCidr(ipInt, "10.0.0.0", 8) ||
      inCidr(ipInt, "172.16.0.0", 12) ||
      inCidr(ipInt, "192.168.0.0", 16)
    );
  }

  function isDisallowedUpstream(ipInt) {
    const specialNonGlobal = [
      ["0.0.0.0", 8],
      ["100.64.0.0", 10],
      ["127.0.0.0", 8],
      ["169.254.0.0", 16],
      ["192.0.0.0", 24],
      ["192.0.2.0", 24],
      ["198.18.0.0", 15],
      ["198.51.100.0", 24],
      ["203.0.113.0", 24],
      ["224.0.0.0", 4],
      ["240.0.0.0", 4]
    ];
    if (isPrivateRfc1918(ipInt)) {
      return false;
    }
    for (let i = 0; i < specialNonGlobal.length; i += 1) {
      if (inCidr(ipInt, specialNonGlobal[i][0], specialNonGlobal[i][1])) {
        return true;
      }
    }
    return false;
  }

  function complementRanges(start, end, exclusions) {
    const ranges = [];
    let lower = start;
    for (let i = 0; i < exclusions.length; i += 1) {
      const val = exclusions[i];
      if (lower < val) {
        ranges.push([lower, val - 1]);
      }
      lower = val + 1;
    }
    if (lower <= end) {
      ranges.push([lower, end]);
    }
    return ranges;
  }

  function validateInterfaces(rawList) {
    const cleaned = rawList.map((s) => s.trim()).filter(Boolean);
    if (!cleaned.length) {
      return { error: "请至少填写一个物理网卡名称（例如 WLAN）。" };
    }
    const seen = new Set();
    for (let i = 0; i < cleaned.length; i += 1) {
      const name = cleaned[i];
      if (
        name.length > 128 ||
        name.startsWith("-") ||
        name.toLowerCase() === "any" ||
        /[*?\[\]`"\\]/.test(name)
      ) {
        return { error: "网卡名称不可包含通配符、引号、反斜杠或为 Any：" + name };
      }
      if (NON_PRINTABLE.test(name)) {
        return { error: "网卡名称里有控制字符、制表符或零宽空格这类不可见字符，请从 Get-NetAdapter 的输出里重新复制：" + name };
      }
      if (CURLY_SINGLE_QUOTES.test(name)) {
        return { error: "网卡名称不可包含弯引号（‘ ’）：" + name };
      }
      const key = name.toLowerCase();
      if (seen.has(key)) {
        return { error: "物理网卡名称有重复：" + name };
      }
      seen.add(key);
    }
    // 与 Python 的 sorted(key=str.casefold) 一样按小写后的码点排序，不按区域语言排序。
    cleaned.sort((a, b) => {
      const ka = a.toLowerCase();
      const kb = b.toLowerCase();
      return ka < kb ? -1 : (ka > kb ? 1 : 0);
    });
    return { aliases: cleaned };
  }

  function ksRule(suffix, addresses, protocol, remotePorts, localPorts) {
    return {
      Name: KS_PREFIX + suffix,
      RemoteAddresses: addresses,
      Protocol: protocol || "Any",
      RemotePorts: remotePorts || [],
      LocalPorts: localPorts || []
    };
  }

  function renderRanges(ranges, render) {
    return ranges.map(([lo, hi]) => (lo === hi ? render(lo) : render(lo) + "-" + render(hi)));
  }

  function computeKillSwitchPlan(input) {
    const ifaceRes = validateInterfaces(input.interfaces);
    if (ifaceRes.error) {
      return { error: ifaceRes.error };
    }
    const upstreamInt = parseIpv4(input.upstreamIp);
    if (upstreamInt === null) {
      return { error: "代理上游地址不是有效的字面 IPv4 地址。" };
    }
    const isDocSample = (
      inCidr(upstreamInt, "192.0.2.0", 24) ||
      inCidr(upstreamInt, "198.51.100.0", 24) ||
      inCidr(upstreamInt, "203.0.113.0", 24)
    );
    if (isDisallowedUpstream(upstreamInt) && !isDocSample) {
      return { error: "上游地址必须是公网单播或 RFC 1918 私网 IPv4（拒绝回环、组播、链路本地与保留段）。" };
    }
    const port = Number(input.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { error: "代理上游端口必须在 1–65535 之间。" };
    }
    const proto = input.protocol === "UDP" ? "UDP" : "TCP";
    const otherProto = proto === "TCP" ? "UDP" : "TCP";

    const dhcpRaw = input.dhcpRaw.split(",").map((s) => s.trim()).filter(Boolean);
    const dhcpIntsSet = new Set();
    for (let i = 0; i < dhcpRaw.length; i += 1) {
      const dInt = parseIpv4(dhcpRaw[i]);
      if (dInt === null) {
        return { error: "DHCP 服务器地址不是合法 IPv4：" + dhcpRaw[i] };
      }
      if (!isPrivateRfc1918(dInt)) {
        return { error: "DHCP 服务器地址必须是 RFC 1918 私有 IPv4（10.x / 172.16-31.x / 192.168.x）：" + dhcpRaw[i] };
      }
      if (dInt === upstreamInt) {
        return { error: "DHCP 服务器地址不能与代理上游地址相同。" };
      }
      dhcpIntsSet.add(dInt);
    }

    const dhcpServerInts = Array.from(dhcpIntsSet).sort((a, b) => a - b);
    const dhcpAddressesInts = dhcpServerInts.length ? dhcpServerInts.concat([DHCP_BROADCAST_INT]) : [];
    const excInts = Array.from(new Set([upstreamInt].concat(dhcpAddressesInts))).sort((a, b) => a - b);
    const ipv4Other = renderRanges(complementRanges(0, 0xffffffff, excInts), intToIpv4);
    const portRanges = (excluded) => renderRanges(complementRanges(0, 65535, [excluded]), String);
    const upstreamAddresses = [intToIpv4(upstreamInt)];
    const exceptionAddresses = excInts.map(intToIpv4);

    // 规则名、顺序、协议和端口区间与 build_kill_switch.py / Manage-WindowsKillSwitch.ps1 相同。
    const rules = [
      ksRule("IPv4OtherAddresses", ipv4Other),
      ksRule("IPv6", ["::/1", "8000::/1"]),
      ksRule("UpstreamOtherTransport", upstreamAddresses, otherProto),
      ksRule("UpstreamOtherPorts", upstreamAddresses, proto, portRanges(port))
    ];
    NON_TCP_UDP_PROTOCOLS.forEach(([suffix, protocol]) => {
      rules.push(ksRule(suffix, exceptionAddresses.slice(), protocol));
    });
    if (dhcpAddressesInts.length) {
      const dhcpAddresses = dhcpAddressesInts.map(intToIpv4);
      rules.push(
        ksRule("DhcpTcp", dhcpAddresses.slice(), "TCP"),
        ksRule("DhcpOtherRemotePorts", dhcpAddresses.slice(), "UDP", portRanges(67)),
        ksRule("DhcpOtherLocalPorts", dhcpAddresses.slice(), "UDP", ["67"], portRanges(68))
      );
    }

    return {
      aliases: ifaceRes.aliases,
      upstreamIp: intToIpv4(upstreamInt),
      port: port,
      protocol: proto,
      dhcpServers: dhcpServerInts.map(intToIpv4),
      dhcpMissingWarning: Boolean(input.usesDhcp) && dhcpServerInts.length === 0,
      docSampleNotice: isDocSample,
      ipv4BlockedRanges: ipv4Other,
      ruleCount: rules.length,
      previewJson: {
        SchemaVersion: 2,
        InterfaceAliases: ifaceRes.aliases,
        UpstreamAddress: intToIpv4(upstreamInt),
        UpstreamPort: port,
        UpstreamProtocol: proto,
        DhcpServers: dhcpServerInts.map(intToIpv4),
        Rules: rules
      }
    };
  }

  // Fixed choices only. The workbench never runs commands or sends probes.
  function buildReportCommand(system, mode, seconds = "30") {
    const python = system === "unix" ? "python3" : "py -3";
    let probe = "";
    if (mode === "live") probe = " --live";
    if (mode === "monitor") {
      const duration = ["10", "30", "60", "120", "300"].find(value => value === String(seconds));
      probe = " --monitor " + (duration || "30");
    }
    if (["wifi", "disconnect", "both"].includes(mode)) probe = " --drill " + mode;
    return python + " environment_report.py" + probe
      + " --html-out env-health.html --share-out privacy-summary.html --quiet";
  }

  /* ==================== 内容数据 ==================== */
  const PLATFORMS = [
    {
      id: "windows",
      label: "Windows（v2rayN）",
      badge: "支持最完整",
      summary: "解压后双击 Start-Check.cmd，打开本地体检窗口。支持离线检查、可选的连续网络采样和脱敏导出。下方命令可单独核对防火墙、路由与断网保护。",
      files: ["Start-Check.cmd", "desktop_check.py", "environment_report.py", "audit_client_boundary.py", "Inspect-WindowsProxy.ps1", "Inspect-WindowsFirewall.ps1", "build_routing.py", "Manage-WindowsLanDnsGuard.ps1", "Manage-WindowsKillSwitch.ps1", "Watch-WindowsTunnelGuard.ps1"],
      commands: [
        "# 1. 离线体检。保留完整记录，只分享 privacy-summary.html",
        buildReportCommand("windows", "offline"),
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Inspect-WindowsFirewall.ps1",
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Watch-WindowsTunnelGuard.ps1 -Action Evaluate",
        "",
        "# 2. 对照 24 个样本域名，再校验随包路由模板",
        "py -3 .\\build_routing.py audit-domains",
        "py -3 .\\build_routing.py validate .\\routing-claude-ecosystem.json --claude-ecosystem",
        "py -3 .\\build_routing.py validate .\\routing-claude-global.json --global-proxy --claude-ecosystem"
      ].join("\n"),
      note: "用 OutboundAllowProgramChecks 核对程序名。MsixClaudeOutboundAllowCount 仅按规则名称提供线索。"
    },
    {
      id: "unix",
      label: "macOS / Linux",
      badge: "只读体检 + 备份",
      summary: "在解压目录运行 python3 desktop_check.py，打开本地体检窗口。需要 Python 3.10 或更高版本和 Tk 图形组件。下方命令可单独检查网络、核对域名和备份本地数据。",
      files: ["desktop_check.py", "inspect_unix_network.py", "environment_report.py", "audit_client_boundary.py", "claude_local_data.py", "build_routing.py"],
      commands: [
        "# 1. 离线体检。保留完整记录，只分享 privacy-summary.html",
        buildReportCommand("unix", "offline"),
        "python3 build_routing.py audit-domains",
        "",
        "# 2. 盘点并备份 Claude 本地数据（备份前检查 settings / .mcp.json 里的明文密钥）",
        "# 目标目录要先建好，而且只有自己能访问",
        "mkdir -m 700 ~/claude-backups",
        "python3 claude_local_data.py audit",
        "python3 claude_local_data.py backup --destination ~/claude-backups"
      ].join("\n"),
      note: "Linux 与 macOS 的系统级断网防火墙规则未内置自动写入脚本，请在系统防火墙/客户端设置中单独验证断线行为。"
    },
    {
      id: "android",
      label: "Android（v2rayNG）",
      badge: "8 条精简规则 + 二维码",
      summary: "随包提供已修正拼写并补齐 34 项生态条目与显式兜底代理的 8 条精简规则集、低密度纯 ASCII 可扫二维码与离线结构校验脚本（只查结构，不逐条比对规则）。",
      files: ["mobile/android-v2rayng-claude-routing.json", "mobile/android-v2rayng-claude-routing-qr.png", "mobile/validate_android_v2rayng.py", "mobile/README.md"],
      commands: [
        "# 桌面端静态核验随包 Android 规则文件",
        "python3 mobile/validate_android_v2rayng.py mobile/android-v2rayng-claude-routing.json",
        "",
        "# 手机端必备核对：",
        "# 1. 扫码导入后务必「停止再启动」v2rayNG 服务",
        "# 2. 启用本地 DNS、远程 DNS 改为 https://cloudflare-dns.com/dns-query",
        "# 3. 开启系统「始终开启 VPN」「阻止不使用 VPN 的连接」与电池不限制后台"
      ].join("\n"),
      note: "架构边界提醒：Android VPN 只接管网络层转发，无法拦截原生 App 在应用层直接读取设备标识、SIM 运营商代码或枚举物理网卡 IPv6。"
    },
    {
      id: "ios",
      label: "iOS / iPadOS（Shadowrocket）",
      badge: "IPv6 接管模板",
      summary: "提供已开启 IPv6 隧道接管的纯文本 Shadowrocket 配置模板与静态语法校验器。",
      files: ["mobile/shadowrocket-local-proxy.conf", "mobile/validate_shadowrocket.py", "mobile/README.md"],
      commands: [
        "# 桌面端静态校验 Shadowrocket 配置模板",
        "python3 mobile/validate_shadowrocket.py mobile/shadowrocket-local-proxy.conf"
      ].join("\n"),
      note: "导入模板后，请在 Wi-Fi 与蜂窝网络下分别用普通测试地址记录连接状态，并确认启用加密 DNS。"
    },
    {
      id: "backup",
      label: "本地备份与恢复",
      badge: "防误删 + 私有 ACL",
      summary: "为 v2rayN 配置目录与 Claude 本地数据目录提供带 SHA-256 清单、拒绝符号链接与网络盘的私有快照。明文密钥检查只有 claude_local_data.py 有；config_snapshot.py 的快照是明文，含订阅与口令。",
      files: ["config_snapshot.py", "claude_local_data.py"],
      commands: [
        "# Claude 本地数据安全备份与验证（目标目录要先建好，只有自己能访问）",
        "py -3 .\\claude_local_data.py audit",
        "py -3 .\\claude_local_data.py backup --destination \"C:\\Users\\<你的用户名>\\claude-backups\"",
        "py -3 .\\claude_local_data.py verify \"<快照目录>\"",
        "",
        "# v2rayN 配置目录快照备份与验证（不检查明文密钥；不加 --backup-root 时放在 ~/clash-guard-backup）",
        "py -3 .\\config_snapshot.py backup --config-dir \"<实际 guiConfigs 路径>\"",
        "py -3 .\\config_snapshot.py verify \"<快照目录>\""
      ].join("\n"),
      note: "备份快照为明文目录，虽然 Windows 会自动设当前账户私有 NTFS 权限，仍请存放在启用了 BitLocker/FileVault 的本地盘，远离云盘同步目录。"
    }
  ];

  const LAYERS = [
    {
      num: 1,
      title: "只读体检与客户端边界识别",
      scripts: ["environment_report.py", "audit_client_boundary.py", "Inspect-WindowsProxy.ps1", "Inspect-WindowsFirewall.ps1", "inspect_unix_network.py"],
      solves: "体检单列出路由与 DNS、防火墙、桌面端文件痕迹、CLI 隐私设置、7 项内容日志选项和本地 MCP 桥接数量。Windows 程序出站规则另看 Inspect-WindowsFirewall.ps1。仅凭文件名无法确认程序来源。",
      tradeoff: "个人体检单保留时区、区域语言和观测数据。对外只发结论版 privacy-summary.html。联网演练需要另选模式，无法核实的项目会标为待核实。"
    },
    {
      num: 2,
      title: "统一路由、远端 DoH 与防 502 策略",
      scripts: ["build_routing.py", "routing-claude-ecosystem.json", "routing-claude-global.json", "claude-doh-domains.txt", "mobile/*"],
      solves: "把 34 个核心与外围生态域及 160.79.104.0/21 置顶在国内直连规则之前并绑定远端 DoH，同时阻断 UDP/443 QUIC 与 Anthropic IPv6 502 前缀。",
      tradeoff: "分流模式下把 cdnjs、jsdelivr、sentry.io、stripe.com 等公共域置顶代理，会让国内网站加载同类静态资源时稍有绕路；UDP/443 阻断对所有目的地生效，国内直连站点的 HTTP/3 也会回落到 TCP。"
    },
    {
      num: 3,
      title: "物理网卡断网开关、防 DNS 旁路与任意 Wi-Fi 自适应联动",
      scripts: ["Manage-WindowsKillSwitch.ps1", "build_kill_switch.py", "Manage-WindowsLanDnsGuard.ps1", "build_lan_dns_guard.py", "Watch-WindowsTunnelGuard.ps1"],
      solves: "通过高优先级显式物理网卡 Block 规则堵死断 TUN 回落并封堵 53 端口旁路；v0.4.4 新增 Suspend/Resume、-RequireActiveTunnel/-StartSuspended 与 Watch-WindowsTunnelGuard.ps1，在无隧道、切 Wi-Fi 宽限期与酒店认证页期间自动挂起阻断，设计上避免自锁断网和切网时立即触发 WLAN AutoConfig 4003 重置（Windows 真机未验证）。",
      tradeoff: "断网开关在 DHCP 网卡上必须提供 -DhcpServer；切勿通过禁用 Windows NCSI ActiveProbing 来躲避 WLAN 4003（会破坏认证页弹窗）；Watch 模式退出时默认自动挂起 LAN DNS Guard，以免残留静态封锁。"
    },
    {
      num: 4,
      title: "安全快照备份、验证与防密钥泄露",
      scripts: ["config_snapshot.py", "claude_local_data.py"],
      solves: "在调整网络或环境前生成带完整性清单的快照，拒绝网络盘与符号链接；claude_local_data.py 备份前对 settings.json、settings.local.json、.mcp.json 做明文密钥启发式检查（会话记录不查），config_snapshot.py 不做这项检查。",
      tradeoff: "如 Claude 配置文件中确实保留明文密钥，需显式移入环境变量/系统钥匙串，或主动传 --allow-inline-secrets（照样备份，并列出放过的文件和键名）；按文件名排除的 .env*、密钥和凭据文件不在备份里。"
    }
  ];

  const ROUTING_PRESETS = [
    {
      id: "eco-split",
      label: "分流 + 生态置顶（日常推荐）",
      filename: "routing-claude-ecosystem.json",
      opts: { externalFirstXray: false, globalProxy: false, claudeEcosystem: true },
      validateCmd: "py -3 .\\build_routing.py validate .\\routing-claude-ecosystem.json --claude-ecosystem",
      summary: "保留国内域名与 IP 直连，同时将 UDP/443、Anthropic IPv6（防 502）、34 项核心与外围生态条目以及 160.79.104.0/21 置顶在国内直连之前。推荐配合 LAN DNS Guard 与远端 DoH 使用。"
    },
    {
      id: "eco-global",
      label: "全公网 + 生态置顶（断网开关首选）",
      filename: "routing-claude-global.json",
      opts: { externalFirstXray: false, globalProxy: true, claudeEcosystem: true },
      validateCmd: "py -3 .\\build_routing.py validate .\\routing-claude-global.json --global-proxy --claude-ecosystem",
      summary: "仅局域网私有地址直连，全部公网流量统一走单出口代理，并叠加 QUIC 与 IPv6 502 阻断。与 Windows 断网开关配合使用时，请将客户端 domainStrategy 设为 AsIs。"
    },
    {
      id: "base-split",
      label: "标准国内直连分流",
      filename: "routing-template.json",
      opts: { externalFirstXray: false, globalProxy: false, claudeEcosystem: false },
      validateCmd: "py -3 .\\build_routing.py validate .\\routing-template.json",
      summary: "最简 5 条分流基线（局域网直连 → 国内域名/IP 直连 → 其余走代理），不含外围生态域名置顶，适合不希望公共 CDN 绕路的一般日常场景。"
    },
    {
      id: "base-global",
      label: "标准全公网代理",
      filename: "routing-global.json",
      opts: { externalFirstXray: false, globalProxy: true, claudeEcosystem: false },
      validateCmd: "py -3 .\\build_routing.py validate .\\routing-global.json --global-proxy",
      summary: "最简 3 条全局代理规则（仅局域网私有地址直连，其余公网一律走代理），结构最简单，适合快速排查分流冲突。"
    },
    {
      id: "ext-first",
      label: "外网优先分流（Xray）",
      filename: "routing-external-first.json",
      opts: { externalFirstXray: true, globalProxy: false, claudeEcosystem: true },
      validateCmd: "py -3 .\\build_routing.py validate .\\routing-external-first.json --external-first-xray --claude-ecosystem",
      summary: "在命中 geosite:cn 之前增加 geosite:geolocation-!cn 优先走代理，兼顾生态域名置顶与外网优先策略。"
    }
  ];

  const CHECKLIST_ITEMS = [
    { id: "win-backup", cat: "备份与应急验证", priority: "高", title: "改网前已完成客户端与本地数据快照备份", desc: "运行 config_snapshot.py 与 claude_local_data.py backup，并将快照存放在启用磁盘加密的本机私有目录（避开云同步目录）。" },
    { id: "win-routing", cat: "Windows 网络与防火墙", priority: "高", title: "已导入并校验 v2rayN 路由规则与 34 项远程 DoH 域名", desc: "使用 build_routing.py validate 核验规则文件，确认核心与外围 34 项域名排在 geosite:cn 之前并绑定加密 DoH。" },
    { id: "win-dns-guard", cat: "Windows 网络与防火墙", priority: "高", title: "分流模式下已核对物理网卡路由器 53 端口防旁路与防自锁", desc: "运行 Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters 与 Watch-WindowsTunnelGuard.ps1 -Action Evaluate；无 TUN 或连接酒店认证页 Wi-Fi 时使用 -Action Suspend 或 Watch 自适应挂起。" },
    { id: "win-any-wifi-dns", cat: "Windows 网络与防火墙", priority: "高", title: "切 Wi-Fi 与认证页保留 NCSI 探测、直连改用 IP-DoH 并关闭并发 DNS 风暴", desc: "确认 Inspect-WindowsFirewall.ps1 的 CaptivePortalDetectionLikelyEnabled 为 true 且无频繁 WLAN AutoConfig 4003 重置；客户端直连 DNS 可改用 TCP/443 IP 直连 DoH（如 223.5.5.5 / 1.12.12.12）+ UDP 兜底，启用 ServeStale 并关闭 ParallelQuery 并发双发。" },
    { id: "win-killswitch-dhcp", cat: "Windows 网络与防火墙", priority: "高", title: "启用断网开关且使用 DHCP 时已填写 -DhcpServer", desc: "防止 DHCP 续租被阻断导致租约到期突然断网（v0.3.8 起 Install 会自动拦截漏填）。" },
    { id: "win-fw-msix", cat: "Windows 网络与防火墙", priority: "高", title: "已核对 MSIX 安装声明与本机出站规则", desc: "用 Inspect-WindowsFirewall.ps1 查看 OutboundAllowProgramChecks 和规则适用范围。读取不全时标为待核实。规则匹配不能证明程序已联网。" },
    { id: "win-ipv6-idle", cat: "Windows 网络与防火墙", priority: "中", title: "已检查所有物理网卡（含断开的以太网）的 IPv6 绑定", desc: "避免日后插上有线网线或连接新热点时经物理网卡走原生 IPv6 绕行。" },
    { id: "cli-content-audit", cat: "浏览器与客户端边界", priority: "高", title: "已核对终端的内容日志设置", desc: "查看 cliContentLogging，核对用户输入、助手回复、工具输出和原始请求的记录范围。项目声明和用户设置分开看。" },
    { id: "desktop-consent", cat: "浏览器与客户端边界", priority: "中", title: "已核对 macOS 桌面端授权与启动方式", desc: "复核文件、麦克风、自动化权限。桌面端与独立终端的启动环境可能不同。" },
    { id: "app-consent", cat: "移动端 Android & iOS", priority: "中", title: "已在手机或平板核对实际应用权限", desc: "检查定位、相机和麦克风，使用 Android 时还要确认日历和健康数据授权。商店声明不能代替本机检查。" },
    { id: "web-integrations", cat: "浏览器与客户端边界", priority: "中", title: "已核对网站权限与第三方连接器", desc: "只核对确实使用的集成。域名对照结果不能证明服务已获授权或发生访问。" },
    { id: "cli-flags", cat: "浏览器与客户端边界", priority: "高", title: "已核对独立 CLI 环境的后台连接配置", desc: "运行 audit_client_boundary.py，检查遥测、错误上报、更新和功能标志等项目。不要把文件读取失败或取决于项目信任的结果勾为通过。" },
    { id: "host-boundary", cat: "浏览器与客户端边界", priority: "高", title: "明确区分隔离浏览器与宿主机原生客户端边界", desc: "不把宿主机原生桌面端与隔离浏览器混用；Web 高敏会话固定在独立隔离浏览器内完成。" },
    { id: "local-mcp-bridges", cat: "浏览器与客户端边界", priority: "高", title: "已核查本地 MCP 与宿主机桥接插件（localMcpBridges）", desc: "使用 environment_report.py --project-dir <项目目录> 检查指定项目和用户设置中的 MCP 配置。默认检查不包含项目目录。" },
    { id: "vm-runtime-health", cat: "浏览器与客户端边界", priority: "中", title: "能区分虚拟机运行日志、网页验证和账号提示", desc: "WebGL 和 no_tpm 记录桌面端的图形与硬件状态。核对网页或账号问题时，先找提示原文、首次可见时间和时区，再对照同一客户端的记录。" },
    { id: "browser-webrtc", cat: "浏览器与客户端边界", priority: "中", title: "核对浏览器 WebRTC、本地网络权限与同步开关", desc: "关闭不需要访问局域网服务的站点本地访问权限，检查浏览器同步选项，且不手工局部魔改 UA/字体。" },
    { id: "mail-pixel", cat: "浏览器与客户端边界", priority: "中", title: "邮箱客户端已关闭自动加载远程图片", desc: "防止通知邮件内的远程追踪像素在非代理日常环境下自动加载，相关链接只在隔离浏览器中打开。" },
    { id: "android-rules", cat: "移动端 Android & iOS", priority: "高", title: "Android v2rayNG 已导入 8 条精简规则、设 DoH 并重启服务", desc: "开启「本地 DNS」、远程 DNS 设为 Cloudflare DoH、开启「开机自动连接」，修改设置后已停止并重新启动服务。" },
    { id: "android-alwayson", cat: "移动端 Android & iOS", priority: "高", title: "Android 系统已开「始终开启 VPN」「阻止非 VPN」与电池白名单", desc: "防止息屏后系统回收 VPN 隧道；明确网页认证 Wi-Fi 需临时关闭阻断，且应用分身不等于独立环境。" },
    { id: "android-boundary", cat: "移动端 Android & iOS", priority: "中", title: "已理解 Android 原生 App 的应用层本地枚举边界", desc: "明确 VPN 仅管网络层，无法阻断原生 App 读取系统标识、SIM 与物理网卡 IPv6，高敏场景留在电脑端。" },
    { id: "ios-template", cat: "移动端 Android & iOS", priority: "中", title: "iOS Shadowrocket 已验证 IPv6 隧道接管与加密 DNS", desc: "通过 mobile/validate_shadowrocket.py 核验模板，并在 Wi-Fi 与蜂窝网络下分别完成基线测试。" },
    { id: "disconnect-drill", cat: "备份与应急验证", priority: "高", title: "已执行一次受控短时断线演练", desc: "使用可控故障条件（而非盲断生产网）验证代理失效时请求被阻断而非静默回落物理网卡直连。" },
    { id: "exit-ip-blindspot", cat: "备份与应急验证", priority: "高", title: "已正视出口 IP 历史信誉盲区（exit_ip_reputation = unknown）", desc: "明确本工具包离线脚本不查外部代理库/欺诈分，不把本地零泄露全通过等同于共享出口历史干净，按需自行评估出口质量。" },
    { id: "account-privacy", cat: "备份与应急验证", priority: "中", title: "已核对账户隐私训练开关并了解服务地区政策边界", desc: "按个人偏好检查账户隐私选项；明确网络工程不替代官方地区政策与服务条款。" }
  ];

  // Only compare the published sample with the bundled list. No requests or rule changes.
  const AUDIT_DOMAIN_GROUPS = {
    eligibility: ["goodstack.io", "help.goodstack.org"],
    shared: ["datadoghq-browser-agent.com", "hexagon-analytics.com", "segment.com", "statsigapi.net"],
    first_party: ["assets.claude.com", "maps.claudeusercontent.com", "pages.claudeusercontent.com"],
    resources: ["mapsresources-pa.googleapis.com", "places.googleapis.com", "playwright.download.prss.microsoft.com"],
    integrations: ["mcp.box.com", "mcp.dropbox.com", "mcp.figma.com", "mcp.notion.com", "mcp.slack.com", "mcp.linear.app", "mcp.atlassian.com", "mcp.asana.com", "mcp.strava.com", "services.functionhealth.com", "bedrock-mantle.us-east-1.api.aws", "resource.services.ai.azure.com"],
  };
  const AUDIT_GROUP_LABELS = {
    eligibility: "资格服务", shared: "公共组件", first_party: "自有资源",
    resources: "地图与软件资源", integrations: "按需集成"
  };
  const MATCH_LABELS = { exact: "直接匹配", parent: "上级域覆盖", keyword: "关键词匹配", unlisted: "未单列" };

  function auditBundledDomains() {
    const domains = new Set(CLAUDE_ECOSYSTEM_DOMAINS.filter(r => r.startsWith("domain:")).map(r => r.slice(7)));
    const keywords = CLAUDE_ECOSYSTEM_DOMAINS.filter(r => r.startsWith("keyword:")).map(r => r.slice(8));
    const hosts = [];
    for (const [group, names] of Object.entries(AUDIT_DOMAIN_GROUPS)) {
      for (const host of names) {
        let match = "unlisted";
        if (domains.has(host)) match = "exact";
        else if ([...domains].some(domain => host.endsWith("." + domain))) match = "parent";
        else if (keywords.some(word => host.includes(word))) match = "keyword";
        hosts.push({host, group, match});
      }
    }
    return hosts;
  }

  const BOUNDARY_ROWS = [
    {
      client: "Apple · iOS / iPadOS", sample: "1.261209.19", evidence: "商店隐私声明",
      review: "核对定位、相机和麦克风权限。商店列出粗略位置，实际授权以设备为准。"
    },
    {
      client: "Apple · macOS", sample: "19.9903.1", evidence: "桌面包权限说明",
      review: "查看麦克风、摄像头、文件和自动化授权。应用声明权限不代表用户已经同意。"
    },
    {
      client: "Android", sample: "1.261210.19", evidence: "商店披露，另有旧版 1.260817.0 安装包",
      review: "检查位置、日历和健康数据的实际授权。旧包的备份范围不能直接套到新版。"
    },
    {
      client: "Windows", sample: "19.9903.1", evidence: "MSIX 安装清单",
      review: "核对 Claude.exe 和 cowork-svc.exe 的出站规则。规则名、应用筛选器和真实流量要分别确认。"
    },
    {
      client: "Web", sample: "2026-12-13", evidence: "公开资源和桌面内置网页",
      review: "核对站点权限和已授权的第三方连接。内置网页中的域名不能证明浏览器访问过。"
    },
    {
      client: "独立终端 · CLI", sample: "2.1.346", evidence: "静态配置项",
      review: "核对内容日志设置和远程控制提示。旧版 2.1.330 的记录只反映当时的连接尝试，无法推断新版行为。"
    }
  ];

  const MYTHS = [
    {
      q: "误区 1：安装包里有系统信息相关字段，就能确定账号受限原因？",
      verdict: "证据不足",
      a: "静态字段只能说明样本中出现过相关代码。要判断是否读取、是否传输、服务端如何使用，需要分别核实。"
    },
    {
      q: "误区 2：改了 API 地址就能确定所有请求的去向？",
      verdict: "范围不同",
      a: "一次业务请求的去向不能代表更新、连接器或日志的去向。按应用和用途分别检查，分享体检单前不要附上带密钥的地址。"
    },
    {
      q: "误区 3：退出使用统计后，内容日志也会一起关闭？",
      verdict: "分开检查",
      a: "请另外查看 OpenTelemetry 内容日志。只配置退出使用统计，也不能断言远程控制不可用，还需核对客户端版本和组织的可信设备要求。"
    },
    {
      q: "误区 4：独立终端的设置能直接代表桌面应用启动的终端？",
      verdict: "启动方式不同",
      a: "桌面应用可以单独设置启动环境。请在实际使用的入口核对有效设置，避免把普通终端的体检结果当成桌面应用的连接记录。"
    },
    {
      q: "误区 5：单页指纹检测网站跑出低分就代表链路完全干净？",
      verdict: "实证否决",
      a: "单页工具看到的是当前浏览器能呈现的特征。要确认 DNS 或出口路径，需另看相应的网络记录。页面能识别简中字体，本身不足以判断账号受限的原因。"
    },
    {
      q: "误区 6：虚拟机网络检查通过，就能排除其他故障？",
      verdict: "分开核对",
      a: "虚拟机能否联网、图形功能是否正常、账号是否可用，需要分别核对。先检查网关和本机图形状态，再按网页提示确认登录结果。公开反馈时仅保留故障类别和相对顺序。"
    }
  ];

  const HAJIMI_TIPS = [
    "喵～这个工作台 100% 离线运行，没有加载任何外部字体、统计脚本或 CDN，连你勾的自检清单都只存在本机浏览器里！",
    "装 Windows 断网开关前先看一眼是不是 DHCP 网卡！家用 Wi-Fi 和手机热点一定要填 -DhcpServer，不然租约一到期就会断网喵。",
    "装了 LAN DNS Guard 以后，如果哪天关掉代理想裸连，记得先跑 -Action Remove，不然指向路由器的 DNS 查询全都会被挡住！",
    "网页卡在验证时，先记下看到的原文和时间。报告页可以按「验证框空白」「反复验证」「通过后收到提示」查看排查办法。",
    "看看体检单里的内容日志，尤其是提问、回复、工具输出和请求正文。只查静态配置，无法判断它们有没有发出。",
    "用 Inspect-WindowsFirewall.ps1 看 OutboundAllowProgramChecks。Unavailable 大于零时，有些规则还没核实。",
    "改完手机 v2rayNG 的 DNS 或路由规则后，光点保存不算生效！一定要回到主页点一次「停止」再「启动」重新加载核心喵。",
    "千万别为了躲 WLAN AutoConfig 4003 把 Windows 的 EnableActiveProbing 关掉！那样酒店/机场 Wi-Fi 弹不出认证页。v0.4.4 起用 Watch-WindowsTunnelGuard.ps1 的 15 秒切网宽限期 + 自动挂起/恢复，设计上兼顾认证页和防旁路（还没在 Windows 真机上验证过）喵！",
    "要分享体检结果？请发 privacy-summary.html。完整体检单还会保留本机信息，待核实的项目也不能算通过。",
    "本地 MCP 工具桥跑在宿主机上，需要严格隔离时记得用 environment_report.py 查一眼 localMcpBridges 数量，别让读本机时钟的桥接悄悄跨界啦！",
    "网络隐私工具包帮你把链路卫生、备份和防泄漏做到位，但合规边界还得按官方地区政策实事求是判断——诚实是第一准则！"
  ];

  const TAB_DOCK_TIPS = {
    overview: "欢迎来到离线工作台！我是协作小助手哈基米（Gemini）。先点选你正在用的设备，按「备份 → 体检 → 规则 → 演练」四步走最稳妥。",
    routing: "在路由工作台里选好模式，生成的 JSON 跟 build_routing.py 一字不差！如果配合断网开关，记得选「全公网 + 生态置顶」并把 domainStrategy 设为 AsIs。",
    firewall: "规划防火墙规则时别漏填 DHCP 服务器 IPv4 哦！这里只负责本地算区间和生成命令，绝不会偷偷改你的系统防火墙。",
    checklist: "自检清单会自动记住你的勾选进度（纯存在你本机浏览器）。全检完可以一键导出 Markdown 当作验收归档！",
    report: "先在电脑上打开体检窗口。默认离线检查，分享时请只发送 privacy-summary.html。"
  };

  /* ==================== 状态管理 ==================== */
  let activeTab = "overview";
  let activePlatform = "windows";
  let activeLayer = 1;
  let activePreset = "eco-split";
  let activeClientFormat = "v2rayn";
  let activeDomainCat = "全部";
  let activeCheckCat = "全部";
  let tipIndex = 0;
  const STORAGE_KEY = "cppek_checklist_v040";
  const THEME_KEY = "cppek_theme_v040";

  function loadChecklistState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      // 存储被改坏（例如存的是 null、数组或数字）时按空记录处理，不让页面初始化中途停下。
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch (_err) {
      return {};
    }
  }

  function saveChecklistState(state) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (_err) {
      // 隐私模式下忽略写入限制
    }
  }

  let checklistState = loadChecklistState();

  /* ==================== 工具函数 ==================== */
  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) {
      return;
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
  }

  function copyText(text, successMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => showToast(successMsg || "已复制到剪贴板"),
        () => fallbackCopy(text, successMsg)
      );
    } else {
      fallbackCopy(text, successMsg);
    }
  }

  function fallbackCopy(text, successMsg) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      if (!document.execCommand("copy")) throw new Error("Clipboard unavailable");
      showToast(successMsg || "已复制到剪贴板");
    } catch (_err) {
      showToast("复制失败，请手动选中复制");
    }
    document.body.removeChild(ta);
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // 整块重画以后把键盘焦点放回刚才操作的那个控件，免得键盘和读屏用户每次都要从头找。
  function restoreFocus(container, selector) {
    if (!container) return;
    const target = container.querySelector(selector);
    if (target && typeof target.focus === "function") {
      target.focus();
    }
  }

  // 导出文件名和标题用本地日期，不用 UTC 日期。
  function localDateStamp() {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    return now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate());
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  /* ==================== 主题切换 ==================== */
  function applyTheme(theme) {
    const root = document.documentElement;
    const btn = document.getElementById("themeToggle");
    if (theme === "dark") {
      root.setAttribute("data-theme", "dark");
      if (btn) btn.textContent = "暖纸模式";
    } else {
      root.removeAttribute("data-theme");
      if (btn) btn.textContent = "深色模式";
    }
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (_err) {}
    if (!saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      saved = "dark";
    }
    applyTheme(saved === "dark" ? "dark" : "light");
    const btn = document.getElementById("themeToggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem(THEME_KEY, next); } catch (_err) {}
      });
    }
  }

  /* ==================== 标签页切换 ==================== */
  function switchTab(tabId) {
    activeTab = tabId;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isMatch = btn.dataset.tab === tabId;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "panel-" + tabId);
    });
    const dockMsg = document.getElementById("hajimiDockMessage");
    if (dockMsg) {
      dockMsg.textContent = TAB_DOCK_TIPS[tabId] || HAJIMI_TIPS[tipIndex];
    }
    window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
  }

  /* ==================== 渲染 Tab 1: 总览 ==================== */
  function renderPlatforms() {
    const chips = document.getElementById("platformChips");
    const detail = document.getElementById("platformDetail");
    if (!chips || !detail) return;
    chips.innerHTML = PLATFORMS.map((p) => (
      `<button type="button" class="chip ${p.id === activePlatform ? "active" : ""}" data-platform="${p.id}" aria-pressed="${p.id === activePlatform}">${escapeHtml(p.label)}</button>`
    )).join("");
    chips.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        activePlatform = btn.dataset.platform;
        renderPlatforms();
        restoreFocus(chips, '[data-platform="' + activePlatform + '"]');
      });
    });

    const cur = PLATFORMS.find((p) => p.id === activePlatform) || PLATFORMS[0];
    detail.innerHTML = `
      <div class="grid-2">
        <div>
          <div style="display:flex; align-items:center; gap:8px; margin-bottom:8px;">
            <strong style="font-size:16px;">${escapeHtml(cur.label)}</strong>
            <span class="badge badge-accent">${escapeHtml(cur.badge)}</span>
          </div>
          <p style="margin:0 0 12px; color:var(--muted);">${escapeHtml(cur.summary)}</p>
          <div style="margin-bottom:12px;">
            <div style="font-size:12.5px; font-weight:700; margin-bottom:6px;">相关文件：</div>
            <div class="domain-grid">${cur.files.map((f) => `<span class="domain-tag">${escapeHtml(f)}</span>`).join("")}</div>
          </div>
          <div class="callout callout-warn" style="font-size:13px;">
            <strong>边界提示：</strong>${escapeHtml(cur.note)}
          </div>
        </div>
        <div>
          <div class="code-toolbar">
            <strong>常用起手命令</strong>
            <button type="button" class="btn btn-sm" id="copyPlatformCmdBtn">复制命令</button>
          </div>
          <pre class="code-block">${escapeHtml(cur.commands)}</pre>
        </div>
      </div>
    `;
    const copyBtn = document.getElementById("copyPlatformCmdBtn");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => copyText(cur.commands, "已复制 " + cur.label + " 命令"));
    }
  }

  function renderLayers() {
    const list = document.getElementById("layerList");
    const detail = document.getElementById("layerDetail");
    if (!list || !detail) return;
    list.innerHTML = LAYERS.map((l) => `
      <button type="button" class="layer-card ${l.num === activeLayer ? "active" : ""}" data-layer="${l.num}" aria-pressed="${l.num === activeLayer}">
        <span class="layer-num">${l.num}</span>
        <strong>${escapeHtml(l.title)}</strong>
      </button>
    `).join("");
    list.querySelectorAll(".layer-card").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeLayer = Number(btn.dataset.layer);
        renderLayers();
        restoreFocus(list, '[data-layer="' + activeLayer + '"]');
      });
    });
    const cur = LAYERS.find((l) => l.num === activeLayer) || LAYERS[0];
    detail.innerHTML = `
      <div>
        <div class="badge badge-accent" style="margin-bottom:8px;">第 ${cur.num} 层防线</div>
        <h3 style="margin:0 0 8px; font-size:18px; color:var(--ink-strong);">${escapeHtml(cur.title)}</h3>
        <p style="margin:0 0 12px;"><strong>解决什么问题：</strong>${escapeHtml(cur.solves)}</p>
        <div class="callout callout-warn" style="margin-bottom:12px;">
          <strong>需要知道的副作用 / 边界：</strong>${escapeHtml(cur.tradeoff)}
        </div>
      </div>
      <div>
        <div style="font-size:12.5px; font-weight:700; margin-bottom:6px;">涉及脚本与模板：</div>
        <div class="domain-grid">${cur.scripts.map((s) => `<span class="domain-tag">${escapeHtml(s)}</span>`).join("")}</div>
      </div>
    `;
  }

  /* ==================== 渲染 Tab 2: 路由工作台 ==================== */
  function renderRouting() {
    const clientChips = document.getElementById("routingClientChips");
    const chips = document.getElementById("routingPresetChips");
    const summary = document.getElementById("routingModeSummary");
    const title = document.getElementById("routingJsonTitle");
    const out = document.getElementById("routingJsonOutput");
    const hint = document.getElementById("routingValidateHint");
    if (!chips || !out) return;

    if (clientChips) {
      clientChips.innerHTML = ROUTING_CLIENT_FORMATS.map((fmt) => (
        `<button type="button" class="chip ${fmt.id === activeClientFormat ? "active" : ""}" data-client-fmt="${fmt.id}" aria-pressed="${fmt.id === activeClientFormat}">${escapeHtml(fmt.label)}</button>`
      )).join("");
      clientChips.querySelectorAll(".chip").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeClientFormat = btn.dataset.clientFmt;
          renderRouting();
          restoreFocus(clientChips, '[data-client-fmt="' + activeClientFormat + '"]');
        });
      });
    }

    chips.innerHTML = ROUTING_PRESETS.map((p) => (
      `<button type="button" class="chip ${p.id === activePreset ? "active" : ""}" data-preset="${p.id}" aria-pressed="${p.id === activePreset}">${escapeHtml(p.label)}</button>`
    )).join("");
    chips.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        activePreset = btn.dataset.preset;
        renderRouting();
        restoreFocus(chips, '[data-preset="' + activePreset + '"]');
      });
    });

    const preset = ROUTING_PRESETS.find((p) => p.id === activePreset) || ROUTING_PRESETS[0];
    const fmtMeta = ROUTING_CLIENT_FORMATS.find((f) => f.id === activeClientFormat) || ROUTING_CLIENT_FORMATS[0];
    const exported = exportClientRules(activeClientFormat, preset.opts);
    const outText = exported.content;
    const dlName = activeClientFormat === "v2rayn"
      ? preset.filename
      : (activeClientFormat + "-" + preset.id + fmtMeta.ext);

    let badgeHtml = "";
    let cliHint = preset.validateCmd;
    if (activeClientFormat === "v2rayn") {
      const rules = buildRoutingRules(preset.opts);
      const counts = { block: 0, proxy: 0, direct: 0 };
      rules.forEach((r) => { counts[r.outboundTag] = (counts[r.outboundTag] || 0) + 1; });
      badgeHtml = `
        <span class="badge badge-danger">block × ${counts.block}</span>
        <span class="badge badge-accent">proxy × ${counts.proxy}</span>
        <span class="badge badge-ok">direct × ${counts.direct}</span>
      `;
    } else if (activeClientFormat === "v2rayng") {
      const ngRules = buildV2rayngRules(preset.opts);
      badgeHtml = `
        <span class="badge badge-accent">Android 精简 ${ngRules.length} 条</span>
        <span class="badge badge-ok">${outText.length} 字节单行 JSON</span>
      `;
      cliHint = "python3 build_routing.py export-client --format v2rayng" + (preset.opts.globalProxy ? " --global-proxy" : "") + (preset.opts.externalFirstXray ? " --external-first-xray" : "") + (preset.opts.claudeEcosystem ? "" : " --no-claude-ecosystem");
    } else if (activeClientFormat === "clash") {
      const ruleLines = outText.split("\n").filter((l) => l.startsWith("  - ")).length;
      badgeHtml = `<span class="badge badge-ok">Clash / Mihomo YAML · ${ruleLines} 条规则</span>`;
      cliHint = "python3 build_routing.py export-client --format clash" + (preset.opts.globalProxy ? " --global-proxy" : "") + (preset.opts.externalFirstXray ? " --external-first-xray" : "") + (preset.opts.claudeEcosystem ? "" : " --no-claude-ecosystem");
    } else {
      const sb = buildSingboxRoute(preset.opts);
      badgeHtml = `<span class="badge badge-accent">Sing-box 1.11+ · ${sb.route.rules.length} 条规则 + final: proxy</span>`;
      cliHint = "python3 build_routing.py export-client --format singbox" + (preset.opts.globalProxy ? " --global-proxy" : "") + (preset.opts.externalFirstXray ? " --external-first-xray" : "") + (preset.opts.claudeEcosystem ? "" : " --no-claude-ecosystem");
    }

    summary.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:6px;">
        <strong>${escapeHtml(dlName)} · ${escapeHtml(fmtMeta.label)}</strong>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">${badgeHtml}</div>
      </div>
      <div>${escapeHtml(preset.summary)}</div>
    `;
    title.textContent = dlName + "（实时预览）";
    out.textContent = outText.trimEnd();
    hint.innerHTML = `命令行同源导出/校验：<code>${escapeHtml(cliHint)}</code>`;

    const copyBtn = document.getElementById("copyRoutingJsonBtn");
    const dlBtn = document.getElementById("downloadRoutingJsonBtn");
    copyBtn.textContent = activeClientFormat === "clash" ? "复制 YAML" : "复制 JSON";
    dlBtn.textContent = "下载 " + fmtMeta.ext;
    copyBtn.onclick = () => copyText(outText, "已复制 " + dlName);
    dlBtn.onclick = () => {
      const body = outText.endsWith("\n") ? outText : (outText + "\n");
      downloadFile(dlName, body, fmtMeta.mime);
      showToast("已下载 " + dlName);
    };
  }

  function renderDomainExplorer() {
    const catChips = document.getElementById("domainCategoryChips");
    const grid = document.getElementById("domainGrid");
    if (!catChips || !grid) return;
    const cats = ["全部", "核心业务", "观测遥测", "风控验证", "支付客服", "身份核验", "Artifact CDN"];
    catChips.innerHTML = cats.map((c) => {
      const count = c === "全部" ? ECOSYSTEM_ITEMS.length : ECOSYSTEM_ITEMS.filter((i) => i.cat === c).length;
      return `<button type="button" class="chip ${c === activeDomainCat ? "active" : ""}" data-cat="${escapeHtml(c)}" aria-pressed="${c === activeDomainCat}">${escapeHtml(c)} (${count})</button>`;
    }).join("");
    catChips.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeDomainCat = btn.dataset.cat;
        renderDomainExplorer();
        restoreFocus(catChips, '[data-cat="' + activeDomainCat + '"]');
      });
    });

    const filtered = activeDomainCat === "全部"
      ? ECOSYSTEM_ITEMS
      : ECOSYSTEM_ITEMS.filter((i) => i.cat === activeDomainCat);
    grid.innerHTML = filtered.map((i) => `<span class="domain-tag" title="${escapeHtml(i.cat)}">${escapeHtml(i.rule)}</span>`).join("");

    const copyDoh = document.getElementById("copyDohBtn");
    if (copyDoh) {
      copyDoh.onclick = () => copyText(CLAUDE_ECOSYSTEM_DOMAINS.join("\n") + "\n", "已复制 " + CLAUDE_ECOSYSTEM_DOMAINS.length + " 项远程 DoH 域名清单");
    }
  }

  /* ==================== 渲染 Tab 3: 防火墙规划器 ==================== */
  // 生成规划器里的四段命令。预览与安装、卸载分开放：一起粘贴执行等于装完马上又卸掉。
  function buildPlannerCommands(res) {
    const lanCmd = [
      "# 1. 只读预览物理网卡 53 端口旁路阻断规则",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Preview -IncludeAllPhysicalAdapters",
      "",
      "# 2. 管理员 PowerShell 安装（安装前导出 .wfw 备份）并检查状态（看 MatchedPlan）",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Install -IncludeAllPhysicalAdapters",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters"
    ].join("\n");
    // 卸载命令单独一块、单独复制：和安装命令一起粘贴执行等于装完马上又卸掉。
    const lanRemoveCmd = [
      "# 临时停用代理或卸载时，在管理员 PowerShell 移除这 4 条规则",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Remove"
    ].join("\n");
    const ksRemoveCmd = [
      "# 恢复连接：在管理员窗口离线卸载（不依赖当前窗口的执行策略设置），再核对状态",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsKillSwitch.ps1 -Action Remove",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsKillSwitch.ps1 -Action Status",
      "# Status 输出里的 ForeignOrUnexpectedRules 应为空；脚本跑不起来时用 WINDOWS-KILL-SWITCH.md 里的手工撤销命令"
    ].join("\n");
    const watchCmd = [
      "# 1. 普通权限只读评估当前环境（上游路由、TUN、NCSI 状态与托管规则现状，全脱敏）",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Watch-WindowsTunnelGuard.ps1 -Action Evaluate",
      "",
      "# 2. 管理员 PowerShell 启动任意 Wi-Fi 自适应联动守护（切网 15 秒宽限 + 退出自动挂起 DNS 阻断）",
      "# 海外/通用网络用 -PortalPreset global；中国大陆境内常用 -PortalPreset cn；联动断网开关另加 -ManageKillSwitch",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Watch-WindowsTunnelGuard.ps1 -Action Watch -PortalPreset global",
      "",
      "# 3. 手工临时挂起 / 按 TUN 就绪恢复（保留规则定义不删除）",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Suspend",
      "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Manage-WindowsLanDnsGuard.ps1 -Action Resume -RequireActiveTunnel"
    ].join("\n");
    let ksCmd = null;
    if (!res.error) {
      const aliasPs = "@(" + res.aliases.map((a) => "'" + a.replace(/'/g, "''") + "'").join(", ") + ")";
      const dhcpLine = res.dhcpServers.length
        ? "  DhcpServer       = @(" + res.dhcpServers.map((d) => "'" + d + "'").join(", ") + ")\n"
        : "";
      // 和 WINDOWS-KILL-SWITCH.md 相同的写法：在同一个 PowerShell 会话里用 & 调用并展开 @settings。
      // 把哈希表展开传给 powershell.exe -File 这种外部程序时，多个网卡名和开关参数不能可靠地传进去。
      ksCmd = [
        "# 每个新开的 PowerShell 窗口先执行一次（只对当前窗口生效，不改系统设置；-Force 免去 Windows PowerShell 5.1 的确认提问）",
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force",
        "",
        "$settings = @{",
        "  InterfaceAlias   = " + aliasPs,
        "  UpstreamAddress  = '" + res.upstreamIp + "'",
        "  UpstreamPort     = " + res.port,
        "  UpstreamProtocol = '" + res.protocol + "'",
        dhcpLine + "}",
        "",
        "# 1. 普通权限只读预览（不改系统）",
        "& .\\Manage-WindowsKillSwitch.ps1 -Action Preview @settings",
        "",
        "# 2. 管理员 PowerShell 安装并核对状态（管理员窗口里同样先执行上面的 Set-ExecutionPolicy 和 $settings）",
        "& .\\Manage-WindowsKillSwitch.ps1 -Action Install @settings",
        "& .\\Manage-WindowsKillSwitch.ps1 -Action Status @settings"
      ].join("\n");
    }
    return { lanCmd, lanRemoveCmd, ksRemoveCmd, ksCmd, watchCmd };
  }

  function renderFirewallPlanner() {
    const ifaces = (document.getElementById("ksInterfaces").value || "").split(",");
    const upstreamIp = document.getElementById("ksUpstreamIp").value || "";
    // 端口框清空时不再悄悄当成 443，交给校验报错。
    const port = document.getElementById("ksPort").value;
    const protocol = document.getElementById("ksProto").value || "TCP";
    const dhcpRaw = document.getElementById("ksDhcp").value || "";
    const usesDhcp = document.getElementById("ksUsesDhcp").checked;

    const alertBox = document.getElementById("ksAlertBox");
    const badge = document.getElementById("ksRuleCountBadge");
    const planOut = document.getElementById("ksPlanOutput");
    const cmdOut = document.getElementById("ksCmdOutput");
    const lanOut = document.getElementById("lanDnsCmdOutput");
    const ksRemoveOut = document.getElementById("ksRemoveCmdOutput");
    const lanRemoveOut = document.getElementById("lanDnsRemoveCmdOutput");
    const watchOut = document.getElementById("watchCmdOutput");

    const res = computeKillSwitchPlan({
      interfaces: ifaces,
      upstreamIp: upstreamIp,
      port: port,
      protocol: protocol,
      dhcpRaw: dhcpRaw,
      usesDhcp: usesDhcp
    });

    const cmds = buildPlannerCommands(res);
    lanOut.textContent = cmds.lanCmd;
    document.getElementById("copyLanDnsCmdBtn").onclick = () => copyText(cmds.lanCmd, "已复制 LAN DNS Guard 预览与安装命令");
    if (lanRemoveOut) {
      lanRemoveOut.textContent = cmds.lanRemoveCmd;
    }
    const copyLanRemove = document.getElementById("copyLanDnsRemoveBtn");
    if (copyLanRemove) {
      copyLanRemove.onclick = () => copyText(cmds.lanRemoveCmd, "已复制 LAN DNS Guard 卸载命令");
    }
    if (ksRemoveOut) {
      ksRemoveOut.textContent = cmds.ksRemoveCmd;
    }
    const copyKsRemove = document.getElementById("copyKsRemoveBtn");
    if (copyKsRemove) {
      copyKsRemove.onclick = () => copyText(cmds.ksRemoveCmd, "已复制断网开关卸载命令");
    }
    if (watchOut) {
      watchOut.textContent = cmds.watchCmd;
    }
    const copyWatch = document.getElementById("copyWatchCmdBtn");
    if (copyWatch) {
      copyWatch.onclick = () => copyText(cmds.watchCmd, "已复制任意 Wi-Fi 自适应联动与挂起恢复命令");
    }

    if (res.error) {
      alertBox.innerHTML = `<div class="callout callout-danger"><strong>输入校验未通过：</strong>${escapeHtml(res.error)}</div>`;
      badge.textContent = "待修正参数";
      planOut.textContent = "// 请先修正上方参数后查看精确补集规则预览";
      cmdOut.textContent = "# 参数合法后将自动生成可直接执行的 PowerShell 命令";
      document.getElementById("copyKsCmdBtn").onclick = () => showToast("请先修正错误参数");
      return;
    }

    const alerts = [];
    if (res.dhcpMissingWarning) {
      alerts.push(
        `<div class="callout callout-danger" style="margin-bottom:8px;"><strong>高危阻断提醒（v0.3.8 强制保护）：</strong>你勾选了网卡使用 DHCP，但未填写 <code>-DhcpServer</code>！不填时封锁规则会覆盖广播地址与整个私网，租约续期将被阻断导致突然断网；<code>Manage-WindowsKillSwitch.ps1 -Action Install</code> 会自动拒绝执行。请补填路由器 DHCP 地址，或确认网卡确实使用静态 IP 后取消勾选。</div>`
      );
    }
    if (res.docSampleNotice) {
      alerts.push(
        `<div class="callout callout-warn" style="margin-bottom:8px;"><strong>示例地址提示：</strong>当前填写的 <code>${escapeHtml(res.upstreamIp)}</code> 属于 RFC 5737 文档示例段（仅供预览演示）。在真机运行 <code>Manage-WindowsKillSwitch.ps1</code> 前，请替换为实际代理节点的公网 IPv4（真实脚本会拒绝 TEST-NET 示例段）。</div>`
      );
    }
    if (!alerts.length) {
      alerts.push(
        `<div class="callout callout-ok"><strong>规划参数有效：</strong>将为 <code>${escapeHtml(res.aliases.join(", "))}</code> 计算精准 IPv4 补集阻断，仅放行 <code>${escapeHtml(res.upstreamIp)}:${res.port}/${res.protocol}</code>${res.dhcpServers.length ? " 及 DHCP 续租（" + escapeHtml(res.dhcpServers.join(", ")) + "）" : ""}。</div>`
      );
    }
    alertBox.innerHTML = alerts.join("");
    // 规则对所选的全部网卡共用，不是每张网卡各一套。
    badge.textContent = "共 " + res.ruleCount + " 条显式阻断规则（所选网卡共用）";
    planOut.textContent = JSON.stringify(res.previewJson, null, 2);

    cmdOut.textContent = cmds.ksCmd;
    document.getElementById("copyKsCmdBtn").onclick = () => copyText(cmds.ksCmd, "已复制 Windows 断网开关预览与安装命令");
  }

  /* ==================== 渲染 Tab 4: 交互式自检清单 ==================== */
  function renderChecklist() {
    const catChips = document.getElementById("checkCategoryChips");
    const container = document.getElementById("checklistContainer");
    const progText = document.getElementById("checkProgressText");
    const progFill = document.getElementById("checkProgressFill");
    const statusBadge = document.getElementById("checkStatusBadge");
    if (!catChips || !container) return;

    const cats = ["全部", "Windows 网络与防火墙", "浏览器与客户端边界", "移动端 Android & iOS", "备份与应急验证"];
    catChips.innerHTML = cats.map((c) => {
      const list = c === "全部" ? CHECKLIST_ITEMS : CHECKLIST_ITEMS.filter((i) => i.cat === c);
      const done = list.filter((i) => checklistState[i.id]).length;
      return `<button type="button" class="chip ${c === activeCheckCat ? "active" : ""}" data-cat="${escapeHtml(c)}" aria-pressed="${c === activeCheckCat}">${escapeHtml(c)} (${done}/${list.length})</button>`;
    }).join("");
    catChips.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCheckCat = btn.dataset.cat;
        renderChecklist();
        restoreFocus(catChips, '[data-cat="' + activeCheckCat + '"]');
      });
    });

    const totalDone = CHECKLIST_ITEMS.filter((i) => checklistState[i.id]).length;
    const pct = Math.round((totalDone / CHECKLIST_ITEMS.length) * 100);
    progText.textContent = `已完成 ${totalDone} / ${CHECKLIST_ITEMS.length} 项（${pct}%）`;
    progFill.style.width = pct + "%";
    if (pct === 100) {
      statusBadge.textContent = "全部验收通过";
      statusBadge.className = "badge badge-ok";
    } else if (pct >= 50) {
      statusBadge.textContent = "验收进行中";
      statusBadge.className = "badge badge-accent";
    } else {
      statusBadge.textContent = "建议按优先级逐项核对";
      statusBadge.className = "badge badge-warn";
    }

    const visible = activeCheckCat === "全部"
      ? CHECKLIST_ITEMS
      : CHECKLIST_ITEMS.filter((i) => i.cat === activeCheckCat);

    container.innerHTML = visible.map((item) => {
      const checked = Boolean(checklistState[item.id]);
      const pClass = item.priority === "高" ? "badge-danger" : "badge-accent";
      return `
        <label class="check-item ${checked ? "done" : ""}">
          <input type="checkbox" data-check-id="${item.id}" ${checked ? "checked" : ""}>
          <div style="flex:1;">
            <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
              <span class="check-title">${escapeHtml(item.title)}</span>
              <span class="badge ${pClass}">优先级：${escapeHtml(item.priority)}</span>
              <span class="badge">${escapeHtml(item.cat)}</span>
            </div>
            <div class="check-desc">${escapeHtml(item.desc)}</div>
          </div>
        </label>
      `;
    }).join("");

    container.querySelectorAll('input[type="checkbox"]').forEach((box) => {
      box.addEventListener("change", () => {
        const checkId = box.dataset.checkId;
        checklistState[checkId] = box.checked;
        saveChecklistState(checklistState);
        renderChecklist();
        restoreFocus(container, 'input[data-check-id="' + checkId + '"]');
      });
    });
  }

  function exportChecklistMarkdown() {
    const stamp = localDateStamp();
    const lines = [
      `# 跨平台网络隐私环境自检记录（${stamp}）`,
      "",
      `> 由跨平台网络隐私与本机环境工具包 v${KIT_VERSION} 离线工作台本地导出，不含账号凭据或节点信息。`,
      ""
    ];
    CHECKLIST_ITEMS.forEach((item) => {
      const mark = checklistState[item.id] ? "x" : " ";
      lines.push(`- [${mark}] **[${item.cat} / 优先级：${item.priority}]** ${item.title}`);
    });
    downloadFile(`privacy-checklist-${stamp}.md`, lines.join("\n") + "\n", "text/markdown;charset=utf-8");
    showToast("已导出 Markdown 验收记录");
  }

  function exportChecklistJson() {
    const stamp = localDateStamp();
    const payload = {
      kitVersion: KIT_VERSION,
      exportedAt: new Date().toISOString(),
      completedCount: CHECKLIST_ITEMS.filter((i) => checklistState[i.id]).length,
      totalCount: CHECKLIST_ITEMS.length,
      items: CHECKLIST_ITEMS.map((item) => ({
        id: item.id,
        category: item.cat,
        priority: item.priority,
        title: item.title,
        checked: Boolean(checklistState[item.id])
      }))
    };
    downloadFile(`privacy-checklist-${stamp}.json`, JSON.stringify(payload, null, 2) + "\n", "application/json;charset=utf-8");
    showToast("已导出 JSON 验收记录");
  }

  /* ==================== 渲染 Tab 5: 报告视图 ==================== */
  function initReportBuilder() {
    const system = document.getElementById("reportSystem");
    const mode = document.getElementById("reportMode");
    const durationField = document.getElementById("monitorDurationField");
    const duration = document.getElementById("monitorDuration");
    const command = document.getElementById("reportCommand");
    const hint = document.getElementById("reportModeHint");
    const copy = document.getElementById("copyReportCommand");
    mode.value = "offline";
    duration.value = "30";
    function update() {
      const choice = mode.value;
      const monitoring = choice === "monitor";
      durationField.hidden = !monitoring;
      durationField.parentElement.classList.toggle("with-duration", monitoring);
      const live = monitoring || ["live", "wifi", "disconnect", "both"].includes(choice);
      const wifi = choice === "wifi" || choice === "both";
      const disconnect = choice === "disconnect" || choice === "both";
      let note = "默认不联网。未实测或无法确认生效的项目标为待核实，不能视作已通过。";
      if (live) {
        const timing = disconnect ? "等你确认并检测到活动隧道后，" : wifi ? "等你确认后，" : "运行后，";
        note = timing + "系统解析 example.com（可能命中缓存）并直连 443 端口验证 TLS。"
          + "测试站点可见来源 IP，不发送账号或浏览记录。结果无法证明其他应用经过代理或 DNS 已加密。";
        if (monitoring) note += " 采样期间会多次连接。可手动把 --monitor 后的时长改为 10 到 300 之间的整数秒。两次采样之间的短暂中断仍可能漏掉。";
        if (wifi || disconnect) note += " 请在本机演练，先暂停敏感业务，避免远程操作。";
        if (wifi) note += " 按提示手动切换 Wi-Fi。";
        if (disconnect) note += " 按提示手动断开、恢复隧道。若保护失效，测试连接可能直接访问外网。";
      }
      hint.textContent = note;
      hint.classList.toggle("callout-warn", live);
      command.textContent = buildReportCommand(system.value, choice, duration.value);
    }
    system.addEventListener("change", update);
    mode.addEventListener("change", update);
    duration.addEventListener("change", update);
    copy.addEventListener("click", () => copyText(command.textContent, "已复制命令，请在解压后的工具包目录打开终端运行"));
    update();
  }

  function renderDomainReview() {
    const filters = document.getElementById("auditFilters");
    const list = document.getElementById("auditResults");
    if (!filters || !list) return;
    const hosts = auditBundledDomains();
    const labels = { all: "全部", ...MATCH_LABELS };
    const select = (filter) => {
      filters.querySelectorAll("button").forEach((button) => {
        const active = button.dataset.filter === filter;
        button.classList.toggle("active", active);
        button.setAttribute("aria-pressed", String(active));
      });
      list.innerHTML = Object.entries(AUDIT_GROUP_LABELS).map(([group, title]) => {
        const rows = hosts.filter(h => h.group === group && (filter === "all" || filter === h.match));
        if (!rows.length) return "";
        return `<div class="audit-group"><strong>${title}</strong><ul>${rows.map(h =>
          `<li><code>${escapeHtml(h.host)}</code><span class="badge">${MATCH_LABELS[h.match]}</span></li>`
        ).join("")}</ul></div>`;
      }).join("");
    };
    for (const [key, label] of Object.entries(labels)) {
      const count = hosts.filter(h => key === "all" || h.match === key).length;
      if (!count) continue;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "chip";
      button.dataset.filter = key;
      button.textContent = label + " " + count;
      button.addEventListener("click", () => select(key));
      filters.appendChild(button);
    }
    select("all");
  }

  function renderReportView() {
    renderDomainReview();
    const tbody = document.getElementById("boundaryTableBody");
    if (tbody) {
      tbody.innerHTML = BOUNDARY_ROWS.map((r) => `
        <tr>
          <td><strong>${escapeHtml(r.client)}</strong></td>
          <td>${escapeHtml(r.sample)}</td>
          <td>${escapeHtml(r.evidence)}</td>
          <td>${escapeHtml(r.review)}</td>
        </tr>
      `).join("");
    }

    const mythEl = document.getElementById("mythContainer");
    if (mythEl) {
      mythEl.innerHTML = MYTHS.map((m, idx) => `
        <div class="myth-card">
          <button type="button" class="myth-trigger" data-myth="${idx}" aria-expanded="${idx === 0 ? "true" : "false"}">
            <span>${escapeHtml(m.q)}</span>
            <span class="badge badge-warn">${escapeHtml(m.verdict)}</span>
          </button>
          <div class="myth-body" id="myth-body-${idx}" style="display:${idx === 0 ? "block" : "none"};">
            ${escapeHtml(m.a)}
          </div>
        </div>
      `).join("");
      mythEl.querySelectorAll(".myth-trigger").forEach((btn) => {
        btn.addEventListener("click", () => {
          const idx = btn.dataset.myth;
          const body = document.getElementById("myth-body-" + idx);
          const isOpen = body.style.display !== "none";
          body.style.display = isOpen ? "none" : "block";
          btn.setAttribute("aria-expanded", String(!isOpen));
        });
      });
    }
  }

  /* ==================== 哈基米互动模块 ==================== */
  function showNextHajimiTip(animateAvatar) {
    tipIndex = (tipIndex + 1) % HAJIMI_TIPS.length;
    const box = document.getElementById("hajimiTipBox");
    const dockMsg = document.getElementById("hajimiDockMessage");
    if (box) box.textContent = "哈基米说：" + HAJIMI_TIPS[tipIndex];
    if (dockMsg) dockMsg.textContent = HAJIMI_TIPS[tipIndex];
    if (animateAvatar) {
      const avatar = document.getElementById("hajimiAvatar");
      if (avatar) {
        avatar.classList.add("boop");
        setTimeout(() => avatar.classList.remove("boop"), 260);
      }
    }
  }

  function initHajimi() {
    const box = document.getElementById("hajimiTipBox");
    if (box) box.textContent = "哈基米说：" + HAJIMI_TIPS[0];
    const dockMsg = document.getElementById("hajimiDockMessage");
    if (dockMsg) dockMsg.textContent = TAB_DOCK_TIPS[activeTab];

    const pokeBtn = document.getElementById("pokeHajimiBtn");
    if (pokeBtn) pokeBtn.addEventListener("click", () => showNextHajimiTip(true));

    const fab = document.getElementById("hajimiFab");
    const pop = document.getElementById("hajimiPopover");
    const closeBtn = document.getElementById("closeHajimiBtn");
    const nextTipBtn = document.getElementById("dockNextTipBtn");
    const aboutBtn = document.getElementById("dockAboutBtn");

    if (fab && pop) {
      fab.addEventListener("click", () => {
        const open = pop.classList.toggle("open");
        fab.setAttribute("aria-expanded", String(open));
      });
    }
    if (closeBtn && pop && fab) {
      closeBtn.addEventListener("click", () => {
        pop.classList.remove("open");
        fab.setAttribute("aria-expanded", "false");
      });
    }
    if (nextTipBtn) {
      nextTipBtn.addEventListener("click", () => showNextHajimiTip(false));
    }
    if (pop && fab) {
      document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && pop.classList.contains("open")) {
          pop.classList.remove("open");
          fab.setAttribute("aria-expanded", "false");
          fab.focus();
        }
      });
    }
    if (aboutBtn && pop && fab) {
      aboutBtn.addEventListener("click", () => {
        pop.classList.remove("open");
        fab.setAttribute("aria-expanded", "false");
        switchTab("overview");
        setTimeout(() => {
          const sec = document.getElementById("hajimiSection");
          if (sec) sec.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "center" });
        }, 120);
      });
    }
  }

  /* ==================== 初始化入口 ==================== */
  function init() {
    initTheme();

    if (typeof window !== "undefined" && window.location && window.location.protocol === "file:") {
      document.querySelectorAll("a[data-local-href]").forEach((anchor) => {
        anchor.setAttribute("href", anchor.dataset.localHref);
        anchor.removeAttribute("target");
      });
    }

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.jump));
    });

    renderPlatforms();
    renderLayers();
    renderRouting();
    renderDomainExplorer();
    renderFirewallPlanner();
    renderChecklist();
    initReportBuilder();
    renderReportView();
    initHajimi();

    ["ksInterfaces", "ksUpstreamIp", "ksPort", "ksProto", "ksDhcp", "ksUsesDhcp"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener("input", renderFirewallPlanner);
        el.addEventListener("change", renderFirewallPlanner);
      }
    });

    const expMd = document.getElementById("exportCheckMdBtn");
    const expJson = document.getElementById("exportCheckJsonBtn");
    const resetBtn = document.getElementById("resetCheckBtn");
    if (expMd) expMd.addEventListener("click", exportChecklistMarkdown);
    if (expJson) expJson.addEventListener("click", exportChecklistJson);
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        checklistState = {};
        saveChecklistState(checklistState);
        renderChecklist();
        showToast("已重置全部勾选状态");
      });
    }
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      KIT_VERSION,
      buildReportCommand,
      buildRoutingRules,
      buildV2rayngRules,
      buildClashYaml,
      buildSingboxRoute,
      exportClientRules,
      auditBundledDomains,
      computeKillSwitchPlan,
      buildPlannerCommands,
      loadChecklistState,
      CLAUDE_ECOSYSTEM_DOMAINS,
      LOCAL_NETWORKS,
      ANTHROPIC_IPV6_BLOCK,
      ANTHROPIC_IPV4_CIDRS
    };
  } else if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", init);
  }
})();
