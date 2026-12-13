"""Build a separate, offline conclusions sheet from a fixed vocabulary only."""

from base64 import b64encode

import live_network
import network_monitor


# The order, number of rows and all display strings come from this module.
# Never render a fallback from an imported ID, title, reason, detail or observation.
CHECK_LABELS_ZH = {
    "network_collector": "本机网络与系统观测采集",
    "routing_and_ipv6_surface": "默认路由与 IPv6 暴露面",
    "system_dns_observations": "系统 DNS 加密升级配置",
    "firewall_and_fail_closed": "防火墙默认出站与断线兜底",
    "live_dns": "系统域名解析可用性",
    "live_ipv6": "IPv6 连通性",
    "live_disconnect": "隧道断开后出站保护",
    "live_wifi": "Wi-Fi 切换后连通性",
    "live_monitor": "连续网络采样",
    "host_client_boundary": "宿主机原生客户端边界",
    "cli_anti_telemetry_switches": "CLI 隐私和后台请求配置",
    "cli_content_logging": "CLI 内容日志配置",
    "local_mcp_host_bridges": "本地 MCP 与宿主机桥接工具",
    "claude_local_data_audit": "本地 Claude 数据脱敏盘点",
    "exit_ip_reputation": "出口 IP 历史信誉与代理库标记",
    "runtime_environment_and_policy_boundaries": "运行态图形 / TPM 健康度与平台合规边界",
}
_STATUS_LABELS = {"pass": "已通过", "gap": "存在缺口", "unknown": "待核实"}
_SHARE_MARKER = '<meta name="privacy-kit-report" content="share">'
_SHARE_TITLE = '<title>网络环境检查结论 · 脱敏分享版</title>'


def is_share_page(path):
    """Recognize a renamed share page, including pre-marker versions 0.5 and 0.6.0."""
    with path.open("rb") as handle:
        header = handle.read(8192)
    return _SHARE_MARKER.encode() in header or _SHARE_TITLE.encode() in header


def _project_unchecked(report):
    boundary = report.get("clientBoundary")
    data = boundary.get("data") if isinstance(boundary, dict) and boundary.get("status") == "collected" else None
    bridges = data.get("localMcpBridges") if isinstance(data, dict) else None
    return isinstance(bridges, dict) and bridges.get("projectMcpConfigInspected") is not True


def _conclusions(report):
    """Project the caller's evaluated summary onto known IDs and strict status values."""
    statuses = dict.fromkeys(CHECK_LABELS_ZH, "unknown")
    if not isinstance(report, dict) or not isinstance(report.get("summary"), dict):
        return statuses
    checks = report["summary"].get("checks")
    if not isinstance(checks, list):
        return statuses
    # A summary alone cannot substantiate a historical pass under current rules.
    full = all(isinstance(report.get(k), dict) for k in ("network", "clientBoundary", "claudeLocalData"))
    seen = set()
    for item in checks:
        if not isinstance(item, dict):
            continue
        key = item.get("id")
        if type(key) is not str or key not in statuses:
            continue
        status = item.get("status")
        if key in seen or type(status) is not str or status not in _STATUS_LABELS:
            statuses[key] = "unknown"
        elif status == "pass" and not full:
            statuses[key] = "unknown"
        else:
            statuses[key] = status
        seen.add(key)
    # Even a complete-looking report must not get a green live result from
    # a cached summary alone. Neither evaluator performs any network calls.
    if statuses["local_mcp_host_bridges"] == "pass" and _project_unchecked(report):
        statuses["local_mcp_host_bridges"] = "unknown"
    for key, (observed, _) in live_network.evaluate(network_monitor.live_observations(report)).items():
        if statuses[key] != observed:
            statuses[key] = "unknown"
    if (statuses["live_monitor"] != "unknown" and
            statuses["live_monitor"] != network_monitor.evaluate(report.get("networkMonitor"))[0]):
        statuses["live_monitor"] = "unknown"
    if network_monitor.conflicts(report):
        for key in statuses:
            if key.startswith("live_"):
                statuses[key] = "unknown"
    return statuses


def _probe_label(report, key, status):
    if status == "gap":
        return "仍可连接" if key == "live_disconnect" else "本机拒绝"
    if status == "pass":
        return "联网实测"
    raw = network_monitor.live_observations(report)
    if raw is None:
        return "未实测"
    if not isinstance(raw, dict) or type(raw.get("schema")) is not int or raw["schema"] != 1:
        return "证据不足"
    phase = {"live_wifi": "wifi", "live_disconnect": "disconnect"}.get(key, "baseline")
    if phase not in raw:
        return "未实测"
    if phase != "baseline" and raw[phase] == {}:
        return "演练未完成"
    if phase == "baseline":
        if not live_network.measured(raw, "live_dns"):
            return "证据不足"
        row = raw["baseline"]
        if row["ipv4"] == "dns_timeout":
            return "解析超时" if key == "live_dns" else "未实测"
        if key == "live_dns":
            return "无可测地址" if all(v == "no_address" for v in row.values()) else "证据不足"
        return {"no_address": "未实测", "timeout": "实测超时", "denied": "本机拒绝",
                "unverified": "证书未验证", "unavailable": "连接未完成"}.get(row["ipv6"], "证据不足")
    # Only count complete, validated pairs of observations from this drill.
    # A timeout on an unrelated address family cannot explain a Wi-Fi failure.
    drill = raw[phase]
    if not isinstance(drill, dict) or not live_network._valid(drill.get("before")):
        return "证据不足"
    before, after = drill["before"], drill.get("after")
    if before["ipv4"] == "dns_timeout" or (live_network._valid(after) and after["ipv4"] == "dns_timeout"):
        return "解析超时"
    if phase == "wifi" and drill.get("changed") is True and live_network._valid(after):
        if any(before[f] == "tls" and after[f] == "timeout" for f in live_network.FAMILIES):
            return "实测超时"
    attempts = drill.get("attempts")
    if (phase == "disconnect" and drill.get("connected") is True and drill.get("down") is True
            and "tls" in before.values() and isinstance(attempts, list) and len(attempts) == 2
            and all(map(live_network._valid, attempts)) and any("timeout" in row.values() for row in attempts)):
        return "实测超时"
    return "证据不足"


def _label(report, key, status):
    if key.startswith("live_") and network_monitor.conflicts(report):
        return "记录不一致"
    if key == "live_monitor":
        raw = report.get("networkMonitor")
        if raw is None:
            return "未实测"
        if status == "gap":
            return "本机拒绝"
        if status == "pass":
            return "连续采样"
        reason = network_monitor.reason(raw)
        return {"not_measured": "未实测", "timeout": "实测超时", "dns_timeout": "解析超时", "cancelled": "已取消",
                "unavailable": "连接未完成"}.get(reason, "证据不足")
    if key.startswith("live_"):
        return _probe_label(report, key, status)
    if key in ("exit_ip_reputation", "runtime_environment_and_policy_boundaries"):
        return "需另行核实"
    if key == "local_mcp_host_bridges" and status == "unknown" and _project_unchecked(report):
        return "未检查项目"
    if status == "unknown":
        return "证据不足"
    if key in ("network_collector", "routing_and_ipv6_surface", "system_dns_observations",
               "firewall_and_fail_closed"):
        return "本机观测"
    return "静态检查"


def evidence_label(report, key):
    """Return only a built-in label. Never copy a reason, title or tier from a report."""
    if type(key) is not str or key not in CHECK_LABELS_ZH or not isinstance(report, dict):
        return "证据不足"
    return _label(report, key, _conclusions(report)[key])


def render_share_html(report: dict) -> str:
    """Render only conclusions. Never embed, serialize or link to the source report."""
    report = report if isinstance(report, dict) else {}
    statuses = _conclusions(report)
    # Never echo a user-supplied source string, date, hostname or file path.
    history = (" · 历史记录复核，未在当前设备复测"
               if report.get("evidenceOrigin") == "saved_report" else "")
    counts = {state: sum(value == state for value in statuses.values()) for state in _STATUS_LABELS}
    totals = "".join(
        f'<li class="{state}"><strong>{counts[state]}</strong>{label}</li>'
        for state, label in _STATUS_LABELS.items()
    )
    rows = "".join(
        f'<tr><th scope="row">{label}</th><td><span class="{statuses[key]}">'
        f'{_STATUS_LABELS[statuses[key]]}</span></td><td>{_label(report, key, statuses[key])}</td></tr>'
        for key, label in CHECK_LABELS_ZH.items()
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
{_SHARE_MARKER}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
{_SHARE_TITLE}
<style>
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #f3f6f7; color: #183347;
        font: 16px/1.5 system-ui, "Microsoft YaHei", sans-serif; }}
main {{ max-width: 46rem; margin: 1.5rem auto; padding: 1.5rem; background: #fff;
        border-top: 5px solid #087362; border-radius: 12px; }}
h1 {{ font-size: 1.6rem; line-height: 1.3; margin: .25rem 0 .5rem; }}
small {{ color: #006856; font-weight: 700; }}
p {{ margin: 0; color: #475d6c; font-size: .9rem; }}
ul {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
      list-style: none; gap: .5rem; padding: 0; margin: 1.1rem 0; }}
li {{ text-align: center; border-radius: 8px; padding: .55rem 0; font-size: .9rem; }}
strong {{ display: block; font-size: 1.4rem; }}
table {{ width: 100%; border-collapse: collapse; }}
td, th {{ text-align: left; padding: .6rem .4rem; border-bottom: 1px solid #dce5ea; }}
tbody th {{ font-weight: 500; overflow-wrap: anywhere; }}
td, thead th:not(:first-child) {{ text-align: right; white-space: nowrap; }}
tbody td:last-child {{ font-size: .875rem; color: #475d6c; }}
td span {{ display: inline-block; font-size: .875rem; padding: .18rem .55rem; border-radius: 6px; }}
.pass {{ color: #075b49; background: #e3f5ed; }}
.gap {{ color: #9d331c; background: #fcece5; }}
.unknown {{ color: #645017; background: #f7f2df; }}
@media (max-width: 480px) {{
  main {{ padding: 1rem .75rem; margin: 0; border-radius: 0; }}
  td, th {{ font-size: .925rem; padding: .6rem .15rem; }}
  li {{ font-size: .8rem; }}
}}
@media print {{
  body {{ background: #fff; font-size: 10pt; }}
  main {{ max-width: none; border: none; padding: 0; margin: 0; }}
  tr {{ break-inside: avoid; }}
  td, th {{ padding: 4pt; }}
  td span, li {{ font-size: 10pt; }}
}}
</style>
</head>
<body>
<main>
<small>脱敏分享版{history}</small>
<h1>网络环境检查结论</h1>
<p>仅列出检查项、结论和固定标签。静态检查无法确认配置实际生效。</p>
<p>“未实测”表示没有发起相应测试。“实测超时”表示已尝试但未及时得到结果。两项均归入“待核实”。</p>
<p>域名解析通过只表示当时解析得到公网地址，IPv6 连通性通过只表示当时连接成功。两项都无法证明没有泄漏。连续采样无法覆盖两次采样之间的变化。</p>
<ul aria-label="结论统计">{totals}</ul>
<table aria-label="各项检查结论">
<thead><tr><th scope="col">检查项</th><th scope="col">结论</th><th scope="col">依据</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</main>
</body>
</html>
"""


def share_button(report: dict) -> str:
    """Embed a downloadable UTF-8 document with no script, second file or network request."""
    encoded = b64encode(render_share_html(report).encode("utf-8")).decode("ascii")
    return (
        '<a class="share-btn" download="privacy-summary.html" referrerpolicy="no-referrer" '
        f'href="data:text/html;charset=utf-8;base64,{encoded}">'
        '一键脱敏分享 · 只导出检查结论</a>'
    )
