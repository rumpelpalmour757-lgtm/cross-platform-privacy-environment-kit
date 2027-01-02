"""Local Tk desktop check. Only a separate, confirmed action enables network sampling."""

from dataclasses import dataclass
import os
from pathlib import Path
import platform
from queue import Empty, SimpleQueue
import sys
import tempfile
from threading import Event, Thread
import webbrowser

import build_routing
import environment_report as er
import exit_check
import machine_watch
import network_monitor
import share_report
from config_snapshot import SnapshotError, check_ancestors


SAMPLE_SECONDS = 30
SCOPE = "桌面体检不检查项目目录。要核对项目配置，请在命令行指定 --project-dir。"
BASICS = "离线体检只读本机设置。联网项默认未实测，配置记录无法证明保护已生效。" + SCOPE
CONSENT = (
    "先做只读体检，再用系统 DNS 解析 example.com，重复发起加密连接。"
    "测试站点可以看到你的来源 IP。\n\n"
    "采样约 30 秒。请先暂停敏感业务，保持隧道连接。想切换 Wi-Fi 时，请等待窗口提示。"
    "结果只能说明采样时的连通情况。\n\n现在开始联网采样吗？"
)

# Static, redacted next-step guidance per check ID (never includes raw host observations).
CHECK_HINTS_ZH = {
    "network_collector": "本机只读网络采集状态；若未通过，请确认未精简脚本并具备常规只读查询权限。",
    "routing_and_ipv6_surface": "离线只看路由表与 IPv6 候选；实际是否经隧道出口，请在终端运行 Test-ProxyState.ps1 或开启联网采样。",
    "system_dns_observations": "逐张网卡核对 OS 级 DoH 登记；若保留国内分流，建议在客户端配置远端 DoH 并按需配合 LAN DNS 防护。",
    "firewall_and_fail_closed": "仅统计默认出站策略；真正验证断网防漏需运行 Inspect-WindowsFirewall.ps1 与 --drill disconnect 演练。",
    "live_dns": "默认离线未实测；点击「连续采样 30 秒…」或在命令行运行 --live 可检查系统域名解析。",
    "live_ipv6": "默认离线未实测；仅在开启联网实测且系统返回公网 IPv6 地址时验证 IPv6 连通性。",
    "live_disconnect": "断网保护演练需在命令行运行 --drill disconnect，手动断开并恢复隧道以验证是否明确拒绝直连。",
    "live_wifi": "换网演练需在命令行运行 --drill wifi，或在「连续采样 30 秒…」提示就绪后手动切换一次 Wi-Fi。",
    "live_monitor": "点击「连续采样 30 秒…」会在确认后多轮探测连通性；超时记录会如实计入，不会静默掩盖。",
    "host_client_boundary": "若标为存在缺口，说明本机留有原生客户端痕迹；高敏会话建议与隔离环境分开，并核对时区与语言。",
    "cli_anti_telemetry_switches": "静态配置仅核对用户设置与环境变量，无法证明运行中客户端已采用；可用 audit_client_boundary.py 复查。",
    "local_mcp_host_bridges": "本地 MCP 桥接在宿主机上下文运行，可能带入本地路径或时间；高敏账号建议移除全局 user 级本地 MCP。",
    "cli_content_logging": "仅静态检查 7 项 OTEL_LOG_* 开关，不读取日志正文；如要核对项目目录，请命令行加 --project-dir。",
    "claude_local_data_audit": "只统计本地配置与遥测目录文件数/字节数，不读正文；备份前可用 claude_local_data.py audit 复核。",
    "exit_ip_reputation": "固定外部盲区：离线工具绝不查询 Spur / IPQS 等第三方信誉库，本机全绿不代表共享出口历史干净。",
    "runtime_environment_and_policy_boundaries": "固定外部盲区：网络体检无法判断平台条款、支持地区资格或服务端内部风控处置原因。",
}

ROUTING_CLIENT_CHOICES = (
    ("v2rayn", "v2rayN（桌面 JSON）"),
    ("v2rayng", "v2rayNG（安卓精简 JSON）"),
    ("clash", "Clash / Mihomo（YAML）"),
    ("singbox", "Sing-box（1.11+ JSON）"),
)

ROUTING_MODE_CHOICES = (
    ("eco-split", "国内分流 + 35 项生态（推荐）", {"claude_ecosystem": True, "global_proxy": False, "external_first_xray": False}),
    ("eco-global", "全公网代理 + 35 项生态", {"claude_ecosystem": True, "global_proxy": True, "external_first_xray": False}),
    ("eco-ext", "外网优先 + 35 项生态", {"claude_ecosystem": True, "global_proxy": False, "external_first_xray": True}),
    ("base-split", "标准国内直连分流（通用）", {"claude_ecosystem": False, "global_proxy": False, "external_first_xray": False}),
    ("base-global", "标准全公网代理（通用）", {"claude_ecosystem": False, "global_proxy": True, "external_first_xray": False}),
)


@dataclass(frozen=True)
class Results:
    # Keep raw observations and exceptions out of the Tk event queue.
    rows: tuple
    note: str
    share_html: str


def _local_note(report):
    missing = []
    for key, label in (("network", "网络设置"), ("claudeLocalData", "本地数据盘点"),
                       ("clientBoundary", "客户端设置")):
        section = report.get(key)
        if (not isinstance(section, dict) or section.get("status") != "collected"
                or not isinstance(section.get("data"), dict)):
            missing.append(label)
    if missing:
        return "本机体检不完整，未能采集" + "、".join(missing) + "。请检查文件和读取权限后重试。"
    return ""


def run_check(monitor=False, *, cancelled, progress, ready=None):
    """Return only the fixed public conclusions and a local, aggregate status note."""
    if cancelled():
        return None
    report = er.build_report(platform.system(), cancelled=cancelled)
    if cancelled() or report is None:
        return None
    if report.get("status") == "unsupported-platform":
        raise ValueError("Unsupported desktop")
    note = _local_note(report)
    if monitor:
        progress(0)
        raw = network_monitor.collect(SAMPLE_SECONDS, on_sample=progress, on_ready=ready, cancelled=cancelled)
        if cancelled():
            return None
        er.attach_monitor(report, raw)
        note += "域名解析和 IPv6 取首个完整轮次的结果。" + network_monitor.evaluate(raw)[1]
    elif not note:
        note = "离线体检完成。断网保护和 Wi-Fi 切换演练需在终端单独运行。"
    if cancelled():
        return None
    statuses = share_report._conclusions(report)
    rows = tuple((key, status, share_report.evidence_label(report, key)) for key, status in statuses.items())
    return Results(rows, note + SCOPE, er.render_share_html(report))


def worker(monitor, stop, messages):
    completed = 0
    connected = False

    def progress(count):
        nonlocal completed
        completed = count
        if not count:
            text = "正在采集首轮结果，请先保持当前网络。"
        elif connected:
            text = f"已完成 {count} 轮。已记录成功连接，需要时可以手动切换一次 Wi-Fi。"
        else:
            text = f"已完成 {count} 轮，尚未确认连接成功，请保持当前网络。"
        messages.put(("progress", text))

    def ready():
        nonlocal connected
        connected = True
        progress(completed)

    try:
        result = run_check(monitor, cancelled=stop.is_set, progress=progress, ready=ready)
    except Exception:
        # Do not print or show collector output, file paths or user data on errors.
        messages.put(("error", None))
    else:
        messages.put(("finished", result))


def exit_worker(messages):
    try:
        verdict = exit_check.judge(exit_check.collect())
    except Exception:
        # Never show collector output or adapter details on errors.
        messages.put(("error", None))
    else:
        messages.put(("exit", verdict))


def save_share(path, result):
    """Create a fresh, owner-only HTML file. Never replace an existing destination."""
    save_exported_routing(path, result.share_html, ".html")


def save_exported_routing(path, content, expected_ext):
    """Create a fresh, owner-only file with this extension. Never overwrite existing files."""
    target = Path(path).absolute()
    if target.suffix.casefold() != expected_ext.casefold() or ":" in target.name or ".." in target.parts:
        raise ValueError(f"Choose a new {expected_ext} file")
    _publish_export(target, content.encode("utf-8"))


def _publish_export(target, data):
    """Publish a complete file without opening or replacing an existing name or link."""
    check_ancestors(target.parent)
    # Readers, including the CLI's private-output check, must never see a
    # zero-length page while its public marker is still being written.
    fd, pending = tempfile.mkstemp(prefix=".share-", suffix=".part", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        er._publish_new(pending, target)
    finally:
        Path(pending).unlink(missing_ok=True)


class RoutingExportDialog:
    """Offline multi-client routing exporter (v2rayN / v2rayNG / Clash·Mihomo / Sing-box)."""

    def __init__(self, parent):
        import tkinter as tk
        from tkinter import ttk
        from tkinter.scrolledtext import ScrolledText

        self.window = w = tk.Toplevel(parent)
        w.title("导出多客户端路由规则（35 项生态同源）")
        w.transient(parent)
        w.configure(background="#f6f4ee")
        w.minsize(640, 460)
        w.geometry(f"{min(820, w.winfo_screenwidth()-44)}x{min(600, w.winfo_screenheight()-85)}")

        area = ttk.Frame(w, padding=14)
        area.pack(fill="both", expand=True)

        row1 = ttk.Frame(area)
        row1.pack(fill="x", pady=(0, 8))
        ttk.Label(row1, text="目标客户端：").pack(side="left")
        self.client_var = tk.StringVar(value="v2rayn")
        for fmt_id, label in ROUTING_CLIENT_CHOICES:
            ttk.Radiobutton(row1, text=label, value=fmt_id, variable=self.client_var,
                            command=self.refresh).pack(side="left", padx=(6, 4))

        row2 = ttk.Frame(area)
        row2.pack(fill="x", pady=(0, 8))
        ttk.Label(row2, text="分流预设：").pack(side="left")
        self.mode_var = tk.StringVar(value="eco-split")
        self.mode_combo = ttk.Combobox(
            row2,
            state="readonly",
            width=32,
            values=[label for _mid, label, _opts in ROUTING_MODE_CHOICES],
        )
        self.mode_combo.current(0)
        self.mode_combo.pack(side="left", padx=(6, 12))
        self.mode_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        self.meta_label = ttk.Label(row2, text="", foreground="#465971")
        self.meta_label.pack(side="left")

        self.preview = ScrolledText(area, wrap="none", padx=12, pady=10, width=60, height=16,
                                    relief="flat", bg="#fffefb", fg="#1b2b3d", font="TkFixedFont")
        self.preview.pack(fill="both", expand=True, pady=(4, 10))

        bar = ttk.Frame(area)
        bar.pack(fill="x")
        self.note_label = ttk.Label(bar, text="", foreground="#465971")
        self.note_label.pack(side="left")
        ttk.Button(bar, text="关闭", command=self.close).pack(side="right")
        self.save_btn = ttk.Button(bar, text="另存为新文件…", style="Export.TButton", command=self.save_file)
        self.save_btn.pack(side="right", padx=(0, 8))
        self.copy_btn = ttk.Button(bar, text="复制到剪贴板", style="Check.TButton", command=self.copy_clipboard)
        self.copy_btn.pack(side="right", padx=(0, 8))

        self.current_content = ""
        self.current_ext = ".json"
        self.refresh()
        w.protocol("WM_DELETE_WINDOW", self.close)
        w.bind("<Escape>", lambda _e: self.close())
        w.grab_set()

    def _selected_mode(self):
        idx = max(0, self.mode_combo.current())
        return ROUTING_MODE_CHOICES[idx]

    def refresh(self):
        fmt = self.client_var.get()
        mode_id, _label, opts = self._selected_mode()
        content, ext = build_routing.export_client_rules(fmt, **opts)
        self.current_content = content
        self.current_ext = ext
        self.meta_label.configure(text=f"{fmt}-{mode_id}{ext}  ·  {len(content.encode('utf-8'))} 字节")
        needs_files = fmt == "singbox" and not opts.get("global_proxy")
        self.note_label.configure(text="启动前需备好 .srs 规则集文件，见 README。" if needs_files
                                  else "纯本地生成，不修改任何代理客户端配置。")
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", content)
        self.preview.configure(state="disabled")
        self.preview.yview_moveto(0)

    def copy_clipboard(self):
        from tkinter import messagebox
        self.window.clipboard_clear()
        self.window.clipboard_append(self.current_content)
        self.window.update()
        messagebox.showinfo("已复制", "已将规则内容复制到剪贴板。", parent=self.window)

    def save_file(self):
        from tkinter import filedialog, messagebox
        fmt = self.client_var.get()
        mode_id, _label, _opts = self._selected_mode()
        ext = self.current_ext
        ftype = [("YAML", "*.yaml")] if ext == ".yaml" else [("JSON", "*.json")]
        path = filedialog.asksaveasfilename(
            parent=self.window,
            title="另存为新文件，不覆盖已有文件",
            initialfile=f"{fmt}-{mode_id}{ext}",
            defaultextension=ext,
            filetypes=ftype,
            confirmoverwrite=False,
        )
        if not path:
            return
        try:
            save_exported_routing(path, self.current_content, ext)
        except FileExistsError:
            messagebox.showwarning("未保存", "文件已存在，请换一个新文件名。", parent=self.window)
        except (OSError, ValueError, SnapshotError):
            messagebox.showerror("未保存", f"请选择可写的普通本地目录，以新文件名保存为 {ext}。", parent=self.window)
        else:
            messagebox.showinfo("已保存", "已导出规则文件（不会自动应用到客户端）。", parent=self.window)

    def close(self):
        self.window.destroy()


class DesktopCheck:
    """Tk widgets stay on the main thread. One bounded worker at a time."""

    def __init__(self, root):
        import tkinter as tk
        from tkinter import font, ttk

        self.root = root
        self.messages = SimpleQueue()
        self.stop_event = Event()
        self.result = None
        self.busy = False
        self.poll_id = None
        self.active_filter = "all"
        root.title(f"Claude Haven  ·  网络隐私体检  ·  v{er.KIT_VERSION}")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.configure(background="#f6f4ee")
        root.minsize(740, 520)
        root.geometry(f"{min(940, root.winfo_screenwidth()-40)}x{min(860, root.winfo_screenheight()-85)}")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)

        normal = font.nametofont("TkDefaultFont")
        fonts = set(font.families(root))
        for family in ("Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC"):
            if family in fonts:
                normal.configure(family=family)
                break
        bold = (normal.actual("family"), normal.actual("size"), "bold")
        kpi_num = (normal.actual("family"), max(16, normal.actual("size") + 7), "bold")
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(".", background="#f6f4ee", foreground="#1b2b3d", font=normal)
        style.configure("TButton", padding=(11, 7))
        for name, shade, hover in (("Check", "#1d5f8a", "#174d71"), ("Export", "#117258", "#0d5945")):
            style.configure(name + ".TButton", font=bold, foreground="white", background=shade)
            style.map(name + ".TButton", background=[("disabled", "#e3e7ea"), ("active", hover)],
                      foreground=[("disabled", "#697580"), ("!disabled", "white")])
        style.configure("Filter.TButton", padding=(9, 4))
        style.configure("ActiveFilter.TButton", font=bold, padding=(9, 4), foreground="white", background="#1f2a44")
        style.map("ActiveFilter.TButton", background=[("active", "#1f2a44")], foreground=[("!disabled", "white")])
        style.configure("Treeview", rowheight=normal.metrics("linespace") + 10,
                        background="#fffefb", fieldbackground="#fffefb")
        style.configure("Treeview.Heading", font=bold, background="#e7f2f9", padding=(6, 6))

        top = tk.Frame(root, bg="#1f2a44", padx=20, pady=14)
        top.grid(row=0, column=0, sticky="ew")
        tk.Label(top, text="Claude Haven", bg="#1f2a44", fg="white",
                 font=(normal.actual("family"), 16, "bold")).pack(side="left")
        ttk.Button(top, text="开机守护…", command=self.open_machine).pack(side="right", padx=(14, 0))
        tk.Label(top, text=f"本机网络体检  ·  默认离线只读  ·  v{er.KIT_VERSION}", bg="#1f2a44",
                 fg="#c5e4f7").pack(side="right")

        body = ttk.Frame(root, padding=(18, 12))
        body.grid(row=1, column=0, sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(5, weight=1)

        controls = ttk.Frame(body)
        controls.grid(row=0, column=0, sticky="ew")
        self.offline = ttk.Button(controls, style="Check.TButton", text="一键离线体检", command=self.start)
        self.offline.pack(side="left")
        self.online = ttk.Button(controls, text="连续采样 30 秒…", command=self.confirm_sample)
        self.online.pack(side="left", padx=(8, 0))
        self.exit = ttk.Button(controls, text="出口检查…", command=self.confirm_exit)
        self.exit.pack(side="left", padx=(8, 0))
        self.route_export = ttk.Button(controls, text="导出多端路由…", command=self.open_routing_export)
        self.route_export.pack(side="left", padx=(8, 0))
        self.review = ttk.Button(controls, text="恢复与验收…", command=self.open_review)
        self.review.pack(side="left", padx=(8, 0))
        self.stop = ttk.Button(controls, text="停止", command=self.cancel, state="disabled")
        self.stop.pack(side="right")

        self.bar = ttk.Progressbar(body, mode="indeterminate")
        self.bar.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.bar.grid_remove()

        # 3-Card KPI summary strip (clicking a card filters the table by status).
        kpi_strip = ttk.Frame(body)
        kpi_strip.grid(row=2, column=0, sticky="ew", pady=(10, 8))
        for col in range(3):
            kpi_strip.columnconfigure(col, weight=1)
        self.kpi_values = {}
        kpi_specs = (
            ("pass", "已通过", "#edf7f2", "#b7dfc9", "#116249"),
            ("gap", "存在缺口（优先处理）", "#fdf1ee", "#ebbab0", "#a43219"),
            ("unknown", "待核实 / 外部盲区", "#fcf6ea", "#e7ce9b", "#745521"),
        )
        for col, (status_key, title, bg, border, fg) in enumerate(kpi_specs):
            card = tk.Frame(kpi_strip, bg=bg, highlightbackground=border, highlightthickness=1,
                            padx=12, pady=8, cursor="hand2")
            card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0))
            title_lbl = tk.Label(card, text=title, bg=bg, fg=fg, font=bold, anchor="w")
            title_lbl.pack(fill="x")
            num_lbl = tk.Label(card, text="—", bg=bg, fg=fg, font=kpi_num, anchor="w")
            num_lbl.pack(fill="x")
            self.kpi_values[status_key] = num_lbl
            for widget in (card, title_lbl, num_lbl):
                widget.bind("<Button-1>", lambda _e, s=status_key: self.set_filter(s))

        self.note = ttk.Label(body, text=BASICS, foreground="#465971", justify="left", wraplength=560)
        self.note.grid(row=3, column=0, sticky="ew", pady=(2, 6))

        filter_row = ttk.Frame(body)
        filter_row.grid(row=4, column=0, sticky="ew", pady=(0, 6))
        self.filter_buttons = {}
        for fkey, flabel in (("all", "全部"), ("gap", "仅看缺口"), ("pass", "仅看通过"), ("unknown", "仅看待核实")):
            btn = ttk.Button(filter_row, text=flabel, style="Filter.TButton",
                             command=lambda k=fkey: self.set_filter(k))
            btn.pack(side="left", padx=(0, 6))
            self.filter_buttons[fkey] = btn
        self.counts = ttk.Label(filter_row, font=bold)
        self.counts.pack(side="right")

        table = ttk.Frame(body)
        table.grid(row=5, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.rows = ttk.Treeview(table, columns=("check", "status", "evidence"), show="headings",
                                 selectmode="browse", height=12)
        for key, text, size in (("check", "检查项", 360), ("status", "结论", 95), ("evidence", "依据", 120)):
            self.rows.heading(key, text=text, anchor="w")
            self.rows.column(key, width=size, minwidth=size, stretch=key == "check")
        for status, color in (("pass", "#116249"), ("gap", "#a43219"), ("unknown", "#745521"),
                              ("idle", "#536678")):
            self.rows.tag_configure(status, foreground=color)
        self.rows.tag_configure("stripe", background="#f2f6fa")
        self.rows.grid(row=0, column=0, sticky="nsew")
        self.rows.bind("<<TreeviewSelect>>", self.on_row_select)
        for axis, direction, row, column, sticky in (("y", "vertical", 0, 1, "ns"), ("x", "horizontal", 1, 0, "ew")):
            bar = ttk.Scrollbar(table, orient=direction, command=getattr(self.rows, axis + "view"))
            bar.grid(row=row, column=column, sticky=sticky)
            self.rows.configure(**{axis + "scrollcommand": bar.set})

        hint_frame = tk.Frame(body, bg="#f1f6fa", highlightbackground="#cfe0ec", highlightthickness=1,
                              padx=10, pady=6)
        hint_frame.grid(row=6, column=0, sticky="ew", pady=(8, 0))
        self.hint = tk.Label(hint_frame, text="提示：选中上方任意检查项，查看对应的排查建议与边界说明。",
                             bg="#f1f6fa", fg="#2b455d", anchor="w", justify="left", wraplength=580)
        self.hint.pack(fill="x")
        body.bind("<Configure>", lambda e: (
            self.note.configure(wraplength=max(300, e.width - 45)),
            self.hint.configure(wraplength=max(300, e.width - 65)),
        ))

        footer = ttk.Frame(body)
        footer.grid(row=7, column=0, sticky="ew", pady=(10, 0))
        self.workbench = ttk.Button(footer, text="打开离线工作台", command=self.open_workbench)
        self.workbench.pack(side="left")
        ttk.Label(footer, text="  只导出结论和依据标签，不保存原始报告。", foreground="#465971").pack(side="left")
        self.export = ttk.Button(footer, text="导出脱敏结论…", style="Export.TButton",
                                 command=self.save, state="disabled")
        self.export.pack(side="right")
        self._update_filter_styles()
        self.show_results(None)
        self.offline.focus_set()

    def _update_filter_styles(self):
        for fkey, btn in self.filter_buttons.items():
            btn.configure(style="ActiveFilter.TButton" if fkey == self.active_filter else "Filter.TButton")

    def set_filter(self, status_key):
        if status_key not in self.filter_buttons:
            return
        self.active_filter = "all" if (status_key == self.active_filter and status_key != "all") else status_key
        self._update_filter_styles()
        self._render_table()

    def on_row_select(self, _event=None):
        selected = self.rows.selection()
        if not selected:
            return
        key = selected[0]
        title = share_report.CHECK_LABELS_ZH.get(key, key)
        guidance = CHECK_HINTS_ZH.get(key, "只读静态说明，未包含原始本机数据。")
        self.hint.configure(text=f"【{title}】{guidance}")

    def _render_table(self):
        self.rows.delete(*self.rows.get_children())
        result = self.result
        all_rows = result.rows if result else [(key, "idle", "—") for key in share_report.CHECK_LABELS_ZH]
        shown = 0
        for key, status, evidence in all_rows:
            if result and self.active_filter != "all" and status != self.active_filter:
                continue
            label = er.STATUS_META[status][0] if result else "未开始"
            tags = (status, "stripe") if shown % 2 else (status,)
            self.rows.insert("", "end", iid=key, tags=tags,
                             values=(share_report.CHECK_LABELS_ZH[key], label, evidence))
            shown += 1

    def show_results(self, result):
        self.result = result
        self.active_filter = "all"
        self._update_filter_styles()
        rows = result.rows if result else [(key, "idle", "—") for key in share_report.CHECK_LABELS_ZH]
        counts = {k: 0 for k in er.STATUS_META}
        if result:
            for _key, status, _evidence in rows:
                counts[status] += 1
        for k, lbl in self.kpi_values.items():
            lbl.configure(text=str(counts[k]) if result else "—")
        self.counts.configure(text="    ·    ".join(f"{er.STATUS_META[k][0]}  {n}" for k, n in counts.items())
                              if result else f"共 {len(rows)} 项检查")
        self.export.configure(state="normal" if result else "disabled")
        self._render_table()

    def open_routing_export(self):
        if not self.busy:
            RoutingExportDialog(self.root)

    def open_machine(self):
        import tkinter as tk
        from tkinter import ttk
        window = tk.Toplevel(self.root)
        window.title("Claude Haven · 开机守护")
        window.transient(self.root)
        body = ttk.Frame(window, padding=20)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="本机网络", font=("TkDefaultFont", 15, "bold")).pack(anchor="w")
        state = ttk.Label(body, wraplength=440, justify="left")
        state.pack(anchor="w", pady=12)
        ttk.Label(body, text="联网后自动检查，切换网络后重新读取。继续使用原来的网络代理和国内分流。"
                  "路由抽查无法证明外网连通或应用已受保护。", wraplength=440).pack(anchor="w")
        ttk.Button(body, text="关闭", command=window.destroy).pack(anchor="e")

        def update():
            status = machine_watch.latest()
            if status is None:
                state.configure(text="没有近期后台记录。请确认已完成安装并启用开机守护。")
            else:
                network, zone = status
                state.configure(text=f"后台运行中  ·  {machine_watch.NETWORK[network]}  ·  {machine_watch.ZONE[zone]}")
            window.after(4000, update)

        update()

    def open_workbench(self):
        from tkinter import messagebox
        docs_page = Path(__file__).resolve().with_name("docs") / "index.html"
        if not docs_page.is_file():
            messagebox.showwarning("未找到工作台", "未找到随包的 docs/index.html，请确认已完整解压工具包。", parent=self.root)
            return
        webbrowser.open(docs_page.as_uri())

    def open_review(self):
        from review_window import ReviewWindow
        if not self.busy:
            ReviewWindow(self.root)

    def confirm_sample(self):
        from tkinter import messagebox
        if not self.busy and messagebox.askyesno("允许本次联网采样？", CONSENT, default="no", parent=self.root):
            self.start(monitor=True)

    def confirm_exit(self):
        from tkinter import messagebox
        if not self.busy and messagebox.askyesno("开始出口检查？", exit_check.CONSENT, default="no", parent=self.root):
            # The table keeps the last check-up: this answers one separate question.
            self._run(exit_worker, (self.messages,), "正在看连接从哪张网卡出去，最多约 10 秒…")

    def start(self, monitor=False):
        if self.busy:
            return
        self.show_results(None)
        self._run(worker, (monitor, self.stop_event, self.messages), "正在读取本机设置，请稍候…")

    def _run(self, target, args, text):
        self.busy = True
        self.stop_event.clear()
        self._enable_actions(False)
        self.stop.configure(state="normal")
        self.note.configure(text=text)
        self.bar.grid()
        self.bar.start()
        try:
            # On Windows give a cancelled collector time to reap its own child on window close.
            Thread(target=target, args=args, daemon=not (sys.platform == "win32" and target is worker)).start()
        except RuntimeError:
            self.messages.put(("error", None))
        self.poll()

    def _enable_actions(self, on):
        for button in (self.offline, self.online, self.exit, self.route_export, self.review):
            button.configure(state="normal" if on else "disabled")

    def cancel(self):
        self.stop_event.set()
        self.stop.configure(state="disabled")
        self.note.configure(text="正在停止检查，本次结果将丢弃。已发出的联网请求可能需要稍等。")

    def poll(self):
        self.poll_id = None
        try:
            while True:
                kind, data = self.messages.get_nowait()
                if kind == "progress":
                    if not self.stop_event.is_set():
                        self.note.configure(text=data)
                    continue
                self.bar.stop()
                self.bar.grid_remove()
                self.busy = False
                self._enable_actions(True)
                self.stop.configure(state="disabled")
                if self.stop_event.is_set():
                    self.note.configure(text="已停止，本次结果未保留。")
                elif kind == "error":
                    self.note.configure(text="体检未完成，请确认已完整解压工具包，再重试。")
                elif kind == "exit":
                    from tkinter import messagebox
                    level, title, text = data
                    self.note.configure(text=f"出口检查：{title}。{text}")
                    show = messagebox.showinfo if level == "good" else messagebox.showwarning
                    show(f"出口检查：{title}", text, parent=self.root)
                else:
                    self.show_results(data)
                    self.note.configure(text=data.note)
                return
        except Empty:
            self.poll_id = self.root.after(100, self.poll)

    def save(self):
        from tkinter import filedialog, messagebox
        if self.result is None or self.busy:
            return
        path = filedialog.asksaveasfilename(parent=self.root, title="另存为新文件，不覆盖已有文件",
                                           initialfile="privacy-summary.html", defaultextension=".html",
                                           filetypes=[("HTML", "*.html")], confirmoverwrite=False)
        if not path:
            return
        try:
            save_share(path, self.result)
        except FileExistsError:
            messagebox.showwarning("未导出", "文件已存在，请换一个新文件名。", parent=self.root)
        except (OSError, ValueError, SnapshotError):
            messagebox.showerror("未导出", "请选择可写的普通目录，用新文件名保存为 .html。", parent=self.root)
        else:
            messagebox.showinfo("已导出", "已保存脱敏结论，不含原始记录。", parent=self.root)

    def close(self):
        self.stop_event.set()
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
        self.root.destroy()


def main():
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError:
        print("Python Tk is required. Install Tk or run environment_report.py --share-out privacy-summary.html",
              file=sys.stderr)
        return 2
    try:
        root = tk.Tk()
        DesktopCheck(root)
        root.mainloop()
    except tk.TclError:
        print("A graphical desktop with Tk is required. Use environment_report.py for command-line checks.",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
