"""Local Tk desktop check. Only a separate, confirmed action enables network sampling."""

from dataclasses import dataclass
import os
from pathlib import Path
import platform
from queue import Empty, SimpleQueue
import sys
from threading import Event, Thread

import environment_report as er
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


def save_share(path, result):
    """Create a fresh, owner-only HTML file. Never replace an existing destination."""
    target = Path(path).absolute()
    if target.suffix.casefold() != ".html" or ":" in target.name or ".." in target.parts:
        raise ValueError("Choose a new HTML file")
    check_ancestors(target.parent)
    data = result.share_html.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except OSError:
        try:
            target.unlink()
        except OSError:
            pass
        raise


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
        root.title(f"网络隐私体检  ·  v{er.KIT_VERSION}")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.configure(background="#f6f4ee")
        root.minsize(610, 455)
        root.geometry(f"{min(900, root.winfo_screenwidth()-40)}x{min(830, root.winfo_screenheight()-85)}")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)

        normal = font.nametofont("TkDefaultFont")
        fonts = set(font.families(root))
        for family in ("Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC"):
            if family in fonts:
                normal.configure(family=family)
                break
        bold = (normal.actual("family"), normal.actual("size"), "bold")
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(".", background="#f6f4ee", foreground="#1b2b3d", font=normal)
        style.configure("TButton", padding=(12, 8))
        for name, shade, hover in (("Check", "#1d5f8a", "#174d71"), ("Export", "#117258", "#0d5945")):
            style.configure(name + ".TButton", font=bold, foreground="white", background=shade)
            style.map(name + ".TButton", background=[("disabled", "#e3e7ea"), ("active", hover)],
                      foreground=[("disabled", "#697580"), ("!disabled", "white")])
        style.configure("Treeview", rowheight=normal.metrics("linespace") + 10,
                        background="#fffefb", fieldbackground="#fffefb")
        style.configure("Treeview.Heading", font=bold, background="#e7f2f9", padding=(6, 6))

        top = tk.Frame(root, bg="#1f2a44", padx=20, pady=14)
        top.grid(row=0, column=0, sticky="ew")
        tk.Label(top, text="网络隐私体检", bg="#1f2a44", fg="white",
                 font=(normal.actual("family"), 16, "bold")).pack(side="left")
        tk.Label(top, text=f"本地工具   /   v{er.KIT_VERSION}", bg="#1f2a44",
                 fg="#c5e4f7").pack(side="right")
        body = ttk.Frame(root, padding=(18, 14))
        body.grid(row=1, column=0, sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(4, weight=1)

        controls = ttk.Frame(body)
        controls.grid(row=0, column=0, sticky="ew")
        self.offline = ttk.Button(controls, style="Check.TButton", text="一键离线体检", command=self.start)
        self.offline.pack(side="left")
        self.online = ttk.Button(controls, text="连续采样 30 秒…", command=self.confirm_sample)
        self.online.pack(side="left", padx=10)
        self.review = ttk.Button(controls, text="恢复与验收…", command=self.open_review)
        self.review.pack(side="left")
        self.stop = ttk.Button(controls, text="停止", command=self.cancel, state="disabled")
        self.stop.pack(side="right")
        self.bar = ttk.Progressbar(body, mode="indeterminate")
        self.bar.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.bar.grid_remove()
        self.note = ttk.Label(body, text=BASICS, foreground="#465971", justify="left", wraplength=560)
        self.note.grid(row=2, column=0, sticky="ew", pady=(10, 8))
        body.bind("<Configure>", lambda e: self.note.configure(wraplength=max(300, e.width-45)))
        self.counts = ttk.Label(body, font=bold)
        self.counts.grid(row=3, column=0, sticky="w", pady=(0, 8))

        table = ttk.Frame(body)
        table.grid(row=4, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.rows = ttk.Treeview(table, columns=("check", "status", "evidence"), show="headings",
                                 selectmode="browse", height=len(share_report.CHECK_LABELS_ZH))
        for key, text, size in (("check", "检查项", 345), ("status", "结论", 95), ("evidence", "依据", 115)):
            self.rows.heading(key, text=text, anchor="w")
            self.rows.column(key, width=size, minwidth=size, stretch=key == "check")
        for status, color in (("pass", "#116249"), ("gap", "#a43219"), ("unknown", "#745521"),
                              ("idle", "#536678")):
            self.rows.tag_configure(status, foreground=color)
        self.rows.tag_configure("stripe", background="#f2f6fa")
        self.rows.grid(row=0, column=0, sticky="nsew")
        for axis, direction, row, column, sticky in (("y", "vertical", 0, 1, "ns"), ("x", "horizontal", 1, 0, "ew")):
            bar = ttk.Scrollbar(table, orient=direction, command=getattr(self.rows, axis + "view"))
            bar.grid(row=row, column=column, sticky=sticky)
            self.rows.configure(**{axis + "scrollcommand": bar.set})
        footer = ttk.Frame(body)
        footer.grid(row=5, column=0, sticky="ew", pady=(12, 0))
        self.export = ttk.Button(footer, text="导出脱敏结论…", style="Export.TButton",
                                 command=self.save, state="disabled")
        self.export.pack(side="right")
        ttk.Label(footer, text="只导出结论和依据标签，不保存原始报告。", foreground="#465971").pack(side="left")
        self.show_results(None)
        self.offline.focus_set()

    def show_results(self, result):
        self.result = result
        self.rows.delete(*self.rows.get_children())
        rows = result.rows if result else [(key, "idle", "—") for key in share_report.CHECK_LABELS_ZH]
        counts = {k: 0 for k in er.STATUS_META}
        for i, (key, status, evidence) in enumerate(rows):
            label = "未开始"
            if result:
                label = er.STATUS_META[status][0]
                counts[status] += 1
            tags = (status, "stripe") if i % 2 else (status,)
            self.rows.insert("", "end", iid=key, tags=tags,
                             values=(share_report.CHECK_LABELS_ZH[key], label, evidence))
        self.counts.configure(text="    ·    ".join(f"{er.STATUS_META[k][0]}  {n}" for k, n in counts.items())
                              if result else f"共 {len(rows)} 项检查")
        self.export.configure(state="normal" if result else "disabled")

    def open_review(self):
        from review_window import ReviewWindow
        if not self.busy:
            ReviewWindow(self.root)

    def confirm_sample(self):
        from tkinter import messagebox
        if not self.busy and messagebox.askyesno("允许本次联网采样？", CONSENT, default="no", parent=self.root):
            self.start(monitor=True)

    def start(self, monitor=False):
        if self.busy:
            return
        self.busy = True
        self.stop_event.clear()
        self.show_results(None)
        self.offline.configure(state="disabled")
        self.online.configure(state="disabled")
        self.review.configure(state="disabled")
        self.stop.configure(state="normal")
        self.note.configure(text="正在读取本机设置，请稍候…")
        self.bar.grid()
        self.bar.start()
        try:
            Thread(target=worker, args=(monitor, self.stop_event, self.messages), daemon=True).start()
        except RuntimeError:
            self.messages.put(("error", None))
        self.poll()

    def cancel(self):
        self.stop_event.set()
        self.stop.configure(state="disabled")
        self.note.configure(text="已请求停止。等待当前检查返回，本次结果将丢弃。")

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
                self.offline.configure(state="normal")
                self.online.configure(state="normal")
                self.review.configure(state="normal")
                self.stop.configure(state="disabled")
                if self.stop_event.is_set():
                    self.note.configure(text="已停止，本次结果未保留。")
                elif kind == "error":
                    self.note.configure(text="体检未完成，请确认已完整解压工具包，再重试。")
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
