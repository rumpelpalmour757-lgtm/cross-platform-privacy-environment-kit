"""Offline desktop tools, isolated from diagnostic reports and public exports."""

from queue import Empty, SimpleQueue
import sys
from threading import Thread

import audit_account_export
import client_review
import config_snapshot
import routing_review


def account_steps(windows):
    python = "py -3" if windows else "python3"
    text = [
        "双账户验收  /  本窗口只显示步骤，不会联网",
        "",
        "在工具包目录打开普通终端。在两个账户各自运行对应命令，切换用户时保留本轮复测码。",
        "测试会请求连接 example.com，对方可能看到来源 IP。每次都等你确认，两个账户的复测码不能混用。",
        "先暂停敏感业务，保留可在本机使用的恢复办法。不要在远程桌面上断网。",
    ]
    for title, stage in (("启用前，各自记录基线", "before"),
                         ("限制期间，主账户应正常，工作账户应被拒绝", "during"),
                         ("仍有限制时，重启、唤醒或换网后复测", "recheck"),
                         ("撤回后，两个账户都应恢复", "after")):
        text.extend(("", title))
        for role, label in (("main", "主账户"), ("work", "工作账户")):
            text.append(f"{label}    {python} -B account_review.py --role {role} --stage {stage}")
    text.extend(("", "复测码 24 小时有效。受限阶段仅适用于预期工作账户完全离线的演练。",
                 "超时不能证明断网成功。主账户的日常应用或 VPN 出现异常，先撤回原工具的变更。"))
    return "\n".join(text)


def _audit_export_text(paths):
    return audit_account_export.format_text_report(audit_account_export.audit_export_paths(paths))


def _run(out, task, *args):
    try:
        value = task(*args)
    except Exception:
        # Even library exception text can contain a selected file name or a raw value.
        if task is routing_review.review_files:
            value = "对比未完成。请选择本工具支持的两份本地规则 JSON 数组，每份不超过 16 MiB。"
        elif task is _audit_export_text:
            value = "导出包自查未完成。请选择官方 Claude 账号导出的本地 .zip 或 .json 文件（拒绝符号链接）。"
        else:
            value = "检查未完成。请核实本机读取权限。"
    out.put(value)


class ReviewWindow:
    def __init__(self, parent):
        import tkinter as tk
        from tkinter import ttk
        from tkinter.scrolledtext import ScrolledText

        self.window = w = tk.Toplevel(parent)
        w.title("网络恢复与验收")
        w.transient(parent)
        w.minsize(540, 350)
        w.geometry(f"{min(780, w.winfo_screenwidth()-44)}x{min(555, w.winfo_screenheight()-85)}")
        area = ttk.Frame(w, padding=14)
        area.pack(fill="both", expand=True)
        bar = ttk.Frame(area)
        bar.pack(fill="x")
        self.actions = []
        for label, command in (
            ("客户端检查", lambda: self.start(client_review.review)),
            ("规则对比", self.compare),
            ("双账户验收", lambda: self.set_text(account_steps(sys.platform == "win32"))),
            ("断网急救", lambda: self.set_text(config_snapshot.first_aid_text())),
            ("账号导出复盘", self.audit_export),
        ):
            btn = ttk.Button(bar, text=label, command=command)
            btn.pack(side="left", expand=True, fill="x", padx=2)
            self.actions.append(btn)
        self.body = ScrolledText(area, wrap="char", padx=14, pady=14, width=50, height=10,
                                 relief="flat", bg="#fffefb", fg="#1b2b3d", font="TkDefaultFont",
                                 spacing3=5)
        self.body.pack(fill="both", expand=True, pady=12)
        ttk.Label(area, text="本页只读，不写入分享报告，不修改网络或配置。").pack(side="left")
        ttk.Button(area, text="关闭", command=self.close).pack(side="right")
        self.set_text("先检查，再变更\n\n客户端检查  ·  查看运行中的程序和 DNS 冲突线索。\n"
                      "规则对比  ·  先选旧规则，再选新规则。只比较本地 JSON，不会导入。\n"
                      "双账户验收  ·  查看两个账户的终端命令。\n"
                      "断网急救  ·  查看 v2rayN 快照的离线恢复步骤。\n"
                      "账号导出复盘  ·  离线脱敏核查 Claude 账号导出包（跨日时区冲突与短时多端切换）。\n\n"
                      "Windows 网页卡住时，在解压目录双击 Start-Recovery.cmd。只记录掉线请用 Start-Record.cmd。\n\n"
                      "按网卡阻断可能让主账户一起离线。需要保留主账户网络时，请勿叠加网卡断网规则。")
        self.out = SimpleQueue()
        self.pending = None
        w.protocol("WM_DELETE_WINDOW", self.close)
        w.bind("<Escape>", lambda event: self.close())
        w.grab_set()

    def set_text(self, text):
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.insert("1.0", text)
        self.body.configure(state="disabled")
        self.body.yview_moveto(0)

    def compare(self):
        from tkinter import filedialog
        files = []
        for title in ("先选旧规则 JSON", "再选新规则 JSON"):
            path = filedialog.askopenfilename(parent=self.window, title=title, filetypes=[("JSON", "*.json")])
            if not path:
                self.set_text("已取消，没有对比或修改文件。")
                return
            files.append(path)
        self.start(routing_review.review_files, *files)

    def audit_export(self):
        from tkinter import filedialog
        paths = filedialog.askopenfilenames(
            parent=self.window,
            title="选择 Claude 账号导出的 .zip 或 .json 文件（可多选，仅本地离线只读）",
            filetypes=[("Export ZIP/JSON", "*.zip *.json"), ("ZIP", "*.zip"), ("JSON", "*.json")],
        )
        if not paths:
            self.set_text("已取消，未读取任何导出包文件。")
            return
        self.start(_audit_export_text, list(paths))

    def start(self, task, *args):
        for button in self.actions:
            button.configure(state="disabled")
        self.set_text("正在本机检查…")
        try:
            Thread(target=_run, args=(self.out, task, *args), daemon=True).start()
        except RuntimeError:
            self.out.put("未能启动检查，请稍后重试。")
        self.poll()

    def poll(self):
        self.pending = None
        try:
            self.set_text(self.out.get_nowait())
        except Empty:
            self.pending = self.window.after(100, self.poll)
            return
        for button in self.actions:
            button.configure(state="normal")

    def close(self):
        if self.pending is not None:
            self.window.after_cancel(self.pending)
        self.window.destroy()
