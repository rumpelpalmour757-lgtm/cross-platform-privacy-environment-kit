"""Windows home for ordinary users. Only explicit choices start a wizard or recording."""
from collections import deque
import ctypes
import struct
import sys
from queue import Empty, SimpleQueue
from threading import Event, Thread
from time import monotonic
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import desktop_check
import machine_inventory
import machine_network
from config_snapshot import SnapshotError
from datetime import datetime
from pathlib import Path
from tkinter import simpledialog
from tun_observe import TAIPEI
import workbench_actions as actions
import workbench_deploy


class Recording:
    """Keep only the most recent display update, including while the window sleeps."""

    def __init__(self):
        self.stop = Event()
        self.changes = deque(maxlen=120)
        self.last = None
        self.updates = deque([(monotonic(), "等待首轮读数…")], maxlen=1)
        self.worker = Thread(target=self.run, daemon=False)
        self.worker.start()

    def update(self, text):
        lines = text.splitlines()
        if len(lines) == 2 and lines[1] != self.last:
            self.changes.append(lines[0][:19] + '   ' + lines[1])
            self.last = lines[1]
        self.updates.append((monotonic(), text))

    def run(self):
        try:
            machine_inventory.observe(self.stop, self.update)
        except Exception:
            self.stop.set()
            self.update("观察中止，未能生成摘要。")


def _brand_image(root, icon, background):
    """Use the same antialiased 64px frame as Explorer, including alpha on the dark rail."""
    try:
        raw = icon.read_bytes()
        sizes = workbench_deploy.ICON_SIZES
        if struct.unpack_from('<HHH', raw) == (0, 1, len(sizes)):
            width, height, *_, length, offset = struct.unpack_from('<BBBBHHII', raw, 6 + 16*sizes.index(64))
            if (width, height) == (64, 64) and length >= 40+64*64*4 and offset+length <= len(raw):
                # Tk reads PPM but not Windows bottom-up BGRA bitmaps.
                pixels = memoryview(raw)[offset+40:offset+40+64*64*4]
                bg = bytes.fromhex(background[1:])
                rgb = bytearray(b'P6 64 64 255\n')
                for row in reversed(range(64)):
                    for b, g, r, a in struct.iter_unpack('4B', pixels[row*256:(row+1)*256]):
                        rgb.extend((c*a + base*(255-a) + 127)//255 for c, base in zip((r, g, b), bg))
                return tk.PhotoImage(master=root, data=bytes(rgb), format='PPM')
    except (OSError, struct.error, tk.TclError):
        pass
    source = tk.PhotoImage(master=root, file=str(icon.parent / 'docs/images/logo.png'))
    return source.subsample(max(1, source.width() // 64))


def identify_window():
    # Keep this window separate from other Python applications on the taskbar.
    if sys.platform == 'win32':
        try:
            shell = ctypes.WinDLL('shell32.dll', winmode=0x800)
            shell.SetCurrentProcessExplicitAppUserModelID('ClaudeHaven.Workbench')
        except (OSError, AttributeError):
            pass


class Home:
    """One ordinary-user window. The recording lives across page changes."""
    PAGES = {'home': '环境总览', 'network': '网络与分流', 'safety': '防护与时区',
             'observe': '断流观察', 'events': '事件回看', 'resources': '系统资源', 'backup': '备份与还原'}

    def __init__(self, root, *, refresh=True):
        self.root = root
        self.recording = self.report = self.advanced = None
        self.unsaved = self.busy = False
        self.messages = SimpleQueue()
        self.tables, self.nav, self.pages = {}, {}, {}
        self.ink, self.dim, self.accent = '#1b2b3d', '#556474', '#1d5f8a'
        self.paper, self.rail, self.surface = '#f6f4ee', '#1f2a44', '#fffefb'
        family = 'Microsoft YaHei UI' if 'Microsoft YaHei UI' in font.families(root) else 'TkDefaultFont'
        self.body, self.bold = (family, 10), (family, 11, 'bold')
        self.display = (family, 17, 'bold')
        root.title('Claude Haven  ·  本地工作台')
        root.configure(bg=self.paper)
        root.geometry(f'{min(1080, root.winfo_screenwidth()-40)}x{min(760, root.winfo_screenheight()-78)}')
        root.minsize(765, 550)
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(1, weight=1)
        # One source for the homepage, in-window mark, and Windows shortcut.
        icon = Path(__file__).with_name(workbench_deploy.ICON)
        self.brand_logo = _brand_image(root, icon, self.rail)
        try:
            root.iconbitmap(default=str(icon))
            root.iconbitmap(str(icon))
        except tk.TclError:
            root.iconphoto(True, self.brand_logo, self.brand_logo.subsample(2), self.brand_logo.subsample(4))
        style = ttk.Style(root)
        if 'clam' in style.theme_names():
            style.theme_use('clam')
        style.configure('H.TButton', background='#e3ebf1', foreground=self.ink, font=self.body,
                        borderwidth=0, padding=(10, 7))
        style.map('H.TButton', background=[('disabled', '#e8e9e8'), ('active', '#d1e3ef')],
                  foreground=[('disabled', '#6b727c')])
        style.configure('Primary.H.TButton', background=self.accent, foreground='white')
        style.map('Primary.H.TButton', background=[('disabled', '#dde6ec'), ('active', '#16496a')],
                  foreground=[('disabled', self.dim), ('!disabled', 'white')])
        style.layout('H.Treeview', [('Treeview.treearea', {'sticky': 'nswe'})])
        style.configure('H.Treeview', rowheight=max(42, font.Font(root, font=self.body).metrics('linespace')+14),
                        font=self.body, foreground=self.ink, background=self.surface,
                        fieldbackground=self.surface, borderwidth=0)
        style.map('H.Treeview', background=[('selected', '#d8eaf5')], foreground=[('selected', self.ink)])
        rail = tk.Frame(root, bg=self.rail, padx=12, pady=17)
        rail.grid(row=0, column=0, rowspan=3, sticky='ns')
        self.brand_mark = self.label(rail, 'Claude Haven', face=(family, 15, 'bold'), color='white')
        self.brand_mark.configure(image=self.brand_logo, compound='top', anchor='center', pady=6)
        self.brand_mark.pack(fill='x', padx=9)
        tk.Frame(rail, height=1, bg='#394760').pack(fill='x', padx=5, pady=(8, 13))
        self.accents = {}
        for i, (key, title) in enumerate(self.PAGES.items()):
            row = tk.Frame(rail, bg=self.rail)
            row.pack(fill='x', pady=2)
            self.accents[key] = tk.Frame(row, width=4, bg=self.rail)
            self.accents[key].pack(side='left', fill='y')
            button = tk.Button(row, text=f'{i+1:02}     {title}', command=lambda k=key: self.select(k),
                               bg=self.rail, fg='#d4ddeb', activebackground='#364862', activeforeground='white',
                               font=self.body, anchor='w', padx=14, pady=8, relief='flat', borderwidth=0,
                               cursor='hand2', takefocus=True)
            button.pack(fill='x')
            self.nav[key] = button
            root.bind(f'<Control-Key-{i+1}>', lambda _, k=key: self.select(k))
        self.label(rail, '自动恢复    已关闭', color='#c3cfe1').pack(side='bottom', padx=12, anchor='w')
        self.rec_status = self.label(rail, '观察未开始', color='#ffb48b', face=self.bold)
        self.rec_status.pack(side='bottom', padx=12, pady=4, anchor='w')
        tk.Frame(rail, height=1, bg='#394760').pack(side='bottom', fill='x', padx=5, pady=9)
        header = tk.Frame(root, bg=self.paper)
        header.grid(row=0, column=1, sticky='ew', padx=22, pady=(17, 12))
        self.title = self.label(header, '', face=self.display)
        self.title.pack(side='left')
        self.refresh_button = self.button(header, '刷新状态', self.refresh, side='right')
        self.updated = self.label(header, '等待读取', color=self.dim)
        self.updated.pack(side='right', padx=12)
        self.note = self.label(root, '状态来自本机。打开工作台不会更改网络。', color=self.dim, wrap=True)
        self.note.grid(row=2, column=1, sticky='ew', padx=22, pady=12)
        for key in self.PAGES:
            page = tk.Frame(root, bg=self.paper)
            page.grid(row=1, column=1, sticky='nsew', padx=22)
            self.pages[key] = page
        self.build_pages()
        self.select('home')
        root.bind('<F5>', lambda _: self.refresh())
        if refresh:
            self.refresh()

    def label(self, parent, text, *, face=None, color=None, wrap=False):
        widget = tk.Label(parent, text=text, bg=parent['bg'], fg=color or self.ink, font=face or self.body,
                          justify='left', anchor='w', width=1 if wrap else 0, wraplength=520 if wrap else 0)
        if wrap:
            widget.bind('<Configure>', lambda e: widget.configure(wraplength=max(180, e.width-5)))
        return widget

    def button(self, parent, text, command, *, primary=False, side='left'):
        widget = ttk.Button(parent, text=text, command=command,
                            style='Primary.H.TButton' if primary else 'H.TButton')
        widget.pack(side=side, padx=(0, 7))
        return widget

    def card(self, key, title, detail, actions=(), *, tint=False):
        card = tk.Frame(self.pages[key], bg='#e7f2f9' if tint else self.surface, padx=16, pady=12,
                        highlightthickness=1, highlightbackground='#cbdfe9' if tint else '#e5e0d6')
        card.pack(fill='x', pady=(0, 10))
        h = self.label(card, title, face=self.bold, color=self.accent if tint else self.ink, wrap=True)
        h.pack(fill='x')
        desc = self.label(card, detail, color=self.dim, wrap=True)
        desc.pack(fill='x', pady=(4, 0))
        if actions:
            bar = tk.Frame(card, bg=card['bg'])
            bar.pack(fill='x', pady=(11, 1))
            for i, (name, fn) in enumerate(actions):
                self.button(bar, name, fn, primary=i == 0)
        return h, desc

    def table(self, key):
        area = tk.Frame(self.pages[key], bg=self.surface, padx=12, pady=8,
                        highlightthickness=1, highlightbackground='#e5e0d6')
        area.pack(fill='both', expand=True)
        area.rowconfigure(0, weight=1)
        area.columnconfigure(0, weight=1)

        def visibility(bar):
            def update(first, last):
                bar.set(first, last)
                if float(first) <= 0 and float(last) >= 1:
                    bar.grid_remove()
                else:
                    bar.grid()
            return update

        table = ttk.Treeview(area, columns=('item', 'result'), show='', style='H.Treeview', height=1)
        horizontal = ttk.Scrollbar(area, orient='horizontal', command=table.xview)
        horizontal.grid(row=1, column=0, sticky='ew')
        table.configure(xscrollcommand=visibility(horizontal))
        table.column('item', width=165, minwidth=140, stretch=False)
        table.column('result', width=308, minwidth=290, stretch=True)
        scroll = ttk.Scrollbar(area, orient='vertical', command=table.yview)
        scroll.grid(row=0, column=1, sticky='ns')
        table.configure(yscrollcommand=visibility(scroll))
        table.tag_configure('tint', background='#f3f6f8')
        table.tag_configure('source', foreground=self.accent)
        table.grid(row=0, column=0, sticky='nsew')
        table.insert('', 'end', values=('本机状态', '等待本次读取…'))
        self.tables[key] = table

    def build_pages(self):
        self.headline, self.advice = self.card('home', '正在识别本机环境', '等待读取网卡、代理和守护。',
            [('查看网络配置', lambda: self.select('network')),
             ('查看断流观察', lambda: self.select('observe')), ('检查出口…', self.probe)], tint=True)
        self.profile, self.hint = self.card('home', '整机配置', '等待核对本机配置记录。')
        self.table('home')
        self.card('network', '代理接入与整机分流',
                  '箭头表示谁启动了内核，无法据此判断流量走向。保留已有隧道和分流。新建双栈隧道会影响所有账户，向导确认后才应用。',
                  [('配置或启动…', lambda: self.launch(machine_network.INSTALL)),
                   ('导出分流规则…', lambda: desktop_check.RoutingExportDialog(self.root)),
                   ('检查出口…', self.probe)])
        self.table('network')
        self.card('safety', '时区和出口保护',
                  '手动出口核对只检查当前路径。变更系统时区会影响所有账户。规则已启用不代表拦截已经实测。',
                  [('时区与出口核对…', self.guard), ('双账户与规则复核…', self.review)])
        self.table('safety')
        self.observation_page()
        self.card('events', '查看卡顿前后发生了什么',
                  '按需读取近 48 小时的网络、休眠、资源和代理错误事件。只显示类别和台北时间，日志可能缺失。',
                  [('读取近 48 小时', self.events), ('定位前后 5 分钟…', lambda: self.events(True))])
        self.timeline = self.textbox('events')
        self.replace_text(self.timeline, '选择上方时间范围后读取。可以用观察摘要中的台北时间定位。')
        self.card('resources', '内存余量和代理占用',
                  '这是刷新时的读数。一次内存偏高不能证明内存泄漏。可在事件回看中核对资源不足记录。',
                  [('查看系统事件', lambda: self.select('events')), ('更多环境检查…', self.tools)])
        self.table('resources')
        for client, detail in [('v2rayN', '选择 guiConfigs 目录。备份可能含明文线路资料，只能存到私人本地目录。'),
                               ('Claude Code', '选择自己的配置目录。不包含会话和项目，发现疑似密钥会停止。')]:
            self.card('backup', client, detail, [
                (title, lambda c=client, m=mode: self.files(c, m))
                for title, mode in [('新建快照…', 'backup'), ('验证…', 'verify'), ('提取到新目录…', 'recover')]])
        self.card('backup', '撤销本工作台的整机设置',
                  '停止本工作台托管的隧道，移除对应的登录任务，按记录还原时区。可能短暂断网。',
                  [('撤销整机设置…', lambda: self.launch(machine_network.UNDO))])

    def textbox(self, key):
        text = ScrolledText(self.pages[key], height=2, width=1, wrap='char', font=self.body, padx=14,
                            pady=12, background='white', foreground=self.ink, relief='flat',
                            state='disabled', spacing3=5)
        text.pack(fill='both', expand=True)
        return text

    @staticmethod
    def replace_text(widget, text):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        widget.insert('1.0', text)
        widget.configure(state='disabled')
        widget.yview_moveto(0)

    def observation_page(self):
        self.card('observe', 'v2rayN  ·  最长 72 小时',
                  '被动核对目标网卡、内核归属、路由、收发与待建连接。换网、休眠或归属变化会重新建立基线。关闭工作台将结束本次观察。')
        bar = tk.Frame(self.pages['observe'], bg=self.paper)
        bar.pack(fill='x', pady=(2, 10))
        self.toggle = self.button(bar, '开始观察 72 小时', self.observe, primary=True)
        self.save = self.button(bar, '查看与导出摘要…', self.preview)
        self.save.configure(state='disabled')
        self.button(bar, '回看事件', lambda: self.select('events'))
        self.progress = self.label(self.pages['observe'], '等待开始。不会主动联网、切换节点或重启网卡。', wrap=True)
        self.progress.pack(fill='x', pady=(0, 10))
        self.history = self.textbox('observe')
        self.replace_text(self.history, '连续三个采样间隔只发未收，且内核每次至少有三条 TCP 连接等待建立，才标记疑似假在线。\n\n'
                          '多个代理内核或虚拟网卡同时运行时，无法确定归属就暂停判断，不会把其他环境的流量算进来。\n\n'
                          '结果只在内存中汇总。手动结束或到期后，可查看并另存脱敏摘要。')

    def select(self, key):
        self.title.configure(text=self.PAGES[key])
        self.pages[key].tkraise()
        for name, button in self.nav.items():
            self.accents[name].configure(bg='#f18b55' if key == name else self.rail)
            button.configure(bg='#344966' if key == name else self.rail,
                             fg='white' if key == name else '#d4ddeb')
        self.active = key

    def start(self, job, done, label):
        if self.busy:
            self.note.configure(text='上一个操作还在进行，请等它结束后重试。')
            return
        self.busy = True
        self.refresh_button.configure(state='disabled')
        self.note.configure(text=label)

        def run():
            try:
                self.messages.put(job())
            except Exception:
                self.messages.put(None)

        try:
            Thread(target=run, daemon=False).start()
        except RuntimeError:
            self.messages.put(None)
        self.poll(done)

    def poll(self, done):
        try:
            result = self.messages.get_nowait()
        except Empty:
            self.root.after(120, self.poll, done)
            return
        self.busy = False
        self.refresh_button.configure(state='normal')
        if result is None:
            self.note.configure(text='未能完成操作，请核对权限、文件选择和部署状态后重试。上次读数仅供参考。')
        else:
            self.note.configure(text='状态来自本机。联网检查和系统改动都需要另行确认。')
            done(result)

    def refresh(self):
        self.start(actions.dashboard, self.populate, '正在读取网卡、守护和资源状态…')

    def populate(self, result):
        title, detail = result['advice']
        self.headline.configure(text=title)
        self.advice.configure(text=detail)
        self.hint.configure(text=result['profile'])
        self.updated.configure(text='台北  ' + result['updated'])
        overview = {'v2rayN', '代理内核', '隧道与驱动', 'DNS 配置', '系统时区', '专用账户任务', '内存余量'}
        result['home'] = [row for key in ('network', 'safety', 'resources') for row in result[key]
                          if row[0] in overview]
        for key, table in self.tables.items():
            table.delete(*table.get_children())
            measure = font.Font(self.root, font=self.body).measure
            for column, index, base in [('item', 0, 142), ('result', 1, 280)]:
                width = max([base] + [measure(row[index]) + 24 for row in result[key]])
                table.column(column, minwidth=width, width=width)
            for i, pair in enumerate(result[key]):
                tags = ['tint'] if i % 2 else []
                if pair[0] == '代理内核' and '→' in pair[1]:
                    pair = ('内核启动来源', pair[1])
                    tags.append('source')
                table.insert('', 'end', values=pair, tags=tags)

    def launch(self, command):
        if self.busy or self.recording:
            self.note.configure(text='请等本次操作结束，或先结束工作台里的断流观察再更改配置。')
            return
        try:
            ok = machine_network.launch(command)
        except Exception:
            ok = False
        self.note.configure(text='已请求打开向导。完成后请刷新状态。' if ok else
                            '向导未启动。请核对桌面入口和管理员授权。')

    def probe(self):
        import exit_check
        if not self.busy and messagebox.askyesno('本次出口检查', exit_check.CONSENT, default='no', parent=self.root):
            self.start(actions.check_path, lambda text: messagebox.showinfo('出口检查', text, parent=self.root),
                       '正在核对实际选路和 DNS 响应…')

    def events(self, focus=False):
        import workbench_events
        when = None
        if focus:
            raw = simpledialog.askstring('定位卡顿', '请输入近 48 小时内的台北时间，格式为 年-月-日 时:分:秒',
                                         initialvalue=datetime.now(TAIPEI).strftime('%Y-%m-%d %H:%M:%S'),
                                         parent=self.root)
            if not raw:
                return
            try:
                when = datetime.strptime(raw.strip(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=TAIPEI)
                if not 0 <= (datetime.now(TAIPEI) - when).total_seconds() <= 48*3600:
                    raise ValueError
            except ValueError:
                self.note.configure(text='请使用近 48 小时内的台北时间，保留年月日和时分秒。')
                return
        self.start(lambda: workbench_events.read(when), lambda text: self.replace_text(self.timeline, text),
                   '正在读取本机事件的时间和类别…')

    def files(self, client, mode):
        if self.busy:
            return
        source = filedialog.askdirectory(parent=self.root, mustexist=True, title='选择' + client +
                                         (' 配置目录' if mode == 'backup' else ' 快照目录'))
        if not source:
            return
        destination = None
        if mode != 'verify':
            destination = filedialog.askdirectory(parent=self.root, mustexist=True, title='选择仅自己能访问的本地目录')
            if not destination:
                return
            action = '创建明文备份' if mode == 'backup' else '将快照提取到新目录'
            if not messagebox.askyesno(client, action + '？文件可能包含敏感资料。请确保目标没有共享或云同步。'
                                        '不会覆盖正在使用的配置。', default='no', parent=self.root):
                return
        self.start(lambda: actions.snapshot(client, mode, source, destination),
                   lambda text: messagebox.showinfo(client, text, parent=self.root), '正在本机处理所选文件，请稍候…')

    def guard(self):
        from guard_window import GuardWindow
        GuardWindow(self.root)

    def review(self):
        from review_window import ReviewWindow
        ReviewWindow(self.root)

    def tools(self):
        if self.advanced is None or not self.advanced.root.winfo_exists():
            self.advanced = desktop_check.DesktopCheck(tk.Toplevel(self.root))
        self.advanced.root.deiconify()
        self.advanced.root.lift()

    def observe(self):
        if self.recording:
            self.recording.stop.set()
            self.toggle.configure(text="结束中…", state="disabled")
            return
        if self.unsaved and not messagebox.askyesno("开始新观察？", "新观察会替换上一次的内存摘要。继续吗？",
                                                    default="no", parent=self.root):
            return
        try:
            self.recording = Recording()
        except RuntimeError:
            self.progress.configure(text="无法启动本机观察，请稍后重试。")
            return
        self.report = None
        self.unsaved = False
        self.save.configure(state="disabled")
        self.rec_status.configure(text='正在观察')
        self.replace_text(self.history, '等待第一条状态变化…')
        self.toggle.configure(text="结束观察")
        self.sample()

    def sample(self):
        record = self.recording
        if record.worker.is_alive():
            when, text = record.updates[-1]
            if monotonic() - when > 6:
                text = "近期读数不足，等待下轮采样。"
            self.progress.configure(text="\n".join(text.splitlines()[:2]))
            if getattr(self, 'previous_update', None) != when and record.changes:
                self.previous_update = when
                self.replace_text(self.history, '\n'.join(reversed(record.changes.copy())))
            self.root.after(500, self.sample)
            return
        self.recording = None
        self.rec_status.configure(text='观察已结束')
        _, text = record.updates[-1]
        self.replace_text(self.history, text)
        if "\n" in text:
            self.report = text
            self.unsaved = True
            self.save.configure(state="normal")
        self.toggle.configure(text="开始观察 72 小时", state="normal")
        lines = text.splitlines()
        status = lines[0]
        if len(lines) > 2:
            status += "   ·   " + ("有效数据不足" if "有效数据不足" in text else "请查看摘要核对")
            status += "\n" + lines[2]
        self.progress.configure(text=status)

    def preview(self):
        window = tk.Toplevel(self.root)
        window.title("断流观察摘要  ·  台北时间")
        window.transient(self.root)
        window.geometry(f"{min(800, window.winfo_screenwidth()-44)}x{min(580, window.winfo_screenheight()-88)}")
        footer = ttk.Frame(window, padding=10)
        footer.pack(side="bottom", fill="x")
        ttk.Button(footer, text="关闭", command=window.destroy).pack(side="right")
        ttk.Button(footer, text="导出为文本…", command=lambda: self.export(window)).pack(side="right", padx=8)
        text = ScrolledText(window, wrap="word", font="TkDefaultFont", padx=14, pady=12, spacing3=4)
        text.pack(fill="both", expand=True)
        text.insert("1.0", self.report)
        text.configure(state="disabled")
        window.grab_set()

    def export(self, parent):
        target = filedialog.asksaveasfilename(parent=parent, title="新建脱敏摘要，包含台北时间",
                                              initialfile="Haven-TUN.txt", defaultextension=".txt",
                                              filetypes=[("文本", "*.txt")], confirmoverwrite=False)
        if target and self.report:
            try:
                desktop_check.save_exported_routing(target, self.report, ".txt")
            except (OSError, SnapshotError, ValueError):
                messagebox.showerror("未保存", "请选择可写目录，使用未被占用的新文件名。", parent=parent)
            else:
                self.unsaved = False
                messagebox.showinfo("已保存", "观察摘要已导出，包含采样时间。分享前请检查。", parent=parent)

    def close(self):
        if self.busy:
            self.note.configure(text="请等待当前操作完成再退出。")
            return
        if self.recording:
            if not messagebox.askyesno("结束断流观察？", "退出将结束观察并丢弃内存记录。要保留摘要，请先结束观察并导出。",
                                       default="no", parent=self.root):
                return
            if self.recording:
                self.recording.stop.set()
        elif self.unsaved and not messagebox.askyesno("退出 Claude Haven？", "观察摘要尚未导出。确定丢弃吗？",
                                                     default="no", parent=self.root):
            return
        if self.advanced is not None and self.advanced.root.winfo_exists():
            self.advanced.close()
        self.root.destroy()


def main():
    identify_window()
    root = tk.Tk()
    Home(root)
    root.mainloop()
    return 0
