<p align="center">
  <img src="docs/images/logo.png" alt="Claude Haven 图标" width="88" height="88">
</p>

<h1 align="center">Claude Haven</h1>

<p align="center">看清电脑的网络状态，断网时能自救，配置有备份。</p>

<p align="center">
  <a href="https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/latest"><b>下载最新正式版</b></a>
  &nbsp;·&nbsp;
  <a href="docs/USAGE.md">详细说明</a>
  &nbsp;·&nbsp;
  <a href="https://rumpelpalmour757-lgtm.github.io/claude-haven/">网页工作台</a>
</p>

<p align="center">
  <sub>个人开源项目，非 Anthropic 官方产品，与 Anthropic 无隶属或合作关系。Claude 是 Anthropic 的商标。</sub>
</p>

## 这是什么

一套在自己电脑上用的网络隐私小工具，支持 Windows、macOS 和 Linux。手机端只有配置模板和核对清单。

- **体检：** 查看路由、DNS 和防火墙，生成一份离线报告。只读，不改设置。
- **浏览器检查：** 打开 [leak-check.html](leak-check.html)，看网页和 WebRTC 会不会绕过代理。点了按钮才联网。
- **断网急救：** 在 Windows 上重启 v2rayN 的服务，并记录掉线经过。
- **备份：** 备份和恢复 v2rayN 配置、Claude Code 本地数据。
- **Windows 防护：** 可选的断网开关和 DNS 防护，先预览，再决定装不装。

## 下载安装

| 电脑 | 下载 v0.9.0 | 解压后双击 |
| --- | --- | --- |
| Windows 11 x64 | [Windows 安装包](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/download/v0.9.0/Claude-Haven-v0.9.0-windows-x64.zip) | 安装.exe |
| Mac Apple 芯片 | [Mac 安装包](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/download/v0.9.0/Claude-Haven-v0.9.0-macos-arm64.zip) | Install.command |
| Mac Intel | [Mac Intel 安装包](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/download/v0.9.0/Claude-Haven-v0.9.0-macos-x64.zip) | Install.command |

1. 完整解压，按提示授权安装。**保留原压缩包**，以后卸载要用。
2. 从开始菜单或「应用程序」打开 Claude Haven。
3. 点「一键离线体检」，选中任意一行看建议。

安装后，后台会随电脑启动，只检查路由和台北时区，不接管流量，也不改你的代理和分流。卸载和更新看[桌面版安装与卸载](docs/USAGE.md#桌面版安装与卸载)。

**Linux，或者不想安装：** 用[脚本版](docs/USAGE.md#用窗口体检)，需要 Python 3.10 或更高版本。

要发给别人时，点「导出脱敏结论」，只发它生成的文件。完整报告里有时区、系统设置等个人信息。

## 断网了怎么办

适用于 Windows 11 和 v2rayN。先暂停敏感业务，再做：

1. 打开 v2rayN 主窗口，不要只留在托盘。
2. 双击压缩包 Toolkit 文件夹里的 [Start-Recovery.cmd](Start-Recovery.cmd)，需要 Python 3.10 或更高版本。
3. 输入 `1`，按回车。网络会短暂中断，约 15 秒后显示结果。

还是不行，看[断网恢复说明](RECOVERY.md)。偶尔才断一次、抓不到原因，用[断流观察](docs/PHASE2-BASELINE.md#windows-上怎么查)。

**装过本工具的断网规则？** 代理掉线或节点换了地址时，它会拦住网络，删掉工具文件夹也不会解除。按[手工撤销步骤](WINDOWS-KILL-SWITCH.md#脚本跑不起来时的手工撤销)解除。

## 用之前要知道

- **脚本版的整机断网开关会影响整台电脑。** 它按网卡生效，同一台电脑的其他账户也会受影响。安装前先读[安装影响与回退](WINDOWS-KILL-SWITCH.md)。
- **安装包和脚本都没有正式签名。** Mac 版也没有经过 Apple 公证，系统可能阻止安装。请不要为此关闭安全检查。公司或学校管理的电脑上，不要安装防火墙规则。
- **「待核实」不等于有问题。** 它表示证据不够。体检全部通过，也不能证明没有泄漏。
- **备份没有加密。** 里面有节点口令，也可能有对话记录。请放在只有自己能访问的加密硬盘上。
- **它改变不了你的实际所在地。** 也不能代替服务商的条款和[支持地区政策](https://www.anthropic.com/legal/supported-regions)，不保证账号结果。

## 更多说明

| 想了解 | 看这里 |
| --- | --- |
| 每项功能的步骤和命令 | [详细使用说明](docs/USAGE.md) |
| 断网恢复、双账户复测 | [恢复说明](RECOVERY.md) |
| Windows 断网开关、DNS 防护 | [安装、限制与回退](WINDOWS-KILL-SWITCH.md) |
| 各平台要核对什么 | [隐私检查清单](PRIVACY-CHECKLIST.md) |
| Windows 本地工作台（只在源码里，正式版没有） | [部署与撤销](AI-SETUP.md) |
| 台北时区、出口核对、账号检查 | [保护与检查说明](docs/PROTECTION.md) |
| Android、iPhone 和 iPad | [移动端指南](mobile/README.md) |
| 客户端隐私研究 | [五端检查报告](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md) · [公开脱敏版](docs/CLAUDE-PRIVACY-REVIEW.md)（[PDF](docs/claude-privacy-review.pdf)） |
| 设计、文件索引、测试到哪一步 | [设计与测试范围](docs/ABOUT.md) |
| 版本变化 | 当前 [v0.9.0](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/tag/v0.9.0) · [全部记录](CHANGELOG.md) |

## 许可与署名

- **许可协议**：本仓库按 **MIT License** 开源发布，版权人 **Celeste**，全文见 [LICENSE](LICENSE)。外部背景链接与许可边界见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
- **作者**：**Celeste**（GitHub：[rumpelpalmour757-lgtm](https://github.com/rumpelpalmour757-lgtm)）。项目定位、隐私边界与公开发布均由作者审核拍板。
- **协作**：**哈基米（Gemini）** 与 AI 助手参与完成了 `v0.4.0–v0.4.1` 的 MIT 公开化整理、综合报告归纳、体检单、离线工作台与配套矢量图。
- **同系列公开项目**：[novel-workshop（小说写作工坊）](https://github.com/rumpelpalmour757-lgtm/novel-workshop) · [bjm-portable（BJM 通用迁移包）](https://github.com/rumpelpalmour757-lgtm/bjm-portable) · [rule-conflict-constitution（AI 协作宪法）](https://github.com/rumpelpalmour757-lgtm/rule-conflict-constitution)
