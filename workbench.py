"""The deployed desktop entry point. Only the named wizards can request UAC."""
import ctypes
import os
from pathlib import Path
import sys


def error(text):
    ctypes.WinDLL('user32.dll', winmode=0x800).MessageBoxW(None, text, 'Claude Haven', 0x10)
    return 1


def main():
    if sys.platform != 'win32':
        return 1
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return error('请从 AI 部署后的桌面快捷方式打开工作台。')
    # Do not allow user-supplied Tcl startup scripts or module paths in a wizard.
    for name in ('TCL_LIBRARY', 'TK_LIBRARY', 'TCLLIBPATH', 'TK_SILENCE_DEPRECATION',
                 'TCL_TM_PATH', 'TKPATH'):
        os.environ.pop(name, None)
    folder = Path(__file__).parent
    programs = ctypes.create_unicode_buffer(260)
    shell = ctypes.WinDLL('shell32.dll', winmode=0x800)
    if (shell.SHGetFolderPathW(None, 0x26, None, 0, programs)
            or folder != Path(programs.value) / 'Claude Haven Workbench'
            or folder.resolve(strict=True) != folder):
        return error('工作台尚未部署到受保护目录。请让 AI 按仓库中的工作台指南完成部署。')
    sys.path.insert(0, str(folder))
    import workbench_deploy
    try:
        workbench_deploy.runtime_paths()
    except Exception:
        if sys.argv[1:] in (['--network-start'], ['--recovery-run']):
            return 1
        return error('无法确认工作台文件和运行环境。请核实部署记录，未更改网络。')

    import haven_start
    if len(sys.argv) == 1:
        if haven_start.dedicated_login():
            if shell.IsUserAnAdmin() or haven_start.main():
                return error('专用账户或隔离规则未通过核对。请由管理员检查专用保护。')
            return 0
        import desktop_home
        return desktop_home.main()
    if len(sys.argv) != 2 or not shell.IsUserAnAdmin() or haven_start.dedicated_login():
        return 1
    command = sys.argv[1]
    if command in ('--network-install', '--network-undo', '--network-start'):
        import machine_network
        return machine_network.main(command)
    if command in ('--recovery-on', '--recovery-watch', '--recovery-off', '--recovery-run'):
        import network_recovery
        return network_recovery.main(command)
    if command in ('--guard-install', '--guard-remove'):
        import workbench_guard
        return workbench_guard.main(command)
    return 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        if sys.platform == 'win32' and sys.argv[1:] not in (['--network-start'], ['--recovery-run']):
            error('工作台未完成操作。请检查部署文件和权限。')
        raise SystemExit(1) from None
