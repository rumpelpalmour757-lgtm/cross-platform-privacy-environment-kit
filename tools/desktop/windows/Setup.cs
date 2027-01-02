// Built as three fixed actions using the inbox .NET Framework 4.x C# compiler.
// INSTALL is the only file people download. It carries the application and the other two.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: AssemblyProduct("Claude Haven")]

internal static class Setup
{
    const string App = "Claude Haven", Exe = App + ".exe", TaskName = "ClaudeHavenMachineWatch";
    const string Owner = "Claude Haven machine monitor v1 ", Service = "S-1-5-19";
    const string Account = "HavenProtected", Comment = "Claude Haven dedicated account";
    static readonly string Programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    static readonly string Menu = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
    static readonly string Install = Path.Combine(Programs, App), Binary = Path.Combine(Install, Exe);
    static readonly string Receipt = Path.Combine(Install, ".haven-install"), State = Path.Combine(Install, "state");
    static readonly string Desktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
    static readonly string[] Shortcuts = { Path.Combine(Menu, App + ".lnk"), Path.Combine(Desktop, App + ".lnk") };
    const string RemoveExe = "卸载.exe", GuardExe = "专用保护.exe";
    static readonly string Remover = Path.Combine(Install, RemoveExe), GuardTool = Path.Combine(Install, GuardExe);
    const string AppsKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + App;
    static readonly Assembly Self = Assembly.GetExecutingAssembly();
    static readonly List<string> Entries = new List<string>();
    static readonly Dictionary<string, string> Digests = new Dictionary<string, string>(StringComparer.Ordinal);
    static dynamic engine, scheduler, shell;
    static int stage = 10;
    static bool quiet;
    static string notice;  // What did not go as it should beside the main result. Always shown.

    // Only our own messages can reach the UI/log. Framework exceptions can contain personal paths.
    class Failure : Exception { public Failure(string message) : base(message) {} }
    static void Require(bool ok, string why) { if (!ok) throw new Failure(why); }
    static bool Confirm(string text)
    {
        return !quiet && MessageBox.Show(text, App, MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                                         MessageBoxDefaultButton.Button2) == DialogResult.Yes;
    }

    static bool Exists(string path)
    {
        try { File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    static void Local(string path)
    {
        Require(Regex.IsMatch(path, @"^[A-Za-z]:\\") && new DriveInfo(Path.GetPathRoot(path)).DriveType == DriveType.Fixed,
                "需要本机固定磁盘。");
        for (DirectoryInfo dir = new DirectoryInfo(path); dir != null; dir = dir.Parent)
            Require(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) == 0, "文件夹不可用或经过链接。");
    }

    [StructLayout(LayoutKind.Explicit, Size = 52)]
    struct FileInfoNative { [FieldOffset(40)] public uint NumberOfLinks; }
    [DllImport("kernel32.dll")]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfoNative info);

    static FileStream Open(string path)
    {
        const string why = "需要独立的常规文件，不能用链接。";
        Require((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0, why);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        FileInfoNative info;
        if (GetFileInformationByHandle(file.SafeFileHandle, out info) && info.NumberOfLinks == 1) return file;
        file.Dispose();
        throw new Failure(why);
    }

    static void Regular(string path) { using (Open(path)) {} }

    static string ReadSmall(string path, int limit = 512)
    {
        using (var file = Open(path))
        using (var reader = new StreamReader(file))
        {
            Require(file.Length <= limit, "记录长度异常。");
            return reader.ReadToEnd();
        }
    }

    static void LoadInventory()
    {
        using (var input = new StreamReader(Self.GetManifestResourceStream("HavenPayload")))
        {
            string line;
            while ((line = input.ReadLine()) != null)
            {
                var parts = line.Split('\t');
                var name = parts[1];
                Require(!Path.IsPathRooted(name) && !name.Split('\\').Contains(".."), "安装清单无效。");
                Entries.Add(name);
                Digests.Add(name, parts[0]);
            }
        }
        Require(Digests[Exe] != "-" && Digests["_internal"] == "-", "安装清单不完整。");
    }

    static void Verify(string root, bool installed)
    {
        Local(root);
        var pending = new Stack<string>();
        pending.Push(root);
        int count = 0;
        const string why = "程序文件和原安装包不一致。请核对版本，保留原文件。";
        using (var hash = SHA256.Create())
        while (pending.Count > 0)
        {
            foreach (string path in Directory.EnumerateFileSystemEntries(pending.Pop()))
            {
                Require((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0, why);
                if (installed && (path == State || path == Receipt)) continue;
                if (installed && (path == Remover || path == GuardTool)) { Regular(path); continue; }
                string digest;
                Require(Digests.TryGetValue(path.Substring(root.Length + 1), out digest), why);
                if (digest == "-")
                {
                    Require(Directory.Exists(path), why);
                    pending.Push(path);
                }
                else
                    using (var file = Open(path))
                        Require(BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "")
                                .Equals(digest, StringComparison.OrdinalIgnoreCase), why);
                count++;
            }
        }
        Require(count == Entries.Count, why);
    }

    static DirectorySecurity Permissions(bool state)
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (string sid in new[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", Service })
        {
            var rights = (sid == "S-1-5-32-545" || sid == Service)
                         ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl;
            if (state && sid == Service) rights = FileSystemRights.Modify;
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), rights,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }
        return acl;
    }

    static List<string> StateFiles()
    {
        Local(State);
        var names = new List<string>();
        foreach (string path in Directory.GetFileSystemEntries(State))
        {
            var name = Path.GetFileName(path);
            Require(name == "status.json" || Regex.IsMatch(name, @"^\.status-[a-z0-9_]{8}\z"), "状态目录中有未知文件。");
            try { Regular(path); names.Add(path); }
            catch (FileNotFoundException) { if (name == "status.json") throw; } // Atomic publish.
        }
        return names;
    }

    static void Clean(int copied, bool state, bool marked)
    {
        Local(Install);
        if (state)
        {
            foreach (string path in StateFiles()) File.Delete(path);
            Directory.Delete(State);
        }
        // Children precede parents. No recursive deletion, even on rollback.
        while (copied > 0)
        {
            string name = Entries[--copied], dest = Path.Combine(Install, name);
            if (Digests[name] == "-") { Local(dest); Directory.Delete(dest); }
            else { Regular(dest); File.Delete(dest); }
        }
        if (marked) { Regular(Receipt); File.Delete(Receipt); }
        Directory.Delete(Install);
    }

    static dynamic Task(string name = TaskName)
    {
        try { return scheduler.GetTask(name); }
        catch (Exception e)
        {
            if (e.GetBaseException().HResult == unchecked((int)0x80070002)) return null;
            throw;
        }
    }

    // The optional background recovery and leak protection: one login task of the person who switched it on,
    // with settings and history in a folder of its own. The program itself pauses, resumes and removes it.
    const string RecoveryTask = "ClaudeHavenRecovery";
    static readonly string RecoveryFolder = Path.Combine(Programs, "Claude Haven Recovery");

    // The source workbench can have registered the same task for its own copy. That one is never ours to touch.
    static bool ForeignRecovery()
    {
        dynamic item = Task(RecoveryTask);
        return item != null && (item.Definition.Actions.Count != 1 || !Binary.Equals(
            item.Definition.Actions.Item(1).Path as string, StringComparison.OrdinalIgnoreCase));
    }

    static bool ResumeRecovery()
    {
        try { return Run(Binary, "--recovery-resume", false) == 0; }
        catch (System.ComponentModel.Win32Exception) { return false; }
    }

    static void RemoveRecovery()
    {
        if (ForeignRecovery()) return;
        // Lasting filters can be there without the task or the folder, so always ask. 2 means: no such part inside.
        int result = Run(Binary, "--recovery-remove", false);
        bool gone = Task(RecoveryTask) == null && !Exists(Path.Combine(RecoveryFolder, "settings.json"));
        Require(gone && (result == 0 || result == 2 && !Exists(RecoveryFolder)),
                "断网保护可能还开着，或者后台自动恢复没能删掉。没有卸载，程序都还在。请打开 Claude Haven，点「恢复上网」，"
                + "再用当时开启它的管理员账户卸载。");
    }

    static dynamic Watch(string id)
    {
        dynamic item = Task();
        Require(item != null, "未找到安装时创建的任务。");
        dynamic d = item.Definition, p = d.Principal;
        Require(d.RegistrationInfo.Description == Owner + id, "任务安装标记不匹配。");
        Require(IsService((string)p.UserId), "任务账户 SID 不属于 Local Service。");
        Require(p.LogonType == 5, "任务登录类型不符合服务账户要求。");
        Require(p.RunLevel == 0, "任务权限级别不是最低权限。");
        Require(d.Triggers.Count == 1 && d.Triggers[1].Type == 8, "任务的开机触发器不匹配。");
        Require(d.Actions.Count == 1 && d.Actions[1].Type == 0, "任务操作数量或类型不匹配。");
        dynamic action = d.Actions[1];
        Require(Binary.Equals((string)action.Path, StringComparison.OrdinalIgnoreCase), "任务程序不匹配。");
        Require(action.Arguments == "--monitor", "任务参数不匹配。");
        Require(Install.Equals((string)action.WorkingDirectory, StringComparison.OrdinalIgnoreCase), "任务工作目录不匹配。");
        return item;
    }

    static bool IsService(string name)
    {
        if (name == Service) return true;
        if (String.IsNullOrEmpty(name)) return false;
        // The scheduler can return a localized name, with or without its authority.
        var sid = new SecurityIdentifier(Service);
        var authority = sid.Translate(typeof(NTAccount)).Value.Split('\\')[0];
        var account = name.Contains("\\") ? new NTAccount(name) : new NTAccount(authority, name);
        try { return sid.Equals(account.Translate(typeof(SecurityIdentifier))); }
        catch (IdentityNotMappedException) { return false; }
    }

    static void Register(string id)
    {
        dynamic d = engine.NewTask(0), s = d.Settings;
        d.RegistrationInfo.Description = Owner + id;
        d.Principal.UserId = Service;
        d.Principal.LogonType = 5;
        d.Principal.RunLevel = 0;
        s.MultipleInstances = 2;
        s.StartWhenAvailable = true;
        s.DisallowStartIfOnBatteries = false;
        s.StopIfGoingOnBatteries = false;
        s.ExecutionTimeLimit = "PT0S";
        s.RestartInterval = "PT1M";
        s.RestartCount = 999;
        d.Triggers.Create(8).Enabled = true;
        dynamic action = d.Actions.Create(0);
        action.Path = Binary;
        action.Arguments = "--monitor";
        action.WorkingDirectory = Install;
        scheduler.RegisterTaskDefinition(TaskName, d, 2, Service, null, 5, null); // TASK_CREATE only.
    }

    [Flags] enum Running { None = 0, Monitor = 1, Guard = 2, Other = 4 }

    static Running Processes()
    {
        Running found = Running.None;
        var scope = new ManagementScope(@"\\.\root\cimv2", new ConnectionOptions { EnablePrivileges = true });
        using (var query = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM Win32_Process WHERE Name = 'Claude Haven.exe'")))
        using (var results = query.Get())
        foreach (ManagementObject process in results)
        using (process)
        {
            if (!Binary.Equals(process["ExecutablePath"] as string, StringComparison.OrdinalIgnoreCase)) continue;
            var mode = Regex.Match(process["CommandLine"] as string ?? "", @"\s--(monitor|guard-listen)\s*$");
            string owner = null;
            try { if (mode.Success) owner = (string)process.InvokeMethod("GetOwnerSid", null, null)["Sid"]; }
            catch (ManagementException e)
            {
                if (e.ErrorCode != ManagementStatus.NotFound) throw;
                continue;  // It ended between the list and the question.
            }
            if (mode.Success && owner == Service)
                found |= mode.Groups[1].Value == "monitor" ? Running.Monitor : Running.Guard;
            else found |= Running.Other;
        }
        return found;
    }

    static void Start(string id)
    {
        Watch(id).Run(null);
        var timer = Stopwatch.StartNew();
        var status = Path.Combine(State, "status.json");
        while (timer.Elapsed.TotalSeconds < 45)
        {
            Thread.Sleep(500);
            if (!Exists(status)) continue;
            var data = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(ReadSmall(status));
            long age = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - Convert.ToInt64(data["time"]);
            if (age < 0 || age > 45 ||
                !new[] { "waiting", "tun", "mixed", "direct", "unknown" }.Contains(data["network"] as string) ||
                !new[] { "taipei", "check", "unknown" }.Contains(data["timezone"] as string)) continue;
            if ((Processes() & Running.Monitor) != 0 && Watch(id).State == 4) return;
        }
        throw new Failure("等待 45 秒后仍未确认后台监测正常。");
    }

    static void Stop(string id)
    {
        dynamic job = Watch(id);
        if (job.State == 2 || job.State == 4) job.Stop(0);
        for (int i = 0; i < 40; i++)
        {
            int state = Watch(id).State;
            if (state != 2 && state != 4 && Processes() == Running.None)
            {
                scheduler.DeleteTask(TaskName, 0);
                return;
            }
            Thread.Sleep(500);
        }
        throw new Failure("程序仍在运行，未删除文件。请关闭程序再试。");
    }

    static void AddShortcut(string path, string id)
    {
        string temp = Path.Combine(Path.GetDirectoryName(path), "Haven-" + id + ".lnk");
        Require(!Exists(temp), "临时文件已存在。");
        dynamic link = shell.CreateShortcut(temp);
        link.TargetPath = Binary;
        link.WorkingDirectory = Install;
        link.Description = Owner + id;
        try { link.Save(); File.Move(temp, path); }
        finally { if (Exists(temp)) { Regular(temp); File.Delete(temp); } }
    }

    // People may delete or replace an icon themselves. Only remove the exact one that setup made.
    static void DropShortcut(string path, string id)
    {
        if (!Exists(path)) return;
        Regular(path);
        bool ours;
        try { dynamic link = shell.CreateShortcut(path); ours = link.Description == Owner + id && link.TargetPath == Binary; }
        catch (COMException) { ours = false; }
        if (ours) File.Delete(path);
    }

    static RegistryKey Machine() { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64); }

    // The entry under Settings > Apps.
    static bool Listed()
    {
        using (var root = Machine())
        using (var key = root.OpenSubKey(AppsKey)) return key != null;
    }

    static void ListApp(string id)
    {
        using (var root = Machine())
        using (var key = root.CreateSubKey(AppsKey))
        {
            key.SetValue("HavenInstall", id);
            key.SetValue("DisplayName", App);
            key.SetValue("DisplayVersion", Self.GetName().Version.ToString(3));
            key.SetValue("Publisher", "Celeste");
            key.SetValue("DisplayIcon", Binary);
            key.SetValue("InstallLocation", Install);
            key.SetValue("UninstallString", "\"" + Remover + "\"");
            key.SetValue("EstimatedSize", (int)(Entries.Where(name => Digests[name] != "-")
                         .Sum(name => new FileInfo(Path.Combine(Install, name)).Length) / 1024), RegistryValueKind.DWord);
            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
    }

    static void CheckListed(string id)
    {
        using (var root = Machine())
        using (var key = root.OpenSubKey(AppsKey))
            Require(key != null && (key.GetValue("HavenInstall") as string) == id, "系统的应用列表记录不匹配。");
    }

    static void Unlist(string id)
    {
        CheckListed(id);
        using (var root = Machine()) root.DeleteSubKey(AppsKey);
    }

    static string Installed()
    {
        Verify(Install, true);
        string id = ReadSmall(Receipt);
        Require(Regex.IsMatch(id, @"^[a-f0-9]{32}\z"), "安装记录无效。");
        Watch(id);
        CheckListed(id);
        StateFiles();
        return id;
    }

    static void Unpack(ZipArchive package, string name, string dest)
    {
        var entry = package.GetEntry(name);
        Require(entry != null, "安装程序内容不完整，请重新下载。");
        using (var output = new FileStream(dest, FileMode.CreateNew, FileAccess.Write))
        {
            try { using (var input = entry.Open()) input.CopyTo(output); }
            catch { output.Dispose(); File.Delete(dest); throw; }  // Nobody else knows about half a file.
        }
    }

    static void InstallApp()
    {
        stage = 20;
        Local(Desktop);
        stage = 21;
        Require(!Exists(Install) && !Exists(Shortcuts[0]) && !Listed() && Task() == null,
                "这台电脑上的 Claude Haven 不完整，或有同名文件，没有改动。请先用它原来的安装包卸载，再装这一版。");
        string id = Guid.NewGuid().ToString("N"), staging = Path.Combine(Programs, "Haven-" + id);
        int copied = 0;
        bool state = false, marked = false, registered = false, listed = false;
        var tools = new List<string>();
        var links = new List<string>();
        stage = 22;
        Require(!Exists(staging), "临时文件已存在。");
        Directory.CreateDirectory(staging, Permissions(false));
        try { Directory.Move(staging, Install); }
        catch { Directory.Delete(staging); throw; }
        try
        {
            using (var package = new ZipArchive(Self.GetManifestResourceStream("HavenPackage"), ZipArchiveMode.Read))
            {
                foreach (string name in Entries)
                {
                    string dest = Path.Combine(Install, name);
                    if (Digests[name] == "-") Directory.CreateDirectory(dest);
                    else Unpack(package, "app/" + name.Replace('\\', '/'), dest);
                    copied++;
                }
                stage = 23;
                Verify(Install, false);
                foreach (string path in new[] { GuardTool, Remover })
                {
                    Unpack(package, Path.GetFileName(path), path);
                    tools.Add(path);
                }
            }
            Directory.CreateDirectory(State, Permissions(true));
            state = true;
            using (var record = new FileStream(Receipt, FileMode.CreateNew, FileAccess.Write))
            {
                marked = true;
                record.Write(Encoding.ASCII.GetBytes(id), 0, id.Length);
            }
            stage = 24;
            Register(id);
            registered = true;
            stage = 25;
            Start(id);
            stage = 26;
            // Another tool may own a desktop icon of the same name. Keep it. The Start menu entry is enough.
            foreach (string path in Shortcuts) if (!Exists(path)) { AddShortcut(path, id); links.Add(path); }
            listed = true;
            ListApp(id);
            stage = 27;
            Installed();
        }
        catch
        {
            int failed = stage;
            stage = 28;
            if (listed) using (var root = Machine()) root.DeleteSubKey(AppsKey, false);
            foreach (string path in links) DropShortcut(path, id);
            if (registered) Stop(id);
            foreach (string path in tools) { Regular(path); File.Delete(path); }
            Clean(copied, state, marked);
            stage = failed;
            throw;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct UserInfo
    {
        public string Name, FullName, Description;
        public uint Flags;
        public IntPtr Sid;
    }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint NetUserGetInfo(string server, string account, uint level, out IntPtr buffer);
    [DllImport("netapi32.dll")]
    static extern uint NetApiBufferFree(IntPtr buffer);

    static bool AccountExists()
    {
        IntPtr buffer;
        uint result = NetUserGetInfo(null, Account, 23, out buffer);
        if (result == 2221) return false; // NERR_UserNotFound
        Require(result == 0, "无法读取本机专用账户。");
        try
        {
            var user = (UserInfo)Marshal.PtrToStructure(buffer, typeof(UserInfo));
            Require(user.Name == Account && user.Description == Comment && (user.Flags & 2) == 0,
                    "已有同名账户不符合条件，未更改该账户。");
            return true;
        }
        finally { NetApiBufferFree(buffer); }
    }

    // An earlier version that this setup can replace. v0.9.0 had the same receipt and task, but no Settings entry.
    static bool Updatable() { return Exists(Install) && Exists(Receipt) && Listed() == Exists(Remover); }

    static void WaitForWindow()
    {
        var timer = Stopwatch.StartNew();
        for (;;)
        {
            var running = Processes();
            bool open = (running & Running.Other) != 0;
            if (!open && (running & Running.Guard) == 0) return;
            if (timer.Elapsed.TotalSeconds < 15) { Thread.Sleep(250); continue; }  // A closed window needs a moment to end.
            throw new Failure(open ? "Claude Haven 窗口还开着。请关闭后再试一次。"
                                   : "专用保护进程仍在运行，没有改动程序文件。");
        }
    }

    // Set the old program aside whole, install, and put it back if anything goes wrong.
    static void UpdateApp()
    {
        stage = 50;
        Local(Install);
        string id = ReadSmall(Receipt);
        Require(Regex.IsMatch(id, @"^[a-f0-9]{32}\z"), "安装记录无效。");
        Watch(id);
        bool wasListed = Listed();
        var listing = new Dictionary<string, object>();
        if (wasListed)
        {
            CheckListed(id);
            using (var root = Machine())
            using (var key = root.OpenSubKey(AppsKey))
                foreach (string name in key.GetValueNames()) listing[name] = key.GetValue(name);
            Version old;
            Require(Version.TryParse(listing["DisplayVersion"] as string, out old)
                    && old <= new Version(Self.GetName().Version.ToString(3)), "已经装着更新的版本，没有改动。");
        }
        stage = 51;
        Require(!Exists(Path.Combine(Programs, "ClaudeHavenAccountGuard")), "专用账户保护开着。请先在旧版工具里撤销，再更新。");
        Require(!OwnsNetwork(id), "整机网络正由 Claude Haven 管理。请先在旧版工具里撤销，再更新。");
        stage = 55;
        if (!Exists(RecoveryFolder) || ForeignRecovery()) { ReplaceApp(id, wasListed, listing); return; }
        // Its settings, its history and the protection in force stay. The task belongs to one installation number.
        int paused = Run(Binary, "--recovery-pause", false);
        if (paused == 2 && Task(RecoveryTask) == null) { ReplaceApp(id, wasListed, listing); return; }  // No such part inside.
        try
        {
            Require(paused == 0,
                    "后台自动恢复停不下来，没有改动程序文件。请用当时开启它的管理员账户更新。");
            ReplaceApp(id, wasListed, listing);
        }
        catch
        {
            if (!ResumeRecovery()) notice = "后台自动恢复现在没有运行，设置还在。请打开 Claude Haven 再开启一次。";
            throw;
        }
        stage = 56;
        Require(ResumeRecovery(), "程序已经更新好，但后台自动恢复没有重新启动。设置还在，请打开 Claude Haven 再开启一次。");
    }

    static void ReplaceApp(string id, bool wasListed, Dictionary<string, object> listing)
    {
        stage = 42;
        WaitForWindow();
        stage = 52;
        string aside = Path.Combine(Programs, "Haven-" + Guid.NewGuid().ToString("N"));
        var links = Shortcuts.Where(Exists).ToList();
        Stop(id);
        bool moved = false;
        try
        {
            Directory.Move(Install, aside);
            moved = true;
            foreach (string path in links) DropShortcut(path, id);
            if (wasListed) Unlist(id);
            InstallApp();
        }
        catch
        {
            int failed = stage;
            stage = 53;
            if (moved) Directory.Move(aside, Install);
            if (wasListed && !Listed()) using (var root = Machine())
            using (var key = root.CreateSubKey(AppsKey))
                foreach (var item in listing) key.SetValue(item.Key, item.Value);
            foreach (string path in links) if (!Exists(path)) AddShortcut(path, id);
            Register(id);
            Watch(id).Run(null);
            stage = failed;
            throw;
        }
        stage = 54;
        // Someone who removed the desktop icon does not want it back.
        if (wasListed && !links.Contains(Shortcuts[1])) DropShortcut(Shortcuts[1], ReadSmall(Receipt));
        try { DeleteTree(aside); }
        catch (Exception e)
        {
            Left("旧版的文件没有删干净，还在 " + aside + "，可以自己删掉。新版不受影响。", e);
        }
    }

    static void Left(string text, Exception error)
    {
        notice += text + "（0x" + error.HResult.ToString("X8") + "）";
    }

    static void DeleteTree(string folder)
    {
        Local(folder);
        foreach (string path in Directory.GetDirectories(folder)) DeleteTree(path);
        foreach (string path in Directory.GetFiles(folder)) File.Delete(path);
        Directory.Delete(folder);
    }

    static int Run(string path, string args, bool console)
    {
        var info = new ProcessStartInfo(path, args) {
            WorkingDirectory = Path.GetDirectoryName(path), UseShellExecute = console
        };
        using (var child = Process.Start(info))
        {
            child.WaitForExit();
            return child.ExitCode;
        }
    }

    static void Guard()
    {
        stage = 30;
        Require(!quiet, "专用保护需要本人确认。");
        if (!Confirm("要启用 Claude 专用保护吗？只限制专用账户联网，需要配置本机代理。请先注销专用账户。")) return;
        Installed();
        stage = 31;
        if (!AccountExists())
        {
            if (!Confirm("新建标准账户 HavenProtected？请在 Windows 控制台输入两次新账户密码。"
                         + "卸载后会保留这个账户。选「否」只保留基础监测。")) return;
            // net.exe prompts in its own console. No password enters this process.
            Require(Run(Path.Combine(Environment.SystemDirectory, "net.exe"),
                        "user " + Account + " * /add \"/comment:" + Comment + "\"", true) == 0 && AccountExists(),
                    "未能创建专用账户。基础监测仍可用。");
        }
        stage = 32;
        Installed();
        int result = Run(Binary, "--guard-install", false);
        Require(result == 0 || result == 2, "专用保护未完成。请先核对配置，基础监测仍可用。");
    }

    // A whole-computer network profile belongs to this copy only if it carries this receipt.
    static bool OwnsNetwork(string id)
    {
        string folder = Path.Combine(Programs, "Claude Haven Network");
        if (!Exists(folder)) return false;
        Local(folder);
        var data = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
            ReadSmall(Path.Combine(folder, "receipt.json"), 32768));
        return data["id"] as string == id;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileEx(string source, string target, int flags);

    static void DeleteTools(string id)
    {
        if (Exists(GuardTool)) { Regular(GuardTool); File.Delete(GuardTool); }
        if (!Exists(Remover)) return;
        Regular(Remover);
        if (!Remover.Equals(Self.Location, StringComparison.OrdinalIgnoreCase)) { File.Delete(Remover); return; }
        // Windows cannot delete a running program, but can move it out of the folder.
        string leftover = Path.Combine(Programs, "Haven-" + id + ".exe");
        File.Move(Remover, leftover);
        MoveFileEx(leftover, null, 4); // MOVEFILE_DELAY_UNTIL_REBOOT
    }

    // What the window itself wrote for this person: one startup entry and one small file. Backups stay.
    static void ForgetChoices()
    {
        try
        {
            using (var run = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
            {
                var value = run == null ? null : run.GetValue("Claude Haven") as string;
                if (value != null && value.StartsWith("\"" + Binary + "\"", StringComparison.OrdinalIgnoreCase))
                    run.DeleteValue("Claude Haven", false);
            }
        }
        catch (Exception e) { Left("开机自动检查的启动项没有删掉，请在任务管理器的「启动应用」里关掉 Claude Haven。", e); }
        try
        {
            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Claude Haven");
            string file = Path.Combine(folder, "state.json");
            if (!Exists(file)) return;
            Local(folder); Regular(file);
            File.Delete(file);
            if (!Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
        }
        catch (Exception e) { Left("你在界面里的选择记录没有删掉，还在本机应用数据的 Claude Haven 文件夹里。", e); }
    }

    static void RemoveApp()
    {
        stage = 40;
        string id = Installed();
        string guard = Path.Combine(Programs, "ClaudeHavenAccountGuard");
        if (Exists(guard))
        {
            Local(guard);
            string marker = Path.Combine(guard, "desktop.install");
            if (Exists(marker))
            {
                stage = 41;
                Regular(marker);
                Require(!quiet, "移除专用保护需要本人确认。");
                Require(Run(Binary, "--guard-remove", false) == 0 && !Exists(marker),
                        "专用保护尚未移除，已保留程序和基础监测。");
            }
        }
        stage = 46;
        RemoveRecovery();  // First, because it can hold the whole computer offline.
        if (OwnsNetwork(id))
        {
            stage = 45;
            Require(!quiet, "撤销整机网络需要本人确认。");
            Require(Run(Binary, "--network-undo", false) == 0 && !OwnsNetwork(id),
                    "整机网络设置尚未撤销，已保留程序。请用当时配置它的管理员账户再试。");
        }
        stage = 42;
        WaitForWindow();
        Require(Installed() == id, "安装记录发生变化。");
        stage = 43;
        Stop(id);
        stage = 44;
        foreach (string path in Shortcuts) DropShortcut(path, id);
        DeleteTools(id);
        Clean(Entries.Count, true, true);
        Unlist(id);
        ForgetChoices();
        Require(!Exists(Install) && !Listed() && Task() == null, "卸载结果尚未确认。");
    }

    static void Connect()
    {
        engine = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
        engine.Connect();
        scheduler = engine.GetFolder("\\");
        shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
    }

    // The window only shows that something is happening. It cannot be closed half way.
    static void Work(string text, Action action)
    {
        if (quiet) { Connect(); action(); return; }
        Exception failure = null;
        using (var form = new Form { Text = App, ClientSize = new Size(400, 104), MaximizeBox = false, MinimizeBox = false,
                                     ControlBox = false, FormBorderStyle = FormBorderStyle.FixedDialog,
                                     StartPosition = FormStartPosition.CenterScreen })
        {
            form.Controls.Add(new Label { Text = text, AutoSize = true, Location = new Point(22, 22) });
            form.Controls.Add(new ProgressBar { Style = ProgressBarStyle.Marquee, Bounds = new Rectangle(22, 56, 356, 20) });
            var worker = new Thread(() =>
            {
                try { Connect(); action(); }
                catch (Exception error) { failure = error; }
                finally { form.BeginInvoke(new Action(form.Dispose)); }
            });
            worker.SetApartmentState(ApartmentState.STA);
            form.Shown += (sender, e) => worker.Start();
            Application.Run(form);
        }
        if (failure != null) ExceptionDispatchInfo.Capture(failure).Throw();
    }

    [DllImport("shell32.dll")]
    static extern void SHChangeNotify(int what, uint flags, IntPtr item1, IntPtr item2);

    // Setup is elevated. Let the desktop's own Explorer open the application as the ordinary user.
    static void OpenApp()
    {
        try
        {
            string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            using (Process.Start(explorer, "\"" + Shortcuts[0] + "\"")) {}
        }
        catch (Exception) { MessageBox.Show("已经装好。请双击桌面上的 Claude Haven 打开。", App); }
    }

    static void Say(string line)
    {
        using (var log = new StreamWriter(Console.OpenStandardError(), new UTF8Encoding(false))) log.WriteLine(line);
    }

    [STAThread]
    static int Main(string[] args)
    {
        quiet = args.Length != 0;
        try
        {
            Require(!quiet || (args.Length == 1 && args[0] == "--non-interactive"), "参数无效。");
            Require(Environment.Is64BitProcess && new WindowsPrincipal(WindowsIdentity.GetCurrent())
                    .IsInRole(WindowsBuiltInRole.Administrator), "需要 64 位 Windows 和管理员权限。");
            Directory.SetCurrentDirectory(Environment.SystemDirectory);
            Environment.SetEnvironmentVariable("PATH", Environment.SystemDirectory);
#if !INSTALL
            // The installer carries everything inside itself, so a download folder is fine.
            Local(Path.GetDirectoryName(Self.Location));
            Regular(Self.Location);
#endif
            Local(Programs);
            Local(Menu);
            LoadInventory();
            Application.EnableVisualStyles();
            stage = 11;
#if INSTALL
            bool update = Updatable();
            if (!quiet && !Confirm(update
                    ? "这台电脑已经装过 Claude Haven。要更新到这一版吗？\n\n"
                      + "你的选择和备份都会留着。中途失败会换回原来的版本。网络不会断。"
                    : "要在这台电脑上安装 Claude Haven 吗？\n\n"
                      + "会装好 Claude Haven，并在开机时检查网络状态。不改代理、路由、时区和防火墙，网络不会断。\n"
                      + "中途失败会自动撤回。以后可在「设置 > 应用」里卸载。")) return 0;
            Work(update ? "正在更新，请稍候…" : "正在安装，请稍候…", update ? (Action)UpdateApp : InstallApp);
            // Explorer can keep showing the icon of an earlier version at the same path.
            SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero);
            if (!quiet) OpenApp();
#elif REMOVE
            if (!quiet && !Confirm("要卸载 Claude Haven 吗？\n\n由它配置的专用保护、防泄漏、自动恢复和整机网络会一并撤销，"
                                 + "请先注销专用账户。你的代理软件、账户和个人文件都会保留。")) return 0;
            Work("正在卸载，请稍候…", RemoveApp);
            if (!quiet) MessageBox.Show("已卸载 Claude Haven。", App);
#elif GUARD
            Connect();
            Guard();
#else
#error A fixed action is required.
#endif
            if (notice != null)
            {
                if (quiet) Say("Claude Haven " + stage + " " + notice);
                else MessageBox.Show(notice, App, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            return 0;
        }
        catch (Exception error)
        {
            string code = stage + "/0x" + error.GetBaseException().HResult.ToString("X8");
            string detail = (error is Failure ? error.Message : "请核对原安装包、文件权限和系统策略。") + notice;
            if (quiet)
            {
                Say("Claude Haven " + code + " " + error.GetType().Name + " "
                    + (error is ManagementException ? ((ManagementException)error).ErrorCode + " " : "") + detail);
            }
            else MessageBox.Show("操作未完成（" + code + "）。" + detail, App, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return stage;
        }
    }
}
