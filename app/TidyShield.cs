// TidyShield window: shows ui\ in WebView2 and runs tools\app\Engine.ps1, one process per command.
// Compiled by build.ps1 with the C# 5 compiler that is part of Windows. The page can only call the commands below.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("TidyShield")]
[assembly: AssemblyProduct("TidyShield")]
[assembly: AssemblyCompany("Muntasir Joarder")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Muntasir Joarder. MIT License.")]

static class Program
{
    public static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 100 };
    public static readonly string AppDir = AppDomain.CurrentDomain.BaseDirectory;
    public static string DataDir;

    [STAThread]
    static int Main(string[] args)
    {
        // user-level settings must not steer this elevated program or its browser part
        foreach (string v in new[] { "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_USER_DATA_FOLDER", "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "WEBVIEW2_CHANNEL_SEARCH_KIND" })
            Environment.SetEnvironmentVariable(v, null);
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        try { DataDir = Data.Prepare(); }
        catch (Exception x) { if (args.Length == 0) MessageBox.Show("TidyShield can't use its data folder.\n\n" + x.Message, "TidyShield", MessageBoxButtons.OK, MessageBoxIcon.Error); return 1; }

        if (args.Length == 2 && args[0] == "--schedule") { Dictionary<string, object> r = Engine.RunAndWait("Schedule", new Dictionary<string, object> { { "every", args[1] } }); return Equals(r["ok"], true) ? 0 : 1; }
        if (args.Length == 1 && args[0] == "--background") { Background.Run(); return 0; }

        bool first;
        string name = "Local\\TidyShieldWindow";
#if TEST
        name += "Test";   // so it can run next to the installed app
#endif
        using (Mutex one = new Mutex(true, name, out first))
        {
            if (!first) { ShowOther(); return 0; }
            Application.Run(new MainForm());
        }
        return 0;
    }
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
    static void ShowOther()
    {
        foreach (Process p in Process.GetProcessesByName(Process.GetCurrentProcess().ProcessName))
            if (p.Id != Process.GetCurrentProcess().Id && p.MainWindowHandle != IntPtr.Zero) { ShowWindow(p.MainWindowHandle, 9); SetForegroundWindow(p.MainWindowHandle); }
    }
    // through Explorer, so pages and reports open with the user's normal rights
    public static void OpenAsUser(string target) { Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), target) { UseShellExecute = false }); }
    public static Icon AppIcon() { return Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
}

// C:\ProgramData\TidyShield: only administrators can write, because the engine acts on what is in it (undo records, block list)
static class Data
{
    public static string Prepare()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "TidyShield");
#if TEST
        dir = Environment.GetEnvironmentVariable("TIDYSHIELD_DATA");
#endif
        SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        if (Directory.Exists(dir))
        {
            // any account can create folders in ProgramData: one made by somebody else could hold planted files
            IdentityReference owner = Directory.GetAccessControl(dir).GetOwner(typeof(SecurityIdentifier));
            bool link = (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0;
            if (link || !(owner.Equals(admins) || owner.Equals(system))) Directory.Move(dir, dir + ".untrusted-" + DateTime.Now.ToString("yyyyMMddHHmmss"));
        }
        DirectorySecurity s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false); s.SetOwner(admins);
        InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        s.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));   // to open reports in the browser
        // files made later belong to the user, and an owner may normally change the permissions: not here
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-3-4"), FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
        if (Directory.Exists(dir)) Directory.SetAccessControl(dir, s); else Directory.CreateDirectory(dir, s);
        return dir;
    }
    // someone without admin rights starts the app with another account's password: user settings are then that account's, not theirs
    public static readonly WindowsIdentity Other = FindOther();
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    static WindowsIdentity FindOther()
    {
        int here = Process.GetCurrentProcess().SessionId; IntPtr t;
        foreach (Process p in Process.GetProcessesByName("explorer"))
            try { if (p.SessionId != here || !OpenProcessToken(p.Handle, 10, out t)) continue; WindowsIdentity w = new WindowsIdentity(t); CloseHandle(t); return w.User.Equals(WindowsIdentity.GetCurrent().User) ? null : w; } catch (Exception x) { Debug.WriteLine(x.Message); }
        return null;
    }
    public static string Read(string name) { string p = Path.Combine(Program.DataDir, name + ".json"); return File.Exists(p) ? File.ReadAllText(p, Encoding.UTF8) : null; }
    public static Dictionary<string, object> Parse(string name)
    {
        try { string t = Read(name); return t == null ? null : Program.Json.DeserializeObject(t) as Dictionary<string, object>; } catch (Exception) { return null; }   // damaged file: treated as missing
    }
    public static void Write(string name, string text)
    {
        string p = Path.Combine(Program.DataDir, name + ".json"), n = p + ".new";
        File.WriteAllText(n, text, new UTF8Encoding(false));
        if (File.Exists(p)) File.Replace(n, p, null); else File.Move(n, p);
    }
    static readonly object LogLock = new object();
    public static void Log(string line)
    {
        try { lock (LogLock) File.AppendAllText(Path.Combine(Program.DataDir, "log-" + DateTime.Now.ToString("yyyy-MM") + ".txt"), DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + line + "\r\n", Encoding.UTF8); } catch (IOException) { }
    }
}

// the user's own NVD key: encrypted for this Windows account, and given to the scan through its environment, never on a command line
static class NvdKey
{
    static string FileName { get { return Path.Combine(Program.DataDir, "nvd.key"); } }
    public static string Get() { try { return File.Exists(FileName) ? Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(FileName), null, DataProtectionScope.CurrentUser)) : ""; } catch (CryptographicException) { return ""; } }
    public static string Where() { return Get() != "" ? "app" : string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NVD_API_KEY", EnvironmentVariableTarget.User)) ? "" : "windows"; }
    public static Dictionary<string, object> Set(string key)
    {
        if (key == "") { File.Delete(FileName); return MainForm.Ok(true, ""); }
        if (!Regex.IsMatch(key, "^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")) return MainForm.Ok(false, "That doesn't look like a key. It has 36 characters, like 1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f.");
        string note = "";
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            HttpWebRequest q = (HttpWebRequest)WebRequest.Create("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228");
            q.Headers["apiKey"] = key; q.UserAgent = "TidyShield"; q.Timeout = 30000; q.AllowAutoRedirect = false; using (q.GetResponse()) { }
        }
        catch (WebException x)
        {
            HttpWebResponse r = x.Response as HttpWebResponse;
            if (r != null && (r.Headers["message"] ?? "").IndexOf("apiKey", StringComparison.OrdinalIgnoreCase) >= 0) return MainForm.Ok(false, "NVD doesn't accept this key. Copy it again, and check that you opened the link in NVD's email.");
            note = "Saved, but NVD could not be reached to check it.";
        }
        File.WriteAllBytes(FileName, ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser)); return MainForm.Ok(true, note);
    }
}

class Engine
{
    static readonly HashSet<string> Commands = new HashSet<string> { "Scan", "Space", "Speed", "Backup", "Fix", "Undo", "Update", "Uninstall", "Clean", "Move", "StartOff", "StartOn", "Net", "Block", "Unblock", "DeepScan", "Restart", "Schedule", "Prune" };
    public Process Proc; public string Name; public Dictionary<string, object> Result;
    public bool ReadOnly { get { return Name == "Scan" || Name == "Space" || Name == "Speed"; } }

    // readable on purpose: security tools should see what is asked. Windows' own quoting keeps it one literal value; JSON never ends in a backslash
    static string Quote(string json) { return "\"" + Regex.Replace(json, "(\\\\*)\"", "$1$1\\\"") + "\""; }
    public static Engine Start(string name, object args, Action<object> progress, Action<Engine> done)
    {
        if (!Commands.Contains(name)) throw new ArgumentException("Unknown command");
        string win = Environment.GetFolderPath(Environment.SpecialFolder.System), ps = Path.Combine(win, @"WindowsPowerShell\v1.0\powershell.exe");
        string script = Path.Combine(Program.AppDir, @"tools\app\Engine.ps1");
        ProcessStartInfo i = new ProcessStartInfo(ps, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + script + "\" -Cmd " + name + " -ArgsJson " + Quote(Program.Json.Serialize(args ?? new object())) + " -DataDir \"" + Program.DataDir + "\" -Exe \"" + Application.ExecutablePath + "\"");
        i.UseShellExecute = false; i.CreateNoWindow = true; i.RedirectStandardOutput = true; i.RedirectStandardError = true; i.StandardOutputEncoding = Encoding.UTF8; i.WorkingDirectory = win;
        // modules only from places that need admin rights to change
        i.EnvironmentVariables["PSModulePath"] = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"WindowsPowerShell\Modules") + ";" + Path.Combine(win, @"WindowsPowerShell\v1.0\Modules");
        if (name == "Scan" && NvdKey.Get() != "") i.EnvironmentVariables["NVD_API_KEY"] = NvdKey.Get();
        Engine e = new Engine { Name = name, Proc = new Process { StartInfo = i, EnableRaisingEvents = true } };
        Data.Log("START " + name);
        e.Proc.OutputDataReceived += delegate(object s, DataReceivedEventArgs d)
        {
            if (d.Data == null) return;
            if (d.Data.StartsWith("@@P ")) { if (progress != null) progress(Program.Json.DeserializeObject(d.Data.Substring(4))); }
            else if (d.Data.StartsWith("@@R ")) e.Result = Program.Json.DeserializeObject(d.Data.Substring(4)) as Dictionary<string, object>;
            else if (d.Data.Trim().Length > 0) Data.Log("  " + d.Data);
        };
        e.Proc.ErrorDataReceived += delegate(object s, DataReceivedEventArgs d) { if (!string.IsNullOrWhiteSpace(d.Data)) Data.Log("  ! " + d.Data); };
        e.Proc.Start(); e.Proc.BeginOutputReadLine(); e.Proc.BeginErrorReadLine();
        ThreadPool.QueueUserWorkItem(delegate
        {
            e.Proc.WaitForExit();
            if (e.Result == null) e.Result = new Dictionary<string, object> { { "ok", false }, { "text", "It stopped before it finished." } };
            Data.Log("END " + name + " ok=" + e.Result["ok"]); done(e);
        });
        return e;
    }
    public static Dictionary<string, object> RunAndWait(string name, object args)
    {
        using (ManualResetEvent w = new ManualResetEvent(false)) { Dictionary<string, object> r = null; Start(name, args, null, delegate(Engine e) { r = e.Result; w.Set(); }); w.WaitOne(); return r; }
    }
    public void KillTree()
    {
        try { using (Process k = Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "taskkill.exe"), "/PID " + Proc.Id + " /T /F") { UseShellExecute = false, CreateNoWindow = true })) k.WaitForExit(10000); } catch (Exception x) { Data.Log("stop failed: " + x.Message); }
    }
}

// the scheduled scan: looks only, then shows at most one message
static class Background
{
    static Dictionary<string, object> Map(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null; }
    static bool Flag(Dictionary<string, object> d, string k, bool def) { object v; return d != null && d.TryGetValue(k, out v) && v is bool ? (bool)v : def; }
    public static void Run()
    {
        Dictionary<string, object> state = Data.Parse("state"), set = Map(state, "set");
        Dictionary<string, object> r = Engine.RunAndWait("Scan", new Dictionary<string, object> { { "online", Flag(set, "online", false) } });
        if (!Equals(r["ok"], true)) return;
        string text = Message(Data.Parse("scan"), state, set); if (text == null) return;
        using (NotifyIcon n = new NotifyIcon { Icon = Program.AppIcon(), Text = "TidyShield", Visible = true })
        {
            System.Windows.Forms.Timer t = new System.Windows.Forms.Timer { Interval = 30000 }; t.Tick += delegate { Application.ExitThread(); }; t.Start();
            EventHandler open = delegate { Process.Start(new ProcessStartInfo(Application.ExecutablePath) { UseShellExecute = false }); Application.ExitThread(); };
            n.BalloonTipClicked += open; n.Click += open;
            n.ShowBalloonTip(15000, "TidyShield", text, ToolTipIcon.Info); Application.Run();
        }
    }
    public static string Message(Dictionary<string, object> scan, Dictionary<string, object> state, Dictionary<string, object> set)
    {
        Dictionary<string, object> ignored = Map(state, "ignored"), known = Map(state, "known"), blocked = Map(state, "blocked");
        foreach (object o in (object[])scan["signs"]) { Dictionary<string, object> s = (Dictionary<string, object>)o; string fp = (string)s["fp"]; if (Flag(s, "strong", false) && !(known != null && known.ContainsKey(fp)) && !(blocked != null && blocked.ContainsKey(fp))) return "Something on this PC needs a look now. Click to open TidyShield."; }
        List<string> parts = new List<string>(); int n = 0;
        foreach (object o in (object[])scan["items"]) if (ignored == null || !ignored.ContainsKey((string)((Dictionary<string, object>)o)["id"])) n++;
        if (n > 0 && Flag(set, "tell", true)) parts.Add("The scan found " + n + (n == 1 ? " thing" : " things") + " to do.");
        object lowRaw; int low = 15; if (set != null && set.TryGetValue("low", out lowRaw)) int.TryParse(Convert.ToString(lowRaw), out low);
        DriveInfo c = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory));
        if (100.0 * c.AvailableFreeSpace / c.TotalSize < low) parts.Add("Drive " + c.Name.TrimEnd('\\') + " is nearly full.");
        return parts.Count == 0 ? null : string.Join(" ", parts.ToArray()) + " Click to open TidyShield.";
    }
}

class MainForm : Form
{
    const string Origin = "https://app.tidyshield/";
    // the page asks for a key, never for an address
    static readonly Dictionary<string, string> Pages = new Dictionary<string, string> {
        { "encryption", "ms-settings:deviceencryption" }, { "accounts", "ms-settings:otherusers" }, { "security", "windowsdefender:" }, { "network", "ms-settings:network" },
        { "update", "ms-settings:windowsupdate" }, { "store", "ms-windows-store:" }, { "signin", "ms-settings:signinoptions" }, { "nvd", "https://nvd.nist.gov/developers/request-an-api-key" },
        { "source", "https://github.com/muntasirjoarder/tidyshield" }, { "releases", "https://github.com/muntasirjoarder/tidyshield/releases" }, { "latest", "https://github.com/muntasirjoarder/tidyshield/releases/latest" }, { "issues", "https://github.com/muntasirjoarder/tidyshield/issues" } };
    // {0} = the text, {1} = the link. Same rule for sharing: the page picks a site by name, and only the person presses Post there
    static readonly Dictionary<string, string> Sites = new Dictionary<string, string> {
        { "whatsapp", "https://wa.me/?text={0}%0A{1}" }, { "facebook", "https://www.facebook.com/sharer/sharer.php?u={1}" }, { "x", "https://x.com/intent/post?text={0}%0A{1}" }, { "reddit", "https://www.reddit.com/submit?url={1}&title={0}" } };
    readonly WebView2 web = new WebView2 { Dock = DockStyle.Fill, DefaultBackgroundColor = Color.FromArgb(13, 68, 81) };
    Engine running; bool closing;

    public MainForm()
    {
        Text = "TidyShield"; Icon = Program.AppIcon(); BackColor = Color.FromArgb(13, 68, 81); AutoScaleMode = AutoScaleMode.Dpi; StartPosition = FormStartPosition.CenterScreen;
        float z = CreateGraphics().DpiX / 96f; Rectangle a = Screen.PrimaryScreen.WorkingArea;
        MinimumSize = new Size((int)Math.Min(720 * z, a.Width), (int)Math.Min(560 * z, a.Height)); Size = new Size((int)Math.Min(1240 * z, a.Width), (int)Math.Min(840 * z, a.Height));
        Controls.Add(web); Load += delegate { Init(); };
    }
    async void Init()
    {
        try
        {
            CoreWebView2EnvironmentOptions o = new CoreWebView2EnvironmentOptions();
            // the browser part runs without admin rights, so it can't write to DataDir. Only its cache is here: nothing the engine trusts
            string cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TidyShield");
#if TEST
            cache = Program.DataDir + "-web";
            o.AdditionalBrowserArguments = "--remote-debugging-port=9333";
#endif
            CoreWebView2Environment env = await CoreWebView2Environment.CreateAsync(null, cache, o);
            await web.EnsureCoreWebView2Async(env);
        }
        catch (WebView2RuntimeNotFoundException)
        {
            if (MessageBox.Show(this, "TidyShield needs Microsoft Edge WebView2, which is missing on this PC.\n\nOpen Microsoft's download page?", "TidyShield", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes) Program.OpenAsUser("https://go.microsoft.com/fwlink/p/?LinkId=2124703");
            Close(); return;
        }
        catch (Exception x) { MessageBox.Show(this, "The window could not start.\n\n" + x.Message, "TidyShield", MessageBoxButtons.OK, MessageBoxIcon.Error); Close(); return; }
        CoreWebView2 c = web.CoreWebView2; CoreWebView2Settings s = c.Settings;
        s.AreDefaultContextMenusEnabled = false; s.AreDevToolsEnabled = false; s.IsStatusBarEnabled = false; s.AreHostObjectsAllowed = false; s.IsGeneralAutofillEnabled = false; s.IsPasswordAutosaveEnabled = false; s.AreBrowserAcceleratorKeysEnabled = false;
        c.SetVirtualHostNameToFolderMapping("app.tidyshield", Path.Combine(Program.AppDir, "ui"), CoreWebView2HostResourceAccessKind.Deny);
        c.NavigationStarting += delegate(object _, CoreWebView2NavigationStartingEventArgs n) { if (!n.Uri.StartsWith(Origin, StringComparison.Ordinal)) n.Cancel = true; };
        c.FrameNavigationStarting += delegate(object _, CoreWebView2NavigationStartingEventArgs n) { n.Cancel = true; };
        c.NewWindowRequested += delegate(object _, CoreWebView2NewWindowRequestedEventArgs n) { n.Handled = true; };
        c.PermissionRequested += delegate(object _, CoreWebView2PermissionRequestedEventArgs n) { n.State = CoreWebView2PermissionState.Deny; };
        c.DownloadStarting += delegate(object _, CoreWebView2DownloadStartingEventArgs n) { n.Cancel = true; };
        c.ProcessFailed += delegate(object _, CoreWebView2ProcessFailedEventArgs n) { Data.Log("browser part failed: " + n.ProcessFailedKind); if (n.ProcessFailedKind == CoreWebView2ProcessFailedKind.RenderProcessExited && running == null) c.Reload(); };
        c.WebMessageReceived += OnMessage;
        c.Navigate(Origin + "index.html");
    }

    public static Dictionary<string, object> Ok(bool ok, string text) { return new Dictionary<string, object> { { "ok", ok }, { "text", text } }; }
    void Post(object id, string kind, object value) { web.CoreWebView2.PostWebMessageAsJson(Program.Json.Serialize(new Dictionary<string, object> { { "id", id }, { kind, value } })); }
    void OnUi(Action a) { try { if (!IsDisposed) BeginInvoke(a); } catch (InvalidOperationException) { } }

    void OnMessage(object sender, CoreWebView2WebMessageReceivedEventArgs ev)
    {
        if (!ev.Source.StartsWith(Origin, StringComparison.Ordinal)) return;
        object id = null;
        try
        {
            Dictionary<string, object> m = (Dictionary<string, object>)Program.Json.DeserializeObject(ev.WebMessageAsJson), a = m["args"] as Dictionary<string, object>; id = m["id"];
            switch ((string)m["cmd"])
            {
                case "engine": RunEngine(id, (string)a["name"], a["args"]); break;
                case "cancelScan": if (running != null && running.Name == "Scan") running.KillTree(); Post(id, "result", Ok(true, "")); break;
                case "load": Post(id, "result", LoadAll()); break;
                case "save": Program.Json.DeserializeObject((string)a["text"]); Data.Write("state", (string)a["text"]); Post(id, "result", Ok(true, "")); break;
                case "open": Program.OpenAsUser(Pages[(string)a["key"]]); Post(id, "result", Ok(true, "")); break;
                case "nvdKey":
                    string key = ((string)a["text"]).Trim();
                    ThreadPool.QueueUserWorkItem(delegate { Dictionary<string, object> r; try { r = NvdKey.Set(key); } catch (Exception x) { r = Ok(false, x.Message); } OnUi(delegate { Post(id, "result", r); }); }); break;
                case "checkUpdate":
                    ThreadPool.QueueUserWorkItem(delegate { Dictionary<string, object> r; try { r = CheckUpdate(); } catch (Exception x) { Data.Log("update check failed: " + x.Message); r = Ok(false, "GitHub could not be reached. Check your internet connection and try again."); } OnUi(delegate { Post(id, "result", r); }); }); break;
                case "reveal": Reveal((string)a["path"]); Post(id, "result", Ok(true, "")); break;
                case "report": Post(id, "result", Report((string)a["file"])); break;
                case "saveFile": Post(id, "result", SaveFile((string)a["name"], (string)a["text"])); break;
                case "share": Post(id, "result", Share((string)a["site"], (string)a["text"])); break;
                case "describe": Post(id, "result", Ok(true, Describe((string)a["text"]))); break;
                case "issue": Post(id, "result", Issue((string)a["text"])); break;
                case "copy": Clipboard.SetText((string)a["text"]); Post(id, "result", Ok(true, "")); break;
                case "savePicture": Post(id, "result", SavePicture((string)a["png"])); break;
                default: throw new ArgumentException("Unknown request");
            }
        }
        catch (Exception x) { Data.Log("request failed: " + x.Message); if (id != null) Post(id, "result", Ok(false, x.Message)); }
    }
    void RunEngine(object id, string name, object args)
    {
        if (closing) { Post(id, "result", Ok(false, "TidyShield is closing.")); return; }
        if (running != null) { Post(id, "result", Ok(false, "TidyShield is busy with something else.")); return; }
        running = Engine.Start(name, args, delegate(object p) { OnUi(delegate { Post(id, "progress", p); }); }, delegate(Engine e) { OnUi(delegate { running = null; Post(id, "result", e.Result); if (closing) Close(); }); });
    }
    static object LoadAll()
    {
        Dictionary<string, object> r = new Dictionary<string, object>(); foreach (string n in new[] { "state", "scan", "space", "speed" }) r[n] = Data.Parse(n);
        Dictionary<string, object> s = Data.Parse("schedule"); r["other"] = Data.Other == null ? null : new[] { WindowsIdentity.GetCurrent().Name, Data.Other.Name }; r["nvd"] = NvdKey.Where(); r["every"] = s == null ? "never" : s["every"]; r["net"] = Data.Read("net") != null;
        r["version"] = Assembly.GetExecutingAssembly().GetName().Version.ToString(3); r["boot"] = DateTime.UtcNow.AddMilliseconds(-(double)GetTickCount64()).ToString("o"); return r;
    }
    [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
    static void Reveal(string path)
    {
        Dictionary<string, object> s = Data.Parse("space");
        foreach (object b in (object[])s["big"]) if ((string)((Dictionary<string, object>)b)["path"] == path && File.Exists(path)) { Program.OpenAsUser("/select,\"" + path + "\""); return; }
        throw new FileNotFoundException("That file is no longer there.");
    }
    static object Report(string file)
    {
        if (!Regex.IsMatch(file, @"^AttackSurface-[\w-]+\.html$")) return Ok(false, "Unknown report.");
        string p = Path.Combine(Program.DataDir, "reports", file); if (!File.Exists(p)) return Ok(false, "It was deleted with older history.");
        Program.OpenAsUser("\"" + p + "\""); return Ok(true, "");
    }
    object SaveFile(string name, string text)
    {
        using (SaveFileDialog d = new SaveFileDialog { FileName = name, Filter = "Text file|*.txt", DefaultExt = "txt", InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments) })
        { if (d.ShowDialog(this) != DialogResult.OK) return Ok(false, ""); File.WriteAllText(d.FileName, text, new UTF8Encoding(true)); return Ok(true, ""); }
    }
    // only asks for the newest version number. The person downloads and installs it: this program never runs a downloaded file
    static Dictionary<string, object> CheckUpdate()
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        HttpWebRequest q = (HttpWebRequest)WebRequest.Create("https://api.github.com/repos/muntasirjoarder/tidyshield/releases/latest");
        q.UserAgent = "TidyShield"; q.Accept = "application/vnd.github+json"; q.Timeout = 15000; q.AllowAutoRedirect = false;
        string text; using (WebResponse w = q.GetResponse()) using (StreamReader s = new StreamReader(w.GetResponseStream(), Encoding.UTF8)) text = s.ReadToEnd();
        Match m = Regex.Match((string)((Dictionary<string, object>)Program.Json.DeserializeObject(text))["tag_name"], @"^v(\d{1,5}\.\d{1,5}\.\d{1,5})$"); if (!m.Success) throw new FormatException("unexpected version");
        Dictionary<string, object> r = Ok(true, m.Groups[1].Value); r["newer"] = new Version(m.Groups[1].Value + ".0") > Assembly.GetExecutingAssembly().GetName().Version; return r;
    }
    static object Share(string site, string text)
    {
        string link = Pages["source"], url = string.Format(Sites[site], Uri.EscapeDataString(text.Replace(link, "").Trim()), Uri.EscapeDataString(link));
        if (url.Length > 2000) return Ok(false, "The text is too long to send this way. Make it shorter, or use Copy text.");   // Windows opens addresses of up to 2083 characters
        if (site == "facebook") Clipboard.SetText(text);   // Facebook takes only the link
        Program.OpenAsUser("\"" + url + "\""); return Ok(true, "");
    }
    // a problem report is public: take out who and which PC this is, and add the versions
    static string Describe(string text)
    {
        text = Regex.Replace(text, @"([a-z]:\\users\\)[^\\/:*?""<>|\r\n]+", "$1(name)", RegexOptions.IgnoreCase);
        text = Regex.Replace(text, @"S-1-5-21-[\d-]+", "(account)"); text = Regex.Replace(text, @"[\w.+-]+@[\w-]+\.[\w.-]+", "(email)");
        List<string> names = new List<string> { Environment.MachineName, Environment.UserName, Environment.UserDomainName, Path.GetFileName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) };
        if (Data.Other != null) names.AddRange(Data.Other.Name.Split('\\'));
        foreach (string n in names) if (!string.IsNullOrEmpty(n)) text = Regex.Replace(text, @"(?<!\w)" + Regex.Escape(n) + @"(?!\w)", "(name)", RegexOptions.IgnoreCase);
        using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            return text + "\n\nTidyShield " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3) + ", Windows build " + k.GetValue("CurrentBuild") + " (" + k.GetValue("DisplayVersion") + "), " + System.Globalization.CultureInfo.InstalledUICulture.Name;
    }
    static object Issue(string text)   // the first line is the title
    {
        string[] p = text.Trim().Split(new[] { '\n' }, 2); if (p[0].Length == 0) return Ok(false, "The report is empty.");
        string url = Pages["issues"] + "/new?title=" + Uri.EscapeDataString(p[0].Trim()) + "&body=" + Uri.EscapeDataString(p.Length > 1 ? p[1].Trim() : "");
        if (url.Length > 2000) return Ok(false, "The report is too long to send this way. Make it shorter, or use Copy text and paste it on GitHub.");
        Program.OpenAsUser("\"" + url + "\""); return Ok(true, "");
    }
    object SavePicture(string png)
    {
        byte[] b = Convert.FromBase64String(png); if (b.Length < 8 || b[0] != 0x89 || b[1] != 'P' || b[2] != 'N' || b[3] != 'G') return Ok(false, "That is not a picture.");
        using (SaveFileDialog d = new SaveFileDialog { FileName = "TidyShield.png", Filter = "Picture|*.png", DefaultExt = "png", InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures) })
        { if (d.ShowDialog(this) != DialogResult.OK) return Ok(false, ""); File.WriteAllBytes(d.FileName, b); return Ok(true, ""); }
    }
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e); if (running == null) return;
        if (running.ReadOnly || e.CloseReason == CloseReason.WindowsShutDown) { if (running.ReadOnly) running.KillTree(); return; }
        // never cut a change in half: finish it, start no more, then close
        e.Cancel = true; if (closing) return; closing = true;
        web.CoreWebView2.PostWebMessageAsJson("{\"event\":\"closing\"}");
    }
}
