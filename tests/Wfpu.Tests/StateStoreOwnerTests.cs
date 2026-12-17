using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Wfpu.Apply;

namespace Wfpu.Tests;

/// <summary>A fact that runs only elevated (Test-Wfpu.ps1 runs the tests elevated); otherwise it is reported as skipped.</summary>
public sealed class ElevatedFactAttribute : FactAttribute
{
    public ElevatedFactAttribute()
    {
        using var id = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            Skip = "needs elevation (run Test-Wfpu.ps1, or dotnet test from an elevated prompt)";
    }
}

/// <summary>
/// The state directories must stay usable whatever the default owner of the token that writes them.
/// Regression: a run whose token defaulted the owner to the user left C:\ProgramData\wfpu-monitor\bin
/// owned by that user, and every later Secure() refused the directory.
/// </summary>
public sealed class StateStoreOwnerTests : IDisposable
{
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfpu-owner-tests", Guid.NewGuid().ToString("N"));
    private string Root => Path.Combine(_dir, "state");

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    [ElevatedFact]
    public void EverythingTheStoreWritesIsOwnedByAdministratorsEvenWhenTheTokenDefaultsToTheUser()
    {
        string src = Path.Combine(_dir, "build");
        Directory.CreateDirectory(src);
        File.WriteAllText(Path.Combine(src, "wfpu.exe"), "exe");
        File.WriteAllText(Path.Combine(src, "Wfpu.Core.dll"), "dll");

        var store = new StateStore(Root);
        store.Secure();
        var user = WindowsIdentity.GetCurrent().User!;

        RunWithDefaultOwner(user, () =>
        {
            // The precondition the bug needs: without wfpu setting it, new objects get the user as owner.
            string probe = Path.Combine(_dir, "probe.txt");
            File.WriteAllText(probe, "x");
            Assert.Equal(user, OwnerOf(probe));

            store.InstallBinaries(src);
            string snap = store.SaveSnapshot(DateTimeOffset.UnixEpoch, "{}", "replace", null);
            store.SaveScopes(snap, new Dictionary<string, string> { ["hosts"] = "[]" });
            store.WriteLedger("{}"u8.ToArray());
            store.WritePending(new PendingConfirm(snap, DateTimeOffset.UnixEpoch, "sha", Path.Combine(store.BinDir, "wfpu.exe")));
            store.AddToBaseline(new Dictionary<string, string> { ["hosts"] = "[]" });
            store.WriteFile("monitor.json", "{}");
            store.AppendHistory(new HistoryEntry(DateTimeOffset.UnixEpoch, "apply", "applied"));
            store.AppendHistory(new HistoryEntry(DateTimeOffset.UnixEpoch, "confirm", "confirmed"));
        });

        var entries = Directory.EnumerateFileSystemEntries(Root, "*", SearchOption.AllDirectories).ToList();
        Assert.Contains(Path.Combine(Root, "bin", "wfpu.exe"), entries);
        Assert.Contains(Path.Combine(Root, "monitor.json"), entries);
        Assert.All(entries, e => Assert.True(OwnerOf(e) == Admins, $"{e} is owned by {OwnerOf(e)?.Value}"));
        store.Secure(); // threw before the fix: bin\ and its files were owned by the user
    }

    [ElevatedFact]
    public void SecureStillRefusesAnEntryOwnedByTheUser()
    {
        var store = new StateStore(Root);
        store.Secure();
        RunWithDefaultOwner(WindowsIdentity.GetCurrent().User!, () => File.WriteAllText(Path.Combine(Root, "planted.json"), "{}"));
        var ex = Assert.Throws<UnauthorizedAccessException>(store.Secure);
        Assert.Contains("planted.json", ex.Message);
    }

    [Fact]
    public void WriteFileTakesOnlyAPlainName()
    {
        var store = new StateStore(Root, secure: false);
        Assert.Throws<ArgumentException>(() => store.WriteFile(@"..\escape.json", "{}"));
        Assert.Throws<ArgumentException>(() => store.WriteFile(@"bin\wfpu.exe", "{}"));
    }

    private static SecurityIdentifier? OwnerOf(string path) =>
        (Directory.Exists(path) ? (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl())
            .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;

    // ------------------------------------------------------------------ token with a chosen default owner

    /// <summary>Runs <paramref name="action"/> impersonating a copy of this process's token whose default owner is <paramref name="owner"/>.</summary>
    private static void RunWithDefaultOwner(SecurityIdentifier owner, Action action)
    {
        const uint TOKEN_QUERY = 0x0008, TOKEN_DUPLICATE = 0x0002, TOKEN_ALL_ACCESS = 0xF01FF;
        const int SecurityImpersonation = 2, TokenImpersonation = 2, TokenOwner = 4;

        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, out var process)) throw new Win32Exception();
        using (process)
        {
            if (!DuplicateTokenEx(process, TOKEN_ALL_ACCESS, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out var dup))
                throw new Win32Exception();
            using (dup)
            {
                byte[] sid = new byte[owner.BinaryLength];
                owner.GetBinaryForm(sid, 0);
                IntPtr pSid = Marshal.AllocHGlobal(sid.Length), info = Marshal.AllocHGlobal(IntPtr.Size);
                try
                {
                    Marshal.Copy(sid, 0, pSid, sid.Length);
                    Marshal.WriteIntPtr(info, pSid); // TOKEN_OWNER { PSID Owner; }
                    if (!SetTokenInformation(dup, TokenOwner, info, IntPtr.Size)) throw new Win32Exception();
                    WindowsIdentity.RunImpersonated(dup, action);
                }
                finally
                {
                    Marshal.FreeHGlobal(info);
                    Marshal.FreeHGlobal(pSid);
                }
            }
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint access, IntPtr attributes, int level, int type, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length);
}
