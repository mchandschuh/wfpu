using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Wfpu.Apply;

/// <summary>An apply waiting for <c>wfpu confirm</c>; the dead-man task reverts to <c>Snapshot</c> at <c>Deadline</c>.</summary>
public sealed record PendingConfirm(string Snapshot, DateTimeOffset Deadline, string Sha256, string Exe);

/// <summary>What was applied before an apply: the config to go back to, or none (remove wfpu's objects).</summary>
public sealed record SnapshotInfo(string Path, string? ConfigJson, string? Mode, string? AppliedAt)
{
    /// <summary>When the snapshot was saved, which is the time of the operation it was saved for.</summary>
    public DateTimeOffset? SavedAt { get; init; }
}

/// <summary>
/// wfpu's machine state directory, <c>%ProgramData%\wfpu</c>: <c>ledger.json</c> (fallback copy of the
/// applied-state record), <c>snapshots\&lt;stamp&gt;\</c> (what to revert to), <c>pending.json</c> (an
/// apply awaiting confirm), <c>history.jsonl</c> (what was done, see <see cref="HistoryEntry"/>) and <c>bin\</c> (the wfpu copy the SYSTEM dead-man task runs).
/// <para>The dead-man task runs as SYSTEM and acts on files here, so the directory is locked down:
/// SYSTEM and Administrators full control, Users read, inheritance from ProgramData removed, and
/// every existing entry must be owned by SYSTEM or Administrators (otherwise a non-admin could have
/// planted a snapshot or a binary before wfpu first ran).</para>
/// <para>So every file and folder wfpu creates here is given Administrators as its owner explicitly.
/// A new object's owner is the creating token's default owner, which is not always Administrators
/// even when elevated; leaving it to that default once left a user-owned <c>bin\</c> that every later
/// <see cref="Secure"/> refused.</para>
/// </summary>
public sealed class StateStore(string root, bool secure = true)
{
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public static string DefaultRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "wfpu");

    public string Root { get; } = root;
    public string LedgerPath => Path.Combine(Root, "ledger.json");
    private string PendingPath => Path.Combine(Root, "pending.json");
    private string SnapshotsDir => Path.Combine(Root, "snapshots");
    public string BinDir => Path.Combine(Root, "bin");

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>Creates the directory with its ACL, and checks nothing in it is owned by a non-admin.</summary>
    public void Secure()
    {
        var di = Directory.CreateDirectory(Root);
        if (!secure) return;

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = Admins;
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.SetOwner(admins);
        sec.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);

        foreach (var path in Directory.EnumerateFileSystemEntries(Root, "*", SearchOption.AllDirectories))
        {
            var owner = (File.GetAttributes(path).HasFlag(FileAttributes.Directory)
                    ? (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl()
                    : new FileInfo(path).GetAccessControl())
                .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner != system && owner != admins)
                throw new UnauthorizedAccessException(
                    $"{path} is owned by {owner?.Value ?? "?"}, not SYSTEM or Administrators. wfpu will not use a state directory a non-admin could have written to. Inspect and delete it.");
        }
    }

    // ------------------------------------------------------------------ ledger.json

    public void WriteLedger(byte[] record) => AtomicWrite(LedgerPath, record);

    /// <summary>Renames ledger.json out of the way (after remove-all) so it no longer claims anything is applied.</summary>
    public void ArchiveLedger(DateTimeOffset now)
    {
        if (File.Exists(LedgerPath)) File.Move(LedgerPath, Path.Combine(Root, $"ledger.removed-{now:yyyyMMdd-HHmmss}.json"), overwrite: true);
    }

    /// <summary>Ledgers <see cref="ArchiveLedger"/> moved away, with the time in their name (local, whole seconds).</summary>
    public IReadOnlyList<(DateTimeOffset At, string Path)> ArchivedLedgers() =>
        !Directory.Exists(Root) ? [] :
        (from path in Directory.GetFiles(Root, "ledger.removed-*.json")
         let stamp = Path.GetFileNameWithoutExtension(path)["ledger.removed-".Length..]
         where DateTimeOffset.TryParseExact(stamp, "yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture,
             System.Globalization.DateTimeStyles.AssumeLocal, out _)
         select (DateTimeOffset.ParseExact(stamp, "yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture), path)).ToList();

    // ------------------------------------------------------------------ history.jsonl

    public string HistoryPath => Path.Combine(Root, "history.jsonl");

    private static readonly JsonSerializerOptions JsonLine = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Adds one line. Nothing is ever rewritten or removed, also not by remove-all.</summary>
    public void AppendHistory(HistoryEntry e)
    {
        byte[] line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(e, JsonLine) + "\n");
        if (!File.Exists(HistoryPath)) { AtomicWrite(HistoryPath, line); return; } // sets the owner
        using var f = new FileStream(HistoryPath, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        // A line cut short by a crash must not swallow this one.
        bool torn = f.Length > 0 && f.Seek(-1, SeekOrigin.End) >= 0 && f.ReadByte() != '\n';
        f.Seek(0, SeekOrigin.End);
        f.Write(torn ? [(byte)'\n', .. line] : line);
    }

    /// <summary>The logged entries in file order. Lines that do not parse are skipped, with a warning.</summary>
    public List<HistoryEntry> ReadHistory(List<string> warnings)
    {
        var entries = new List<HistoryEntry>();
        if (!File.Exists(HistoryPath)) return entries;
        using var reader = new StreamReader(new FileStream(HistoryPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite), Encoding.UTF8);
        for (int n = 1; reader.ReadLine() is { } line; n++)
        {
            if (line.Length == 0) continue;
            try { entries.Add(JsonSerializer.Deserialize<HistoryEntry>(line, JsonLine) ?? throw new JsonException("null")); }
            catch (JsonException) { warnings.Add($"{HistoryPath} line {n} is not a history entry; skipped"); }
        }
        return entries;
    }

    // ------------------------------------------------------------------ non-WFP scopes

    private void WriteStates(string path, IReadOnlyDictionary<string, string> states) =>
        AtomicWrite(path, JsonSerializer.SerializeToUtf8Bytes(states, Json));

    private static Dictionary<string, string> ReadStates(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path))! : [];

    private string BaselinePath => Path.Combine(Root, "baseline.json");

    /// <summary>Saves what each scope about to change looked like, next to the snapshot.</summary>
    public void SaveScopes(string snapshotDir, IReadOnlyDictionary<string, string> states) =>
        WriteStates(Path.Combine(snapshotDir, "scopes.json"), states);

    public IReadOnlyDictionary<string, string> ReadScopes(string snapshotDir) => ReadStates(Path.Combine(snapshotDir, "scopes.json"));

    /// <summary>The state before wfpu first changed each scope; remove-all goes back to it.</summary>
    public IReadOnlyDictionary<string, string> Baseline() => ReadStates(BaselinePath);

    public void AddToBaseline(IReadOnlyDictionary<string, string> states)
    {
        var all = ReadStates(BaselinePath);
        foreach (var (k, v) in states) all.TryAdd(k, v);
        WriteStates(BaselinePath, all);
    }

    public void ClearBaseline()
    {
        if (File.Exists(BaselinePath)) File.Delete(BaselinePath);
    }

    // ------------------------------------------------------------------ snapshots

    /// <summary>Saves what to revert to. <paramref name="configJson"/> null = nothing was applied before.</summary>
    public string SaveSnapshot(DateTimeOffset now, string? configJson, string? mode, string? appliedAt)
    {
        string dir = Path.Combine(SnapshotsDir, now.ToString("yyyyMMdd-HHmmss-fff", System.Globalization.CultureInfo.InvariantCulture));
        CreateOwnedDirectory(SnapshotsDir);
        CreateOwnedDirectory(dir);
        if (configJson is not null) AtomicWrite(Path.Combine(dir, "previous-config.json"), Encoding.UTF8.GetBytes(configJson));
        var info = new { previous = configJson is null ? "none" : "previous-config.json", mode, appliedAt, savedAt = now };
        AtomicWrite(Path.Combine(dir, "snapshot.json"), JsonSerializer.SerializeToUtf8Bytes(info, Json));
        return dir;
    }

    public SnapshotInfo ReadSnapshot(string dir)
    {
        if (!Path.GetFullPath(dir).StartsWith(Path.GetFullPath(SnapshotsDir) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException($"{dir} is not under {SnapshotsDir}");
        string meta = Path.Combine(dir, "snapshot.json");
        if (!File.Exists(meta)) throw new FileNotFoundException($"snapshot {dir} has no snapshot.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(meta));
        string? Str(string n) => doc.RootElement.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        string cfg = Path.Combine(dir, "previous-config.json");
        return new SnapshotInfo(dir, Str("previous") == "none" ? null : File.ReadAllText(cfg), Str("mode"), Str("appliedAt"))
        {
            SavedAt = HistoryBuilder.Time(Str("savedAt")),
        };
    }

    /// <summary>Snapshot folders, oldest first.</summary>
    public IReadOnlyList<string> Snapshots() =>
        Directory.Exists(SnapshotsDir) ? Directory.GetDirectories(SnapshotsDir).Order(StringComparer.Ordinal).ToList() : [];

    public string? LatestSnapshot() =>
        Directory.Exists(SnapshotsDir) ? Directory.GetDirectories(SnapshotsDir).OrderDescending(StringComparer.Ordinal).FirstOrDefault() : null;

    // ------------------------------------------------------------------ pending confirm

    public PendingConfirm? Pending() =>
        File.Exists(PendingPath) ? JsonSerializer.Deserialize<PendingConfirm>(File.ReadAllText(PendingPath), Json) : null;

    public void WritePending(PendingConfirm p) => AtomicWrite(PendingPath, JsonSerializer.SerializeToUtf8Bytes(p, Json));

    public void ClearPending()
    {
        if (File.Exists(PendingPath)) File.Delete(PendingPath);
    }

    // ------------------------------------------------------------------ binaries for the dead-man task

    /// <summary>
    /// Copies the running wfpu (all files next to it) to <c>bin\</c>, so the SYSTEM task never runs a
    /// binary from a user-writable folder. Returns the path of the copied wfpu.exe.
    /// </summary>
    public string InstallBinaries(string sourceDir)
    {
        string src = Path.GetFullPath(sourceDir).TrimEnd(Path.DirectorySeparatorChar);
        string dst = Path.GetFullPath(BinDir);
        if (!string.Equals(src, dst, StringComparison.OrdinalIgnoreCase))
        {
            if (Directory.Exists(dst)) Directory.Delete(dst, recursive: true);
            CreateOwnedDirectory(dst);
            foreach (var f in Directory.GetFiles(src))
            {
                string to = Path.Combine(dst, Path.GetFileName(f));
                File.Copy(f, to);
                Own(to);
            }
        }
        string exe = Path.Combine(dst, "wfpu.exe");
        if (!File.Exists(exe)) throw new FileNotFoundException($"wfpu.exe not found in {sourceDir}");
        return exe;
    }

    // ------------------------------------------------------------------ writing with the right owner

    /// <summary>Writes a file directly under <see cref="Root"/> (atomically, owned by Administrators).</summary>
    public void WriteFile(string name, string text)
    {
        if (Path.GetFileName(name) != name) throw new ArgumentException($"'{name}' is not a plain file name", nameof(name));
        AtomicWrite(Path.Combine(Root, name), Encoding.UTF8.GetBytes(text));
    }

    private void AtomicWrite(string path, byte[] bytes)
    {
        string tmp = path + ".tmp";
        File.WriteAllBytes(tmp, bytes);
        Own(tmp); // File.Move keeps the owner, so the final file has it too.
        File.Move(tmp, path, overwrite: true);
    }

    private void CreateOwnedDirectory(string path)
    {
        Directory.CreateDirectory(path);
        Own(path);
    }

    /// <summary>
    /// Sets Administrators as the owner, and nothing else (only the owner section is written, so the
    /// inherited ACL stays). An elevated token may always do this: its Administrators group carries
    /// SE_GROUP_OWNER.
    /// </summary>
    private void Own(string path)
    {
        if (!secure) return;
        if (Directory.Exists(path))
        {
            var ds = new DirectorySecurity();
            ds.SetOwner(Admins);
            new DirectoryInfo(path).SetAccessControl(ds);
        }
        else
        {
            var fs = new FileSecurity();
            fs.SetOwner(Admins);
            new FileInfo(path).SetAccessControl(fs);
        }
    }
}
