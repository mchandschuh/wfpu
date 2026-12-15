using System.Security.Principal;

namespace Wfpu.Query;

/// <summary>Process exit codes shared by the CLI and library consumers (.docs/cli/README.md).</summary>
public static class ExitCodes
{
    public const int Ok = 0;
    public const int Blocked = 1;
    public const int Usage = 2;
    public const int Drift = 3;
    public const int RolledBack = 4;
    public const int RollbackFailed = 5;
    public const int NeedsElevation = 6;
    public const int Partial = 7;
    public const int InternalError = 8;
}

/// <summary>
/// Result of one query. <see cref="Data"/> is null only when nothing could be read
/// (then <see cref="Unavailable"/> says why). <see cref="ExitCode"/> follows <see cref="ExitCodes"/>.
/// </summary>
public sealed record QueryResult<T>(
    string View,
    T? Data,
    IReadOnlyList<string> Unavailable,
    IReadOnlyList<string> Warnings,
    int ExitCode) where T : class
{
    /// <summary>True when every layer the view needs could be read.</summary>
    public bool Complete => Unavailable.Count == 0 && Data is not null;
}

/// <summary>Facts about the calling process that affect what queries can see.</summary>
public static class WfpuEnvironment
{
    /// <summary>True when running elevated (WFP enumeration and audit policy need it).</summary>
    public static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
