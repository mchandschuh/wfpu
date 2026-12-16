using System.Diagnostics;
using System.Globalization;
using System.Security;
using System.Text;

namespace Wfpu.Apply;

/// <summary>Schedules the dead-man revert (<c>wfpu revert --deadman</c> as SYSTEM). Tests use a fake.</summary>
public interface IDeadmanScheduler
{
    /// <summary>Registers (or replaces) the task to run <paramref name="exe"/> at <paramref name="at"/>. Throws on failure.</summary>
    void Schedule(string exe, DateTimeOffset at, string workDir);

    /// <summary>Deletes the task; no error when it does not exist.</summary>
    void Cancel();

    /// <summary>Starts the registered task now, outside the caller's process tree. Throws on failure.</summary>
    void RunNow() { }
}

/// <summary>
/// The dead-man task, registered from XML with schtasks.exe (no locale-dependent date arguments).
/// Runs as SYSTEM, highest privileges; <c>StartWhenAvailable</c> makes it run after boot if the
/// machine was off or rebooting at the deadline, so an unconfirmed apply is reverted even across a
/// reboot.
/// </summary>
public sealed class SchtasksDeadman : IDeadmanScheduler
{
    public const string TaskName = @"\wfpu-deadman";
    public const string ExpiryTaskName = @"\wfpu-expire";

    private readonly string _name, _arguments, _description;
    private readonly bool _retry;
    private string _timeLimit = "PT10M";

    public SchtasksDeadman() : this(TaskName, "revert --deadman", DeadmanDescription, retry: false) { }

    private SchtasksDeadman(string name, string arguments, string description, bool retry) =>
        (_name, _arguments, _description, _retry) = (name, arguments, description, retry);

    private const string DeadmanDescription = "wfpu dead-man switch: reverts the last wfpu apply unless 'wfpu confirm' runs first.";

    /// <summary>The task that removes temporary allows; it repeats every 5 minutes until wfpu deletes it.</summary>
    public static SchtasksDeadman ForExpiry() =>
        new(ExpiryTaskName, "expire", "wfpu: removes temporary allows (wfpu allow) once they are past their deadline.", retry: true);

    /// <summary>
    /// Watches a running <c>wfpu monitor</c> and stops its capture if that process disappears. Run by
    /// Task Scheduler, it survives whatever kills the monitor and its children.
    /// </summary>
    public static SchtasksDeadman ForMonitor() =>
        new(@"\wfpu-monitor-stop", "monitor watch", "wfpu: stops a packet capture left running by 'wfpu monitor'.", retry: false)
        { _timeLimit = "PT2H" };    // a capture lasts at most an hour

    public void RunNow()
    {
        var (code, output) = Schtasks("/Run", "/TN", _name);
        if (code != 0) throw new InvalidOperationException($"schtasks /Run failed ({code}): {output.Trim()}");
    }

    public void Schedule(string exe, DateTimeOffset at, string workDir)
    {
        string xmlPath = Path.Combine(workDir, _name.TrimStart('\\') + ".xml");
        File.WriteAllText(xmlPath, TaskXml(exe, at, _name, _arguments, _description, _retry, _timeLimit), Encoding.Unicode);
        try
        {
            var (code, output) = Schtasks("/Create", "/TN", _name, "/XML", xmlPath, "/F");
            if (code != 0) throw new InvalidOperationException($"schtasks /Create failed ({code}): {output.Trim()}");
        }
        finally
        {
            File.Delete(xmlPath);
        }
    }

    public void Cancel()
    {
        var (code, output) = Schtasks("/Delete", "/TN", _name, "/F");
        if (code != 0 && !output.Contains("cannot find", StringComparison.OrdinalIgnoreCase)
            && !output.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"schtasks /Delete failed ({code}): {output.Trim()}");
    }

    /// <summary>Task Scheduler XML (schema 1.2). Local time without offset, as the UI writes it.</summary>
    public static string TaskXml(string exe, DateTimeOffset at, string name = TaskName, string arguments = "revert --deadman",
        string description = DeadmanDescription, bool retry = false, string timeLimit = "PT10M")
    {
        string repeat = retry ? "<Repetition><Interval>PT5M</Interval></Repetition>" : "";
        string start = at.ToLocalTime().ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
        string e(string s) => SecurityElement.Escape(s);
        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>{e(description)}</Description>
                <URI>{e(name)}</URI>
              </RegistrationInfo>
              <Triggers>
                <TimeTrigger>
                  {repeat}
                  <StartBoundary>{start}</StartBoundary>
                  <Enabled>true</Enabled>
                </TimeTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>S-1-5-18</UserId>
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <StartWhenAvailable>true</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <ExecutionTimeLimit>{timeLimit}</ExecutionTimeLimit>
                <Priority>4</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{e(exe)}</Command>
                  <Arguments>{e(arguments)}</Arguments>
                  <WorkingDirectory>{e(Path.GetDirectoryName(exe)!)}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    private static (int Code, string Output) Schtasks(params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start schtasks.exe");
        string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output);
    }
}
