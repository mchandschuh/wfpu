using System.Diagnostics;

namespace Wfpu.Monitor;

/// <summary>Runs <c>pktmon.exe</c>. Tests use a fake; nothing else in wfpu starts a capture.</summary>
public interface IPktmon
{
    (int ExitCode, string Output) Run(params string[] args);

    /// <summary>Starts a long-running pktmon (real-time mode) and reports its output line by line.</summary>
    IPktmonStream Stream(string[] args, Action<string> line, Action<string> error);
}

/// <summary>A running real-time pktmon. Disposing waits briefly for it to end, then kills it.</summary>
public interface IPktmonStream : IDisposable
{
    /// <summary>Completes with the exit code when pktmon ends and its output has been delivered.</summary>
    Task<int> Exited { get; }
}

/// <summary>The in-box <c>%SystemRoot%\System32\pktmon.exe</c>, by full path.</summary>
public sealed class SystemPktmon : IPktmon
{
    public IPktmonStream Stream(string[] args, Action<string> line, Action<string> error)
    {
        var p = new Process { StartInfo = StartInfo(args) };
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) line(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) error(e.Data); };
        if (!p.Start()) throw new InvalidOperationException("could not start pktmon.exe");
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        return new Running(p);
    }

    private sealed class Running : IPktmonStream
    {
        private readonly Process _p;
        public Task<int> Exited { get; }

        public Running(Process p)
        {
            _p = p;
            Exited = Wait();
            async Task<int> Wait() { await p.WaitForExitAsync().ConfigureAwait(false); return p.ExitCode; }
        }

        public void Dispose()
        {
            if (!_p.WaitForExit(5000))
                try { _p.Kill(); } catch (InvalidOperationException) { }
            _p.WaitForExit();
            _p.Dispose();
        }
    }

    private static ProcessStartInfo StartInfo(string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "pktmon.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }

    public (int ExitCode, string Output) Run(params string[] args)
    {
        var psi = StartInfo(args);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start pktmon.exe");
        var stderr = p.StandardError.ReadToEndAsync();
        string output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, (output + stderr.Result).Trim());
    }
}
