using Wfpu.Apply;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Monitor;

/// <summary>
/// <c>apply</c> for a file that sets <c>apply.monitor</c>: a packet capture runs for as long as the change is
/// in place. The capture starts just before the first write. The call then stays until the change is
/// closed again: by cancelling (Ctrl+C), by <c>wfpu revert --if-pending</c> or <c>wfpu confirm</c>
/// elsewhere, or by the dead-man task at the deadline. Whichever comes first, an apply that is still
/// pending is reverted here, and only then is the capture stopped and converted.
/// <para>Any other file goes straight through to <see cref="ApplyService.Apply"/>.</para>
/// </summary>
public sealed class MonitoredApply(ApplyService applier, MonitorService? monitor, Func<DateTimeOffset>? now = null,
    Action<TimeSpan, CancellationToken>? wait = null)
{
    /// <summary>How long after the deadline the dead-man task gets before the revert is done here instead.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(30);

    /// <summary>Bytes kept of each packet: enough for the server name in most TLS hellos, without the payloads.</summary>
    public const int PacketBytes = 768;

    private static readonly TimeSpan Poll = TimeSpan.FromMilliseconds(500);
    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.Now);
    private readonly Action<TimeSpan, CancellationToken> _wait = wait ?? ((d, ct) => ct.WaitHandle.WaitOne(d));
    private volatile bool _capturing;

    /// <summary>True from the start of the capture until it is finished: cancelling then closes the change.</summary>
    public bool Capturing => _capturing;

    /// <param name="r">What to apply.</param>
    /// <param name="confirm">As for <see cref="ApplyService.Apply"/>.</param>
    /// <param name="cancel">Ends a monitored apply early: reverts it and finishes the capture.</param>
    /// <param name="opened">Called once the change is in place and being captured, with the apply's own result.</param>
    /// <param name="reportOutput">Where the traffic report goes; null = what the file's apply.reportOutput says, else beside the capture.</param>
    /// <param name="closing">Called when the change is about to be closed, and again when the capture is being finished.</param>
    public QueryResult<ApplyView> Run(ApplyRequest r, Func<PlanView, bool>? confirm = null, CancellationToken cancel = default,
        Action<ApplyView>? opened = null, string? reportOutput = null, Action<string>? closing = null)
    {
        Task<QueryResult<MonitorView>>? capture = null;
        using var stop = new CancellationTokenSource();

        string? Start(int seconds)
        {
            if (monitor is null) return "this host has no capture service";
            // Longer than the opening, so that it is still running when the dead-man task reverts.
            var length = TimeSpan.FromSeconds(seconds) + Grace + Grace;
            var request = new MonitorRequest(length < MonitorService.MaxDuration ? length : MonitorService.MaxDuration)
            {
                Report = reportOutput ?? ConfigParser.Load(r.Path, removeProfile: false).Config?.Apply?.ReportOutput,
                PacketBytes = PacketBytes,
            };
            var started = new TaskCompletionSource();
            capture = Task.Run(() => monitor.Capture(request, stop.Token, _ => started.TrySetResult()));
            try { Task.WaitAny(capture, started.Task); }
            catch (AggregateException) { }
            if (started.Task.IsCompleted)
            {
                _capturing = true;
                return null;
            }
            var failed = capture;
            capture = null;
            return failed.IsFaulted ? failed.Exception!.GetBaseException().Message : failed.Result.Data?.Message ?? "pktmon did not start";
        }

        var applied = applier.Apply(r with { StartCapture = Start }, confirm);
        if (capture is null) return applied;

        QueryResult<ApplyView>? revert = null;
        try
        {
            if (applied.Data is { Outcome: "awaiting-confirm", ConfirmBy: { } deadline })
            {
                opened?.Invoke(applied.Data);
                while (!cancel.IsCancellationRequested && !capture.IsCompleted && applier.AwaitingConfirm() && _now() < deadline + Grace)
                    _wait(Poll, cancel);
                if (applier.AwaitingConfirm()) closing?.Invoke("Reverting...");
                revert = applier.Revert(ifPending: true);
            }
        }
        finally
        {
            // After the revert: the capture covers the whole opening.
            closing?.Invoke("Finishing the capture and its report...");
            stop.Cancel();
            try { capture.Wait(); }
            catch (AggregateException) { }
            _capturing = false;
        }

        var captured = capture.IsFaulted
            ? new QueryResult<MonitorView>("monitor", new MonitorView("failed", capture.Exception!.GetBaseException().Message, null, null, null, 0), [], [], ExitCodes.InternalError)
            : capture.Result;
        var view = applied.Data! with { Monitor = captured.Data };
        if (revert?.Data is { } closed)
            view = view with
            {
                Revert = closed,
                Outcome = closed.Outcome == "nothing-to-do" ? "ended" : closed.Outcome,
                Message = closed.Outcome == "nothing-to-do" ? "it had already been reverted or confirmed" : closed.Message,
            };
        int exit = new[] { revert?.ExitCode ?? ExitCodes.Ok, applied.ExitCode, captured.ExitCode }.FirstOrDefault(c => c != ExitCodes.Ok);
        return applied with { Data = view, ExitCode = exit };
    }
}
