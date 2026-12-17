using System.CommandLine;
using System.Runtime.InteropServices;
using System.Text;
using Wfpu.Apply;
using Wfpu.Cli.Text;
using Wfpu.Monitor;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Cli;

/// <summary>
/// wfpu command line. A thin layer over <see cref="IQueryService"/> and <see cref="IConfigService"/> (Wfpu.Core).
/// Contract: with <c>--json</c>, every command, including usage errors, unimplemented commands
/// and internal errors, writes exactly one <see cref="JsonEnvelope"/> to stdout and nothing else.
/// The process exit code equals the envelope's <c>exitCode</c>.
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            Console.Error.WriteLine("wfpu requires 64-bit Windows.");
            return ExitCodes.InternalError;
        }
        try { Console.OutputEncoding = new UTF8Encoding(false); } catch (IOException) { }
        return Run(args, new QueryService(), new ConfigService(), new ApplyService(), Console.Out, Console.Error, new MonitorService());
    }

    /// <summary>Entry point for tests and hosts: runs one command line against <paramref name="queries"/>.</summary>
    public static int Run(string[] args, IQueryService queries, TextWriter stdout, TextWriter stderr) =>
        Run(args, queries, new ConfigService(), stdout, stderr);

    /// <summary>Entry point for tests and hosts, with an explicit config service (validate, plan, test).</summary>
    public static int Run(string[] args, IQueryService queries, IConfigService configs, TextWriter stdout, TextWriter stderr) =>
        Run(args, queries, configs, null, stdout, stderr);

    /// <summary>
    /// Entry point with an explicit apply service. <paramref name="applier"/> null = apply, confirm, revert and
    /// remove-all refuse to run: only <see cref="Main"/> (and tests, with fakes) can change machine state.
    /// </summary>
    public static int Run(string[] args, IQueryService queries, IConfigService configs, ApplyService? applier, TextWriter stdout, TextWriter stderr,
        MonitorService? monitor = null)
    {
        bool json = args.Contains("--json", StringComparer.Ordinal);
        var cli = new Cli(queries, configs, applier, monitor, stdout, stderr);
        var root = cli.BuildRoot();
        var parse = root.Parse(args);
        if (parse.Errors.Count > 0)
        {
            string message = string.Join("; ", parse.Errors.Select(e => e.Message));
            if (json)
            {
                stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Error(CommandPath(parse.CommandResult.Command), "usage", message, ExitCodes.Usage)));
            }
            else
            {
                foreach (var e in parse.Errors) stderr.WriteLine($"error: {e.Message}");
                stderr.WriteLine("Run 'wfpu --help' for usage.");
            }
            return ExitCodes.Usage;
        }
        return parse.Invoke(new InvocationConfiguration { Output = stdout, Error = stderr });
    }

    /// <summary>Builds the command tree (exposed for tests that enumerate every command).</summary>
    public static RootCommand BuildRoot(IQueryService queries, TextWriter stdout, TextWriter stderr) =>
        new Cli(queries, new ConfigService(), null, null, stdout, stderr).BuildRoot();

    /// <summary>"query summary" for the summary command; "" for the root.</summary>
    public static string CommandPath(Command c)
    {
        var names = new List<string>();
        for (Command? x = c; x is not null and not RootCommand; x = x.Parents.OfType<Command>().FirstOrDefault())
            names.Insert(0, x.Name);
        return string.Join(" ", names);
    }

    /// <summary>Reads the answer to apply's confirmation prompt (tests replace it).</summary>
    internal static Func<string?> ReadLine { get; set; } = Console.ReadLine;

    private sealed class Cli(IQueryService q, IConfigService cfg, ApplyService? applierOrNull, MonitorService? monitorOrNull,
        TextWriter stdout, TextWriter stderr)
    {
        private readonly Option<bool> _json = new("--json")
        {
            Description = "Emit one machine-readable JSON envelope on stdout (all commands)",
            Recursive = true,
        };

        /// <summary>The state-changing service; null in hosts that did not pass one (then those commands refuse).</summary>
        private ApplyService applier => applierOrNull ?? throw new NotImplementedException(
            "this host was started without an apply service; apply, confirm, revert and remove-all are only available from wfpu.exe");

        public RootCommand BuildRoot()
        {
            var root = new RootCommand("wfpu: Windows Filtering Platform lockdown utility (query, validate, plan, test; apply/confirm/revert/remove-all, allow/disallow)");
            root.Options.Add(_json);

            var version = new Command("version", "Print the tool version");
            version.SetAction(pr => Guard(pr, version, () =>
            {
                var data = new VersionInfo(WfpuJson.Version, RuntimeInformation.FrameworkDescription,
                    RuntimeInformation.ProcessArchitecture.ToString(), RuntimeInformation.OSDescription, WfpuJson.SchemaVersion);
                if (pr.GetValue(_json)) stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Envelope("version", data)));
                else stdout.WriteLine($"wfpu {data.Version} ({data.Runtime}, {data.Architecture}); JSON schema v{data.JsonSchemaVersion}");
                return ExitCodes.Ok;
            }));
            root.Subcommands.Add(version);

            AddConfigCommands(root);
            AddMonitorCommand(root);

            var query = new Command("query", "Read-only views of the live network policy (.docs/cli/01-query.md)");
            root.Subcommands.Add(query);

            query.Subcommands.Add(View("summary", "One-screen health view: WFP, interfaces, firewall, WLAN, names, WSL, audit", _ => q.Summary(), Renderers.Summary));
            query.Subcommands.Add(View("interfaces", "Adapters with ifIndex/GUID, IPv4, gateway IP and MAC, SSID/BSSID, WFP coverage", _ => q.Interfaces(), Renderers.Interfaces));

            var allLayers = new Option<bool>("--all-layers") { Description = "Include ALE and other layers (default: L2, IP, TP, FWD only)" };
            var layer = new Option<string?>("--layer") { Description = "Layer name substring or kind (L2, IP, TP, FWD, ALE, OTHER)" };
            var sublayer = new Option<string?>("--sublayer") { Description = "Sublayer name substring or key prefix" };
            var iface = new Option<string?>("--interface", "-i") { Description = "Interface alias, GUID or ifIndex" };
            var persistence = new Option<string?>("--persistence") { Description = "persistent | boottime | volatile" };
            persistence.AcceptOnlyFromAmong("persistent", "boottime", "volatile");
            var action = new Option<string?>("--action") { Description = "PERMIT | BLOCK | CALLOUT_* | ..." };
            var managed = new Option<bool>("--managed") { Description = "Only wfpu-owned objects" };
            var foreign = new Option<bool>("--foreign") { Description = "Only objects wfpu does not own" };
            var bootTime = new Option<bool>("--boot-time") { Description = "List the boot-time policy (enforced until BFE starts) instead of the active filters" };
            query.Subcommands.Add(View("filters", "Raw WFP filters with decoded conditions (needs elevation)",
                pr => q.Filters(new FilterQuery(pr.GetValue(allLayers), pr.GetValue(layer), pr.GetValue(sublayer), pr.GetValue(iface),
                    pr.GetValue(persistence), pr.GetValue(action), pr.GetValue(managed), pr.GetValue(foreign), pr.GetValue(bootTime))),
                Renderers.Filters, allLayers, layer, sublayer, iface, persistence, action, managed, foreign, bootTime));

            query.Subcommands.Add(View("sublayers", "WFP sublayers by weight, with filter counts (needs elevation)", _ => q.Sublayers(), Renderers.Sublayers));
            query.Subcommands.Add(View("sessions", "WFP sessions, and volatile provider-less filters a dynamic session may own (needs elevation)", _ => q.Sessions(), Renderers.Sessions));

            var all = new Option<bool>("--all") { Description = "Show every rule (default: enabled allow rules)" };
            var direction = new Option<string?>("--direction") { Description = "in | out" };
            direction.AcceptOnlyFromAmong("in", "out");
            var program = new Option<string?>("--program") { Description = "Program path substring, or exact service name" };
            var fwManaged = new Option<bool>("--managed") { Description = "Only wfpu-owned rules (group wfpu, name NA-*)" };
            var fwForeign = new Option<bool>("--foreign") { Description = "Only rules wfpu does not own" };
            query.Subcommands.Add(View("firewall", "Windows Firewall profiles and rules",
                pr => q.Firewall(new FirewallQuery(pr.GetValue(all), pr.GetValue(direction), pr.GetValue(program), pr.GetValue(fwManaged), pr.GetValue(fwForeign))),
                Renderers.Firewall, all, direction, program, fwManaged, fwForeign));

            query.Subcommands.Add(View("wlan", "WLAN connection, SSID allow/deny filters, saved profiles", _ => q.Wlan(), Renderers.Wlan));
            query.Subcommands.Add(View("names", "hosts-file pins and configured DNS servers", _ => q.Names(), Renderers.Names));

            var allRules = new Option<bool>("--all-rules") { Description = "Show every Hyper-V rule (default: enabled allow rules)" };
            query.Subcommands.Add(View("wsl", "WSL: Hyper-V firewall settings and rules, .wslconfig, VM state",
                pr => q.Wsl(new WslQuery(pr.GetValue(allRules))), Renderers.Wsl, allRules));

            query.Subcommands.Add(View("applied", "What wfpu last applied (wfpu provider data, else ledger) and the wfpu objects present (WFP part needs elevation)",
                _ => q.Applied(), Renderers.Applied));

            query.Subcommands.Add(View("audit", "WFP audit policy, Security log size, capture task (audit policy needs elevation)", _ => q.Audit(), Renderers.Audit));

            foreach (var (name, desc) in new[]
            {
                ("access", "Effective access matrix"),
                ("check", "Can X reach Y? (explain)"),
                ("drops", "Recent WFP drop events"),
                ("foreign", "Objects affecting access that wfpu does not own"),
                ("host", "Adapter bindings and registry tweaks vs config"),
            })
            {
                var c = new Command(name, $"{desc} (planned; not in this build)");
                c.SetAction(pr => Guard(pr, c, () => throw new NotImplementedException(
                    $"'wfpu query {name}' is specified in .docs/cli/01-query.md but not implemented in this build.")));
                query.Subcommands.Add(c);
            }
            return root;
        }

        /// <summary>null in hosts that did not pass one (then monitor refuses).</summary>
        private MonitorService monitorService => monitorOrNull ?? throw new NotImplementedException(
            "this host was started without a capture service; monitor is only available from wfpu.exe");

        private void AddMonitorCommand(RootCommand root)
        {
            var length = new Option<string?>("--for") { Description = "How long: 30s, 5m, 1h (5s to 1h; default 60s, or 1h with --stream)" };
            var reset = new Option<bool>("--reset-pktmon") { Description = "Stop any pktmon capture and remove ALL pktmon filters, then exit" };
            var stream = new Option<bool>("--stream") { Description = "Print packets to stdout as they arrive, until Ctrl+C; writes no files" };
            var output = new Option<string?>("--output", "-o") { Description = "pcapng file to write (default: %ProgramData%\\wfpu-captures\\capture-<time>.pcapng)" };
            var ip = new Option<string[]>("--ip") { Description = "Only this address or CIDR block; repeat for more", AllowMultipleArgumentsPerToken = true };
            var port = new Option<int[]>("--port") { Description = "Only this port; repeat for more", AllowMultipleArgumentsPerToken = true };
            var proto = new Option<string?>("--proto") { Description = "tcp | udp | icmp" };
            proto.AcceptOnlyFromAmong("tcp", "udp", "icmp");
            var full = new Option<bool>("--full") { Description = "Whole packets, including payloads (default: first 128 bytes)" };
            var all = new Option<bool>("--all-components") { Description = "Capture at every network stack component, not just adapters (repeats packets)" };
            var keep = new Option<bool>("--keep-etl") { Description = "Keep pktmon's .etl log next to the output" };

            var monitor = new Command("monitor", "Capture packets for a while with pktmon and convert to pcapng (needs elevation)");
            foreach (var o in new Option[] { reset, stream, length, output, ip, port, proto, full, all, keep }) monitor.Options.Add(o);
            monitor.SetAction(pr => Guard(pr, monitor, () =>
            {
                var service = monitorService;
                bool live = pr.GetValue(stream);
                if (pr.GetValue(reset))
                {
                    if (live || pr.GetValue(output) is not null) throw new ArgumentException("--reset-pktmon captures nothing: use it on its own");
                    return EmitMonitor(pr, monitor, service.Reset());
                }
                if (live && pr.GetValue(_json)) throw new ArgumentException("--stream prints pktmon's text and cannot be used with --json");
                var request = new MonitorRequest(ParseDuration(pr.GetValue(length) ?? (live ? "1h" : "60s")), pr.GetValue(output), pr.GetValue(ip), pr.GetValue(port),
                    pr.GetValue(proto), pr.GetValue(full), pr.GetValue(all), pr.GetValue(keep));
                using var cancel = new CancellationTokenSource();
                ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; cancel.Cancel(); };
                // Closing the window, logoff and shutdown end the process when the handler returns, so it
                // waits for the cleanup. A hard kill cannot be caught: the watcher task covers that.
                using var done = new ManualResetEventSlim();
                void OnSignal(PosixSignalContext signal) { signal.Cancel = true; cancel.Cancel(); done.Wait(TimeSpan.FromSeconds(4.5)); }
                using var onClose = PosixSignalRegistration.Create(PosixSignal.SIGHUP, OnSignal);
                using var onShutdown = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);
                Console.CancelKeyPress += onCancel;
                try
                {
                    if (live)
                    {
                        // stdout carries only packet text, so it can be piped; everything else goes to stderr.
                        var result = service.Stream(request, text => { stdout.WriteLine(text); stdout.Flush(); }, stderr.WriteLine, cancel.Token);
                        if (result.ExitCode != ExitCodes.Ok) stderr.WriteLine($"monitor: {result.Data!.Outcome.ToUpperInvariant()}. {result.Data.Message}");
                        return result.ExitCode;
                    }
                    Action<string>? progress = pr.GetValue(_json) ? null : stdout.WriteLine;
                    return EmitMonitor(pr, monitor, service.Capture(request, cancel.Token, progress));
                }
                finally { done.Set(); Console.CancelKeyPress -= onCancel; }
            }));
            var stop = new Command("stop", "Stop and convert a capture that 'wfpu monitor' did not finish (needs elevation)");
            stop.SetAction(pr => Guard(pr, stop, () => EmitMonitor(pr, stop, monitorService.Stop())));
            monitor.Subcommands.Add(stop);
            var watch = new Command("watch", "Stop the capture if 'wfpu monitor' disappears (run by the wfpu-monitor-stop task)") { Hidden = true };
            watch.SetAction(pr => Guard(pr, watch, () => EmitMonitor(pr, watch, monitorService.Watch())));
            monitor.Subcommands.Add(watch);
            root.Subcommands.Add(monitor);
        }

        private int EmitMonitor(ParseResult pr, Command c, QueryResult<MonitorView> r)
        {
            if (pr.GetValue(_json))
            {
                stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Envelope(CommandPath(c), r)));
                return r.ExitCode;
            }
            var v = r.Data!;
            stdout.WriteLine($"monitor: {v.Outcome.ToUpperInvariant()}{(v.Message is null ? "" : $". {v.Message}")}");
            if (v.Output is not null) stdout.WriteLine($"packets: {v.Output}");
            if (v.Drops is not null) stdout.WriteLine($"drops:   {v.Drops}");
            if (v.Etl is not null) stdout.WriteLine($"etl:     {v.Etl}");
            return r.ExitCode;
        }

        private static PlanMode ParseMode(string? m) => m switch
        {
            "merge" => PlanMode.Merge,
            "remove" => PlanMode.Remove,
            "replace" => PlanMode.Replace,
            _ => throw new ArgumentException("--mode must be merge, remove or replace"),
        };

        private static List<string>? ParseScopes(string? s) =>
            s?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

        /// <summary>validate, plan and test (.docs/cli/02-config-format.md, 03-apply.md). All read-only.</summary>
        private void AddConfigCommands(RootCommand root)
        {
            Argument<string> File() => new("file") { Description = "Config file (JSON, .docs/cli/02-config-format.md)" };
            Option<string?> Base() => new("--base") { Description = "Config to merge into / remove from (default: the applied config in the ledger)" };
            Option<bool> AllowMissing() => new("--allow-missing-interfaces") { Description = "Report unresolved interfaces as warnings, not errors" };
            Option<string?> Scope() => new("--scope") { Description = $"Comma-separated scopes ({string.Join(", ", Scopes.All)}); default all" };

            var vFile = File();
            var vMode = new Option<string?>("--mode") { Description = "merge | remove | replace (default replace: a complete, standalone config)" };
            vMode.AcceptOnlyFromAmong("merge", "remove", "replace");
            var vBase = Base();
            var vMissing = AllowMissing();
            var validate = View("validate", "Check a config file: schema, references and semantic rules (exit 2 when invalid)",
                pr => cfg.Validate(new ValidateRequest(pr.GetValue(vFile)!, ParseMode(pr.GetValue(vMode) ?? "replace"), pr.GetValue(vBase), pr.GetValue(vMissing))),
                PlanRenderers.Validate, vMode, vBase, vMissing);
            validate.Arguments.Add(vFile);
            root.Subcommands.Add(validate);

            var pFile = File();
            var pMode = new Option<string>("--mode") { Description = "merge (additive) | remove (subtractive) | replace (complete); required", Required = true };
            pMode.AcceptOnlyFromAmong("merge", "remove", "replace");
            var pScope = Scope();
            var pBase = Base();
            var pMissing = AllowMissing();
            var pExit = new Option<bool>("--exit-code") { Description = "Exit 3 when the plan has changes (drift check)" };
            var pAll = new Option<bool>("--all") { Description = "Also list unchanged objects" };
            var plan = View("plan", "Show what apply would change for a config, without changing anything",
                pr => cfg.Plan(new PlanRequest(pr.GetValue(pFile)!, ParseMode(pr.GetValue(pMode)), ParseScopes(pr.GetValue(pScope)),
                    pr.GetValue(pBase), pr.GetValue(pMissing), pr.GetValue(pExit))),
                pr => PlanRenderers.Plan(pr.GetValue(pAll)), pMode, pScope, pBase, pMissing, pExit, pAll);
            plan.Arguments.Add(pFile);
            root.Subcommands.Add(plan);

            var tFile = File();
            var tScope = Scope();
            var tMissing = AllowMissing();
            var tAll = new Option<bool>("--all") { Description = "Also list unchanged objects" };
            var test = View("test", "Drift check: does the live state match the config? (exit 0 match, 3 drift, 7 partial)",
                pr => cfg.Test(new PlanRequest(pr.GetValue(tFile)!, PlanMode.Replace, ParseScopes(pr.GetValue(tScope)), null, pr.GetValue(tMissing))),
                pr => PlanRenderers.Plan(pr.GetValue(tAll)), tScope, tMissing, tAll);
            test.Arguments.Add(tFile);
            root.Subcommands.Add(test);

            AddApplyCommands(root, File, AllowMissing, Scope);
        }

        /// <summary>apply, confirm, revert, remove-all (03-apply.md). The only commands that change state.</summary>
        private void AddApplyCommands(RootCommand root, Func<Argument<string>> file, Func<Option<bool>> allowMissing, Func<Option<string?>> scope)
        {
            var aFile = file();
            var aMode = new Option<string>("--mode") { Description = "merge (add the file to what is applied) | remove (take the file's items out) | replace (the file is the whole config); required", Required = true };
            aMode.AcceptOnlyFromAmong("merge", "remove", "replace");
            var aScope = scope();
            aScope.Description = "Comma-separated; must include wfp,link. Default: every scope apply manages";
            var aMissing = allowMissing();
            var aDry = new Option<bool>("--dry-run") { Description = "Plan and check everything, change nothing" };
            var aYes = new Option<bool>("--yes", "-y") { Description = "Do not ask for confirmation (required with --json)" };
            var aTimeout = new Option<int?>("--confirm-timeout") { Description = "Seconds until a SYSTEM task reverts the apply unless 'wfpu confirm' runs (30-86400). Use it whenever the change could cut you off" };
            var apply = new Command("apply", "Apply a config, verify, and record it (needs elevation)");
            apply.Arguments.Add(aFile);
            foreach (var o in new Option[] { aMode, aScope, aMissing, aDry, aYes, aTimeout }) apply.Options.Add(o);
            apply.SetAction(pr => Guard(pr, apply, () =>
            {
                bool json = pr.GetValue(_json), yes = pr.GetValue(aYes), dry = pr.GetValue(aDry);
                if (json && !yes && !dry) throw new ArgumentException("--json needs --yes (or --dry-run): there is no prompt in JSON mode");
                var req = new ApplyRequest(pr.GetValue(aFile)!, ParseMode(pr.GetValue(aMode)), ParseScopes(pr.GetValue(aScope)), pr.GetValue(aMissing), dry,
                    pr.GetValue(aTimeout));
                Func<PlanView, bool>? confirm = yes ? null : plan =>
                {
                    PlanRenderers.Plan(false)(plan, stdout);
                    stdout.WriteLine();
                    if (req.ConfirmTimeoutSeconds is null)
                        stdout.WriteLine("No --confirm-timeout: if this cuts off your connection, nothing reverts it automatically.");
                    stdout.Write("Apply these changes? Type 'yes' to continue: ");
                    stdout.Flush();
                    return string.Equals(ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase);
                };
                return Emit(pr, apply, applier.Apply(req, confirm));
            }));
            root.Subcommands.Add(apply);

            var confirmCmd = new Command("confirm", "Keep the last apply: cancel its dead-man revert (needs elevation)");
            confirmCmd.SetAction(pr => Guard(pr, confirmCmd, () => Emit(pr, confirmCmd, applier.Confirm())));
            root.Subcommands.Add(confirmCmd);

            var deadman = new Option<bool>("--deadman") { Description = "Run by the dead-man task: act only if an apply is still unconfirmed past its deadline", Hidden = true };
            var revert = new Command("revert", "Go back to the state before the last apply (the previous config, or no wfpu objects) (needs elevation)");
            var ifPending = new Option<bool>("--if-pending") { Description = "Act only if a --confirm-timeout apply is still unconfirmed; otherwise do nothing" };
            revert.Options.Add(deadman);
            revert.Options.Add(ifPending);
            revert.SetAction(pr => Guard(pr, revert, () => Emit(pr, revert, applier.Revert(pr.GetValue(deadman), pr.GetValue(ifPending)))));
            root.Subcommands.Add(revert);

            var hLimit = new Option<int>("--limit", "-n") { Description = "How many entries to show, newest first", DefaultValueFactory = _ => 20 };
            var hAll = new Option<bool>("--all") { Description = "Show every entry" };
            var hDetails = new Option<bool>("--details") { Description = "Also list the config items each entry changed, and its snapshot" };
            root.Subcommands.Add(View("history", "Which file was applied and when, with confirms, reverts and removals, newest first",
                pr => applier.History(pr.GetValue(hAll) ? null : pr.GetValue(hLimit)), pr => HistoryRenderer.For(pr.GetValue(hDetails)), hLimit, hAll, hDetails));

            var sure = new Option<bool>("--yes-i-am-sure") { Description = "Required: removing wfpu's filters can open the network", Required = true };
            var rScope = scope();
            rScope.Description = "Accepted for compatibility; remove-all always removes everything wfpu applied";
            var removeAll = new Command("remove-all", "Break-glass: delete every WFP object wfpu owns (provider, sublayers, filters) (needs elevation)");
            removeAll.Options.Add(sure);
            removeAll.Options.Add(rScope);
            removeAll.SetAction(pr => Guard(pr, removeAll, () => Emit(pr, removeAll, applier.RemoveAll(ParseScopes(pr.GetValue(rScope))))));
            root.Subcommands.Add(removeAll);

            var domain = new Argument<string>("domain") { Description = "Host name, e.g. example.com" };
            var port = new Option<int[]>("--port") { Description = "443 (default) and/or 80; repeat for both", AllowMultipleArgumentsPerToken = true };
            var length = new Option<string>("--for") { Description = "How long: 90s, 30m or 2h (1m to 24h)", DefaultValueFactory = _ => "30m" };
            var wsl = new Option<bool>("--wsl") { Description = "Also allow it from WSL (every Linux process)" };
            var only = new Option<string?>("--program") { Description = "Limit the Windows rule to this executable (default: any program)" };
            var address = new Option<string[]>("--address") { Description = "Use this IPv4 address instead of looking the name up", AllowMultipleArgumentsPerToken = true };
            var resolver = new Option<string>("--resolver") { Description = "DNS server to ask", DefaultValueFactory = _ => "1.1.1.1" };
            var allow = new Command("allow", "Temporarily allow a domain on TCP 443/80; it is removed automatically (needs elevation)");
            allow.Arguments.Add(domain);
            foreach (var o in new Option[] { port, length, wsl, only, address, resolver }) allow.Options.Add(o);
            allow.SetAction(pr => Guard(pr, allow, () => Emit(pr, allow, applier.Allow(new AllowRequest(pr.GetValue(domain)!,
                ParseDuration(pr.GetValue(length)!), pr.GetValue(port), pr.GetValue(wsl), pr.GetValue(only), pr.GetValue(address), pr.GetValue(resolver)!)))));
            root.Subcommands.Add(allow);

            var gone = new Argument<string>("domain") { Description = "A domain added with 'wfpu allow'" };
            var disallow = new Command("disallow", "Remove a temporary allow now (needs elevation)");
            disallow.Arguments.Add(gone);
            disallow.SetAction(pr => Guard(pr, disallow, () => Emit(pr, disallow, applier.Expire(pr.GetValue(gone)))));
            root.Subcommands.Add(disallow);

            var expire = new Command("expire", "Remove temporary allows past their deadline (run by the wfpu-expire task)") { Hidden = true };
            expire.SetAction(pr => Guard(pr, expire, () => Emit(pr, expire, applier.Expire())));
            root.Subcommands.Add(expire);
        }

        private static TimeSpan ParseDuration(string s)
        {
            if (s.Length > 1 && int.TryParse(s[..^1], out int n))
            {
                if (s[^1] == 's') return TimeSpan.FromSeconds(n);
                if (s[^1] == 'm') return TimeSpan.FromMinutes(n);
                if (s[^1] == 'h') return TimeSpan.FromHours(n);
            }
            throw new ArgumentException("--for takes a number followed by s, m or h, e.g. 30m");
        }

        private int Emit(ParseResult pr, Command c, QueryResult<ApplyView> r)
        {
            if (pr.GetValue(_json))
            {
                stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Envelope(CommandPath(c), r)));
                return r.ExitCode;
            }
            if (r.Data is not null) PlanRenderers.Apply(r.Data, stdout);
            foreach (var u in r.Unavailable) stdout.WriteLine($"unavailable: {u}");
            foreach (var x in r.Warnings) stdout.WriteLine($"! {x}");
            return r.ExitCode;
        }

        private Command View<T>(string name, string description, Func<ParseResult, QueryResult<T>> run, Action<T, TextWriter> text, params Option[] options)
            where T : class => View(name, description, run, _ => text, options);

        private Command View<T>(string name, string description, Func<ParseResult, QueryResult<T>> run, Func<ParseResult, Action<T, TextWriter>> textFor,
            params Option[] options)
            where T : class
        {
            var c = new Command(name, description);
            foreach (var o in options) c.Options.Add(o);
            c.SetAction(pr => Guard(pr, c, () =>
            {
                var r = run(pr);
                if (pr.GetValue(_json))
                {
                    stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Envelope(CommandPath(c), r)));
                    return r.ExitCode;
                }
                if (r.Data is not null) textFor(pr)(r.Data, stdout);
                if (r.Unavailable.Count > 0)
                {
                    stdout.WriteLine();
                    foreach (var u in r.Unavailable) stdout.WriteLine($"unavailable: {u}");
                }
                if (r.Warnings.Count > 0)
                {
                    stdout.WriteLine();
                    foreach (var x in r.Warnings) stdout.WriteLine($"! {x}");
                }
                return r.ExitCode;
            }));
            return c;
        }

        /// <summary>Maps exceptions to exit codes, and to an error envelope under --json.</summary>
        private int Guard(ParseResult pr, Command c, Func<int> body)
        {
            try { return body(); }
            catch (Exception e)
            {
                var (code, exit, msg) = e switch
                {
                    NotImplementedException => ("not_implemented", ExitCodes.Usage, e.Message),
                    ArgumentException => ("usage", ExitCodes.Usage, e.Message),
                    _ => ("internal", ExitCodes.InternalError, e.ToString()),
                };
                if (pr.GetValue(_json)) stdout.WriteLine(WfpuJson.Serialize(WfpuJson.Error(CommandPath(c), code, msg, exit)));
                else stderr.WriteLine(code == "internal" ? $"internal error: {msg}" : msg);
                return exit;
            }
        }
    }
}

/// <summary>Data of the <c>version</c> command.</summary>
public sealed record VersionInfo(string Version, string Runtime, string Architecture, string Os, int JsonSchemaVersion);
