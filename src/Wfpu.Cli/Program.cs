using System.CommandLine;
using System.Runtime.InteropServices;
using System.Text;
using Wfpu.Cli.Text;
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
        return Run(args, new QueryService(), new ConfigService(), Console.Out, Console.Error);
    }

    /// <summary>Entry point for tests and hosts: runs one command line against <paramref name="queries"/>.</summary>
    public static int Run(string[] args, IQueryService queries, TextWriter stdout, TextWriter stderr) =>
        Run(args, queries, new ConfigService(), stdout, stderr);

    /// <summary>Entry point for tests and hosts, with an explicit config service (validate, plan, test).</summary>
    public static int Run(string[] args, IQueryService queries, IConfigService configs, TextWriter stdout, TextWriter stderr)
    {
        bool json = args.Contains("--json", StringComparer.Ordinal);
        var cli = new Cli(queries, configs, stdout, stderr);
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
        new Cli(queries, new ConfigService(), stdout, stderr).BuildRoot();

    /// <summary>"query summary" for the summary command; "" for the root.</summary>
    public static string CommandPath(Command c)
    {
        var names = new List<string>();
        for (Command? x = c; x is not null and not RootCommand; x = x.Parents.OfType<Command>().FirstOrDefault())
            names.Insert(0, x.Name);
        return string.Join(" ", names);
    }

    private sealed class Cli(IQueryService q, IConfigService cfg, TextWriter stdout, TextWriter stderr)
    {
        private readonly Option<bool> _json = new("--json")
        {
            Description = "Emit one machine-readable JSON envelope on stdout (all commands)",
            Recursive = true,
        };

        public RootCommand BuildRoot()
        {
            var root = new RootCommand("wfpu: Windows Filtering Platform lockdown utility (this build is read-only: query, validate, plan, test)");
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
