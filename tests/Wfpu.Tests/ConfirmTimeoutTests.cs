using Wfpu.Apply;
using Wfpu.Cli;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Tests;

public sealed class ConfirmTimeoutTests
{
    [Theory]
    [InlineData("600", 600)]
    [InlineData("90s", 90)]
    [InlineData("10m", 600)]
    [InlineData("1h", 3600)]
    public void TakesSecondsOrAUnit(string text, int seconds) => Assert.Equal(seconds, Program.ParseTimeout(text));

    [Fact]
    public void RejectsOtherText()
    {
        Assert.Null(Program.ParseTimeout(null));
        foreach (string bad in new[] { "soon", "10d", "", "10 m", "m", "-5", "1hr" })
            Assert.Throws<ArgumentException>(() => Program.ParseTimeout(bad));
    }
}

/// <summary><c>apply.defaults</c>: options the command line leaves out come from the file.</summary>
public sealed class ApplyDefaultsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfpu-defaults-tests", Guid.NewGuid().ToString("N"));

    public ApplyDefaultsTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string FileWith(string? apply)
    {
        string text = File.ReadAllText(Fx.Example("home-lockdown.json"));
        string path = Path.Combine(_dir, "file.json");
        File.WriteAllText(path, apply is null ? text : text.Insert(text.IndexOf('{') + 1, $"\"apply\": {apply},"));
        return path;
    }

    private (int Code, string Out) Run(params string[] args)
    {
        var m = new FakeMachine();
        var live = new FakeMachine.Live(m);
        var applier = new ApplyService(new ConfigService(new FakeEnv(), live), live, new FakeMachine.Writer(m), new FakeMachine.Deadman(),
            new StateStore(Path.Combine(_dir, "state"), secure: false), () => true, () => DateTimeOffset.Now, () => m.Wfp, binarySource: null);
        var o = new StringWriter();
        int code = Program.Run(["apply", .. args], new FakeQueryService(), new FakeConfigService(), applier, o, new StringWriter());
        return (code, o.ToString());
    }

    [Fact]
    public void ParsesAndChecksDefaults()
    {
        static ParsedConfig P(string apply) => ConfigParser.Parse($$"""{ "schemaVersion": 1, "apply": {{apply}} }""", false);
        Assert.Equal(new ApplyDefaults("merge", 3600, true),
            P("""{ "defaults": { "mode": "merge", "confirmTimeout": "1h", "yes": true } }""").Config!.Apply!.Defaults);
        Assert.Equal(new ApplyDefaults(null, 120, false), P("""{ "defaults": { "confirmTimeout": 120 } }""").Config!.Apply!.Defaults);
        Assert.False(P("""{ "defaults": { "mode": "remove" } }""").Ok);
        Assert.False(P("""{ "defaults": { "confirmTimeout": "1hr" } }""").Ok);
        Assert.False(P("""{ "defaults": { "confirmTimeout": "10s" } }""").Ok);
        Assert.False(P("""{ "requireConfirmTimeout": true, "monitor": true, "defaults": { "confirmTimeout": "2h" } }""").Ok);
        Assert.False(P("""{ "defaults": { "force": true } }""").Ok);
    }

    [Fact]
    public void ApplyUsesTheFilesDefaultsForWhatTheCommandLineLeavesOut()
    {
        string file = FileWith("""{ "requireConfirmTimeout": true, "defaults": { "mode": "replace", "confirmTimeout": "10m", "yes": true } }""");
        var (code, text) = Run(file);
        Assert.True(code == ExitCodes.Ok, text);
        Assert.Contains("From the file's apply.defaults: --mode replace --confirm-timeout 600s --yes", text);
        Assert.Contains("AWAITING-CONFIRM", text);
        Assert.DoesNotContain("Type 'yes'", text);
    }

    [Fact]
    public void TheCommandLineWinsAndARemoveGetsNoDefaultTimeout()
    {
        string file = FileWith("""{ "defaults": { "mode": "replace", "confirmTimeout": "10m", "yes": true } }""");
        var (code, text) = Run(file, "--confirm-timeout", "45", "--dry-run");
        Assert.True(code == ExitCodes.Ok, text);
        Assert.Contains("From the file's apply.defaults: --mode replace --yes", text);

        Assert.Contains("From the file's apply.defaults: --yes" + Environment.NewLine, Run(file, "--mode", "remove").Out);
    }

    [Fact]
    public void WithoutADefaultModeItIsStillRequired()
    {
        Assert.Equal(ExitCodes.Usage, Run(FileWith(null)).Code);
        Assert.Equal(ExitCodes.Usage, Run(FileWith("""{ "defaults": { "yes": true } }""")).Code);
        Assert.Equal(ExitCodes.Usage, Run(Path.Combine(_dir, "missing.json")).Code);
    }
}
