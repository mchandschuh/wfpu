using Wfpu.Readers;

namespace Wfpu.Tests;

public class HostsFileTests
{
    [Fact]
    public void ParsesPinsAndOwnership()
    {
        var entries = HostsFile.Parse(
        [
            "# Copyright (c) 1993-2009 Microsoft Corp.",
            "",
            "#\t127.0.0.1       localhost",
            "160.79.104.10 api.anthropic.com",
            "160.79.104.10\tclaude.ai claude.com   # wfpu rules.claude-https",
            "garbage",
        ]);
        Assert.Equal(2, entries.Count);
        Assert.Equal((4, "160.79.104.10"), (entries[0].Line, entries[0].Address));
        Assert.Equal(["api.anthropic.com"], entries[0].Names);
        Assert.Equal(5, entries[1].Line);
        Assert.Equal(["claude.ai", "claude.com"], entries[1].Names);
        Assert.True(entries[1].Managed);
        Assert.False(entries[0].Managed);
    }
}

public class IniFileTests
{
    [Fact]
    public void ParsesWslConfig()
    {
        var ini = IniFile.Parse("""
            # comment
            [wsl2]
            networkingMode=nat
            firewall = true   # inline
            dnsTunneling=false

            [experimental]
            autoProxy=false
            orphan
            """);
        Assert.Equal("nat", ini["wsl2"]["networkingMode"]);
        Assert.Equal("true", ini["WSL2"]["FIREWALL"]);
        Assert.Equal("false", ini["wsl2"]["dnsTunneling"]);
        Assert.Equal("false", ini["experimental"]["autoProxy"]);
        Assert.Equal(2, ini.Count);
    }

    [Fact]
    public void KeysBeforeAnySectionAreIgnored() => Assert.Empty(IniFile.Parse("a=b\n"));
}

public class HyperVParseTests
{
    [Fact]
    public void ParsesNormalizedCmdletJson()
    {
        const string json = """
            {"creators":[{"VMCreatorId":"{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}","FriendlyName":"WSL"}],
             "settings":[{"Name":"{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}","Enabled":"True","DefaultInboundAction":"Block",
                          "DefaultOutboundAction":"Block","LoopbackEnabled":"True","AllowHostPolicyMerge":"True"}],
             "rules":[{"Name":"WslCore-Allow-Inbound-mDNS-IPv4","DisplayName":"x","Direction":"Inbound","Action":"Allow","Enabled":"True",
                       "VMCreatorId":"{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}","Protocol":"UDP","LocalPorts":["5353"],"RemotePorts":["Any"],
                       "LocalAddresses":["Any"],"RemoteAddresses":["Any"]}]}
            """;
        var s = HyperVReader.Parse(json);
        Assert.Equal("WSL", s.Creators.Single().FriendlyName);
        Assert.Equal("True", s.Settings.Single().AllowHostPolicyMerge);
        Assert.Equal(["5353"], s.Rules.Single().LocalPorts);
    }

    [Fact]
    public void EmptyCollectionsAreTolerated()
    {
        var s = HyperVReader.Parse("""{"creators":[],"settings":[],"rules":[]}""");
        Assert.Empty(s.Rules);
    }
}
