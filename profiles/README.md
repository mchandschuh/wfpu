# Profiles

Ready-to-use starting points. Each is a complete `wfpu` config ([format](../.docs/cli/02-config-format.md)).
Copy one, edit it for your machine, then:

```powershell
wfpu validate my.json                 # schema + semantic checks against this machine
wfpu plan my.json --mode replace      # exactly what apply would create, change or delete
wfpu apply my.json --mode replace     # (not in the current read-only build)
wfpu test my.json                     # later: 0 = in sync, 3 = drift
```

| Profile | What it does |
|---|---|
| [block-all.json](block-all.json) | No network on any physical adapter (Wi-Fi, Ethernet, including ones that are disconnected now). WFP default block at the IP-packet and transport layers, global boot-time blocks, Windows Firewall default block in and out with all built-in allow rules disabled. Loopback keeps working |
| [claude-only.json](claude-only.json) | `block-all`, plus Claude Code (`claude.exe`) to the Anthropic API over HTTPS, and DHCP. No DNS: Anthropic names are pinned in the hosts file |
| [claude-wsl.json](claude-wsl.json) | Merge fragment for `claude-only`: lets Claude Code inside WSL reach the API too (`--mode merge`) |

## Before you apply

- **Have console access.** These profiles take the machine offline. Don't apply them over a remote
  session that needs the network.
- **Edit `programs.claude.path`** in `claude-only.json` to where `claude.exe` is installed
  (`where.exe claude`). The default is the native installer location,
  `%USERPROFILE%\.local\bin\claude.exe`. The firewall rule is bound to that path, so after moving or
  reinstalling Claude Code, update it and re-apply.
- **Anthropic API addresses.** `anthropic-api` is `160.79.104.0/23`, Anthropic's published range for
  the API. Check the current list in Anthropic's documentation ("IP addresses") and update the set
  if it changes. The hosts pin uses one address in that range; if `api.anthropic.com` moves, update
  the `hosts` entry too.
- **DHCP.** `claude-only` accepts DHCP replies (UDP 67 → 68, from the DHCP client service only) from
  any server, so new networks work. To accept only your own routers, list their addresses instead
  (see [home-lockdown.json](../.docs/cli/examples/home-lockdown.json)).
- **Interfaces.** Both profiles use `*physical`: every physical adapter, by adapter identity (LUID),
  so a USB Ethernet adapter or a re-enabled Wi-Fi card is covered too. Virtual adapters (WSL,
  Hyper-V, VPN) are left to Windows Firewall and the Hyper-V firewall.

## Claude Code settings

With only the API reachable, Claude Code's other traffic (auto-update checks, error reporting,
telemetry, `/bug`) will fail and retry. Turn it off:

```powershell
# for your user, persistent
setx CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC 1
```

or in `%USERPROFILE%\.claude\settings.json`:

```json
{
  "env": {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}
```

`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` is equivalent to setting `DISABLE_AUTOUPDATER`,
`DISABLE_BUG_COMMAND`, `DISABLE_ERROR_REPORTING` and `DISABLE_TELEMETRY`. Updates then become a
manual step: install the new version, check the path in `programs.claude.path`, re-apply.

Inside WSL (with `claude-wsl.json`), set the same variable in the Linux environment (for example in
`~/.claude/settings.json` there) and pin the same names in `/etc/hosts`, because DNS is blocked
there too.

Features that need other hosts won't work under `claude-only`: browser sign-in pages, MCP servers
reached through Anthropic's proxy, plugin marketplaces, web fetch/search from your machine. Sign in
with an API key or sign in before applying, and add explicit rules for anything else you need.
