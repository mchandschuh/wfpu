# Documentation

| Doc | What it answers |
|---|---|
| [cli/](cli/README.md) | **The `wfpu` design spec**: query views and the access matrix, the JSON config format and schema, apply modes (merge / remove / replace), implementation notes, WSL, testing, the library and JSON contract, and the implemented config pipeline (validate / plan / test) |
| [cli/examples/](cli/examples/README.md) | Worked config examples: a full lockdown, plus merge and remove fragments |
| [../profiles/](../profiles/README.md) | Ready-to-use profiles: block everything; block everything except Claude Code |
| [findings.md](findings.md) | Lessons from hand-building a WFP lockdown, cited as **F#n** throughout |
| [research/boot-time-filtering.md](research/boot-time-filtering.md) | Locking down the window before BFE starts: what the platform offers, open questions, the experiment plan |

## The one thing to know

A lockdown built from an interactive PowerShell window usually lives in a **dynamic WFP session**.
Closing that window, a reboot, or a BFE restart removes every filter in it, silently (F#1). `wfpu`
exists to replace that with persistent, owned, verifiable objects. `wfpu query summary` tells you
which kind you have.
