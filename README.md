# mcp-config-guard

**Audit an MCP server config before you run it.**

MCP (Model Context Protocol) configs tell an AI client — Claude Desktop,
Cursor, VS Code and others — which local commands to launch and which
remote servers to trust. A config copied from a blog post or a chat can
quietly launch a shell, download unpinned code and run it, hand a server
your whole home directory, auto-approve every tool call, or embed a live
API key in plain text. mcp-config-guard reads that JSON first and tells
you, in plain language, what it found and how to fix it.

- **Live demo:** https://taha080.github.io/mcp-config-guard/ — paste a
  config, get a score and findings. Everything runs in your browser;
  nothing is uploaded and secret values are never shown back.
- **CLI:** zero-dependency Python, same rules, CI-friendly exit codes.

## Quick start

```bash
git clone https://github.com/taha080/mcp-config-guard.git
cd mcp-config-guard
python mcp_guard.py examples/risky.json
python mcp_guard.py --json --fail-on warning your-config.json
cat your-config.json | python mcp_guard.py -
```

Exit code is `1` when a finding at or above `--fail-on` (default
`error`) is present, `2` when the input cannot be read or parsed, and
`0` otherwise — so it drops straight into CI or a pre-commit check.

Example output:

```text
mcp-config-guard: score 0/100 (grade F), 7 finding(s)
[ERROR] MG102 (helper): Server launches a shell (bash) instead of a single program.
    Fix: Point command at the server binary itself, with fixed args.
[ERROR] MG103 (helper): Command downloads code and pipes it straight into an interpreter.
    Fix: Download, read, then run a pinned release instead.
[WARNING] MG106 (files): Server is given broad filesystem access (/).
    Fix: Scope it to the one project folder it needs.
```

## What it checks

| Rule | Severity | Finds |
| --- | --- | --- |
| MG101 | error | Server with no `command` and no `url`, malformed entries, missing `mcpServers` |
| MG102 | error | Server launches a shell (`bash`, `powershell`, …) instead of one program |
| MG103 | error | Download piped straight into an interpreter (`curl … \| sh`) |
| MG104 | error | Destructive / privilege patterns (`sudo`, `rm -rf`, `chmod 777`, …) |
| MG105 | warning | `npx`/`uvx`/… fetching an unpinned package, especially with `-y` |
| MG106 | warning | Broad filesystem access (`/`, `~`, `$HOME`, `C:\`, …) |
| MG107 | error | Privileged container or host root mounted (`--privileged`, `-v /:/`) |
| MG108 | warning | Broad permission flags (`--allow-all`, `--no-sandbox`, …) |
| MG109 | error | Hard-coded secret-looking values in `env` or `headers` (never printed) |
| MG110 | warning | Remote server over plain `http` (localhost exempt) |
| MG111 | error | Credentials embedded in the server URL |
| MG112 | warning | `autoApprove` / `alwaysAllow` approving every tool call |
| MG113 | warning | Duplicate JSON keys that can hide a second server definition |
| MG114 | info | Empty config with no servers |

Each audit also produces a 0–100 score and an A–F grade.

## How to use

1. Find your client's MCP config (for example `claude_desktop_config.json`,
   `.cursor/mcp.json`, or `.vscode/mcp.json`).
2. Run `python mcp_guard.py <that-file>` — or paste its contents into the
   [live demo](https://taha080.github.io/mcp-config-guard/).
3. Fix every error, read every warning, then start the client.

The bundled [`examples/safe.json`](examples/safe.json) scores 100/100;
[`examples/risky.json`](examples/risky.json) shows the kind of config
that should never be run as-is. Both are audited in CI on every push.

## Tech stack

- Python 3.10+ standard library only for the CLI (`mcp_guard.py`)
- Single-file HTML/CSS/JavaScript for the web tool (`index.html`) — no
  build step, no tracking, no network calls
- `pytest` test suite (21 tests) and GitHub Actions CI

## Limits

This is a static check of the config file, not a sandbox and not a
review of the server's own code. A clean score means the config does
not contain these known-dangerous patterns; it does not prove a server
is trustworthy. Pin versions, scope folders, reference secrets from the
environment, and still read the server's documentation.

## Licence

MIT — see [LICENSE](LICENSE). Built by Taha Ahsan.
