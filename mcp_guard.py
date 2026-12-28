#!/usr/bin/env python3
"""mcp-config-guard — audit an MCP server config before you run it.

MCP (Model Context Protocol) configs tell an AI client which local
commands to launch and which remote servers to trust. A config copied
from the internet can quietly run a shell, download unpinned code,
hand a server your whole home directory, or embed a live API key in
plain text. This tool reads that JSON first and reports what it finds.

Zero dependencies. Usage:

    python mcp_guard.py config.json
    python mcp_guard.py --json config.json
    cat config.json | python mcp_guard.py -
    python mcp_guard.py --fail-on warning config.json

Exit code is 1 when a finding at or above --fail-on (default: error)
is present, 2 when the input cannot be read or parsed, else 0.
Secret values are never printed back.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
SEVERITY_PENALTY = {"info": 3, "warning": 10, "error": 25}

SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe",
                  "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
PACKAGE_RUNNERS = {"npx", "uvx", "pnpm", "yarn", "bunx", "pipx"}
DANGEROUS_FLAGS = ("--allow-all", "--dangerously-skip-permissions",
                   "--no-sandbox", "--privileged", "--allow-run",
                   "--allow-write", "--allow-env", "--allow-net")
BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%",
               "c:\\", "c:/", "/home", "/users", "/root", "/etc"}
SECRET_KEY_HINTS = ("key", "token", "secret", "password", "passwd",
                    "credential", "auth", "private")
PLACEHOLDER_RE = re.compile(
    r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<[^>]+>|"
    r"your[-_ ].*|x{3,}.*|example.*|changeme|placeholder.*|)$",
    re.IGNORECASE)
TOKEN_SHAPE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
PIPE_TO_SHELL_RE = re.compile(
    r"(curl|wget|irm|iwr)\b[^|]*\|\s*(sh|bash|zsh|powershell|pwsh|python3?|node)\b",
    re.IGNORECASE)
DESTRUCTIVE_RE = re.compile(
    r"(\brm\s+-[a-z]*r[a-z]*f|\bsudo\b|\bchmod\s+777\b|"
    r"\bmkfs\b|\bdd\s+if=|:\(\)\s*\{)", re.IGNORECASE)
PINNED_RE = re.compile(r"(@\d|==\d|@v?\d+\.\d+)")


@dataclass
class Finding:
    rule: str
    severity: str
    server: str
    message: str
    advice: str


def _basename(command: str) -> str:
    return command.replace("\\", "/").rstrip("/").split("/")[-1].lower()


def _looks_like_secret(key: str, value: str) -> bool:
    if PLACEHOLDER_RE.match(value.strip()):
        return False
    if TOKEN_SHAPE_RE.search(value):
        return True
    key_hint = any(hint in key.lower() for hint in SECRET_KEY_HINTS)
    return key_hint and len(value.strip()) >= 12


def _audit_server(name: str, server: object) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, severity: str, message: str, advice: str) -> None:
        findings.append(Finding(rule, severity, name, message, advice))

    if not isinstance(server, dict):
        add("MG101", "error", "Server entry is not a JSON object.",
            "Use an object with a command or a url.")
        return findings

    command = server.get("command")
    url = server.get("url") or server.get("serverUrl")
    args = server.get("args") or []
    if not isinstance(args, list):
        add("MG101", "error", "args is not a list.",
            "Pass args as a list of strings.")
        args = []
    arg_text = " ".join(str(a) for a in args)
    full_command = f"{command or ''} {arg_text}".strip()

    if not command and not url:
        add("MG101", "error", "Server has neither a command nor a url.",
            "Add a command for a local server or a url for a remote one.")

    if isinstance(command, str) and _basename(command) in SHELL_COMMANDS:
        add("MG102", "error",
            f"Server launches a shell ({_basename(command)}) instead of "
            "a single program.",
            "Point command at the server binary itself, with fixed args.")
    if PIPE_TO_SHELL_RE.search(full_command):
        add("MG103", "error",
            "Command downloads code and pipes it straight into an "
            "interpreter.",
            "Download, read, then run a pinned release instead.")
    if DESTRUCTIVE_RE.search(full_command):
        add("MG104", "error",
            "Command contains a destructive or privilege-escalating "
            "pattern (sudo, rm -rf, chmod 777, ...).",
            "Remove it; an MCP server should not need it.")

    if isinstance(command, str) and _basename(command) in PACKAGE_RUNNERS:
        # Only the first positional argument is the package; later ones
        # are arguments to the server itself (paths, ports, ...).
        packages = [str(a) for a in args
                    if not str(a).startswith("-")
                    and a not in ("dlx", "exec", "run")][:1]
        auto_yes = any(str(a) in ("-y", "--yes") for a in args)
        unpinned = [p for p in packages if not PINNED_RE.search(p)]
        if unpinned:
            add("MG105", "warning",
                "Package runner will fetch unpinned package(s) "
                f"({', '.join(unpinned[:3])})"
                + (" with auto-confirm (-y)" if auto_yes else "")
                + ", so the code can change under you.",
                "Pin an exact version, e.g. package@1.2.3.")

    for arg in args:
        text = str(arg).strip()
        if text.lower() in BROAD_PATHS or text in ("~", "/"):
            add("MG106", "warning",
                f"Server is given broad filesystem access ({text}).",
                "Scope it to the one project folder it needs.")
            break
    if "--privileged" in arg_text or re.search(r"(^|\s)-v\s+/:/", arg_text):
        add("MG107", "error",
            "Container is started privileged or with the host root "
            "mounted.",
            "Drop --privileged and mount only the needed folder.")
    for flag in DANGEROUS_FLAGS:
        if flag in arg_text and flag != "--privileged":
            add("MG108", "warning",
                f"Broad permission flag {flag} is enabled.",
                "Grant only the specific permission the server needs.")
            break

    env = server.get("env") or {}
    if isinstance(env, dict):
        for key, value in env.items():
            if isinstance(value, str) and _looks_like_secret(str(key), value):
                add("MG109", "error",
                    f"env.{key} looks like a hard-coded secret in plain "
                    "text (value not shown).",
                    "Reference an environment variable instead, e.g. "
                    f'"${{{key}}}".')
    headers = server.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if isinstance(value, str) and _looks_like_secret(str(key), value):
                add("MG109", "error",
                    f"headers.{key} looks like a hard-coded secret in "
                    "plain text (value not shown).",
                    "Reference an environment variable instead.")

    if isinstance(url, str) and url:
        parsed = urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in (
                "localhost", "127.0.0.1", "::1"):
            add("MG110", "warning",
                "Remote server uses plain http, so traffic (and any "
                "token) is unencrypted.",
                "Use the https endpoint.")
        if parsed.username or parsed.password:
            add("MG111", "error",
                "Server url embeds credentials (not shown).",
                "Move credentials into a header referenced from the "
                "environment.")

    for key in ("autoApprove", "alwaysAllow", "auto_approve"):
        value = server.get(key)
        if value is True or (isinstance(value, list) and "*" in value):
            add("MG112", "warning",
                f"{key} approves every tool call without asking.",
                "Approve tools one by one, or list only read-only ones.")
    return findings


def audit_config(text: str) -> list[Finding]:
    """Audit MCP config JSON text. Raises ValueError on bad JSON."""
    duplicates: list[str] = []

    def _pairs(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        return dict(pairs)

    try:
        data = json.loads(text, object_pairs_hook=_pairs)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc

    findings: list[Finding] = []
    for key in sorted(set(duplicates)):
        findings.append(Finding(
            "MG113", "warning", "(config)",
            f'Key "{key}" appears more than once; only the last value '
            "is used, which can hide a second server definition.",
            "Remove the duplicate key."))

    if not isinstance(data, dict):
        findings.append(Finding(
            "MG101", "error", "(config)",
            "Top level is not a JSON object.",
            'Use an object such as {"mcpServers": {...}}.'))
        return findings

    servers = None
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            servers = data[key]
            break
    if servers is None:
        # A bare {name: server, ...} mapping is also accepted.
        if data and all(isinstance(v, dict) for v in data.values()):
            servers = data
        else:
            findings.append(Finding(
                "MG101", "error", "(config)",
                "No mcpServers object found.",
                'Wrap servers as {"mcpServers": {"name": {...}}}.'))
            return findings
    if not servers:
        findings.append(Finding(
            "MG114", "info", "(config)", "No servers are defined.",
            "Add at least one server, or remove the empty config."))
    for name, server in servers.items():
        findings.extend(_audit_server(str(name), server))
    return findings


def score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY[f.severity] for f in findings))


def grade(value: int) -> str:
    if value >= 90:
        return "A"
    if value >= 75:
        return "B"
    if value >= 60:
        return "C"
    if value >= 40:
        return "D"
    return "F"


def render_text(findings: list[Finding]) -> str:
    value = score(findings)
    lines = [f"mcp-config-guard: score {value}/100 (grade {grade(value)}), "
             f"{len(findings)} finding(s)"]
    if not findings:
        lines.append("No problems found. Still read the server's own "
                     "docs before trusting it.")
    for f in sorted(findings,
                    key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule)):
        lines.append(f"[{f.severity.upper()}] {f.rule} ({f.server}): "
                     f"{f.message}")
        lines.append(f"    Fix: {f.advice}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit an MCP server config before you run it.")
    parser.add_argument("path", nargs="?", default="-",
                        help="Config file to audit, or - for stdin")
    parser.add_argument("--json", action="store_true",
                        help="Print findings as JSON")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        default="error",
                        help="Lowest severity that fails (default error)")
    opts = parser.parse_args(argv)

    try:
        text = (sys.stdin.read() if opts.path == "-"
                else Path(opts.path).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"mcp-config-guard: cannot read {opts.path}: {exc}",
              file=sys.stderr)
        return 2
    try:
        findings = audit_config(text)
    except ValueError as exc:
        print(f"mcp-config-guard: {exc}", file=sys.stderr)
        return 2

    if opts.json:
        value = score(findings)
        print(json.dumps({
            "score": value, "grade": grade(value),
            "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render_text(findings))
    threshold = SEVERITY_ORDER[opts.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold
                    for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
