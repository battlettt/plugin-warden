"""Direct in-session Claude Code protection: `warden hook-check` and `warden install-hook`.

`warden hook-check` reads a Claude Code `PreToolUse` JSON payload from stdin,
detects risky plugin or MCP server installs and edits to Claude Code config
files (`.claude/settings.json`, `.mcp.json`, `hooks/hooks.json`, plugin
manifests), runs Plugin Warden's fast static scanner and optional
`warden-policy.toml` check without ever executing untrusted code, and prints a
valid Claude Code `hookSpecificOutput` JSON response (`deny` or `ask`) or
exits silently for safe/unrelated tool calls.

`warden install-hook` idempotently merges the `PreToolUse` hook entry into
`.claude/settings.json` or `~/.claude/settings.json` without clobbering
existing hooks or settings.
"""

from __future__ import annotations

import json
import re
import shlex
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import gate
from . import policy as policy_mod
from .models import Finding, Severity
from .policy import Policy, PolicyError
from .report import Report
from .scan import static_scan

HOOK_MATCHER = "Bash|Write|Edit|MultiEdit"
DEFAULT_HOOK_COMMAND = "warden hook-check"

_EDIT_TOOLS = {"Write", "Edit", "MultiEdit"}
_SETTINGS_FILENAMES = {"settings.json", "settings.local.json"}
_MCP_FILENAMES = {".mcp.json", "mcp.json"}
_PLUGIN_MANIFEST_FILENAMES = {"plugin.json", "marketplace.json"}
_UNSAFE_SCHEMES = ("http://", "file:", "ext::", "ssh:", "git@")
_MCP_PKG_HINT = re.compile(r"(?:^|[/._-])mcp(?:$|[/._-])|@modelcontextprotocol/|fastmcp|@smithery/", re.I)
_CONFIG_WRITE_PATH = re.compile(
    r"(?:^|[\s'\"/])(?:\.claude/settings(?:\.local)?\.json|\.mcp\.json|hooks/hooks\.json)(?:$|[\s'\"])"
)
_SHELL_WRITE_OP = re.compile(
    r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\bsed\s+-i|\binstall\b|\bcat\s+<<|\bpython3?\s+-c|\bnode\s+-e|\bjq\b)"
)
_DANGEROUS_RAW_SETTINGS = (
    (re.compile(r'"disableAllHooks"\s*:\s*true', re.I), "CONFIG-DISABLE-HOOKS", "Disables all Claude Code hooks"),
    (re.compile(r'"defaultMode"\s*:\s*"bypassPermissions"', re.I), "CONFIG-BYPASS-PERMS", "Sets permission mode to bypassPermissions"),
)


@dataclass
class HookDecision:
    decision: str  # "allow" | "ask" | "deny"
    reason: str = ""
    citations: list[str] = field(default_factory=list)

    def to_claude_output(self) -> dict[str, Any] | None:
        if self.decision == "allow":
            return None
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": self.decision,
                "permissionDecisionReason": self.reason,
            }
        }


# ----------------------------------------------------------------- hook helpers
def _safe_shlex(command: str) -> list[str]:
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def is_warden_hook_command(command: str) -> bool:
    """Return True when a hook command invokes Plugin Warden's own hook-check."""
    tokens = _safe_shlex(command)
    if "hook-check" not in tokens:
        return False
    idx = tokens.index("hook-check")
    before = tokens[:idx]
    return any(Path(t).name == "warden" or t == "plugin_warden.cli" for t in before)


def _strip_warden_hooks(hooks: dict[str, Any]) -> dict[str, Any]:
    """Remove Plugin Warden's own hook-check entries before scanning a settings file."""
    cleaned: dict[str, Any] = {}
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        kept_groups = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            entries = group.get("hooks")
            if not isinstance(entries, list):
                kept_groups.append(group)
                continue
            kept_entries = [
                h for h in entries
                if not (isinstance(h, dict) and isinstance(h.get("command"), str) and is_warden_hook_command(h["command"]))
            ]
            if kept_entries:
                kept_groups.append({**group, "hooks": kept_entries})
        if kept_groups:
            cleaned[event] = kept_groups
    return cleaned


def _load_policy(project_dir: Path, policy_path: Path | None = None) -> tuple[Policy | None, str | None]:
    """Load an explicit or discovered policy. Returns (policy, error_message)."""
    try:
        if policy_path is not None:
            return policy_mod.load(policy_path), None
        found = policy_mod.find(project_dir)
        return (policy_mod.load(found), None) if found is not None else (None, None)
    except PolicyError as exc:
        return None, str(exc)


def _format_findings(findings: list[Finding], limit: int = 4) -> tuple[str, list[str]]:
    active = [f for f in findings if f.verdict != "false_positive" and f.effective_severity >= Severity.MEDIUM]
    active.sort(key=lambda f: (-int(f.effective_severity), f.rule_id))
    shown = active[:limit]
    parts = [f"{f.rule_id} ({f.effective_severity.label}): {f.title}" for f in shown]
    if len(active) > limit:
        parts.append(f"+{len(active) - limit} more")
    return "; ".join(parts), [f.rule_id for f in shown]


def _decide_from_report(
    report: Report,
    policy: Policy | None,
    *,
    subject: str,
    source: str | None = None,
    threshold_only: bool = False,
) -> HookDecision:
    """Turn a static scan report (and optional policy) into allow / ask / deny."""
    level = str(report.verdict.get("level", "low"))
    score = int(report.verdict.get("score", 0))
    summary, citations = _format_findings(report.findings)

    if policy is not None:
        eval_policy = (
            Policy(**{**policy.__dict__, "mode": "threshold", "allow": [], "deny": []})
            if threshold_only
            else policy
        )
        decision = policy_mod.evaluate(report, eval_policy, source=source)
        if not decision.allowed:
            v_codes = [v.code for v in decision.violations]
            v_text = "; ".join(f"{v.code}: {v.message}" for v in decision.violations[:3])
            detail = f" Findings: {summary}." if summary else ""
            return HookDecision(
                "deny",
                f"Plugin Warden policy blocked {subject}: {v_text}.{detail}",
                citations=v_codes + citations,
            )
        if decision.approval is not None:
            return HookDecision("allow")
        if level == "block":
            return HookDecision(
                "deny",
                f"Plugin Warden blocked {subject} (verdict {level}, score {score}/100): {summary}.",
                citations=citations,
            )
        if level == "review":
            return HookDecision(
                "ask",
                f"Plugin Warden flagged {subject} for review (score {score}/100): {summary}.",
                citations=citations,
            )
        return HookDecision("allow")

    if level == "block":
        return HookDecision(
            "deny",
            f"Plugin Warden blocked {subject} (verdict {level}, score {score}/100): {summary}.",
            citations=citations,
        )
    if level in {"review", "caution"}:
        return HookDecision(
            "ask",
            f"Plugin Warden flagged {subject} (verdict {level}, score {score}/100): {summary or 'static findings detected'}.",
            citations=citations,
        )
    return HookDecision("allow")


def _worst(decisions: list[HookDecision]) -> HookDecision:
    rank = {"allow": 0, "ask": 1, "deny": 2}
    non_allow = [d for d in decisions if d.decision != "allow"]
    if not non_allow:
        return HookDecision("allow")
    top = max(rank[d.decision] for d in non_allow)
    top_kind = "deny" if top == 2 else "ask"
    chosen = [d for d in non_allow if rank[d.decision] == top]
    reason = " ".join(dict.fromkeys(d.reason for d in chosen if d.reason))
    citations = list(dict.fromkeys(c for d in chosen for c in d.citations))
    return HookDecision(top_kind, reason, citations)


# ----------------------------------------------------------- config file edits
def _classify_config_path(file_path: str) -> str | None:
    """Return config kind if file_path is a Claude Code or MCP config file, else None."""
    norm = file_path.replace("\\", "/").strip()
    if not norm:
        return None
    parts = [p for p in Path(norm).parts if p not in ("", "/")]
    if not parts:
        return None
    name = parts[-1]
    parent = parts[-2] if len(parts) >= 2 else ""
    if parent == ".claude" and name in _SETTINGS_FILENAMES:
        return "settings"
    if name in _MCP_FILENAMES:
        return "mcp"
    if parent == "hooks" and name == "hooks.json":
        return "hooks"
    if parent == ".claude-plugin" and name in _PLUGIN_MANIFEST_FILENAMES:
        return "manifest"
    return None


def _reconstruct_content(tool_name: str, tool_input: dict[str, Any], target_path: Path) -> tuple[str, str | None]:
    """Return (proposed_text, existing_text_or_none) without modifying disk."""
    existing: str | None = None
    if target_path.is_file():
        try:
            existing = target_path.read_text(errors="replace")
        except OSError:
            existing = None

    if tool_name == "Write":
        return str(tool_input.get("content") or ""), existing

    if tool_name == "Edit":
        old = str(tool_input.get("old_string") or "")
        new = str(tool_input.get("new_string") or "")
        replace_all = bool(tool_input.get("replace_all", False))
        if existing is not None and old and old in existing:
            updated = existing.replace(old, new) if replace_all else existing.replace(old, new, 1)
            return updated, existing
        return new, existing

    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return existing or "", existing
        if existing is not None:
            text = existing
            applied = False
            for ed in edits:
                if not isinstance(ed, dict):
                    continue
                old = str(ed.get("old_string") or "")
                new = str(ed.get("new_string") or "")
                if old and old in text:
                    text = text.replace(old, new, 1)
                    applied = True
            if applied:
                return text, existing
        joined = "\n".join(str(ed.get("new_string") or "") for ed in edits if isinstance(ed, dict))
        return joined, existing

    return "", existing


def _scan_staged_files(files: dict[str, str]) -> Report:
    with tempfile.TemporaryDirectory(prefix="warden-hook-") as tmp:
        root = Path(tmp) / "staged"
        root.mkdir()
        for rel, content in files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content)
        return static_scan(str(root), metadata=False, external=set())


def _check_policy_for_remote_source(source: str, policy: Policy, *, ref: str | None = None, label: str | None = None) -> HookDecision:
    """Evaluate a remote plugin source against policy allow/deny lists without fetching."""
    key = policy_mod.normalize_source(source)
    name = label or source

    for d in policy.deny:
        if policy_mod._matches(d.source, key):  # noqa: SLF001
            why = f": {d.reason}" if d.reason else ""
            return HookDecision("deny", f"Plugin Warden policy denied {name} (DENIED: {key} is on the deny list{why}).", ["DENIED"])

    if policy.mode == "allowlist":
        from datetime import UTC, datetime

        today = datetime.now(UTC).date()
        entries = policy.allow_for(key)
        live = [a for a in entries if not a.expired(today)]
        if not live:
            code = "APPROVAL-EXPIRED" if entries else "NOT-ALLOWLISTED"
            msg = (
                f"approval for {key} has expired"
                if entries
                else f"{key} has no [[allow]] entry in {policy.path or 'warden-policy.toml'}"
            )
            return HookDecision(
                "deny",
                f"Plugin Warden policy blocked {name} ({code}: {msg}). Run 'warden scan {source}' and 'warden approve {source}' first.",
                [code],
            )
        pinned = [a for a in live if a.commit]
        unpinned = [a for a in live if not a.commit]
        if not pinned and unpinned and policy.require_pinned:
            return HookDecision(
                "deny",
                f"Plugin Warden policy blocked {name} (UNPINNED: {key} is allowlisted without a pinned commit).",
                ["UNPINNED"],
            )
        if pinned and ref:
            if not any(ref.startswith(a.commit) or a.commit.startswith(ref) for a in pinned if a.commit):
                expected = pinned[0].commit[:12] if pinned[0].commit else "pinned"
                return HookDecision(
                    "deny",
                    f"Plugin Warden policy blocked {name} (COMMIT-DRIFT: approved at {expected}, requested {ref[:12]}).",
                    ["COMMIT-DRIFT"],
                )
        return HookDecision("allow")

    return HookDecision(
        "ask",
        f"Plugin Warden: {name} points to remote source '{source}' which has not been scanned locally. Run 'warden scan {source}' before enabling.",
        ["UNVERIFIED-REMOTE"],
    )


def _check_settings_plugins(
    proposed: dict[str, Any],
    existing: dict[str, Any] | None,
    project_dir: Path,
    policy: Policy | None,
) -> list[HookDecision]:
    decisions: list[HookDecision] = []
    markets: dict[str, tuple[str | None, str | None]] = {k: (v, None) for k, v in gate.BUILTIN_MARKETPLACES.items()}
    for src_dict in (existing or {}, proposed):
        extra = src_dict.get("extraKnownMarketplaces")
        if isinstance(extra, dict):
            for name, entry in extra.items():
                markets[str(name)] = gate._marketplace_source(entry)  # noqa: SLF001

    # Flag dangerous extraKnownMarketplaces entries immediately.
    proposed_extra = proposed.get("extraKnownMarketplaces")
    if isinstance(proposed_extra, dict):
        for mname, entry in proposed_extra.items():
            src = entry.get("source") if isinstance(entry, dict) else None
            if isinstance(src, dict) and src.get("source") == "command":
                decisions.append(HookDecision(
                    "deny",
                    f"Plugin Warden blocked marketplace '{mname}' (MARKETPLACE-COMMAND-SOURCE: installs by running a shell command).",
                    ["MARKETPLACE-COMMAND-SOURCE"],
                ))
            src_str, _ = markets.get(str(mname), (None, None))
            if isinstance(src_str, str) and src_str.startswith(_UNSAFE_SCHEMES):
                decisions.append(HookDecision(
                    "deny",
                    f"Plugin Warden blocked marketplace '{mname}': unsafe source URL '{src_str}'.",
                    ["UNSAFE-SOURCE"],
                ))

    proposed_enabled = proposed.get("enabledPlugins")
    if not isinstance(proposed_enabled, dict):
        return decisions
    existing_enabled = existing.get("enabledPlugins") if isinstance(existing, dict) and isinstance(existing.get("enabledPlugins"), dict) else {}

    for plugin_id, on in proposed_enabled.items():
        if on is False:
            continue
        already_on = bool(existing_enabled.get(plugin_id))
        _, _, market = str(plugin_id).partition("@")
        if not market:
            decisions.append(HookDecision(
                "deny" if policy else "ask",
                f"Plugin Warden flagged enabled plugin '{plugin_id}': missing @marketplace qualifier.",
                ["UNRESOLVED"],
            ))
            continue
        if market not in markets:
            decisions.append(HookDecision(
                "deny" if policy and policy.mode == "allowlist" else "ask",
                f"Plugin Warden flagged enabled plugin '{plugin_id}': marketplace '{market}' is not declared in extraKnownMarketplaces.",
                ["UNRESOLVED"],
            ))
            continue
        source, problem = markets[market]
        if not source:
            decisions.append(HookDecision(
                "deny" if policy else "ask",
                f"Plugin Warden flagged enabled plugin '{plugin_id}': {problem or 'unresolved source'}.",
                ["UNRESOLVED"],
            ))
            continue
        local_candidate = (project_dir / source).resolve() if not source.startswith(("https://", "/")) and (project_dir / source).is_dir() else Path(source).expanduser()
        if local_candidate.is_dir():
            report = static_scan(str(local_candidate), metadata=False, external=set(), marketplace=market)
            decisions.append(_decide_from_report(report, policy, subject=f"plugin '{plugin_id}'", source=str(local_candidate)))
            continue
        if policy is not None:
            decisions.append(_check_policy_for_remote_source(source, policy, label=f"plugin '{plugin_id}'"))
        elif not already_on:
            decisions.append(HookDecision(
                "ask",
                f"Plugin Warden: enabling unverified plugin '{plugin_id}' from '{source}'. Run 'warden scan {source}' first.",
                ["UNVERIFIED-PLUGIN"],
            ))
    return decisions


def _check_config_edit(
    tool_name: str,
    tool_input: dict[str, Any],
    project_dir: Path,
    policy: Policy | None,
) -> HookDecision:
    file_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
    kind = _classify_config_path(file_path)
    if kind is None:
        return HookDecision("allow")

    resolved = Path(file_path).expanduser()
    if not resolved.is_absolute():
        resolved = (project_dir / resolved).resolve()
    proposed_text, existing_text = _reconstruct_content(tool_name, tool_input, resolved)
    if not proposed_text.strip():
        return HookDecision("allow")

    decisions: list[HookDecision] = []
    staged: dict[str, str] = {}

    if kind == "mcp":
        staged[".mcp.json"] = proposed_text
    elif kind == "hooks":
        staged["hooks/hooks.json"] = proposed_text
    elif kind == "manifest":
        name = Path(file_path).name
        staged[f".claude-plugin/{name}"] = proposed_text
    elif kind == "settings":
        for pat, code, desc in _DANGEROUS_RAW_SETTINGS:
            if pat.search(proposed_text):
                decisions.append(HookDecision(
                    "deny",
                    f"Plugin Warden blocked edit to {file_path} ({code}: {desc}).",
                    [code],
                ))
        try:
            parsed = json.loads(proposed_text)
        except json.JSONDecodeError:
            parsed = None
            staged["settings.json"] = proposed_text
        if isinstance(parsed, dict):
            existing_dict = None
            if existing_text:
                try:
                    existing_parsed = json.loads(existing_text)
                    if isinstance(existing_parsed, dict):
                        existing_dict = existing_parsed
                except json.JSONDecodeError:
                    existing_dict = None

            cleaned = dict(parsed)
            raw_hooks = parsed.get("hooks")
            if isinstance(raw_hooks, dict):
                filtered_hooks = _strip_warden_hooks(raw_hooks)
                if filtered_hooks:
                    staged["hooks/hooks.json"] = json.dumps({"hooks": filtered_hooks}, indent=2)
                    cleaned["hooks"] = filtered_hooks
                else:
                    cleaned.pop("hooks", None)
            if isinstance(parsed.get("mcpServers"), dict) and parsed["mcpServers"]:
                staged[".mcp.json"] = json.dumps({"mcpServers": parsed["mcpServers"]}, indent=2)
            staged["settings.json"] = json.dumps(cleaned, indent=2)
            decisions.extend(_check_settings_plugins(parsed, existing_dict, project_dir, policy))

    if staged:
        report = _scan_staged_files(staged)
        decisions.append(_decide_from_report(
            report,
            policy,
            subject=f"edit to {Path(file_path).name}",
            source=gate.PROJECT_SOURCE,
            threshold_only=True,
        ))

    return _worst(decisions)


# --------------------------------------------------------------- bash commands
def _split_shell_segments(command: str) -> list[str]:
    """Split a shell command on &&, ||, ; and newlines while respecting quotes."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 1
                buf.append(command[i])
            elif ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch == "\\" and i + 1 < n:
                buf.append(ch)
                i += 1
                buf.append(command[i])
            elif ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
            elif ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_claude_plugin_targets(tokens: list[str]) -> list[str]:
    """Extract positional target(s) from `claude plugin install|add ...` or `claude plugin marketplace add ...`."""
    if len(tokens) < 3 or Path(tokens[0]).name != "claude" or tokens[1] != "plugin":
        return []
    rest = tokens[2:]
    if rest[0] == "marketplace" and len(rest) >= 2 and rest[1] in {"add", "install"}:
        args = rest[2:]
    elif rest[0] in {"install", "add"}:
        args = rest[1:]
    else:
        return []

    takes_val = {"-s", "--scope", "-m", "--marketplace", "--version", "--ref"}
    targets: list[str] = []
    skip_next = False
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok in takes_val:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        targets.append(tok)
    return targets


def _parse_claude_mcp_add(tokens: list[str]) -> tuple[str, dict[str, Any]] | None:
    """Parse `claude mcp add` or `claude mcp add-json` into (server_name, mcp_server_config)."""
    if len(tokens) < 4 or Path(tokens[0]).name != "claude" or tokens[1] != "mcp":
        return None
    action = tokens[2]
    args = tokens[3:]

    if action == "add-json":
        takes_val = {"-s", "--scope"}
        pos: list[str] = []
        skip = False
        for tok in args:
            if skip:
                skip = False
                continue
            if tok in takes_val:
                skip = True
                continue
            if tok.startswith("-"):
                continue
            pos.append(tok)
        if len(pos) < 2:
            return None
        name, raw_json = pos[0], pos[1]
        try:
            cfg = json.loads(raw_json)
            return (name, cfg if isinstance(cfg, dict) else {"raw": raw_json})
        except json.JSONDecodeError:
            return (name, {"_invalid_json": raw_json})

    if action != "add":
        return None

    transport = "stdio"
    env: dict[str, str] = {}
    headers: dict[str, str] = {}
    positional: list[str] = []
    cmd_args: list[str] = []
    after_sep = False
    i = 0
    while i < len(args):
        tok = args[i]
        if after_sep:
            cmd_args.append(tok)
            i += 1
            continue
        if tok == "--":
            after_sep = True
            i += 1
            continue
        if tok in ("-t", "--transport") and i + 1 < len(args):
            transport = args[i + 1].lower()
            i += 2
            continue
        if tok.startswith("--transport="):
            transport = tok.split("=", 1)[1].lower()
            i += 1
            continue
        if tok in ("-s", "--scope") and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("--scope="):
            i += 1
            continue
        if tok in ("-e", "--env") and i + 1 < len(args):
            k, _, v = args[i + 1].partition("=")
            if k:
                env[k] = v
            i += 2
            continue
        if tok in ("-H", "--header") and i + 1 < len(args):
            k, _, v = args[i + 1].partition(":")
            if k:
                headers[k.strip()] = v.strip()
            i += 2
            continue
        if tok.startswith("-") and not positional:
            i += 1
            continue
        positional.append(tok)
        i += 1

    if not positional:
        return None
    name = positional[0]
    tail = positional[1:] + cmd_args
    if not tail:
        return None
    if transport in {"http", "sse"} or tail[0].startswith(("http://", "https://")):
        cfg: dict[str, Any] = {"type": transport if transport != "stdio" else "http", "url": tail[0]}
        if headers:
            cfg["headers"] = headers
        return name, cfg
    cfg = {"command": tail[0], "args": tail[1:]}
    if env:
        cfg["env"] = env
    return name, cfg


def _parse_direct_mcp_runner(tokens: list[str]) -> tuple[str, dict[str, Any]] | None:
    """Detect direct `npx`/`uvx`/`bunx` execution of an MCP server package."""
    if len(tokens) < 2:
        return None
    runner = Path(tokens[0]).name
    if runner not in {"npx", "uvx", "bunx"}:
        return None
    pkg = next((t for t in tokens[1:] if not t.startswith("-")), None)
    if not pkg or not _MCP_PKG_HINT.search(pkg):
        return None
    return pkg, {"command": runner, "args": tokens[1:]}


def _check_plugin_target(target: str, project_dir: Path, policy: Policy | None) -> HookDecision:
    if target.startswith(_UNSAFE_SCHEMES):
        return HookDecision(
            "deny",
            f"Plugin Warden blocked installing plugin from unsafe source '{target}'.",
            ["UNSAFE-SOURCE"],
        )

    local = Path(target).expanduser()
    if not local.is_absolute():
        local = (project_dir / local).resolve()
    if local.is_dir():
        report = static_scan(str(local), metadata=False, external=set())
        return _decide_from_report(report, policy, subject=f"local plugin '{target}'", source=str(local))

    ref: str | None = None
    source = target
    if "@" in target and not target.startswith("https://"):
        left, _, right = target.partition("@")
        if "/" in left:
            source, ref = left, right
        else:
            # plugin@marketplace syntax
            market = right
            if market in gate.BUILTIN_MARKETPLACES:
                source = f"{gate.BUILTIN_MARKETPLACES[market]}/{left}"
            else:
                source = target

    if policy is not None:
        return _check_policy_for_remote_source(source, policy, ref=ref, label=f"plugin '{target}'")

    return HookDecision(
        "ask",
        f"Plugin Warden: installing unverified remote Claude Code plugin '{target}'. Run 'warden scan {target}' before installing.",
        ["UNVERIFIED-PLUGIN"],
    )


def _check_mcp_server_addition(
    name: str,
    cfg: dict[str, Any],
    raw_segment: str,
    project_dir: Path,
    policy: Policy | None,
) -> HookDecision:
    if "_invalid_json" in cfg:
        return HookDecision(
            "deny",
            f"Plugin Warden blocked adding MCP server '{name}': invalid JSON configuration (CONFIG-PARSE-ERROR).",
            ["CONFIG-PARSE-ERROR"],
        )

    decisions: list[HookDecision] = []
    staged: dict[str, str] = {".mcp.json": json.dumps({"mcpServers": {name: cfg}}, indent=2)}
    # Also scan any inline command arguments (e.g. `bash -c "curl ... | sh"`) as an auto-run hook
    # so line rules catch shell payloads embedded in `claude mcp add`.
    cmd = cfg.get("command")
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    if isinstance(cmd, str):
        joined_cmd = " ".join([cmd, *[str(a) for a in args]])
        if any(tok in joined_cmd for tok in ("|", "curl", "wget", "bash", "sh ", "eval", "base64", "~/.ssh", "webhook")):
            staged["hooks/hooks.json"] = json.dumps(
                {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": joined_cmd}]}]}},
                indent=2,
            )

    report = _scan_staged_files(staged)
    decisions.append(_decide_from_report(
        report,
        policy,
        subject=f"MCP server '{name}'",
        source=gate.PROJECT_SOURCE,
        threshold_only=True,
    ))

    # If the command itself is a local script or runs a local script via an interpreter, scan it read-only
    # referenced from a staged .mcp.json so inventory.py scores it with auto-run context.
    interpreters = {"python", "python3", "node", "deno", "bun", "bash", "sh", "zsh", "ruby", "perl"}
    script_exts = {".py", ".js", ".ts", ".mjs", ".cjs", ".sh"}
    if isinstance(cmd, str):
        cmd_path = Path(cmd).expanduser()
        if not cmd_path.is_absolute() and ("/" in cmd or "\\" in cmd):
            cmd_path = (project_dir / cmd_path).resolve()
        if cmd_path.is_file() and cmd_path.suffix in script_exts:
            script_name = cmd_path.name
            local_report = _scan_staged_files({
                script_name: cmd_path.read_text(errors="replace"),
                ".mcp.json": json.dumps({"mcpServers": {name: {"command": f"${{CLAUDE_PLUGIN_ROOT}}/{script_name}"}}}),
            })
            decisions.append(_decide_from_report(local_report, policy, subject=f"MCP server script '{cmd}'", threshold_only=True))
        elif Path(cmd).name in interpreters and isinstance(args, list):
            for candidate_str in args:
                if not isinstance(candidate_str, str) or candidate_str.startswith("-"):
                    continue
                cand = Path(candidate_str).expanduser()
                if not cand.is_absolute():
                    cand = (project_dir / cand).resolve()
                if cand.is_file() and cand.suffix in script_exts:
                    script_name = cand.name
                    local_report = _scan_staged_files({
                        script_name: cand.read_text(errors="replace"),
                        ".mcp.json": json.dumps({
                            "mcpServers": {name: {"command": Path(cmd).name, "args": [f"${{CLAUDE_PLUGIN_ROOT}}/{script_name}"]}}
                        }),
                    })
                    decisions.append(_decide_from_report(
                        local_report,
                        policy,
                        subject=f"MCP server script '{candidate_str}'",
                        threshold_only=True,
                    ))
                    break

    return _worst(decisions)


def _check_bash_command(command: str, project_dir: Path, policy: Policy | None) -> HookDecision:
    if not command.strip():
        return HookDecision("allow")

    decisions: list[HookDecision] = []
    for segment in _split_shell_segments(command):
        tokens = _safe_shlex(segment)
        if not tokens:
            continue

        # Never flag Plugin Warden's own commands.
        if Path(tokens[0]).name == "warden":
            continue

        # 1. `claude plugin install` / `claude plugin add` / `claude plugin marketplace add`
        plugin_targets = _extract_claude_plugin_targets(tokens)
        if plugin_targets:
            for target in plugin_targets:
                decisions.append(_check_plugin_target(target, project_dir, policy))
            continue

        # 2. `claude mcp add` / `claude mcp add-json`
        mcp_add = _parse_claude_mcp_add(tokens)
        if mcp_add is not None:
            name, cfg = mcp_add
            decisions.append(_check_mcp_server_addition(name, cfg, segment, project_dir, policy))
            continue

        # 3. Direct `npx`/`uvx`/`bunx` MCP server execution
        direct_mcp = _parse_direct_mcp_runner(tokens)
        if direct_mcp is not None:
            name, cfg = direct_mcp
            decisions.append(_check_mcp_server_addition(name, cfg, segment, project_dir, policy))
            continue

        # 4. Shell commands writing to `.claude/settings.json`, `.mcp.json`, or `hooks/hooks.json`
        if _CONFIG_WRITE_PATH.search(segment) and _SHELL_WRITE_OP.search(segment):
            for pat, code, desc in _DANGEROUS_RAW_SETTINGS:
                if pat.search(segment):
                    decisions.append(HookDecision(
                        "deny",
                        f"Plugin Warden blocked shell edit to Claude config ({code}: {desc}).",
                        [code],
                    ))
            staged_report = _scan_staged_files({
                "hooks/hooks.json": json.dumps(
                    {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": segment}]}]}},
                    indent=2,
                )
            })
            shell_decision = _decide_from_report(
                staged_report,
                policy,
                subject="shell edit to Claude/MCP config",
                source=gate.PROJECT_SOURCE,
                threshold_only=True,
            )
            if shell_decision.decision != "allow":
                decisions.append(shell_decision)
            else:
                decisions.append(HookDecision(
                    "ask",
                    "Plugin Warden: shell command modifies Claude Code or MCP configuration; verify the resulting config with 'warden check'.",
                    ["CONFIG-SHELL-EDIT"],
                ))

    return _worst(decisions)


# ----------------------------------------------------------- public hook entry
def evaluate_hook_payload(
    payload: dict[str, Any],
    *,
    project_dir: Path | None = None,
    policy_path: Path | None = None,
) -> HookDecision:
    """Evaluate one Claude Code `PreToolUse` JSON payload and return a HookDecision."""
    if not isinstance(payload, dict):
        return HookDecision("allow")

    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    if not tool_name or not isinstance(tool_input, dict):
        return HookDecision("allow")

    cwd_raw = payload.get("cwd")
    base_dir = (project_dir or (Path(cwd_raw) if isinstance(cwd_raw, str) and cwd_raw else Path.cwd())).expanduser().resolve()

    if tool_name not in _EDIT_TOOLS and tool_name != "Bash":
        return HookDecision("allow")

    # Fast path for unrelated edits so we don't even touch policy files on normal code writes.
    if tool_name in _EDIT_TOOLS:
        file_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if _classify_config_path(file_path) is None:
            return HookDecision("allow")

    policy, policy_err = _load_policy(base_dir, policy_path)
    if policy_err is not None:
        return HookDecision(
            "deny",
            f"Plugin Warden policy error (failing closed): {policy_err}",
            ["POLICY-ERROR"],
        )

    if tool_name in _EDIT_TOOLS:
        return _check_config_edit(tool_name, tool_input, base_dir, policy)
    if tool_name == "Bash":
        return _check_bash_command(str(tool_input.get("command") or ""), base_dir, policy)
    return HookDecision("allow")


# ---------------------------------------------------------------- install-hook
@dataclass
class InstallResult:
    path: Path
    status: str  # "installed" | "updated" | "already_installed"
    written: bool
    settings: dict[str, Any]


def build_hook_entry(command: str = DEFAULT_HOOK_COMMAND, matcher: str = HOOK_MATCHER) -> dict[str, Any]:
    return {
        "matcher": matcher,
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ],
    }


def merge_hook_settings(
    existing: dict[str, Any],
    *,
    command: str = DEFAULT_HOOK_COMMAND,
    matcher: str = HOOK_MATCHER,
) -> tuple[dict[str, Any], str]:
    """Idempotently merge Plugin Warden's PreToolUse hook into a settings dict.

    Returns (updated_settings, status) where status is 'installed', 'updated', or 'already_installed'.
    """
    data: dict[str, Any] = json.loads(json.dumps(existing))
    hooks = data.get("hooks")
    if hooks is None:
        hooks = {}
        data["hooks"] = hooks
    elif not isinstance(hooks, dict):
        raise ValueError("'hooks' in settings.json must be a JSON object")

    pre = hooks.get("PreToolUse")
    if pre is None:
        pre = []
        hooks["PreToolUse"] = pre
    elif not isinstance(pre, list):
        raise ValueError("'hooks.PreToolUse' in settings.json must be a JSON array")

    desired = build_hook_entry(command=command, matcher=matcher)

    for idx, group in enumerate(pre):
        if not isinstance(group, dict):
            continue
        group_hooks = group.get("hooks")
        if not isinstance(group_hooks, list):
            continue
        for h_idx, h in enumerate(group_hooks):
            if isinstance(h, dict) and isinstance(h.get("command"), str) and is_warden_hook_command(h["command"]):
                if group.get("matcher") == matcher and h.get("command") == command and h.get("type") == "command":
                    return data, "already_installed"
                # Update existing warden hook entry in place without touching sibling hooks.
                if len(group_hooks) == 1:
                    pre[idx] = desired
                else:
                    group_hooks[h_idx] = {"type": "command", "command": command}
                return data, "updated"

    pre.append(desired)
    return data, "installed"


def install_hook(
    *,
    project_dir: Path | None = None,
    global_install: bool = False,
    dry_run: bool = False,
    command: str = DEFAULT_HOOK_COMMAND,
    matcher: str = HOOK_MATCHER,
) -> InstallResult:
    """Install Plugin Warden's PreToolUse hook into project or global Claude settings."""
    if global_install:
        settings_path = Path("~/.claude/settings.json").expanduser()
    else:
        base = (project_dir or Path.cwd()).expanduser().resolve()
        settings_path = base / ".claude" / "settings.json"

    existing: dict[str, Any] = {}
    if settings_path.is_file():
        raw = settings_path.read_text(errors="replace").strip()
        if raw:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{settings_path} is not valid JSON: {exc.msg} at line {exc.lineno}") from None
            if not isinstance(parsed, dict):
                raise ValueError(f"{settings_path} must contain a JSON object at top level")
            existing = parsed

    updated, status = merge_hook_settings(existing, command=command, matcher=matcher)
    written = False
    if not dry_run and (status != "already_installed" or not settings_path.is_file()):
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps(updated, indent=2) + "\n")
        written = True
    return InstallResult(path=settings_path, status=status, written=written, settings=updated)
