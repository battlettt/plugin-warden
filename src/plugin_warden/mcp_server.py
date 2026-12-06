"""Zero-dependency JSON-RPC 2.0 stdio MCP server for Plugin Warden.

Exposes three read-only tools over standard MCP stdio transport (supporting
both newline-delimited JSON and `Content-Length` framed messages):

- `scan_local_plugin`: run Plugin Warden's 131 built-in static checks on a local
  plugin, skill pack, or MCP server folder without executing any plugin code.
- `check_policy`: evaluate a local plugin folder or Claude Code project against
  `warden-policy.toml` (or built-in threshold defaults).
- `lookup_registry`: query Plugin Warden's local registry dataset (`registry/data/`),
  respecting the registry's public disclosure rules.

Run via `warden mcp` or the `warden-mcp` console script.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__, gate, registry
from . import policy as policy_mod
from .acquire import TargetError
from .policy import Policy, PolicyError
from .scan import static_scan

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_local_plugin",
        "description": (
            "Run Plugin Warden's read-only static scanner (131 built-in checks across 18 categories) "
            "on a local plugin, skill pack, or MCP server folder without executing any plugin code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to a local plugin, skill pack, or MCP server directory.",
                },
                "marketplace": {
                    "type": "string",
                    "description": "Optional marketplace name used for settings snippet plugin IDs.",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 50,
                    "description": "Maximum number of findings to include in the returned list.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "check_policy",
        "description": (
            "Evaluate a local plugin folder or Claude Code project directory against a "
            "warden-policy.toml policy file (or built-in threshold defaults). Read-only and offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Path to a local plugin folder or Claude Code project directory.",
                },
                "policy_path": {
                    "type": "string",
                    "description": "Optional path to warden-policy.toml. Searches upward from target if omitted.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "plugin", "project"],
                    "default": "auto",
                    "description": "Treat target as a single plugin, a project config directory, or auto-detect.",
                },
                "source": {
                    "type": "string",
                    "description": "Optional canonical source (for example owner/repo) to match against policy allow/deny rules.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "lookup_registry",
        "description": (
            "Look up a repository or search Plugin Warden's local public registry dataset "
            "(registry/data/), returning public-safe metadata, execution surface, and reviewed verdicts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Repository name (owner/repo), GitHub URL, or search keyword. Omit to list entries.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["plugin", "marketplace", "mcp-server", "skill-pack"],
                    "description": "Optional filter by registry entry kind.",
                },
                "registry_dir": {
                    "type": "string",
                    "description": "Optional path to the registry directory containing data/ and targets.toml.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 20,
                    "description": "Maximum number of search/list results to return.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


class ToolExecutionError(Exception):
    """Expected tool-level error returned with MCP `isError: true`."""


class MCPServer:
    """Stateless JSON-RPC 2.0 MCP server over binary stdio streams."""

    def __init__(
        self,
        *,
        default_registry_dir: Path | None = None,
        default_policy_path: Path | None = None,
    ) -> None:
        self.default_registry_dir = default_registry_dir
        self.default_policy_path = default_policy_path

    # ------------------------------------------------------------ tool handlers
    def _tool_scan_local_plugin(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = args.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ToolExecutionError("'path' must be a non-empty local directory path.")
        if raw_path.strip().startswith(("http://", "https://", "git@", "ssh:", "file:", "ext::")):
            raise ToolExecutionError("scan_local_plugin only scans local directories, not remote URLs.")

        target_path = Path(raw_path).expanduser().resolve()
        if not target_path.exists():
            raise ToolExecutionError(f"Path does not exist: {target_path}")
        if not target_path.is_dir():
            raise ToolExecutionError(f"Path is not a directory: {target_path}")

        marketplace = args.get("marketplace")
        if marketplace is not None and not isinstance(marketplace, str):
            raise ToolExecutionError("'marketplace' must be a string.")
        max_findings = args.get("max_findings", 50)
        if not isinstance(max_findings, int) or isinstance(max_findings, bool) or max_findings < 1:
            raise ToolExecutionError("'max_findings' must be a positive integer.")

        report = static_scan(str(target_path), metadata=False, external=set(), marketplace=marketplace)
        findings_out = [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "severity": f.effective_severity.label,
                "category": f.category,
                "title": f.title,
                "location": f.location,
                "message": f.message,
                "fix": f.fix,
            }
            for f in report.findings[:max_findings]
        ]
        return {
            "target": {
                "display": report.target.get("display"),
                "path": str(target_path),
                "commit": report.target.get("commit"),
            },
            "verdict": report.verdict,
            "stats": report.stats,
            "plugins": report.plugins,
            "component_counts": report.component_counts,
            "surface": {
                "auto_runs": report.surface.auto_runs,
                "processes": report.surface.processes,
                "hosts": sorted(report.surface.hosts),
                "sensitive_paths": sorted(report.surface.sensitive_paths),
                "env_vars": sorted(report.surface.env_vars),
                "path_executables": report.surface.path_executables,
            },
            "findings_total": len(report.findings),
            "findings": findings_out,
            "recommended_precautions": report.recommended_precautions(),
            "settings_snippet": report.settings_snippet(),
        }

    def _detect_check_mode(self, target_path: Path, requested: str) -> str:
        if requested in {"plugin", "project"}:
            return requested
        has_project_settings = any((target_path / rel).is_file() for rel in gate.SETTINGS_FILES)
        has_plugin_manifest = (target_path / ".claude-plugin" / "plugin.json").is_file()
        if has_project_settings and not has_plugin_manifest:
            return "project"
        has_mcp = (target_path / ".mcp.json").is_file()
        has_plugin_dirs = any(
            (target_path / marker).exists()
            for marker in ("hooks/hooks.json", "skills", "commands", "agents", "SKILL.md", ".claude-plugin")
        )
        if has_mcp and not has_plugin_dirs:
            return "project"
        return "plugin"

    def _tool_check_policy(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_target = args.get("target")
        if not isinstance(raw_target, str) or not raw_target.strip():
            raise ToolExecutionError("'target' must be a non-empty local directory path.")
        target_path = Path(raw_target).expanduser().resolve()
        if not target_path.is_dir():
            raise ToolExecutionError(f"Target directory does not exist: {target_path}")

        raw_policy = args.get("policy_path")
        if raw_policy is not None and not isinstance(raw_policy, str):
            raise ToolExecutionError("'policy_path' must be a string.")
        explicit_policy = Path(raw_policy).expanduser().resolve() if raw_policy else self.default_policy_path

        try:
            if explicit_policy is not None:
                policy = policy_mod.load(explicit_policy)
            else:
                found = policy_mod.find(target_path)
                policy = policy_mod.load(found) if found is not None else Policy(mode="threshold")
        except PolicyError as exc:
            raise ToolExecutionError(f"Policy error: {exc}") from None

        requested_mode = str(args.get("mode") or "auto")
        if requested_mode not in {"auto", "plugin", "project"}:
            raise ToolExecutionError("'mode' must be one of: auto, plugin, project.")
        mode = self._detect_check_mode(target_path, requested_mode)

        if mode == "project":
            def offline_scan(src: str) -> Any:
                cand = Path(src).expanduser()
                if not cand.is_dir():
                    raise TargetError(f"remote fetch disabled in read-only MCP check_policy for {src!r}")
                return static_scan(str(cand), metadata=False, external=set())

            result = gate.run_check(target_path, policy, scan=offline_scan, include_project=True)
            return {
                "mode": "project",
                "policy_path": policy.path,
                "policy_mode": policy.mode,
                "ok": result.ok,
                "allowed": result.ok,
                "result": result.to_dict(),
            }

        source = args.get("source")
        if source is not None and not isinstance(source, str):
            raise ToolExecutionError("'source' must be a string.")
        report = static_scan(str(target_path), metadata=False, external=set())
        decision = policy_mod.evaluate(report, policy, source=source)
        return {
            "mode": "plugin",
            "policy_path": policy.path,
            "policy_mode": policy.mode,
            "ok": decision.allowed,
            "allowed": decision.allowed,
            "decision": decision.to_dict(),
            "verdict": report.verdict,
            "findings_total": len(report.findings),
        }

    def _resolve_registry_dir(self, explicit: str | None) -> Path:
        candidates: list[Path] = []
        if explicit:
            candidates.append(Path(explicit).expanduser().resolve())
        else:
            if env := os.environ.get("WARDEN_REGISTRY_DIR"):
                candidates.append(Path(env).expanduser().resolve())
            if self.default_registry_dir is not None:
                candidates.append(self.default_registry_dir.expanduser().resolve())
            candidates.append((Path.cwd() / "registry").resolve())
            candidates.append((Path(__file__).resolve().parents[2] / "registry").resolve())
        for cand in candidates:
            if (cand / "data").is_dir():
                return cand
        raise ToolExecutionError(
            "Registry data directory not found. Pass 'registry_dir' or set WARDEN_REGISTRY_DIR."
        )

    def _tool_lookup_registry(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_reg = args.get("registry_dir")
        if raw_reg is not None and not isinstance(raw_reg, str):
            raise ToolExecutionError("'registry_dir' must be a string.")
        reg_dir = self._resolve_registry_dir(raw_reg)
        data_dir = reg_dir / "data"

        query = args.get("query")
        if query is not None and not isinstance(query, str):
            raise ToolExecutionError("'query' must be a string.")
        kind = args.get("kind")
        if kind is not None and kind not in registry.KINDS:
            raise ToolExecutionError(f"'kind' must be one of: {', '.join(registry.KINDS)}.")
        limit = args.get("limit", 20)
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ToolExecutionError("'limit' must be a positive integer.")

        try:
            targets_path = reg_dir / "targets.toml"
            targets = registry.load_targets(targets_path) if targets_path.is_file() else None
            disclosures = registry.load_disclosures(reg_dir / "disclosures.toml")
            entries = registry.load_entries(data_dir, targets)
        except registry.RegistryError as exc:
            raise ToolExecutionError(f"Registry error: {exc}") from None

        if query and query.strip():
            norm = policy_mod.normalize_source(query)
            exact = next((e for e in entries if e.key == norm and (kind is None or e.kind == kind)), None)
            if exact is not None:
                return {
                    "found": True,
                    "exact": True,
                    "registry_dir": str(reg_dir),
                    "entry": registry.public_view(exact, disclosures.get(exact.key)),
                }

        needle = query.strip().lower() if query else ""
        matched = []
        for entry in entries:
            if kind is not None and entry.kind != kind:
                continue
            desc = str((entry.report.metadata or {}).get("description") or "")
            haystack = " ".join([entry.key, entry.kind, entry.note or "", desc]).lower()
            if needle and needle not in haystack:
                continue
            view = registry.public_view(entry, disclosures.get(entry.key))
            matched.append({
                "source": view["source"],
                "url": view["url"],
                "kind": view["kind"],
                "state": view["state"],
                "verdict": view["verdict"],
                "commit": view["commit"],
                "scanned_at": view["scanned_at"],
                "auto_runs": len(view["auto_runs"]),
                "processes": len(view["processes"]),
                "hosts": len(view["hosts"]),
                "matches_total": view["matches_total"],
                "stars": view["stars"],
                "description": view["description"],
                "note": view["note"],
            })

        return {
            "found": bool(matched),
            "exact": False,
            "query": query or "",
            "registry_dir": str(reg_dir),
            "total": len(entries),
            "count": len(matched),
            "entries": matched[:limit],
        }

    # --------------------------------------------------------- JSON-RPC router
    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC message. Returns a response dict or None for notifications."""
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")

        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        is_notification = "id" not in msg

        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _jsonrpc_error(msg_id, -32600, "Invalid Request: missing 'method'")

        if method == "initialize":
            req_ver = params.get("protocolVersion")
            version = req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            return _jsonrpc_result(msg_id, {
                "protocolVersion": version,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "plugin-warden",
                    "version": __version__,
                },
            })

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None

        if method == "ping":
            return _jsonrpc_result(msg_id, {})

        if method == "tools/list":
            return _jsonrpc_result(msg_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return _jsonrpc_error(msg_id, -32602, "Invalid params: expected tool 'name' and object 'arguments'")
            handlers = {
                "scan_local_plugin": self._tool_scan_local_plugin,
                "check_policy": self._tool_check_policy,
                "lookup_registry": self._tool_lookup_registry,
            }
            handler = handlers.get(tool_name)
            if handler is None:
                return _jsonrpc_error(msg_id, -32602, f"Unknown tool: {tool_name}")
            try:
                payload = handler(arguments)
                return _jsonrpc_result(msg_id, {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, default=str)}],
                    "structuredContent": payload,
                    "isError": False,
                })
            except ToolExecutionError as exc:
                return _jsonrpc_result(msg_id, {
                    "content": [{"type": "text", "text": str(exc)}],
                    "isError": True,
                })
            except Exception as exc:  # noqa: BLE001
                return _jsonrpc_result(msg_id, {
                    "content": [{"type": "text", "text": f"Tool error: {exc}"}],
                    "isError": True,
                })

        if is_notification:
            return None
        return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}")

    # --------------------------------------------------------------- stdio loop
    def serve(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer

        while True:
            frame = read_message(in_stream)
            if frame is None:
                return 0
            raw_msg, framing, parse_err = frame
            if parse_err is not None:
                write_message(out_stream, _jsonrpc_error(None, -32700, f"Parse error: {parse_err}"), framing)
                continue
            response = self.handle_message(raw_msg)
            if response is not None:
                write_message(out_stream, response, framing)


# ----------------------------------------------------------- framing utilities
def _jsonrpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _jsonrpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_message(stream: BinaryIO) -> tuple[Any, str, str | None] | None:
    """Read one JSON-RPC message using either NDJSON or Content-Length framing.

    Returns `(message, framing, parse_error)` or `None` on EOF.
    """
    while True:
        line = stream.readline()
        if not line:
            return None
        stripped = line.strip()
        if not stripped:
            continue

        # NDJSON framing: line starts directly with JSON object/array.
        if stripped.startswith((b"{", b"[")):
            try:
                return json.loads(stripped.decode("utf-8")), "ndjson", None
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, "ndjson", str(exc)

        # Content-Length framing: read header lines until blank separator line.
        headers: dict[str, str] = {}
        header_line = line
        while True:
            decoded = header_line.decode("ascii", errors="replace").strip()
            if not decoded:
                break
            if ":" in decoded:
                k, _, v = decoded.partition(":")
                headers[k.strip().lower()] = v.strip()
            header_line = stream.readline()
            if not header_line:
                return None

        length_raw = headers.get("content-length")
        if length_raw is None:
            return None, "content-length", "Missing Content-Length header"
        try:
            length = int(length_raw)
            if length < 0:
                raise ValueError("negative Content-Length")
        except ValueError as exc:
            return None, "content-length", f"Invalid Content-Length: {exc}"

        body = _read_exact(stream, length)
        if len(body) < length:
            return None
        try:
            return json.loads(body.decode("utf-8")), "content-length", None
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, "content-length", str(exc)


def write_message(stream: BinaryIO, payload: dict[str, Any], framing: str = "ndjson") -> None:
    body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        stream.write(header + body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="warden-mcp",
        description="Run the Plugin Warden read-only JSON-RPC 2.0 MCP server over stdio.",
    )
    parser.add_argument("--version", action="version", version=f"plugin-warden {__version__}")
    parser.add_argument("--registry", help="default registry directory containing data/ and targets.toml")
    parser.add_argument("--policy", help="default policy file path for check_policy")
    args = parser.parse_args(argv)
    server = MCPServer(
        default_registry_dir=Path(args.registry) if args.registry else None,
        default_policy_path=Path(args.policy) if args.policy else None,
    )
    return server.serve()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
