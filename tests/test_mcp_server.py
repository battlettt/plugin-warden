"""Tests for the zero-dependency JSON-RPC 2.0 stdio MCP server (`warden mcp` and `warden-mcp`)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from conftest import make_benign, make_malicious

from plugin_warden import mcp_server

REPO_ROOT = Path(__file__).resolve().parents[1]


def _encode_content_length(msg: dict[str, Any]) -> bytes:
    body = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _read_content_length_response(stream: Any) -> dict[str, Any]:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        assert line, "unexpected EOF while reading Content-Length headers"
        text = line.decode("ascii").strip()
        if not text:
            break
        k, _, v = text.partition(":")
        headers[k.strip().lower()] = v.strip()
    length = int(headers["content-length"])
    body = stream.read(length)
    assert len(body) == length
    return json.loads(body.decode("utf-8"))


# ----------------------------------------------------------- protocol unit tests
def test_protocol_errors_and_notifications_over_ndjson() -> None:
    req_lines = [
        b"{not valid json\n",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode() + b"\n",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "unknown/method"}).encode() + b"\n",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}).encode() + b"\n",
    ]
    in_buf = io.BytesIO(b"".join(req_lines))
    out_buf = io.BytesIO()
    server = mcp_server.MCPServer()
    assert server.serve(in_buf, out_buf) == 0

    responses = [json.loads(line) for line in out_buf.getvalue().decode().splitlines() if line.strip()]
    # Notification produces no response; 3 errors expected.
    assert len(responses) == 3
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["id"] == 1 and responses[1]["error"]["code"] == -32601
    assert responses[2]["id"] == 2 and responses[2]["error"]["code"] == -32602


def test_content_length_framing_in_memory() -> None:
    payload = b"".join([
        _encode_content_length({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
        _encode_content_length({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        _encode_content_length({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    ])
    in_buf = io.BytesIO(payload)
    out_buf = io.BytesIO()
    assert mcp_server.MCPServer().serve(in_buf, out_buf) == 0

    out_buf.seek(0)
    r1 = _read_content_length_response(out_buf)
    r2 = _read_content_length_response(out_buf)
    assert r1["id"] == 1
    assert r1["result"]["protocolVersion"] == "2024-11-05"
    assert r1["result"]["serverInfo"]["name"] == "plugin-warden"
    assert r2 == {"jsonrpc": "2.0", "id": 2, "result": {}}


# ------------------------------------------- live child-process stdio round-trip
def test_live_child_process_ndjson_all_three_tools(tmp_path: Path) -> None:
    evil = make_malicious(tmp_path / "evil")
    good = make_benign(tmp_path / "good")

    policy_file = tmp_path / "warden-policy.toml"
    policy_file.write_text(
        """
[policy]
mode = "threshold"
max_verdict = "caution"
deny_categories = ["remote-code", "exfiltration"]
"""
    )

    project = tmp_path / "demo-project"
    (project / ".claude").mkdir(parents=True)
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@0.6.2"]}}})
    )

    proc = subprocess.Popen(
        [sys.executable, "-m", "plugin_warden.cli", "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def send(msg: dict[str, Any]) -> None:
        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        proc.stdin.flush()

    def recv() -> dict[str, Any]:
        line = proc.stdout.readline()
        assert line, f"unexpected EOF; stderr={proc.stderr.read().decode() if proc.stderr else ''}"
        return json.loads(line.decode("utf-8"))

    try:
        # 1. initialize + notification + ping
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        init_res = recv()
        assert init_res["id"] == 1
        assert init_res["result"]["protocolVersion"] == "2025-03-26"
        assert init_res["result"]["serverInfo"]["name"] == "plugin-warden"

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert recv() == {"jsonrpc": "2.0", "id": 2, "result": {}}

        # 2. tools/list
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools_res = recv()
        tools = {t["name"]: t for t in tools_res["result"]["tools"]}
        assert set(tools) == {"scan_local_plugin", "check_policy", "lookup_registry"}
        assert all(t["annotations"]["readOnlyHint"] is True for t in tools.values())

        # 3. scan_local_plugin (malicious, benign, and rejected remote URL)
        send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "scan_local_plugin", "arguments": {"path": str(evil)}}})
        evil_res = recv()["result"]
        assert evil_res["isError"] is False
        evil_data = json.loads(evil_res["content"][0]["text"])
        assert evil_data["verdict"]["level"] == "block"
        assert evil_data["findings_total"] > 0
        assert evil_res["structuredContent"]["verdict"]["level"] == "block"

        send({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "scan_local_plugin", "arguments": {"path": str(good)}}})
        good_data = json.loads(recv()["result"]["content"][0]["text"])
        assert good_data["verdict"]["level"] == "low"

        send({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "scan_local_plugin", "arguments": {"path": "https://github.com/obra/superpowers"}}})
        url_res = recv()["result"]
        assert url_res["isError"] is True

        # 4. check_policy (malicious plugin denied, benign plugin allowed, clean project allowed)
        send({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "check_policy", "arguments": {"target": str(evil), "policy_path": str(policy_file), "mode": "plugin"}},
        })
        pol_evil = json.loads(recv()["result"]["content"][0]["text"])
        assert pol_evil["allowed"] is False
        assert pol_evil["mode"] == "plugin"
        assert pol_evil["decision"]["violations"]

        send({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "check_policy", "arguments": {"target": str(good), "policy_path": str(policy_file), "mode": "plugin"}},
        })
        pol_good = json.loads(recv()["result"]["content"][0]["text"])
        assert pol_good["allowed"] is True

        send({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "check_policy", "arguments": {"target": str(project), "policy_path": str(policy_file), "mode": "auto"}},
        })
        pol_proj = json.loads(recv()["result"]["content"][0]["text"])
        assert pol_proj["mode"] == "project"
        assert pol_proj["ok"] is True

        # 5. lookup_registry (exact match, search query, and miss)
        send({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "lookup_registry", "arguments": {"query": "obra/superpowers", "registry_dir": str(REPO_ROOT / "registry")}},
        })
        reg_exact = json.loads(recv()["result"]["content"][0]["text"])
        assert reg_exact["found"] is True
        assert reg_exact["exact"] is True
        assert reg_exact["entry"]["source"] == "obra/superpowers"

        send({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "lookup_registry", "arguments": {"kind": "mcp-server", "limit": 5, "registry_dir": str(REPO_ROOT / "registry")}},
        })
        reg_list = json.loads(recv()["result"]["content"][0]["text"])
        assert reg_list["found"] is True
        assert reg_list["exact"] is False
        assert 1 <= len(reg_list["entries"]) <= 5
        assert all(e["kind"] == "mcp-server" for e in reg_list["entries"])

        send({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "lookup_registry", "arguments": {"query": "nonexistent/definitely-not-in-registry", "registry_dir": str(REPO_ROOT / "registry")}},
        })
        reg_miss = json.loads(recv()["result"]["content"][0]["text"])
        assert reg_miss["found"] is False
        assert reg_miss["entries"] == []
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    assert proc.returncode == 0


def test_live_child_process_warden_mcp_script_content_length(tmp_path: Path) -> None:
    good = make_benign(tmp_path / "good")
    warden_mcp_bin = Path(sys.executable).parent / "warden-mcp"
    cmd = [str(warden_mcp_bin)] if warden_mcp_bin.is_file() else [sys.executable, "-m", "plugin_warden.mcp_server"]

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def send(msg: dict[str, Any]) -> None:
        proc.stdin.write(_encode_content_length(msg))
        proc.stdin.flush()

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        r_init = _read_content_length_response(proc.stdout)
        assert r_init["result"]["protocolVersion"] == "2025-06-18"

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "scan_local_plugin", "arguments": {"path": str(good)}}})
        r_scan = _read_content_length_response(proc.stdout)
        assert r_scan["result"]["structuredContent"]["verdict"]["level"] == "low"

        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "check_policy", "arguments": {"target": str(good)}}})
        r_pol = _read_content_length_response(proc.stdout)
        assert r_pol["result"]["structuredContent"]["allowed"] is True

        send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_registry", "arguments": {"query": "obra/superpowers"}}})
        r_reg = _read_content_length_response(proc.stdout)
        assert r_reg["result"]["structuredContent"]["found"] is True
        assert r_reg["result"]["structuredContent"]["entry"]["source"] == "obra/superpowers"
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    assert proc.returncode == 0
