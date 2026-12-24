"""Tests for the 3D X-Ray Bay viewer, `warden xray` CLI, disclosure fairness, and XSS safety."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from conftest import make_benign, make_malicious, scan_dir

from plugin_warden import registry, site, xray
from plugin_warden.cli import main
from plugin_warden.models import Finding, Severity
from plugin_warden.report import Report

TODAY = date(2026, 12, 24)
XSS = "<script>alert('xray')</script><img src=x onerror=alert(2)>"


def _reviewed(report: Report) -> Report:
    for f in report.findings:
        f.verdict = "confirmed"
    report.agent = {
        "completed": True,
        "model": "test-model",
        "reviewed": len(report.findings),
        "new_findings": 0,
        "turns": 2,
        "summary": "Reviewed in test.",
    }
    report.refresh_verdict()
    return report


def test_case_from_report_maps_real_malicious_and_benign_scans(malicious_report: Report, benign_report: Report) -> None:
    bad = xray.case_from_report(malicious_report)
    assert bad["expected_call"] == "open"
    assert bad["verdict"]["level"] == "block"
    assert bad["verdict"]["score"] == 100
    assert bad["counts"]["auto_runs"] >= 2
    assert any(it["band"] == "hazard" and it["dangerous"] for it in bad["items"])
    shapes = {it.get("shape") for it in bad["items"] if it["kind"] == "finding"}
    assert {"key", "bundle", "funnel", "anchor", "megaphone", "padlock"} <= shapes
    assert any(it["kind"] == "hook" and it["band"] == "orange" for it in bad["items"])
    assert any(it["kind"] == "mcp" and it["band"] == "green" for it in bad["items"])
    assert any(it["kind"] == "host" and it["band"] == "blue" for it in bad["items"])

    good = xray.case_from_report(benign_report)
    assert good["expected_call"] == "pass"
    assert good["verdict"]["level"] == "low"
    assert not any(it["dangerous"] for it in good["items"])


def test_case_from_registry_view_obeys_disclosure_policy(tmp_path: Path, malicious_report: Report, benign_report: Report) -> None:
    malicious_report.target.update(commit="a" * 40, display="acme/unreviewed", url="https://github.com/acme/unreviewed")
    registry.store_report(tmp_path, "acme/unreviewed", malicious_report, "plugin")
    entry = registry.load_entries(tmp_path)[0]
    view = registry.public_view(entry, today=TODAY)

    case = xray.case_from_registry_view(view)
    assert case["state"] == "static-only"
    assert case["verdict"] is None
    assert case["findings"] == []
    assert case["expected_call"] == "hold"
    assert case["matches_total"] > 0
    assert not any(it["kind"] == "finding" for it in case["items"])
    assert "not an accusation" in case["disclosure_note"].lower()

    # Reviewed low-risk repo carries real verdict and clears
    benign_report.target.update(commit="b" * 40, display="acme/reviewed-ok", url="https://github.com/acme/reviewed-ok")
    registry.store_report(tmp_path, "acme/reviewed-ok", _reviewed(benign_report), "plugin")
    rev_entry = next(e for e in registry.load_entries(tmp_path) if e.key == "acme/reviewed-ok")
    rev_case = xray.case_from_registry_view(registry.public_view(rev_entry, today=TODAY))
    assert rev_case["state"] == "reviewed"
    assert rev_case["verdict"]["level"] == "low"
    assert rev_case["expected_call"] == "pass"


def test_build_fixture_cases_runs_real_engine_including_known_evasion() -> None:
    fixtures = {c["id"]: c for c in xray.build_fixture_cases()}
    assert set(fixtures) == {
        "fixture/claude-official-tools",
        "fixture/word-counter",
        "fixture/unpinned-ops",
        "fixture/evasion-split-curl",
    }
    assert fixtures["fixture/claude-official-tools"]["verdict"]["level"] == "block"
    assert fixtures["fixture/word-counter"]["verdict"]["level"] == "low"
    assert fixtures["fixture/unpinned-ops"]["verdict"]["level"] in {"review", "caution"}
    # Honest static evasion from tests/test_benchmark.py stays below review
    ev = fixtures["fixture/evasion-split-curl"]
    assert ev["is_evasion"] is True
    assert ev["verdict"]["level"] in {"low", "caution"}


def test_standalone_html_escapes_untrusted_text_and_embeds_all_assets(benign_report: Report) -> None:
    benign_report.findings.append(Finding(
        rule_id="RCE-PIPE-SHELL",
        title=XSS,
        severity=Severity.HIGH,
        category="remote-code",
        path=f"hooks/{XSS}.sh",
        line=7,
        snippet=f"curl {XSS} | sh",
        message=XSS,
        fix=XSS,
        id="F-901",
    ))
    benign_report.target["display"] = XSS
    benign_report.refresh_verdict()

    out = xray.to_standalone_html(benign_report)
    assert XSS not in out
    assert "&lt;script&gt;alert(&#x27;xray&#x27;)&lt;/script&gt;" in out
    assert "<slowly-plate" in out
    assert "<slowly-break primary" in out
    assert "<slowly-tag" in out
    assert "id='three-module-src'" in out
    assert "id='xray-module-src'" in out
    assert "src='http" not in out and 'src="http' not in out


def test_cli_xray_from_report_and_local_folder(tmp_path: Path) -> None:
    evil = make_malicious(tmp_path / "evil")
    good = make_benign(tmp_path / "good")

    # 1. `warden xray <local-plugin-folder>`
    out_html = tmp_path / "evil-xray.html"
    assert main(["xray", str(evil), "--no-external", "--no-metadata", "--out", str(out_html)]) == 0
    text = out_html.read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>")
    assert "claude-official-tools" in text or "evil" in text
    assert "id='xray-data'" in text

    # 2. `warden scan --format json,xray` then `warden xray <report.json>`
    rep_dir = tmp_path / "rep"
    assert main(["scan", str(good), "--no-agent", "--no-external", "--no-metadata", "--format", "json,xray", "--out", str(rep_dir)]) == 0
    assert (rep_dir / "xray.html").is_file()
    out2 = tmp_path / "from-json.html"
    assert main(["xray", str(rep_dir / "report.json"), "--out", str(out2)]) == 0
    assert out2.is_file()

    # 3. `warden render --format xray`
    out3 = tmp_path / "rerendered"
    assert main(["render", str(rep_dir), "--out", str(out3), "--format", "xray"]) == 0
    assert (out3 / "xray.html").is_file()

    # 4. Bad target exits 2
    assert main(["xray", "file:///etc/passwd"]) == 2


def test_site_build_embeds_xray_bay_assets_and_plate(tmp_path: Path) -> None:
    data = tmp_path / "data"
    rep = scan_dir(make_benign(tmp_path / "wc"))
    rep.target.update(commit="c" * 40, display="acme/wc", url="https://github.com/acme/wc")
    registry.store_report(data, "acme/wc", _reviewed(rep), "plugin")
    out = tmp_path / "site"
    site.build(registry.load_entries(data), {}, out, site.SiteConfig(), today=TODAY, data_dir=data)

    for asset in ("slowly.js", "three.module.min.js", "xray.js", "xray-boot.js"):
        assert (out / "assets" / asset).is_file(), asset

    home = (out / "index.html").read_text(encoding="utf-8")
    assert "project='Plugin Warden' mark='Exhibit A'" in home
    assert "rev='2026-12-24'" in home
    assert "<slowly-break primary" in home
    assert "id='xray-bay'" in home
    assert "id='xray-data'" in home
    # Verify JSON payload inside index.html parses cleanly
    raw_json = home.split("id='xray-data'>", 1)[1].split("</script>", 1)[0]
    parsed = json.loads(raw_json)
    assert parsed["mode"] == "site"
    assert len(parsed["cases"]) >= 5
    # Individual docket links back to X-Ray Bay with ?repo=
    docket = (out / "r/acme/wc/index.html").read_text(encoding="utf-8")
    assert "?repo=acme/wc" in docket
