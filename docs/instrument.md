# The X-Ray Bay: interactive instrument

Plugin Warden's public site and `warden xray` CLI command share one 3D dual-energy X-ray screening console (`src/plugin_warden/xray.py`, `src/plugin_warden/assets/xray.js`, `src/plugin_warden/assets/xray.css`).

## Concept

Installing a Claude Code plugin or MCP server means accepting a sealed package whose hooks, servers and monitors run outside the permission system and Bash sandbox. In The X-Ray Bay, every repository arrives on a ribbed conveyor belt as a translucent hard-shell flight case inside a dual-energy airport baggage scanner.

Shape, colour and position carry direct meaning from the scan data:

- **Horizontal axis (left to right):** when the component runs in a Claude Code session (`Session start`, `Each prompt`, `Around tool calls`, `Stop / passive`).
- **Vertical axis (bottom to top):** reach elevation, from local prompt files on the lower tray up to background processes in the middle and outbound network hosts or credential references on the upper deck.
- **Material colour bands:**
  - **Orange (organic / instruction):** command hooks, prompt hooks, skills, commands, agents and prompt-injection text.
  - **Green (electronics / process):** MCP servers, LSP servers, monitors and PATH executables.
  - **Blue (metal / external reach):** network hosts named in code that makes requests, credential-like environment variables and sensitive local paths.
  - **Crimson-white dense core (hazard):** confirmed or static high and critical findings, shown as ribbed shielded canisters so dangerous payloads can be found by looking, slicing or pulling the case apart.

The visitor can orbit by drag or arrow keys, cut front-to-back through the case with a real WebGL clipping plane (`Cross-section slice`), pull the case lid and compartments apart (`Pull apart case`), switch Smiths-style material filters (`ALL`, `OS`, `MS`, `REV` lightbox invert), click any component to read its exact file, line and reason, work a six-case screening shift (`Pass`, `Hold`, `Open`), load any of the 63 tracked repositories onto the belt, or trigger `Install unscreened` (`B`) to see what runs outside Claude Code's sandbox.

## Mapping to the real engine

- **Tool improvement (`warden xray <repo-or-report>`):** generates the exact same interactive 3D X-Ray Bay as one self-contained offline HTML file from any `report.json`, report directory, local plugin folder or GitHub repository. It also integrates into `warden scan --format json,md,html,xray` and `warden render --format xray`. The viewer template lives once in `src/plugin_warden/xray.py` and `src/plugin_warden/assets/`; both the CLI and the static site generator (`src/plugin_warden/site.py`) render from it.
- **Real repository scans (`registry/data/`):** all 63 repositories listed in `registry/targets.toml` are packed directly from their stored JSON scan reports, including commit hash and scan date. Public display strictly follows `docs/disclosure.md`: static-only open-source repositories publish only factual surface data (automatic entry points, background processes, network hosts, credential-like env vars, component counts and the count of rule matches waiting for review), with no verdict and no unreviewed findings. The shift includes the real completed agent review of `obra/superpowers` at commit `22f0b463e7a5` (2026-11-07, Low risk, 3/100, 12 dismissed matches) loaded from `registry/data/obra/superpowers/22f0b463e7a5.json`.
- **Built-in test fixtures (`src/plugin_warden/xray.py`):** clearly malicious and edge-case examples never accuse open-source projects. Instead, four test fixtures are scanned by Plugin Warden's real static engine at build time: `fixture/claude-official-tools` and `fixture/word-counter` (from `examples/build_demo.py` and `tests/conftest.py`), `fixture/unpinned-ops` (review-tier supply-chain fixture), and `fixture/evasion-split-curl` (the exact `command-built-from-pieces` known static miss from `tests/test_benchmark.py`).

## What is live, recorded or simulated

Every result carries a `<slowly-tag>` indicator:

- **`live`:** standalone `warden xray` reports generated directly from a local scan or report file on your machine.
- **`recorded`:** the 63 public registry repository scans stored in `registry/data/`, the historical agent review of `obra/superpowers@22f0b463e7a5`, and the four build-time fixture scans.
- **`simulated`:** the in-browser `Install unscreened` replay, which traces the plugin's real declared `auto_runs`, processes, hosts and findings in session order without executing any untrusted code. When `Engage Plugin Warden static gate` runs on `fixture/evasion-split-curl`, the gate honestly fails to hold and leaves the plate in the `broken` state, because static regex rules miss the split shell variables (`docs/coverage.md`).

## Limits

- Static analysis reads source and configuration files; it never executes plugin code. Runtime-assembled payloads (such as the split-command evasion fixture) can bypass static rules and require agent review or a pinned allowlist.
- Very large marketplaces (such as `affaan-m/everything-claude-code` with 1,143 skills or `ruvnet/claude-flow` with 403 skills) cap individual passive wafers rendered in the 3D scene and group them using `THREE.InstancedMesh` so frame rate stays smooth; full counts remain visible on the docket page.
- WebGL is used for the 3D viewport with `three.module.min.js` (r170) vendored locally and zero third-party requests. If WebGL is unavailable, the viewport falls back to a clickable four-phase 2D schematic and full item manifest.
- Optional mechanical Web Audio feedback starts muted and stays off unless the visitor enables it.

## How to build and run

```bash
# Build the public site (includes the X-Ray Bay on index.html plus all 63 dockets)
warden registry build --out site

# Serve locally on any port above 20000
python -m http.server 28400 --directory site

# Generate a single offline 3D X-Ray HTML file for any report or repository
warden xray ./path/to/plugin --out xray.html
warden xray warden-reports/<report>/report.json --open
```
