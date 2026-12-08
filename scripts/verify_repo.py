#!/usr/bin/env python3
"""
CopyToDesk Repository Integrity & Security Gate (v1.2.0)
Zero-dependency Python 3.11+ static verifier executed locally and in GitHub Actions CI.
"""
import json
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None

ROOT = Path(__file__).resolve().parent.parent


def read_workspace_version(cargo_toml_text: str) -> str:
    if tomllib is not None:
        return tomllib.loads(cargo_toml_text)["workspace"]["package"]["version"]
    m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_toml_text)
    assert m, "Could not parse workspace.package.version from app/Cargo.toml"
    return m.group(1)


def main() -> None:
    # 1. Validate all Cargo.toml manifests
    for rel in [
        "app/Cargo.toml",
        "app/crates/ctd-protocol/Cargo.toml",
        "app/crates/ctd-core/Cargo.toml",
        "app/src-tauri/Cargo.toml",
    ]:
        raw = (ROOT / rel).read_bytes()
        if tomllib is not None:
            tomllib.loads(raw.decode("utf-8"))
        else:
            txt = raw.decode("utf-8")
            assert "[package]" in txt or "[workspace]" in txt, f"Invalid Cargo.toml: {rel}"
        print(f"[OK] TOML verified: {rel}")

    # 2. Cross-file version sync & strict CSP check
    cargo_ver = read_workspace_version((ROOT / "app/Cargo.toml").read_text("utf-8"))
    pkg_ver = json.loads((ROOT / "app/package.json").read_text("utf-8"))["version"]
    tauri_cfg = json.loads((ROOT / "app/src-tauri/tauri.conf.json").read_text("utf-8"))
    tauri_ver = tauri_cfg["version"]
    js = (ROOT / "app/ui/app.js").read_text("utf-8")
    m_js_ver = re.search(r"let\s+currentAppVersion\s*=\s*'([^']+)'", js)
    assert m_js_ver, "Could not find currentAppVersion in app/ui/app.js"
    js_ver = m_js_ver.group(1)

    assert cargo_ver == pkg_ver == tauri_ver == js_ver, (
        f"Version mismatch: Cargo={cargo_ver} package.json={pkg_ver} "
        f"tauri.conf={tauri_ver} app.js={js_ver}"
    )
    csp = tauri_cfg["app"]["security"]["csp"]
    assert isinstance(csp, str) and "script-src 'self'" in csp and "unsafe-eval" not in csp, (
        f"Weak or missing CSP in tauri.conf.json: {csp!r}"
    )
    assert tauri_cfg["app"]["security"]["dangerousDisableAssetCspModification"] is False, (
        "dangerousDisableAssetCspModification must be false"
    )
    print(f"[OK] Version synced at {cargo_ver} & strict Tauri CSP verified")

    # 3. HTML CSP cleanliness + every $('id') in app.js matches index.html
    html = (ROOT / "app/ui/index.html").read_text("utf-8")
    inline_handlers = re.findall(r"\bon[a-z]+\s*=", html, flags=re.I)
    assert not inline_handlers, f"Inline event handlers found in index.html: {inline_handlers}"
    scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, flags=re.I | re.S)
    expected_srcs = ['./web-e2ee.js', './app.js']
    assert len(scripts) == len(expected_srcs) and all(
        f'src="{exp}"' in scripts[i][0] and scripts[i][1].strip() == ""
        for i, exp in enumerate(expected_srcs)
    ), f"Unexpected script tags in index.html: {scripts}"

    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    js_ids = set(re.findall(r"\$\(\s*'([^']+)'\s*\)", js))
    missing_ids = js_ids - html_ids
    assert not missing_ids, f"Missing DOM IDs in index.html referenced by app.js: {missing_ids}"
    print(f"[OK] All {len(js_ids)} JS DOM IDs verified against index.html")

    priv_html = (ROOT / "app/ui/privacy.html").read_text("utf-8")
    assert not re.findall(r"\bon[a-z]+\s*=", priv_html, flags=re.I), "Inline handlers in privacy.html"
    assert not re.findall(r"<script\b", priv_html, flags=re.I), "Script tag in privacy.html"
    print("[OK] privacy.html CSP cleanliness verified")

    # 4. Every invoke('cmd') in app.js is registered in main.rs generate_handler![]
    main_rs = (ROOT / "app/src-tauri/src/main.rs").read_text("utf-8")
    m = re.search(r"generate_handler!\[(.*?)\]", main_rs, flags=re.S)
    assert m, "Could not find generate_handler! in main.rs"
    registered_cmds = {x.strip() for x in m.group(1).split(",") if x.strip()}
    invoked_cmds = set(re.findall(r"\binvoke\(\s*'([^']+)'", js))
    missing_cmds = invoked_cmds - registered_cmds
    assert not missing_cmds, f"JS invokes unregistered Tauri commands: {missing_cmds}"
    print(f"[OK] All {len(invoked_cmds)} Tauri IPC commands verified")

    # 5. Relay Python syntax + version sync + v2 device_owners.json persistence + no retired /api/* POSTs
    retired_fetches = re.findall(r"fetch\(\s*'/api/(?!devices)[^']*'", js)
    assert not retired_fetches, f"Found retired plaintext /api/* fetch calls in app.js: {retired_fetches}"
    relay_path = ROOT / "mvp/server/signaling-relay.py"
    py_compile.compile(str(relay_path), doraise=True)
    relay_src = relay_path.read_text("utf-8")
    m_relay_ver = re.search(r'"version":\s*"([^"]+)"', relay_src)
    assert m_relay_ver and m_relay_ver.group(1) == cargo_ver, (
        f"Relay version mismatch: relay={m_relay_ver.group(1) if m_relay_ver else None} vs Cargo={cargo_ver}"
    )
    assert '"v": 2' in relay_src and "hmacKey" in relay_src, "Missing v2 ownership logic in signaling-relay.py"
    assert "WEB_CSP" in relay_src and "is_allowed_ws_origin" in relay_src, (
        "Missing HTTP CSP or WebSocket Origin guard in signaling-relay.py"
    )
    with tempfile.TemporaryDirectory() as td:
        owners_file = Path(td) / "device_owners.json"
        sample = {"100200300": {"v": 2, "hmacKey": "aa" * 32}, "999888777": "bb" * 32}
        owners_file.write_text(json.dumps(sample), encoding="utf-8")
        ns = {"os": __import__("os"), "json": json, "OWNERS_FILE": str(owners_file)}
        m_fn = re.search(r"def load_device_owners\(\) -> dict:.*?\n    return \{\}", relay_src, flags=re.S)
        assert m_fn, "Could not locate load_device_owners in signaling-relay.py"
        exec(m_fn.group(0), ns)
        reloaded = ns["load_device_owners"]()
        assert reloaded == sample, f"v2 device_owners reload mismatch: {reloaded}"
    print("[OK] signaling-relay.py syntax & v2 device_owners persistence verified")

    # 6. Node.js syntax & MCP + Browser Web E2EE v2 self-tests (when node is available)
    if shutil.which("node"):
        for js_file in ["app/ui/web-e2ee.js", "app/ui/app.js", "mvp/mcp-server/index.mjs"]:
            subprocess.run(["node", "--check", str(ROOT / js_file)], check=True)
            print(f"[OK] node --check passed: {js_file}")
        subprocess.run(["node", str(ROOT / "mvp/mcp-server/index.mjs"), "--selftest-e2ee"], check=True)
        subprocess.run(["node", str(ROOT / "app/ui/web-e2ee.js"), "--selftest-web-e2ee"], check=True)
    else:
        print("[SKIP] node not installed; skipped JS syntax & E2EE self-tests")


if __name__ == "__main__":
    main()
