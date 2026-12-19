"""Command line entry point: ``wazuh-autopilot serve`` and ``wazuh-autopilot demo``.

``serve`` runs the platform (API + console) with uvicorn. Configuration comes from the
same AUTOPILOT_* / WAZUH_MCP_* / MODEL_* environment variables the container uses.

``demo`` starts the bundled mock Wazuh MCP server in a child process and the platform
in demo mode against it, so the whole thing runs with no Wazuh and no model key.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .config import VERSION

DEMO_MCP_KEY = "wazuh_demo_key"


def _mock_command() -> tuple[list[str], Path | None]:
    """How to launch the mock: bundled in the wheel, or from a source checkout."""
    try:
        import wazuh_autopilot.demo_mcp  # noqa: F401  (present in built wheels)

        return [sys.executable, "-m", "wazuh_autopilot.demo_mcp"], None
    except ImportError:
        checkout = Path(__file__).resolve().parents[2] / "mock-wazuh"
        if (checkout / "mock_wazuh").is_dir():
            return [sys.executable, "-m", "mock_wazuh"], checkout
    raise SystemExit("wazuh-autopilot demo: the mock Wazuh MCP server is not available in this install")


def _wait_healthy(url: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


def _run_server(host: str, port: int, reload: bool = False, proxy_headers: bool = False) -> None:
    import uvicorn

    kwargs: dict = {"host": host, "port": port, "reload": reload}
    if proxy_headers:
        kwargs.update(proxy_headers=True, forwarded_allow_ips="*")
    uvicorn.run("wazuh_autopilot.main:app", **kwargs)


def cmd_serve(a: argparse.Namespace) -> int:
    if a.data_dir:
        os.environ["AUTOPILOT_DATA_DIR"] = str(Path(a.data_dir).expanduser())
    _run_server(a.host, a.port, reload=a.reload, proxy_headers=a.proxy_headers)
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    cmd, cwd = _mock_command()
    mock_env = {**os.environ, "MOCK_HOST": "127.0.0.1", "MOCK_PORT": str(a.mock_port),
                "MOCK_API_KEY": DEMO_MCP_KEY, "MOCK_API_KEY_SCOPES": "wazuh:read wazuh:write"}
    mock = subprocess.Popen(cmd, cwd=cwd, env=mock_env)
    try:
        if not _wait_healthy(f"http://127.0.0.1:{a.mock_port}/health", 30):
            print("wazuh-autopilot demo: mock Wazuh MCP server did not start", file=sys.stderr)
            return 1
        os.environ.update({
            "AUTOPILOT_DEMO_MODE": "true",
            "WAZUH_MCP_URL": f"http://127.0.0.1:{a.mock_port}",
            "WAZUH_MCP_API_KEY": DEMO_MCP_KEY,
        })
        if a.data_dir:
            os.environ["AUTOPILOT_DATA_DIR"] = str(Path(a.data_dir).expanduser())
        elif not os.getenv("AUTOPILOT_DATA_DIR"):
            from .config import default_data_dir

            # Keep demo data apart from a real install's database.
            os.environ["AUTOPILOT_DATA_DIR"] = str(default_data_dir() / "demo")
        print(f"Wazuh Autopilot demo on http://{a.host}:{a.port}  (admin@autopilot.local / Autopilot!2026)", flush=True)
        _run_server(a.host, a.port)
        return 0
    finally:
        mock.terminate()
        try:
            mock.wait(timeout=10)
        except subprocess.TimeoutExpired:
            mock.kill()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wazuh-autopilot", description="Agentic SOC platform for Wazuh.")
    p.add_argument("--version", action="version", version=f"wazuh-autopilot {VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the platform (API and console)")
    s.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    s.add_argument("--port", type=int, default=8080, help="port (default 8080)")
    s.add_argument("--data-dir", help="database and key folder (default $AUTOPILOT_DATA_DIR or ~/.local/share/wazuh-autopilot)")
    s.add_argument("--proxy-headers", action="store_true", help="trust X-Forwarded-* headers (behind a reverse proxy)")
    s.add_argument("--reload", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_serve)

    d = sub.add_parser("demo", help="run with a simulated Wazuh fleet and scripted model, no keys needed")
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=8080)
    d.add_argument("--mock-port", type=int, default=3900, help="port for the mock Wazuh MCP server (default 3900)")
    d.add_argument("--data-dir", help="folder for demo data (default ~/.local/share/wazuh-autopilot/demo)")
    d.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
