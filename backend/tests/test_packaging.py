"""PyPI packaging: metadata in step with the code, CLI wiring, install-time path defaults."""

import re
import tomllib
from pathlib import Path

import pytest

from wazuh_autopilot import cli, config

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())


def _name(req: str) -> str:
    return re.split(r"[\[<>=!~ ;]", req.strip(), maxsplit=1)[0].lower()


def test_dependencies_match_requirements_txt():
    """The container installs requirements.txt; the wheel declares pyproject deps. Keep them identical."""
    reqs = [line.strip() for line in (ROOT / "backend" / "requirements.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")]
    project = PYPROJECT["project"]
    declared = project["dependencies"] + project["optional-dependencies"]["postgres"]
    assert sorted(declared) == sorted(reqs)
    assert {_name(r) for r in project["optional-dependencies"]["postgres"]} == {"psycopg"}


def test_version_comes_from_config():
    tool = PYPROJECT["tool"]["hatch"]["version"]
    src = (ROOT / tool["path"]).read_text()
    assert re.search(tool["pattern"], src).group("version") == config.VERSION
    assert "version" in PYPROJECT["project"]["dynamic"]


def test_console_script_points_at_cli_main():
    assert PYPROJECT["project"]["scripts"]["wazuh-autopilot"] == "wazuh_autopilot.cli:main"


def test_wheel_bundles_ui_and_mock():
    wheel = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["packages"] == ["backend/wazuh_autopilot"]
    assert "backend/wazuh_autopilot/ui_dist/**" in wheel["artifacts"]
    assert wheel["force-include"] == {"mock-wazuh/mock_wazuh": "wazuh_autopilot/demo_mcp"}
    assert (ROOT / "mock-wazuh" / "mock_wazuh" / "__main__.py").exists()


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0
    assert capsys.readouterr().out.strip() == f"wazuh-autopilot {config.VERSION}"


def test_cli_serve_passes_options(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(cli, "_run_server", lambda host, port, reload=False, proxy_headers=False: seen.update(
        host=host, port=port, proxy=proxy_headers))
    monkeypatch.delenv("AUTOPILOT_DATA_DIR", raising=False)
    assert cli.main(["serve", "--host", "0.0.0.0", "--port", "9001", "--data-dir", str(tmp_path), "--proxy-headers"]) == 0
    assert seen == {"host": "0.0.0.0", "port": 9001, "proxy": True}
    import os

    assert os.environ["AUTOPILOT_DATA_DIR"] == str(tmp_path)


def test_cli_serve_defaults_to_localhost():
    a = cli.build_parser().parse_args(["serve"])
    assert (a.host, a.port, a.data_dir) == ("127.0.0.1", 8080, None)


def test_mock_command_falls_back_to_checkout():
    cmd, cwd = cli._mock_command()
    # In a source checkout the bundled copy does not exist, so it runs mock-wazuh in place.
    assert cmd[1:] == ["-m", "mock_wazuh"]
    assert cwd == ROOT / "mock-wazuh"


def test_default_data_dir_uses_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert config.default_data_dir() == tmp_path / "wazuh-autopilot"
    monkeypatch.delenv("XDG_DATA_HOME")
    assert config.default_data_dir() == Path.home() / ".local" / "share" / "wazuh-autopilot"


def test_default_ui_dist_prefers_bundled(monkeypatch, tmp_path):
    pkg = tmp_path / "site" / "wazuh_autopilot"
    (pkg / "ui_dist").mkdir(parents=True)
    monkeypatch.setattr(config, "_PKG", pkg)
    assert config.default_ui_dist() == pkg.parents[1] / "ui" / "dist"  # no index.html yet
    (pkg / "ui_dist" / "index.html").write_text("<!doctype html>")
    assert config.default_ui_dist() == pkg / "ui_dist"
