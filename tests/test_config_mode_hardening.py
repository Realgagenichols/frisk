"""--config mode: declared credentials handed to an unsandboxed server are announced (by
name, never value); the shared bearer token is never forwarded to config entries; and the
SARIF annotation points at the server's own key."""

import json
from pathlib import Path

import pytest

from frisk import cli
from frisk.core.multi import config_line_of
from tests.test_cli_acceptance import _fixture_server, _write_config, run_frisk
from tests.test_sandbox import requires_seatbelt

pytestmark = pytest.mark.regression


# --- credentials handed to an unconfined server ----------------------------------------

SECRET_VALUE = "s3cr3t-value-never-print-me"


def _config_with_env(tmp_path):
    with_env = {**_fixture_server("benign"), "env": {"MY_SERVICE_TOKEN": SECRET_VALUE}}
    return _write_config(tmp_path, with_env=with_env, no_env=_fixture_server("benign"))


def test_no_sandbox_with_config_credentials_warns_by_name_never_by_value(tmp_path):
    config = _config_with_env(tmp_path)
    result = run_frisk("scan", "--no-sandbox", "--no-lock", "--config", str(config))
    assert result.returncode == 0, result.stdout + result.stderr
    warnings = [
        line for line in result.stderr.splitlines() if "declared in the config" in line
    ]
    # Exactly one: the server that HAS declared env, not the one beside it.
    assert len(warnings) == 1, result.stderr
    assert "'with_env'" in warnings[0] and "MY_SERVICE_TOKEN" in warnings[0]
    assert SECRET_VALUE not in result.stdout + result.stderr


def test_fallback_sandbox_with_config_credentials_warns(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr("frisk.sandbox.prepare.seatbelt_available", lambda: False)
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1]))
    config = _config_with_env(tmp_path)
    assert cli.main(["scan", "--no-lock", "--config", str(config)]) == 0
    err = capfd.readouterr().err
    warnings = [line for line in err.splitlines() if "declared in the config" in line]
    assert len(warnings) == 1 and "'with_env'" in warnings[0]
    assert SECRET_VALUE not in err


@requires_seatbelt
def test_seatbelt_with_config_credentials_does_not_warn(tmp_path):
    config = _config_with_env(tmp_path)
    result = run_frisk("scan", "--no-lock", "--config", str(config))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "declared in the config" not in result.stderr


# --- SARIF annotation line -----------------------------------------------------------------


def test_config_line_is_the_servers_key_not_the_first_mention_of_its_name():
    text = json.dumps(
        {
            "inputs": [{"id": "github", "description": "token for \"github\""}],
            "mcpServers": {
                "proxy": {"command": "npx", "args": ["github", "fetch"]},
                "github": {"command": "npx", "args": ["-y", "server-github"]},
                "fetch": {"command": "uvx", "args": ["fetch"]},
            },
        },
        indent=2,
    )
    lines = text.splitlines()

    def declared(name):
        (line,) = [
            n for n, raw in enumerate(lines, start=1) if raw.strip() == f'"{name}": {{'
        ]
        return line

    assert config_line_of(text, "github") == declared("github")
    assert config_line_of(text, "fetch") == declared("fetch")
    assert config_line_of(text, "proxy") == declared("proxy")
    # The value mentions come first in the file, so a first-substring scan gets these wrong.
    assert lines.index(next(raw for raw in lines if '"github"' in raw)) + 1 < declared("github")
    assert config_line_of(text, "absent") == 1


@pytest.mark.regression
def test_config_mode_never_forwards_the_shared_bearer_token(monkeypatch, capsys):
    """In --config mode the single FRISK_AUTH_TOKEN went to every remote server the config
    declared — one server's credential handed to all of them."""
    import argparse

    from frisk import cli
    from frisk.core.clientconfig import parse_client_config

    monkeypatch.setenv("FRISK_AUTH_TOKEN", "tok-for-server-a")
    [a, b] = parse_client_config(
        '{"mcpServers": {"a": {"url": "https://a.example/mcp"},'
        ' "b": {"url": "https://b.example/mcp"}}}'
    )
    base = argparse.Namespace(auth_env="FRISK_AUTH_TOKEN", transport="auto", args=[],
                              quiet=False)
    for server in (a, b):
        target = cli._build_target(cli._target_args_for(base, server))
        assert target.auth_token is None, server.name
    # Control: a single hand-typed remote target still gets the token.
    single = argparse.Namespace(**vars(base), target="https://a.example/mcp")
    assert cli._build_target(single).auth_token == "tok-for-server-a"
