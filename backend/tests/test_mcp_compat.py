"""Regression tests for Wazuh MCP Server 5.x compatibility and executor safety.

Unit tests fake the MCP client; the last test drives the real Strands MCP client against mock-wazuh, which
enforces confirm=true on write tools the way the real server does in production.
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import grounded_case

from wazuh_autopilot.catalog import action_risk
from wazuh_autopilot.db import session_scope, utcnow
from wazuh_autopilot.executor import _parse_verification, execute_action
from wazuh_autopilot.ingest import Poller
from wazuh_autopilot.models import Action
from wazuh_autopilot.orchestrator import orchestrator
from wazuh_autopilot.policy import decide
from wazuh_autopilot.settings_store import get_section, set_section
from wazuh_autopilot.swarm.mcp import wazuh
from wazuh_autopilot.swarm.tools import RunContext, build_platform_tools


def _set(section, **values):
    with session_scope() as db:
        s = get_section(db, section)
        s.update(values)
        set_section(db, section, s)


def _labelled(label, data):
    return f"{label}:\n{json.dumps(data, indent=2)}"


# -- verification ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("action_type,payload,expected", [
    # The real server's field names (v5.2.x). Before the fix, the two "not done" cases parsed as verified=True.
    ("isolate_host", {"data": {"agent_id": "003", "status": "active", "isolation_confirmed": False,
                               "note": "Connection status is not a reliable isolation signal; host may not be isolated"}},
     False),
    ("isolate_host", {"data": {"isolation_confirmed": True}}, True),
    ("disable_user", {"data": {"likely_disabled": False, "disable_action_found": False,
                               "note": "account is not disabled"}}, False),
    ("disable_user", {"data": {"likely_disabled": True}}, True),
    ("block_ip", {"data": {"blocked": False, "matching_alerts": 0}}, False),
    ("firewall_drop", {"data": {"blocked": True}}, True),
    ("kill_process", {"data": {"running": True}}, False),
    ("kill_process", {"data": {"running": False}}, True),
    ("quarantine_file", {"data": {"quarantined": True}}, True),
])
def test_verification_reads_structured_fields(action_type, payload, expected):
    verified, _ = _parse_verification(action_type, _labelled("Check", payload))
    assert verified is expected


def test_verification_never_guesses_from_text():
    assert _parse_verification("block_ip", "IP 1.2.3.4 is blocked")[0] is None
    assert _parse_verification("disable_user", _labelled("User Status", {"data": {"note": "disabled"}}))[0] is None


# -- executor -------------------------------------------------------------------------------------------------------
class FakeMCP:
    def __init__(self, responses=None, delay=0.0):
        self.calls: list[tuple[str, dict]] = []
        self.responses = responses or {}
        self.delay = delay
        self.lock = threading.Lock()

    def execute(self, settings, tool, arguments, timeout_s=60):
        with self.lock:
            self.calls.append((tool, dict(arguments)))
        time.sleep(self.delay)
        text = self.responses.get(tool, _labelled("Result", {"data": {"ok": True}}))
        return {"status": "success", "content": [{"text": text}]}


def _approved_action(**over) -> str:
    fields = dict(type="block_ip", target="185.220.101.47", params={"ip_address": "185.220.101.47", "agent_id": "001"},
                  risk="low", confidence=0.9, rationale="test", proposed_by="test", autonomy="supervised",
                  status="approved", approved_by_name="tester", approved_at=utcnow(),
                  expires_at=utcnow() + timedelta(hours=1))
    fields.update(over)
    with session_scope() as db:
        a = Action(**fields)
        db.add(a)
        db.flush()
        return a.id


@pytest.fixture
def fake_mcp(client, monkeypatch):
    fake = FakeMCP({"wazuh_check_blocked_ip": _labelled("Blocked IP Check", {"data": {"blocked": True}})})
    monkeypatch.setattr(wazuh, "execute", fake.execute)
    monkeypatch.setattr(orchestrator, "start_verification", lambda action_id: None)
    _set("policy", autonomy_level="supervised")
    return fake


def _status(action_id):
    with session_scope() as db:
        return db.get(Action, action_id).status


def test_write_calls_carry_confirm_and_checks_do_not(fake_mcp):
    aid = _approved_action()
    execute_action(aid, "tester")
    assert _status(aid) == "verified"
    (tool, args), (vtool, vargs) = fake_mcp.calls
    assert tool == "wazuh_block_ip" and args["confirm"] is True
    assert vtool == "wazuh_check_blocked_ip" and "confirm" not in vargs
    with session_scope() as db:
        assert "confirm" not in db.get(Action, aid).result["arguments"]


def test_action_runs_once_when_submitted_twice(client, monkeypatch):
    # Regression: approve (supervised) queues execution and POST /execute could queue it again.
    fake = FakeMCP(delay=0.2)
    monkeypatch.setattr(wazuh, "execute", fake.execute)
    monkeypatch.setattr(orchestrator, "start_verification", lambda action_id: None)
    _set("policy", autonomy_level="supervised")
    aid = _approved_action(target="185.220.101.48", params={"ip_address": "185.220.101.48", "agent_id": "001"})
    threads = [threading.Thread(target=execute_action, args=(aid, "tester")) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [c for c in fake.calls if c[0] == "wazuh_block_ip"] == [
        ("wazuh_block_ip", {"ip_address": "185.220.101.48", "agent_id": "001", "confirm": True})]


def test_policy_is_rechecked_at_execution(fake_mcp):
    aid = _approved_action(target="203.0.113.9", params={"ip_address": "203.0.113.9", "agent_id": "001"})
    with session_scope() as db:
        p = get_section(db, "policy")
        p["protected_targets"]["ips"] = list(p["protected_targets"]["ips"]) + ["203.0.113.0/24"]
        set_section(db, "policy", p)
    try:
        execute_action(aid, "tester")
    finally:
        with session_scope() as db:
            p = get_section(db, "policy")
            p["protected_targets"]["ips"] = [i for i in p["protected_targets"]["ips"] if i != "203.0.113.0/24"]
            set_section(db, "policy", p)
    assert _status(aid) == "failed" and fake_mcp.calls == []

    aid = _approved_action(target="203.0.113.10", params={"ip_address": "203.0.113.10", "agent_id": "001"})
    _set("policy", autonomy_level="observe")
    try:
        execute_action(aid, "tester")
    finally:
        _set("policy", autonomy_level="supervised")
    assert _status(aid) == "failed" and fake_mcp.calls == []


def test_kill_process_sends_integer_pid(fake_mcp):
    aid = _approved_action(type="kill_process", target="31337", params={"agent_id": "007", "process_id": "31337"})
    execute_action(aid, "tester")
    assert fake_mcp.calls[0] == ("wazuh_kill_process", {"agent_id": "007", "process_id": 31337, "confirm": True})


# -- proposals ------------------------------------------------------------------------------------------------------
def test_fleet_wide_block_is_explicit_and_needs_a_human(client):
    _set("policy", autonomy_level="autonomous")
    case_id = grounded_case()
    try:
        with session_scope() as db:
            fleet = decide(db, "block_ip", "185.220.101.47", {"ip_address": "185.220.101.47", "all_agents": True}, 0.99,
                           case_id=case_id)
            single = decide(db, "block_ip", "185.220.101.47", {"ip_address": "185.220.101.47", "agent_id": "001"}, 0.99,
                            case_id=case_id)
    finally:
        _set("policy", autonomy_level="supervised")
    assert fleet.mode == "supervised" and "fleet-wide" in fleet.reason
    assert single.mode == "autonomous"
    assert action_risk("block_ip", {"all_agents": True}) == "high"
    assert action_risk("block_ip", {"agent_id": "001"}) == "low"


def _propose(**kw):
    tools = build_platform_tools(RunContext(run_id="r-test"))
    use = {"toolUseId": "t1", "name": "propose_action",
           "input": {"case_id": "", "confidence": 0.9, "rationale": "test", **kw}}
    from strands.types.tools import ToolContext
    ctx = ToolContext(tool_use=use, agent=type("A", (), {"name": "response-planner"})(), invocation_state={})
    return json.loads(tools["propose_action"]._tool_func(**use["input"], tool_context=ctx))


def test_proposal_without_agent_is_rejected_not_fleet_wide(client):
    _set("policy", autonomy_level="supervised")
    out = _propose(type="block_ip", target="198.51.100.7", params={"ip_address": "198.51.100.7"})
    assert out["status"] == "invalid" and "agent_id" in out["error"]


def test_model_cannot_set_reserved_params(client):
    _set("policy", autonomy_level="supervised")
    out = _propose(type="block_ip", target="198.51.100.8",
                   params={"ip_address": "198.51.100.8", "agent_id": "001", "_dry_run": True})
    assert out["status"] == "pending_approval"
    with session_scope() as db:
        assert "_dry_run" not in db.get(Action, out["action_id"]).params


# -- poller ---------------------------------------------------------------------------------------------------------
def test_poller_walks_back_through_a_burst(client, monkeypatch):
    # Regression: the server returns newest-first and caps at `limit`, so a single call lost all but the newest 500.
    now = utcnow().replace(microsecond=0)
    alerts = [{"id": f"burst-{i}", "timestamp": (now - timedelta(seconds=i * 0.1)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
               "rule": {"id": "5501", "level": 3, "description": "login session opened", "groups": ["pam"]},
               "agent": {"id": "001", "name": "web-prod-01"}} for i in range(1250)]

    def parse(s):
        from wazuh_autopilot.ingest import _parse_ts
        return _parse_ts(s)

    def fake_execute(settings, tool, args, timeout_s=60):
        assert tool == "get_wazuh_alerts"
        start, end = parse(args["timestamp_start"]), parse(args["timestamp_end"]) if args.get("timestamp_end") else None
        hits = [a for a in alerts if parse(a["timestamp"]) >= start and (end is None or parse(a["timestamp"]) <= end)]
        hits.sort(key=lambda a: parse(a["timestamp"]), reverse=True)
        body = {"data": {"affected_items": hits[:args["limit"]], "total_affected_items": len(hits)}}
        return {"status": "success", "content": [{"text": _labelled("Wazuh Alerts", body)}]}

    monkeypatch.setattr(wazuh, "execute", fake_execute)
    monkeypatch.setattr(wazuh, "configured", lambda settings: True)
    _set("ingestion", mode="poll")
    try:
        poller = Poller()
        accepted = poller.poll_once()
    finally:
        _set("ingestion", mode="webhook")
    assert accepted == 1250 and poller.last_error is None


# -- end to end against mock-wazuh ----------------------------------------------------------------------------------
MOCK_DIR = Path(__file__).resolve().parents[2] / "mock-wazuh"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def mock_server():
    if not MOCK_DIR.is_dir():
        pytest.skip("mock-wazuh not available")
    try:
        port = _free_port()
    except OSError:
        pytest.skip("cannot bind a local port")
    env = {**os.environ, "MOCK_PORT": str(port), "MOCK_HOST": "127.0.0.1", "MOCK_BACKFILL_DAYS": "0",
           "MOCK_MIN_INTERVAL": "3600", "MOCK_MAX_INTERVAL": "3600", "MOCK_REQUIRE_CONFIRM": "true"}
    proc = subprocess.Popen([sys.executable, "-m", "mock_wazuh"], cwd=MOCK_DIR, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    import httpx
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.25)
    else:
        proc.kill()
        pytest.skip("mock-wazuh did not start")
    yield url
    proc.kill()
    proc.wait()


def test_executor_against_mock_server(client, mock_server, monkeypatch):
    monkeypatch.setattr(orchestrator, "start_verification", lambda action_id: None)
    with session_scope() as db:
        saved = get_section(db, "wazuh")
    _set("wazuh", mcp_url=f"{mock_server}/mcp", api_key="wazuh_demo_key", verify_tls=False)
    _set("policy", autonomy_level="supervised")
    try:
        with session_scope() as db:
            settings = get_section(db, "wazuh")
        refused = wazuh.execute(settings, "wazuh_block_ip", {"ip_address": "45.155.205.233", "agent_id": "007"})
        assert refused.get("status") == "error"  # confirm gate, as on a production server

        aid = _approved_action(target="45.155.205.233", params={"ip_address": "45.155.205.233", "agent_id": "007"})
        execute_action(aid, "tester")
        assert _status(aid) == "verified"

        aid = _approved_action(type="kill_process", target="31337", params={"agent_id": "007", "process_id": "31337"})
        execute_action(aid, "tester")
        assert _status(aid) == "verified"
    finally:
        wazuh.close()
        with session_scope() as db:
            set_section(db, "wazuh", saved)
