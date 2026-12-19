"""Executes approved response actions through the Wazuh MCP server and verifies them."""

import json
import logging

from sqlalchemy.orm import Session

from .audit import audit
from .catalog import ACTIONS_BY_TYPE, mcp_arguments, missing_arguments, rollback_arguments, verify_arguments
from .db import session_scope, utcnow
from .events import bus
from .models import Action, Case, TimelineEvent
from .policy import execution_blocker
from .serializers import action_out
from .settings_store import get_section
from .swarm.mcp import result_text, wazuh

log = logging.getLogger(__name__)


def _publish(db: Session, action: Action) -> None:
    num = db.get(Case, action.case_id).number if action.case_id else None
    bus.publish("action.updated", action_out(action, num))


# Which field of each wazuh_check_* result says the action took effect, and whether True means success.
# The check tools infer state from active-response history and syscollector inventory, not live OS state.
VERIFY_FIELDS: dict[str, list[tuple[str, bool]]] = {
    "block_ip": [("blocked", True), ("is_blocked", True)],
    "firewall_drop": [("blocked", True), ("is_blocked", True)],
    "host_deny": [("blocked", True), ("is_blocked", True)],
    "isolate_host": [("isolation_confirmed", True), ("isolated", True), ("is_isolated", True)],
    "kill_process": [("running", False), ("is_running", False)],
    "disable_user": [("likely_disabled", True), ("disabled", True)],
    "quarantine_file": [("quarantined", True)],
}
VERIFY_BASIS = "inferred from Wazuh active-response history / inventory, not live endpoint state"

# Every state-changing call carries confirm=true. Wazuh MCP Server 5.x refuses write tools without it in
# production. The flag is only ever set here, after policy evaluation and approval, never by an agent.
CONFIRM = {"confirm": True}


def _result_json(text: str):
    """Tool results are a label line followed by JSON ("Agent Isolation Check:\n{...}")."""
    candidates = [text]
    if "\n" in text:
        candidates.append(text.split("\n", 1)[1])
    start = text.find("{")
    if start >= 0:
        candidates.append(text[start:])
    for c in candidates:
        try:
            return json.loads(c)
        except ValueError:
            continue
    return None


def _parse_verification(action_type: str, text: str) -> tuple[bool | None, str]:
    """Read the structured field of a wazuh_check_* result. None = inconclusive; no free-text guessing."""
    data = _result_json(text)
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    if not isinstance(data, dict):
        return None, "verification result was not JSON"
    for key, success_when in VERIFY_FIELDS.get(action_type, []):
        if isinstance(data.get(key), bool):
            return data[key] is success_when, f"{key}={data[key]}"
    return None, "verification result inconclusive"


def _claim(action_id: str) -> bool:
    """Atomically move approved -> executing so an action can't run twice (approve + execute, retries)."""
    with session_scope() as db:
        n = (db.query(Action).filter(Action.id == action_id, Action.status == "approved")
             .update({Action.status: "executing"}, synchronize_session=False))
        return n == 1


def execute_action(action_id: str, actor: str) -> None:
    """Runs synchronously (call from a worker thread)."""
    if not _claim(action_id):
        return
    with session_scope() as db:
        action = db.get(Action, action_id)
        spec = ACTIONS_BY_TYPE[action.type]
        args = mcp_arguments(action.type, action.target, action.params)
        action.executed_by = actor
        action.executed_at = utcnow()
        db.flush()
        _publish(db, action)
        blocker = execution_blocker(db, action.type, action.target, action.params or {})
        if blocker:
            action.status = "failed"
            action.result = {"error": f"blocked by policy at execution time: {blocker}", "arguments": args}
            _finish(db, action, actor, f"{spec['label']} not executed: {blocker}")
            return
        missing = missing_arguments(action.type, args)
        if missing:
            action.status = "failed"
            action.result = {"error": f"missing required arguments: {', '.join(missing)}", "arguments": args}
            _finish(db, action, actor, f"{spec['label']} failed: missing {', '.join(missing)}")
            return
        settings = get_section(db, "wazuh")

    try:
        raw = wazuh.execute(settings, spec["mcp_tool"], {**args, **CONFIRM})
        text = result_text(raw)
        ok = raw.get("status") != "error"
        verification: dict = {"verified": None, "note": "no verification tool for this action"}
        vargs = verify_arguments(action.type, args)
        if ok and spec.get("verify_tool") and vargs:
            try:
                vraw = wazuh.execute(settings, spec["verify_tool"], vargs)
                verified, note = _parse_verification(action.type, result_text(vraw))
                verification = {"verified": verified, "note": note, "tool": spec["verify_tool"], "basis": VERIFY_BASIS}
            except Exception as e:
                verification = {"verified": None, "note": f"verification failed: {e}", "tool": spec["verify_tool"]}
        with session_scope() as db:
            action = db.get(Action, action_id)
            action.result = {"tool": spec["mcp_tool"], "arguments": args, "status": raw.get("status"), "output": text[:4000]}
            action.verification = verification
            if not ok:
                action.status = "failed"
            elif verification.get("verified") is True:
                action.status = "verified"
            else:
                action.status = "executed"
            _finish(db, action, actor, f"{spec['label']} on {action.target}: {action.status}")
        if ok:
            from .orchestrator import orchestrator
            orchestrator.start_verification(action_id)
    except Exception as e:
        log.exception("action %s failed", action_id)
        with session_scope() as db:
            action = db.get(Action, action_id)
            action.status = "failed"
            action.result = {"tool": spec["mcp_tool"], "arguments": args, "error": f"{type(e).__name__}: {e}"}
            _finish(db, action, actor, f"{spec['label']} on {action.target} failed: {e}")


def rollback_action(action_id: str, actor: str) -> None:
    with session_scope() as db:
        action = db.get(Action, action_id)
        if not action or action.status not in {"executed", "verified"}:
            return
        spec = ACTIONS_BY_TYPE[action.type]
        args = (action.result or {}).get("arguments") or mcp_arguments(action.type, action.target, action.params)
        rargs = rollback_arguments(action.type, args)
        settings = get_section(db, "wazuh")
    if not spec.get("rollback_tool") or rargs is None:
        with session_scope() as db:
            action = db.get(Action, action_id)
            action.result = {**(action.result or {}), "rollback_error": "this action cannot be rolled back automatically"}
            _publish(db, action)
        return
    try:
        raw = wazuh.execute(settings, spec["rollback_tool"], {**rargs, **CONFIRM})
        ok = raw.get("status") != "error"
        with session_scope() as db:
            action = db.get(Action, action_id)
            action.result = {**(action.result or {}), "rollback": {"tool": spec["rollback_tool"], "arguments": rargs,
                                                                   "status": raw.get("status"), "output": result_text(raw)[:2000]}}
            if ok:
                action.status = "rolled_back"
            _finish(db, action, actor, f"Rollback of {spec['label']} on {action.target}: {'done' if ok else 'failed'}")
    except Exception as e:
        with session_scope() as db:
            action = db.get(Action, action_id)
            action.result = {**(action.result or {}), "rollback_error": f"{type(e).__name__}: {e}"}
            _publish(db, action)


def _finish(db: Session, action: Action, actor: str, text: str) -> None:
    if action.case_id:
        db.add(TimelineEvent(case_id=action.case_id, kind="action", actor=actor, text=text, ref_id=action.id))
    audit(db, f"action.{action.status}", actor_name=actor, actor_type="user" if actor not in {"autopilot"} else "system",
          target=f"{action.type}:{action.target}", detail={"action_id": action.id, "result": action.result,
                                                            "verification": action.verification})
    db.flush()
    _publish(db, action)
    from .notify import notify
    if action.status == "failed":
        notify("action_failed", f":x: {text}")
