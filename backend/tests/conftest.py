import os
import tempfile
import time

_tmp = tempfile.mkdtemp(prefix="autopilot-test-")
os.environ.update({
    "AUTOPILOT_DATA_DIR": _tmp,
    "AUTOPILOT_DEMO_MODE": "false",
    "AUTOPILOT_SEED_HISTORY": "false",
    "AUTOPILOT_SCHEDULER": "false",
    "AUTOPILOT_ADMIN_PASSWORD": "Admin-Pass-1234",
    "AUTOPILOT_ADMIN_EMAIL": "admin@test.local",
    "MODEL_PROVIDER": "demo",
    "AUTOPILOT_DEMO_LATENCY_MS": "0,5",
    "WAZUH_MCP_URL": "",
    "AUTOPILOT_UI_DIST": os.path.join(_tmp, "no-ui"),
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from wazuh_autopilot.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def login(client, email="admin@test.local", password="Admin-Pass-1234") -> dict:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin(client):
    return login(client)


@pytest.fixture(scope="session")
def make_user(client, admin):
    def _make(role: str) -> dict:
        email = f"{role}-{time.time_ns()}@test.local"
        r = client.post("/api/v1/users", headers=admin,
                        json={"email": email, "name": role.title(), "role": role, "password": "User-Pass-1234"})
        assert r.status_code == 200, r.text
        return login(client, email, "User-Pass-1234")
    return _make


def wait_for(fn, timeout=30.0, interval=0.2):
    end = time.time() + timeout
    while time.time() < end:
        result = fn()
        if result:
            return result
        time.sleep(interval)
    raise AssertionError("condition not met in time")


def grounded_case(src_ip="185.220.101.47", agent_id="001", agent_name="web-prod-01", user="root") -> str:
    """A case whose Wazuh alert names src_ip / agent_id / user, so actions on them are grounded."""
    from wazuh_autopilot.cases import add_case
    from wazuh_autopilot.db import session_scope
    from wazuh_autopilot.models import Alert, Case
    with session_scope() as db:
        case = add_case(db, Case(title="grounded", severity="high"))
        from wazuh_autopilot.db import utcnow
        db.add(Alert(wazuh_id=f"g-{time.time_ns()}", ts=utcnow(), rule_id="5712", rule_level=12, severity="high",
                     rule_description="sshd brute force", agent_id=agent_id, agent_name=agent_name, src_ip=src_ip,
                     dst_user=user, case_id=case.id, raw={}))
        return case.id
