# Wazuh MCP Server Integration

Autopilot reaches Wazuh only through [alokemajumder/Wazuh-MCP-Server](https://github.com/alokemajumder/Wazuh-MCP-Server) v5.2.x (Wazuh 4.8–4.14 and 5.0), over MCP Streamable HTTP at `<base>/mcp`. Tool names and input schemas are the same from 5.2.0 to 5.2.4, the latest. Run 5.2.2 or later: it fixes an unauthenticated denial of service ([GHSA-cmrq-72r4-6g34](https://github.com/alokemajumder/Wazuh-MCP-Server/security/advisories/GHSA-cmrq-72r4-6g34)).

## Connect

1. Deploy the MCP server next to your Wazuh manager (see its README). Since 5.2.3 the image is `ghcr.io/alokemajumder/wazuh-mcp-server` (`ghcr.io/gensecaihq/wazuh-mcp-server` stops at 5.2.2), and since 5.2.4 it's also on PyPI (`pip install wazuh-mcp-server`). For active response, give the key write scope:
   ```bash
   MCP_API_KEY_SCOPES="wazuh:read wazuh:write"
   ```
2. In Autopilot, **Settings → Wazuh MCP**: set the base URL (without `/mcp`) and the API key, then **Test connection**. The test reports the tool count, how many write tools are exposed, and whether the token carries `wazuh:write`.

Authentication: Autopilot exchanges the API key for a JWT at `POST <base>/auth/token`, caches it for 50 minutes, refreshes on 401, and falls back to sending the raw key if the server has no token endpoint.

With a read-only key, agents still investigate and propose, but execution fails with a scope error. That's a reasonable first week.

Server settings that affect execution:

- With `ENVIRONMENT=production` the server refuses write tools unless the call carries `confirm=true` (`WAZUH_REQUIRE_ACTION_CONFIRMATION`). The Autopilot executor adds it to every action and rollback call, after the autonomy policy and human approval. Agents never hold write tools, so they can't set it.
- Fleet-wide IP blocks need `WAZUH_ALLOW_FLEET_AR=true`, and anything aimed at the manager (agent `000`) needs `WAZUH_ALLOW_MANAGER_AR=true`.
- On Wazuh 5.x, active response only runs when `WAZUH_AR_REQUEST_STREAM` is set and an administrator has set up the Indexer active-response monitor. Without it the action tools return an error.
- Rolling back `block_ip`, `firewall_drop` and `host_deny` needs `WAZUH_AR_FIREWALL_UNDO_COMMAND` / `WAZUH_AR_HOSTDENY_UNDO_COMMAND`. Stock Wazuh can't remove those blocks through the API.

## How the tools are used

| Who | Tools | Why |
|---|---|---|
| Agents | 37 query tools + 5 `wazuh_check_*` tools, per agent allowlist (the server's `security_investigation`, `threat_hunt`, `compliance_audit` and `vulnerability_assessment` are MCP prompts, not tools, so agents don't use them) | Investigation and verification |
| Platform executor | 9 action tools + 5 rollback tools | Approved response actions only |
| Ingestion poller | `get_wazuh_alerts` | Pull mode (Settings → Ingestion) |

The agents' MCP client drops every state-changing tool (`^wazuh_(?!check_)`) when it lists tools, and a pre-tool hook blocks any that slip through. Both are covered by tests (`backend/tests/test_policy_catalog.py`, `test_roster_skills.py`).

Toolsets on the MCP server (`WAZUH_TOOLSETS`) still apply. Hiding `response` there disables execution, and hiding `web_search` keeps indicators from going to the external search provider.

## Alerts in

| Mode | Setup |
|---|---|
| Poll | Autopilot calls `get_wazuh_alerts` every `poll_interval_s` from a moving cursor. The server returns newest alerts first, 500 per page, so a burst is read back page by page (`timestamp_end`) until it reaches the cursor (up to 10,000 alerts per poll; past that the poller reports a backlog error). Nothing to install on the manager. |
| Webhook | A Wazuh integration posts alerts to `POST /api/v1/ingest/wazuh` with header `X-Autopilot-Ingest-Key` (**Settings → Ingestion** shows the key). Accepts one alert, a list, or `{"alerts": [...]}`. |
| Both | Duplicates are dropped by Wazuh alert ID. |

## Mock server

`mock-wazuh/` implements the same 56 tool names (all but the multi-cluster-only `list_wazuh_clusters`) and input schemas, the same result format, the same auth flow and the production `confirm=true` gate against a simulated fleet. The demo overlay uses it, and it's handy for testing agent changes without touching production Wazuh. Don't point it at anything real.
