# Autonomy, Approvals and Execution

Agents never act on Wazuh directly. They call `propose_action`, the policy engine decides what happens, and only the platform executor runs MCP action tools.

## Autonomy levels

| Level | What happens to a proposal |
|---|---|
| **Observe** | Refused. Agents analyze and document only. |
| **Recommend** | Queued. A human approves (Tier 1) **and** executes (Tier 2). Default for new installs. |
| **Supervised** | Queued. A human approves, and the platform executes immediately. |
| **Autonomous** | Executes automatically if the action's rule allows it, confidence ≥ the rule's floor, the hourly budget isn't spent, the target isn't protected, the action isn't critical risk or fleet-wide, an IP target is a public address, and the target appears in the case's own Wazuh alerts (see below). Otherwise it falls back to supervised. |

Set the global level in **Autonomy Policy**. Two more controls narrow it:

- **Per-action rules**: each action type can inherit the global level or be pinned to manual, supervised or autonomous, with a confidence floor, an hourly auto-execution budget and an enabled flag. Defaults pin `isolate_host` and `disable_user` to supervised, `restart_wazuh` to manual, and disable `active_response`.
- **Agent autonomy cap**: an agent's proposals never get more autonomy than its cap (agent **Configuration** tab).

### What the model decides and what it doesn't

A proposal's type, target, params, confidence and rationale come from the model. Everything that decides whether it runs is deterministic:

- **Grounding.** Autonomous execution needs the target in a structured field of the case's Wazuh alerts: the source IP for IP blocks, the agent ID for host actions, and agent plus user for `disable_user`. These come from Wazuh, not from model text. A target the alerts don't mention, or a proposal with no case, goes to a human however confident the model is. Confidence stays a second gate, not the only one.
- **IP targets** must be one address. CIDR ranges, hostnames, loopback, unspecified and multicast addresses are refused. Private and other non-public addresses can be proposed but always go to a human.
- **Protected hostnames** also cover the agent IDs that Wazuh has reported for them, so protecting `dc-01` stops an isolate aimed at its agent ID.
- **Cases.** Agents can set a case up to `resolved`. Only a human sets `closed` or `false_positive`. Agents can raise severity but can't lower it below the rule-derived severity of the case's Wazuh alerts.
- **Proposals are serialized** across runs, so concurrent runs can't overshoot the hourly autonomous budget or both pass the duplicate check.

Also available:

- **Protected targets**: IPs/CIDRs, hostnames, usernames and Wazuh agent IDs that are refused outright (default: `127.0.0.1`, `dc-01`, `wazuh-manager`, `root`, `Administrator`, agent `000`).
- **Two-person rule**: the approver can't also execute.
- **Business hours only**: autonomous execution is limited to weekdays 08:00–18:00 UTC.
- **Approval expiry**: unanswered proposals expire (default 60 minutes).

## Action catalog

| Type | MCP tool | Verification | Rollback | Risk | D3FEND |
|---|---|---|---|---|---|
| block_ip | wazuh_block_ip | wazuh_check_blocked_ip | wazuh_firewall_allow (per agent) | low (high when fleet-wide) | D3-ITF |
| firewall_drop | wazuh_firewall_drop | wazuh_check_blocked_ip | wazuh_firewall_allow | low | D3-ITF |
| host_deny | wazuh_host_deny | wazuh_check_blocked_ip | wazuh_host_allow | low | D3-ITF |
| isolate_host | wazuh_isolate_host | wazuh_check_agent_isolation | wazuh_unisolate_host | high | D3-NI |
| kill_process | wazuh_kill_process | wazuh_check_process | none | medium | D3-PT |
| disable_user | wazuh_disable_user | wazuh_check_user_status | wazuh_enable_user | high | D3-AL |
| quarantine_file | wazuh_quarantine_file | wazuh_check_file_quarantine | wazuh_restore_file | medium | D3-FEV |
| active_response | wazuh_active_response | none | none | critical | none |
| restart_wazuh | wazuh_restart | none | none | medium | none |

**Agent-side scripts.** `block_ip`, `firewall_drop`, `host_deny`, `disable_user` and `restart_wazuh` use stock Wazuh active-response scripts. `isolate_host`, `kill_process` and `quarantine_file` send `!host-isolation`, `!kill-process` and `!quarantine`, which don't ship with Wazuh: deploy those scripts on your agents before enabling these actions, or execution fails. IP blocks triggered through the API are permanent until rolled back, and rolling back a firewall block needs the undo script configured on the MCP server (`WAZUH_AR_FIREWALL_UNDO_COMMAND`).

Arguments follow the Wazuh MCP Server v5.2.x schemas (for example `firewall_drop` takes `agent_id` + `src_ip`, `kill_process` takes an integer `process_id`, and `restart_wazuh` takes `target`). Required arguments are checked when an agent proposes the action, so it can correct itself, and again before execution.

`block_ip` needs an `agent_id`. A fleet-wide block has to be asked for explicitly with `"all_agents": true`; it's rated high risk, is never executed autonomously, and the MCP server only allows it with `WAZUH_ALLOW_FLEET_AR=true`.

## Approvals

**Approvals** lists pending proposals with the case, the proposing agent, confidence, rationale, parameters and time to expiry. Approving needs `actions:approve` (Incident Responder, SOC Manager, Administrator). Executing and rolling back need `actions:execute`. Rejections need a reason. Every decision goes into the audit log and the case timeline, and Slack can notify on `approval_needed` and `action_failed`.

## Execution and verification

1. The executor claims the action (an atomic `approved` → `executing` update, so it runs once even if it is submitted twice) and re-checks the hard policy limits: autonomy level not `observe`, action enabled, target not protected. A policy change made while an action waited for approval therefore still applies. Then it calls the action's MCP tool with the Wazuh-shaped arguments plus `confirm=true`. This needs the `wazuh:write` scope on the MCP key.
2. Wazuh's success response means the command was accepted for dispatch, not that it ran on the host. So the executor calls the matching `wazuh_check_*` tool and marks the action `verified` only when the check's structured field confirms it (`blocked`, `isolation_confirmed`, `running`, `likely_disabled`, `quarantined`). Anything else is inconclusive; the executor never guesses from the result text. Otherwise it stays `executed` with the check's note. The check tools infer state from active-response alert history, FIM deletion alerts and syscollector inventory; they don't query the host live, so a fresh action may read as unconfirmed until those events arrive.
3. The Responder agent's post-action workflow records its own verification finding and recommends rollback if something looks wrong.
4. **Rollback** runs the inverse tool where one exists. Fleet-wide IP blocks have to be undone per agent.

