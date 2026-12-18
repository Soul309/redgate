# MCP Tools Reference

All 25 tools exposed by caldera-mcp-server.

---

## Read Tools

### `caldera_health`
Check CALDERA server availability.
- **Input:** none
- **Output:** `{status, caldera_url, response}`

### `list_caldera_agents`
List all registered agents.
- **Input:** none
- **Output:** `{count, agents[{paw, host, platform, username, privilege, group, last_seen}]}`

### `list_caldera_abilities`
List ATT&CK abilities with optional filters.
- **Input:** `tactic` (optional), `technique_id` (optional)
- **Output:** `{count, abilities[{ability_id, name, tactic, technique_id, technique_name, platforms}]}`

### `get_caldera_ability`
Get full details of one ability.
- **Input:** `ability_id`
- **Output:** Full ability object

### `list_caldera_adversaries`
List all adversary profiles.
- **Input:** none
- **Output:** `{count, adversaries[{adversary_id, name, description, atomic_ordering_count}]}`

### `get_caldera_adversary`
Get full details of one adversary.
- **Input:** `adversary_id`
- **Output:** Full adversary object

### `list_caldera_operations`
List all operations.
- **Input:** none
- **Output:** `{count, operations[{id, name, state, start, finish, adversary, agent_count}]}`

### `get_caldera_operation`
Get full details of one operation.
- **Input:** `operation_id`
- **Output:** Full operation object

### `get_caldera_operation_report`
Get full operation report with **clean decoded output**.
- **Input:** `operation_id`
- **Output:**
```json
{
  "operation_name": "My-Op",
  "summary": {"total": 4, "success": 3, "failed": 0, "timeout": 1},
  "steps": [
    {
      "agent_paw": "abc123",
      "name": "Check Go",
      "command": "which go",
      "technique_id": "T1518",
      "status": "success",
      "exit_code": "0",
      "stdout": "/usr/bin/go",
      "stderr": ""
    }
  ]
}
```

### `get_attack_technique_mapping`
Map ATT&CK technique IDs to available abilities.
- **Input:** `technique_id` (optional filter)
- **Output:** `{technique_count, mapping{T1059: {abilities: [...]}}}`

---

## Write Tools

### `create_operation`
Start a new adversary emulation operation.
- **Input:** `name`, `adversary_id`, `group`, `planner`, `source`, `auto_close`, `jitter`, `visibility`
- **Output:** `{status: "created", operation: {...}}`

### `update_operation`
Change operation state.
- **Input:** `operation_id`, `state` (running/paused/finished/cleanup)
- **Output:** `{status: "updated", new_state}`

### `delete_operation`
Delete an operation.
- **Input:** `operation_id`
- **Output:** `{status: "deleted"}`

### `create_adversary`
Create a new adversary profile.
- **Input:** `name`, `description`, `ability_ids[]`
- **Output:** `{status: "created", adversary: {...}}`

### `update_adversary`
Modify an existing adversary.
- **Input:** `adversary_id`, `name`, `description`, `ability_ids[]`
- **Output:** `{status: "updated"}`

### `delete_adversary`
Delete an adversary profile.
- **Input:** `adversary_id`
- **Output:** `{status: "deleted"}`

### `create_ability`
Define a custom ATT&CK technique.
- **Input:** `name`, `tactic`, `technique_id`, `technique_name`, `platform`, `executor`, `command`
- **Output:** `{status: "created", ability: {...}}`

### `delete_ability`
Delete a custom ability.
- **Input:** `ability_id`
- **Output:** `{status: "deleted"}`

### `update_agent`
Reconfigure a live agent.
- **Input:** `paw`, `group`, `sleep_min`, `sleep_max`, `trusted`
- **Output:** `{status: "updated"}`

### `kill_agent`
Terminate an agent on its endpoint.
- **Input:** `paw`
- **Output:** `{status: "deleted"}`

### `get_operation_links`
Get execution chain with clean decoded output.
- **Input:** `operation_id`
- **Output:** `{link_count, links[{command, stdout, stderr, exit_code, technique_id, status}]}`

### `generate_agent_deploy_command`
Generate a one-liner to deploy Sandcat on a lab endpoint.
- **Input:** `platform` (linux/windows/darwin), `group`
- **Output:** `{deploy_command, platform, group, caldera_server}`

### `list_caldera_planners`
List available operation planners.
- **Input:** none
- **Output:** `{count, planners[{id, name, description}]}`

### `list_caldera_sources`
List available fact sources.
- **Input:** none
- **Output:** `{count, sources[{id, name}]}`

### `get_operation_facts`
Get facts discovered during an operation.
- **Input:** `operation_id`
- **Output:** Facts object
