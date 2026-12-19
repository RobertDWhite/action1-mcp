# action1-mcp

An [MCP](https://modelcontextprotocol.io) server for the
[Action1](https://www.action1.com/) RMM / patch-management API: endpoint
inventory, missing updates, vulnerabilities, installed software, reports, and
remote actions (install updates, reboot, run library scripts).

Streamable HTTP on one port, bearer-gated `/mcp`, open `/healthz`.
Build and push the image to your own registry. My deployment manifests live in
`whitehouse-rke2/apps/ai/action1-mcp`.

## Tools

| Tool | Kind |
| --- | --- |
| `list_organizations` | read |
| `list_endpoints` (filter by text/status/OS/reboot) / `get_endpoint` | read |
| `list_endpoint_groups` (optionally with members) | read |
| `list_missing_updates` (org-wide or per endpoint; severity/approval) / `list_update_endpoints` | read |
| `list_installed_software` | read |
| `list_vulnerabilities` / `get_vulnerability` | read |
| `list_scripts` / `get_script` | read |
| `list_software_repository` | read |
| `list_automations` / `list_automation_runs` / `get_automation_run` / `get_automation_endpoint_details` | read |
| `list_reports` / `get_report` | read |
| `search`, `list_audit_events`, `api_get` (GET any API path) | read |
| `install_updates` (all / by severity / specific packages) | write, preview unless `confirm=true` |
| `reboot_endpoints` | write, preview unless `confirm=true` |
| `run_script` (library script) | write, preview unless `confirm=true` |
| `stop_automation_run` | write, preview unless `confirm=true` |
| `refresh_installed_software` | harmless re-inventory |

Write tools take `endpoint_ids` and/or `group_ids`. Without `confirm=true` they
resolve the targets and return the exact request that would be sent. Set
`ACTION1_READ_ONLY=true` to make them preview-only.

## Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `ACTION1_CLIENT_ID` / `ACTION1_CLIENT_SECRET` | yes | API credential from the Action1 console (Configuration → API Credentials). |
| `ACTION1_REGION` | yes | `na`, `na-2`, `eu`, `uk` or `au`. |
| `ACTION1_BASE_URL` | no | Overrides the region URL (`https://app.action1.com/api/3.0`). |
| `ACTION1_ORG_ID` | no | Default organization so tools can omit `org_id`. |
| `ACTION1_READ_ONLY` | no | `true` disables all writes. |
| `MCP_TOKEN` | recommended | Bearer token for `/mcp`. Unset means unauthenticated. |
| `PORT` | no | Default `8080`. |

## Test

```sh
python tests/test_mock.py   # offline, against a mocked Action1 API
```

## Build

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t <your-registry>/action1-mcp:0.1.0 --push .
```
