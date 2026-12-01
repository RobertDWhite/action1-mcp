"""action1-mcp — an MCP server in front of the Action1 RMM / patch-management API.

One FastMCP streamable-HTTP app on :8080.

  * MCP endpoint (bearer-gated):  https://<MCP_HOST>/mcp
  * /healthz is open (liveness/readiness).

Auth (client -> this server): static bearer token, MCP_TOKEN. When MCP_TOKEN is
unset the gate is disabled (local dev only).

Auth (this server -> Action1): OAuth2 client credentials. Create an API
credential in the Action1 console (Configuration -> API Credentials) and set
ACTION1_CLIENT_ID / ACTION1_CLIENT_SECRET. ACTION1_REGION picks the data centre
(na | na-2 | eu | uk | au) or set ACTION1_BASE_URL explicitly. The access token is cached
in memory and refreshed before expiry or on a 401.

Write safety: every tool that changes an endpoint (install updates, reboot, run
script, ...) is two-step. Called without confirm=true it only returns a preview
of exactly what would run on which endpoints; the change happens only when the
same call is repeated with confirm=true. Set ACTION1_READ_ONLY=true to disable
all writes regardless.
"""

import logging
import os
import threading
import time
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

MCP_TOKEN = os.environ.get("MCP_TOKEN", "")
PORT = int(os.environ.get("PORT", "8080"))
REGION_URLS = {
    "na": "https://app.action1.com/api/3.0",
    "na-2": "https://app.na-2.action1.com/api/3.0",
    "eu": "https://app.eu.action1.com/api/3.0",
    "uk": "https://app.uk.action1.com/api/3.0",
    "au": "https://app.au.action1.com/api/3.0",
}
ACTION1_REGION = os.environ.get("ACTION1_REGION", "na").lower()
ACTION1_BASE_URL = (os.environ.get("ACTION1_BASE_URL") or REGION_URLS.get(ACTION1_REGION, "")).rstrip("/")
ACTION1_CLIENT_ID = os.environ.get("ACTION1_CLIENT_ID", "")
ACTION1_CLIENT_SECRET = os.environ.get("ACTION1_CLIENT_SECRET", "")
# Optional default organization id so tools can omit org_id.
ACTION1_ORG_ID = os.environ.get("ACTION1_ORG_ID", "")
READ_ONLY = os.environ.get("ACTION1_READ_ONLY", "").lower() in ("1", "true", "yes")
HTTP_TIMEOUT = float(os.environ.get("ACTION1_TIMEOUT", "60"))
MAX_ITEMS = 1000  # hard cap on rows a single tool call returns
PAGE = 200  # per-request page size (PSAction1 uses 200)

log = logging.getLogger("action1-mcp")

mcp = FastMCP(
    "action1",
    instructions=(
        "Action1 RMM: inventory, missing patches, vulnerabilities, and remote actions "
        "on managed endpoints. Most tools take org_id; call list_organizations first "
        "unless a default org is configured. Tools that change endpoints return a "
        "preview unless confirm=true: show the preview to the user and get an explicit "
        "yes before repeating the call with confirm=true."
    ),
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)

READ = ToolAnnotations(readOnlyHint=True, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)


# --- Action1 client --------------------------------------------------------

class Action1Error(RuntimeError):
    pass


class Action1:
    """Thread-safe Action1 API client with a cached OAuth2 access token."""

    def __init__(self):
        if not ACTION1_BASE_URL or not ACTION1_CLIENT_ID or not ACTION1_CLIENT_SECRET:
            raise Action1Error(
                "Action1 is not configured: set ACTION1_CLIENT_ID, ACTION1_CLIENT_SECRET "
                "and ACTION1_REGION (na|na-2|eu|uk|au) or ACTION1_BASE_URL"
            )
        self.base = ACTION1_BASE_URL
        self._token: str | None = None
        self._expires = 0.0
        self._lock = threading.Lock()
        self._http = httpx.Client(timeout=HTTP_TIMEOUT)

    def _login(self) -> None:
        r = self._http.post(
            f"{self.base}/oauth2/token",
            json={"client_id": ACTION1_CLIENT_ID, "client_secret": ACTION1_CLIENT_SECRET},
        )
        if r.status_code != 200:
            raise Action1Error(
                f"Action1 token request failed (HTTP {r.status_code}); check the API "
                f"credential and region. {r.text[:200]}"
            )
        body = r.json()
        self._token = body["access_token"]
        self._expires = time.time() + int(body.get("expires_in", 3600)) - 60

    def _auth_header(self) -> dict:
        with self._lock:
            if not self._token or time.time() >= self._expires:
                self._login()
            return {"Authorization": f"Bearer {self._token}"}

    def request(self, method: str, path: str, *, params=None, json=None, _retry=True) -> Any:
        url = f"{self.base}{path}"
        for attempt in range(4):
            r = self._http.request(method, url, params=params, json=json, headers=self._auth_header())
            if r.status_code != 429:
                break
            try:
                wait = float(r.headers.get("retry-after") or r.json()["details"]["retry_after"])
            except Exception:  # noqa: BLE001
                wait = 2 ** (attempt + 1)
            time.sleep(min(wait, 30))
        if r.status_code == 401 and _retry:
            with self._lock:
                self._token = None
            return self.request(method, path, params=params, json=json, _retry=False)
        if r.status_code >= 400:
            raise Action1Error(f"Action1 {method} {path} -> HTTP {r.status_code}: {r.text[:500]}")
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {"raw": r.text[:5000]}

    def get(self, path: str, params=None) -> Any:
        return self.request("GET", path, params=params)

    def paged(self, path: str, params=None, limit: int = 100) -> dict:
        """Offset-page (from/limit) until `limit` items or the end is reached.

        Action1 reports total_items as a string, sometimes a lower bound ("25+").
        """
        limit = max(1, min(limit, MAX_ITEMS))
        params = dict(params or {})
        items: list = []
        total: int | None = None
        exact = False
        offset = 0
        while len(items) < limit:
            page = self.get(path, {**params, "from": offset, "limit": min(PAGE, limit - len(items))})
            if isinstance(page, list):
                items.extend(page)
                break
            batch = page.get("items") or []
            items.extend(batch)
            offset += len(batch)
            raw = str(page.get("total_items") or "").strip()
            if raw:
                exact = not raw.endswith("+")
                total = int(raw.rstrip("+") or 0)
            if not batch:
                break
            if exact and offset >= total:
                break
            # Unpaged lists carry no total; lower-bound totals page via next_page.
            if not raw or (not exact and not page.get("next_page")):
                break
        more = (total is not None and total > min(len(items), limit)) or (not exact and total is not None and len(items) >= limit)
        return {
            "count": len(items[:limit]),
            "total": total if exact or total is None else f"{total}+",
            "truncated": more,
            "items": items[:limit],
        }


_client: Action1 | None = None
_client_lock = threading.Lock()


def a1() -> Action1:
    global _client
    with _client_lock:
        if _client is None:
            _client = Action1()
        return _client


def _org(org_id: str) -> str:
    org = org_id or ACTION1_ORG_ID
    if not org:
        raise ValueError("org_id is required (call list_organizations), or set ACTION1_ORG_ID")
    return org


def _pick(d: dict, keys: tuple) -> dict:
    return {k: d.get(k) for k in keys if k in d}


ENDPOINT_FIELDS = (
    "id", "name", "device_name", "comment", "status", "last_seen", "OS", "platform",
    "user", "address", "serial", "manufacturer", "agent_version", "online_status",
    "update_status", "vulnerability_status", "reboot_required", "last_boot_time",
    "subscription_status", "organization_id",
)


def _slim_endpoint(e: dict) -> dict:
    slim = _pick(e, ENDPOINT_FIELDS)
    mu = e.get("missing_updates")
    if isinstance(mu, dict):
        slim["missing_updates"] = {k: v for k, v in mu.items() if not isinstance(v, (list, dict))}
    return slim or e


UPDATE_VERSION_FIELDS = ("id", "version", "release_date", "security_severity", "status",
                         "reboot_exit_codes", "KB_number", "kb_number", "os", "install_type")


def _slim_update(u: dict) -> dict:
    slim = {k: v for k, v in u.items()
            if k not in ("self", "versions", "internal_notes") and not isinstance(v, (dict, list))
            or k in ("organization_ids",)}
    if isinstance(u.get("versions"), list):
        slim["versions"] = [_pick(v, UPDATE_VERSION_FIELDS) for v in u["versions"]]
    if isinstance(u.get("endpoints"), list):
        slim["endpoints"] = u["endpoints"]
    return slim


def _yn(v: bool | None) -> str | None:
    return None if v is None else ("Yes" if v else "No")


def _clean(params: dict) -> dict:
    return {k: v for k, v in params.items() if v not in (None, "")}


def _endpoint_targets(org: str, endpoint_ids: list[str] | None,
                      group_ids: list[str] | None) -> tuple[list, list]:
    """Resolve ids to Action1 target objects plus a readable list for previews."""
    if not endpoint_ids and not group_ids:
        raise ValueError("pass at least one endpoint_id or group_id")
    targets, shown = [], []
    for eid in endpoint_ids or []:
        try:
            e = a1().get(f"/endpoints/managed/{org}/{eid}")
        except Action1Error as exc:
            raise ValueError(f"endpoint {eid} not found in org {org}: {exc}") from exc
        shown.append({"id": eid, "name": e.get("name") or e.get("device_name"),
                      "OS": e.get("OS"), "online_status": e.get("online_status")})
        targets.append({"id": eid, "type": "Endpoint"})
    for gid in group_ids or []:
        try:
            g = a1().get(f"/endpoints/groups/{org}/{gid}")
        except Action1Error as exc:
            raise ValueError(f"group {gid} not found in org {org}: {exc}") from exc
        shown.append({"group_id": gid, "group": g.get("name")})
        targets.append({"id": gid, "type": "EndpointGroup"})
    return targets, shown


def _reboot_options(reboot: str, message: str = "", delay_minutes: int = 15) -> dict:
    if reboot == "never":
        return {"auto_reboot": "no"}
    if reboot != "if_required":
        raise ValueError("reboot must be if_required or never")
    return {"auto_reboot": "yes", "show_message": "yes",
            "message_text": message or "Your computer will restart to finish installing updates.",
            "timeout": max(1, int(delay_minutes))}


def _run_action(org: str, name: str, template_id: str, params: dict, targets: list,
                shown: list, confirm: bool, summary: str, retry_minutes: int = 1440) -> dict:
    """Preview, or launch, a one-off automation (Run Now) on targets."""
    body = {
        "name": name,
        "retry_minutes": str(retry_minutes),
        "endpoints": targets,
        "actions": [{"name": name, "template_id": template_id, "params": params}],
    }
    if READ_ONLY:
        return {"executed": False, "read_only": True, "would_run": summary, "targets": shown,
                "request": body}
    if not confirm:
        return {
            "executed": False,
            "preview": summary,
            "targets": shown,
            "request": body,
            "next": "Show this to the user. Repeat the same call with confirm=true only "
                    "after they explicitly approve it.",
        }
    result = a1().request("POST", f"/automations/instances/{org}", json=body)
    log.info("launched %s on %s: %s", template_id, [t["id"] for t in targets], result.get("id"))
    return {"executed": True, "summary": summary, "targets": shown,
            "instance_id": result.get("id"), "status": result.get("status"),
            "next": "Poll get_automation_run with instance_id for progress."}


# --- read tools ------------------------------------------------------------

@mcp.tool(annotations=READ)
def list_organizations() -> dict:
    """List the Action1 organizations this API credential can see (id + name)."""
    data = a1().paged("/organizations", limit=MAX_ITEMS)
    return {"default_org_id": ACTION1_ORG_ID or None,
            "organizations": [_pick(o, ("id", "name", "description")) or o for o in data["items"]]}


@mcp.tool(annotations=READ)
def list_endpoints(org_id: str = "", search: str = "", online_status: str = "",
                   update_status: str = "", vulnerability_status: str = "",
                   reboot_required: bool | None = None, os: str = "",
                   limit: int = 200, full: bool = False) -> dict:
    """List managed endpoints. org_id may be "all" for every organization.

    search: substring filter (Action1 `filter`). *_status: SUCCESS | WARNING | ERROR.
    os: e.g. "Windows 11". full: raw Action1 records instead of slim summaries.
    """
    org = _org(org_id)
    params = _clean({"filter": search, "online_status": online_status,
                     "update_status": update_status, "vulnerability_status": vulnerability_status,
                     "reboot_required": _yn(reboot_required), "os": os})
    res = a1().paged(f"/endpoints/managed/{org}", params, limit=limit)
    if not full:
        res["items"] = [_slim_endpoint(e) for e in res["items"]]
    return res


@mcp.tool(annotations=READ)
def get_endpoint(endpoint_id: str, org_id: str = "") -> dict:
    """Full details for one managed endpoint (hardware, OS, agent, status)."""
    return a1().get(f"/endpoints/managed/{_org(org_id)}/{endpoint_id}")


@mcp.tool(annotations=READ)
def list_endpoint_groups(org_id: str = "", include_members: bool = False) -> dict:
    """List endpoint groups; optionally each group's member endpoints (id + name)."""
    org = _org(org_id)
    res = a1().paged(f"/endpoints/groups/{org}", limit=MAX_ITEMS)
    if include_members:
        for g in res["items"]:
            try:
                m = a1().paged(f"/endpoints/groups/{org}/{g['id']}/contents", limit=MAX_ITEMS)
                g["members"] = [_pick(e, ("id", "name", "OS")) for e in m["items"]]
            except Action1Error as exc:
                g["members_error"] = str(exc)
    return res


@mcp.tool(annotations=READ)
def list_missing_updates(org_id: str = "", endpoint_id: str = "", severity: str = "",
                         approval_status: str = "", limit: int = 200, full: bool = False) -> dict:
    """Missing OS and third-party updates.

    Without endpoint_id: org-wide list (one row per update, with affected counts).
    With endpoint_id: updates missing on that endpoint.
    severity: Critical | Important | Moderate | Low | Unspecified | Other.
    approval_status: New | Approved | Declined.
    Each row's `id` is the package_id and versions[].version the version to pass
    to install_updates(packages={package_id: version}). full: raw records.
    """
    org = _org(org_id)
    params = _clean({"security_severity": severity, "approval_status": approval_status})
    path = (f"/endpoints/managed/{org}/{endpoint_id}/missing-updates" if endpoint_id
            else f"/updates/{org}")
    res = a1().paged(path, params, limit=limit)
    if not full:
        res["items"] = [_slim_update(u) for u in res["items"]]
    return res


@mcp.tool(annotations=READ)
def list_update_endpoints(package_id: str, version_id: str, org_id: str = "") -> dict:
    """Endpoints missing one specific update (ids from list_missing_updates)."""
    org = _org(org_id)
    return a1().paged(f"/updates/{org}/{package_id}/versions/{version_id}/endpoints",
                      limit=MAX_ITEMS)


@mcp.tool(annotations=READ)
def list_installed_software(endpoint_id: str, org_id: str = "", search: str = "",
                            limit: int = 500) -> dict:
    """Installed applications on one endpoint."""
    org = _org(org_id)
    res = a1().paged(f"/installed-software/{org}/data/{endpoint_id}", limit=MAX_ITEMS)
    res["items"] = [
        {k: v for k, v in (row.get("fields") or row).items() if not k.startswith("_") and k != "order_by"}
        for row in res["items"]
    ]
    if search:
        s = search.lower()
        res["items"] = [a for a in res["items"] if s in str(a).lower()]
    res["items"] = res["items"][:limit]
    res["count"] = len(res["items"])
    return res


@mcp.tool(annotations=READ)
def list_vulnerabilities(org_id: str = "", endpoint_id: str = "", score: str = "",
                         remediation_status: str = "", cve_ids: list[str] | None = None,
                         limit: int = 200) -> dict:
    """Detected vulnerabilities (CVEs), org-wide or for one endpoint.

    score: Critical | High | Medium | Low.
    remediation_status: Overdue | Due_soon | Overdue_due_soon | Due_later |
    Control_applied | All_except_control_applied.
    """
    org = _org(org_id)
    params = _clean({"endpoint_id": endpoint_id, "score": score,
                     "remediation_status": remediation_status,
                     "CVEIDs": ",".join(cve_ids) if cve_ids else None})
    return a1().paged(f"/vulnerabilities/{org}", params, limit=limit)


@mcp.tool(annotations=READ)
def get_vulnerability(cve_id: str, org_id: str = "", include_endpoints: bool = True) -> dict:
    """One CVE: description, affected products, remediations and (optionally) endpoints."""
    org = _org(org_id)
    out = {"cve": a1().get(f"/vulnerabilities/{org}/{cve_id}")}
    for key, sub in (("remediations", "remediations"), ("endpoints", "endpoints")):
        if key == "endpoints" and not include_endpoints:
            continue
        try:
            out[key] = a1().paged(f"/vulnerabilities/{org}/{cve_id}/{sub}", limit=MAX_ITEMS)
        except Action1Error as exc:
            out[f"{key}_error"] = str(exc)
    return out


@mcp.tool(annotations=READ)
def list_scripts(search: str = "", builtin: bool | None = None, platform: str = "") -> dict:
    """Scripts in the (enterprise-wide) Action1 script library; use id with run_script.

    platform: Windows | Mac | Linux.
    """
    res = a1().paged("/scripts/all", _clean({"builtin": _yn(builtin), "platform": platform}),
                     limit=MAX_ITEMS)
    items = res["items"]
    if search:
        s = search.lower()
        items = [x for x in items if s in f"{x.get('name','')} {x.get('description','')}".lower()]
    res["items"] = [_pick(x, ("id", "name", "description", "platform", "language", "builtin"))
                    or x for x in items]
    res["count"] = len(res["items"])
    return res


@mcp.tool(annotations=READ)
def get_script(script_id: str) -> dict:
    """One library script including its text and parameters."""
    return a1().get(f"/scripts/all/{script_id}")


@mcp.tool(annotations=READ)
def list_software_repository(org_id: str = "all", search: str = "", custom: bool | None = None,
                             limit: int = 200) -> dict:
    """Packages in the Action1 software repository (default: enterprise-wide)."""
    params = _clean({"match_name": search, "custom": _yn(custom)})
    return a1().paged(f"/software-repository/{org_id or 'all'}", params, limit=limit)


@mcp.tool(annotations=READ)
def list_automations(org_id: str = "") -> dict:
    """Scheduled automations defined in the organization."""
    return a1().paged(f"/automations/schedules/{_org(org_id)}", limit=MAX_ITEMS)


@mcp.tool(annotations=READ)
def list_automation_runs(org_id: str = "", status: str = "", endpoint_id: str = "",
                         limit: int = 50) -> dict:
    """Automation instances (Run Now actions and scheduled runs).

    status: Pending | Stopped | Running | Success | Warning | Error.
    """
    org = _org(org_id)
    return a1().paged(f"/automations/instances/{org}",
                      _clean({"status": status, "endpoint_id": endpoint_id}), limit=limit)


@mcp.tool(annotations=READ)
def get_automation_run(instance_id: str, org_id: str = "",
                       include_endpoint_results: bool = True) -> dict:
    """Status/progress of one automation instance, with per-endpoint results."""
    org = _org(org_id)
    run = a1().get(f"/automations/instances/{org}/{instance_id}")
    if include_endpoint_results:
        try:
            run["endpoint_results"] = a1().paged(
                f"/automations/instances/{org}/{instance_id}/endpoint-results", limit=MAX_ITEMS)
        except Action1Error as exc:
            run["endpoint_results_error"] = str(exc)
    return run


@mcp.tool(annotations=READ)
def get_automation_endpoint_details(instance_id: str, endpoint_id: str, org_id: str = "") -> dict:
    """Detailed per-action output for one endpoint in an automation run (e.g. script output)."""
    org = _org(org_id)
    return a1().get(f"/automations/instances/{org}/{instance_id}"
                    f"/endpoint-results/{endpoint_id}/details")


@mcp.tool(annotations=READ)
def list_reports() -> dict:
    """Report catalogue (categories and reports); use report ids with get_report."""
    return a1().get("/reports/all", {"subtree": "Yes"})


@mcp.tool(annotations=READ)
def get_report(report_id: str, org_id: str = "", endpoint_id: str = "",
               limit: int = 200) -> dict:
    """Rows of one Action1 report, optionally for a single endpoint."""
    org = _org(org_id)
    return a1().paged(f"/reportdata/{org}/{report_id}/data",
                      _clean({"endpoint_id": endpoint_id}), limit=limit)


@mcp.tool(annotations=READ)
def search(query: str, org_id: str = "") -> dict:
    """Action1 global search (endpoints, software, updates...; up to 10 hits)."""
    return a1().get(f"/search/{_org(org_id)}", {"query": query})


@mcp.tool(annotations=READ)
def list_audit_events(event: str = "", time_from: str = "", time_to: str = "",
                      limit: int = 100) -> dict:
    """Action1 audit trail. event: comma-separated names (e.g. "Login,Run Automation").
    time_from/time_to: YYYY-MM-DD_HH-MM-SS."""
    return a1().paged("/audit/events",
                      _clean({"event": event, "timefrom": time_from, "timeto": time_to}),
                      limit=limit)


@mcp.tool(annotations=READ)
def api_get(path: str, params: dict | None = None) -> Any:
    """Read-only escape hatch: GET any Action1 API path relative to /api/3.0,
    e.g. "/automations/action-templates". Use only when no dedicated tool fits."""
    if not path.startswith("/") or ".." in path or "://" in path:
        raise ValueError("path must be an absolute API path like /organizations")
    return a1().get(path, params)


# --- write tools (preview unless confirm=true) ------------------------------

@mcp.tool(annotations=WRITE)
def install_updates(endpoint_ids: list[str] | None = None, group_ids: list[str] | None = None,
                    org_id: str = "", packages: dict[str, str] | None = None,
                    severities: list[str] | None = None, approved_only: bool = False,
                    reboot: str = "if_required", reboot_delay_minutes: int = 15,
                    confirm: bool = False) -> dict:
    """Install missing updates on endpoints and/or groups now.

    Scope (pick one): packages = {package_id: version} (row id and versions[].version)
    from list_missing_updates
    for specific updates; severities = e.g. ["Critical","Important"]; neither =
    all missing updates. approved_only: only updates approved in Action1.
    reboot: if_required (users get reboot_delay_minutes warning) | never.
    Returns a preview unless confirm=true.
    """
    org = _org(org_id)
    targets, shown = _endpoint_targets(org, endpoint_ids, group_ids)
    params: dict = {
        "require_update_approval": "yes" if approved_only else "no",
        "reboot_options": _reboot_options(reboot, delay_minutes=reboot_delay_minutes),
    }
    if packages and severities:
        raise ValueError("pass packages or severities, not both")
    if packages:
        params.update(scope="Specified", packages=[{k: v} for k, v in packages.items()])
        what = f"{len(packages)} specific update(s)"
    elif severities:
        params.update(scope="MatchingFilters", filters=[
            {"name": "update_security_severities", "values": severities, "operator": "include"}])
        what = f"missing {'/'.join(severities)} updates"
    else:
        params["scope"] = "All"
        what = "ALL missing updates"
    if approved_only:
        what += " (approved only)"
    params["display_summary"] = f"Install {what}"
    return _run_action(org, "Install updates (action1-mcp)", "deploy_update", params,
                       targets, shown, confirm, f"Install {what}; reboot={reboot}")


@mcp.tool(annotations=WRITE)
def reboot_endpoints(endpoint_ids: list[str] | None = None, group_ids: list[str] | None = None,
                     org_id: str = "", message: str = "", delay_minutes: int = 5,
                     confirm: bool = False) -> dict:
    """Reboot endpoints/groups; logged-in users see `message` and get delay_minutes
    warning. Returns a preview unless confirm=true."""
    org = _org(org_id)
    targets, shown = _endpoint_targets(org, endpoint_ids, group_ids)
    params = {
        "display_summary": "Reboot",
        "reboot_options": {
            "show_message": "yes",
            "message_text": message or "Your computer will restart shortly for maintenance.",
            "timeout": max(1, int(delay_minutes)),
        },
    }
    return _run_action(org, "Reboot (action1-mcp)", "reboot", params, targets, shown, confirm,
                       f"Reboot after {delay_minutes} min warning", retry_minutes=245)


@mcp.tool(annotations=WRITE)
def run_script(script_id: str, endpoint_ids: list[str] | None = None,
               group_ids: list[str] | None = None, org_id: str = "",
               script_params: dict[str, str] | None = None, reboot_after: bool = False,
               confirm: bool = False) -> dict:
    """Run a script from the Action1 script library (see list_scripts) on endpoints/groups.

    script_params: {name: value} for the script's declared parameters.
    Returns a preview unless confirm=true.
    """
    org = _org(org_id)
    targets, shown = _endpoint_targets(org, endpoint_ids, group_ids)
    script = a1().get(f"/scripts/all/{script_id}")
    sname = script.get("name", script_id)
    params = {
        "display_summary": f"Run {sname}",
        "run_script_id": script_id,
        "run_script_params": [{"name": k, "type": "String", "default": str(v)}
                              for k, v in (script_params or {}).items()],
        "reboot_exit_codes": "",
        "condition_script_text": "",
        "condition_script_language": "PowerShell",
        "reboot_options": _reboot_options("if_required" if reboot_after else "never"),
    }
    return _run_action(org, f"Run script: {sname} (action1-mcp)", "run_script", params,
                       targets, shown, confirm, f"Run library script '{sname}'",
                       retry_minutes=245)


@mcp.tool(annotations=WRITE)
def stop_automation_run(instance_id: str, org_id: str = "", confirm: bool = False) -> dict:
    """Stop a running automation instance. Returns a preview unless confirm=true."""
    org = _org(org_id)
    run = a1().get(f"/automations/instances/{org}/{instance_id}")
    info = _pick(run, ("id", "name", "status", "percent_completed", "start_time"))
    if READ_ONLY or not confirm:
        return {"executed": False, "read_only": READ_ONLY, "would_stop": info}
    a1().request("POST", f"/automations/instances/{org}/{instance_id}/stop")
    return {"executed": True, "stopped": info}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True))
def refresh_installed_software(endpoint_id: str, org_id: str = "") -> dict:
    """Ask an endpoint to re-inventory its installed software (harmless, no confirm needed)."""
    if READ_ONLY:
        return {"executed": False, "read_only": True}
    a1().request("POST", f"/installed-software/{_org(org_id)}/requery/{endpoint_id}")
    return {"executed": True}


# --- HTTP plumbing ---------------------------------------------------------

async def _healthz(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


class Gate(BaseHTTPMiddleware):
    """Bearer auth on /mcp; /healthz open; everything else 404 (not 401, so MCP
    clients don't start an OAuth discovery flow)."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path == "/healthz":
            return await call_next(request)
        if path == "/mcp" or path.startswith("/mcp/"):
            if MCP_TOKEN and request.headers.get("authorization", "") != f"Bearer {MCP_TOKEN}":
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await call_next(request)
        return PlainTextResponse("not found", status_code=404)


app = mcp.streamable_http_app()
app.add_middleware(Gate)
app.router.routes.append(Route("/healthz", _healthz, methods=["GET"]))


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    if not MCP_TOKEN:
        log.warning("MCP_TOKEN is unset; the MCP endpoint is UNAUTHENTICATED")
    if READ_ONLY:
        log.info("ACTION1_READ_ONLY is set; write tools only return previews")
    uvicorn.run(app, host="0.0.0.0", port=PORT)
