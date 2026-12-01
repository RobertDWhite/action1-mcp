import json, os, sys
os.environ.update(ACTION1_CLIENT_ID="cid", ACTION1_CLIENT_SECRET="sec", ACTION1_ORG_ID="org1")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import httpx, server
calls = []
EPS = [{"id": f"e{i}", "name": f"pc{i}", "OS": "Windows 11", "online_status": "SUCCESS", "missing_updates": {"critical": 1, "list": [1]}} for i in range(450)]
def handler(req: httpx.Request):
    calls.append((req.method, req.url.path, dict(req.url.params), req.content.decode() or None))
    p = req.url.path.removeprefix("/api/3.0")
    if p == "/oauth2/token":
        assert json.loads(req.content) == {"client_id": "cid", "client_secret": "sec"}
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    assert req.headers["authorization"] == "Bearer tok"
    if p == "/endpoints/managed/org1":
        f, l = int(req.url.params["from"]), int(req.url.params["limit"])
        return httpx.Response(200, json={"items": EPS[f:f+l], "total_items": str(len(EPS)), "from": str(f), "limit": str(l)})
    if p.startswith("/endpoints/managed/org1/e"):
        return httpx.Response(200, json=EPS[int(p.rsplit("e",1)[1])])
    if p == "/automations/instances/org1" and req.method == "GET":
        f, l = int(req.url.params["from"]), int(req.url.params["limit"])
        runs = [{"id": f"r{i}"} for i in range(30)][f:f+l]
        more = f + l < 30
        return httpx.Response(200, json={"items": runs, "total_items": f"{f+len(runs)}+" if more else str(f+len(runs)),
                                         "next_page": "x" if more else ""})
    if p == "/reports/all":
        return httpx.Response(200, json={"items": [{"id": "r1"}]})
    if p == "/scripts/all/s1":
        return httpx.Response(200, json={"id": "s1", "name": "SFC"})
    if p == "/automations/instances/org1" and req.method == "POST":
        return httpx.Response(200, json={"id": "inst1", "status": "Pending"})
    return httpx.Response(404, json={"developer_message": "nope"})
c = server.a1(); c._http = httpx.Client(transport=httpx.MockTransport(handler))
r = server.list_endpoints(limit=300); assert r["count"] == 300 and r["total"] == 450 and r["truncated"], r["count"]
assert "list" not in r["items"][0]["missing_updates"]
r = server.list_endpoints(limit=1000); assert r["count"] == 450 and not r["truncated"]
r = server.list_automation_runs(limit=500); assert r["count"] == 30 and r["total"] == 30, r["total"]
r = server.list_automation_runs(limit=10); assert r["count"] == 10 and r["truncated"] and str(r["total"]).endswith("+"), r
assert server.list_reports()["items"][0]["id"] == "r1"
n = len(calls)
pv = server.install_updates(endpoint_ids=["e1"], severities=["Critical"])
assert pv["executed"] is False and not any(m == "POST" and "automations" in u for m,u,*_ in calls[n:])
print(json.dumps(pv["request"], indent=1))
ex = server.install_updates(endpoint_ids=["e1"], severities=["Critical"], confirm=True)
assert ex["instance_id"] == "inst1"
ex = server.run_script("s1", endpoint_ids=["e2"], script_params={"x": 1}, confirm=True)
body = json.loads(calls[-1][3]); assert body["actions"][0]["params"]["run_script_id"] == "s1"
ex = server.reboot_endpoints(endpoint_ids=["e3"], confirm=True)
assert json.loads(calls[-1][3])["actions"][0]["template_id"] == "reboot"
try: server.get_endpoint("x404"); raise SystemExit("expected error")
except server.Action1Error as e: assert "404" in str(e)
server.READ_ONLY = True
ro = server.reboot_endpoints(endpoint_ids=["e3"], confirm=True); assert ro["executed"] is False
print("ALL OK", len(calls), "calls")
