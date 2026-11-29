#!/usr/bin/python3 -I
"""Repair a Keycloak browser flow that mixes ALTERNATIVE with REQUIRED/CONDITIONAL
executions on the same level.

Keycloak (>= 12) ignores ALTERNATIVE executions when a REQUIRED or CONDITIONAL
execution sits on the same level and logs
  "REQUIRED and ALTERNATIVE elements at same level! Those alternative executions
   will be ignored: [auth-cookie, identity-provider-redirector]"
The visible effect: SSO via the Keycloak session cookie never happens, every
client login asks for password (and second factor) again.

This script does NOT touch the source flow. It builds a new top-level flow with
the same executions and configs, where all top-level REQUIRED/CONDITIONAL
executions are moved into one ALTERNATIVE sub-flow "<new> forms" - the layout
of Keycloak's built-in "browser" flow. Switching clients/realm to the new flow
(and back) is a separate, reversible step.

Usage:
  fix-browser-flow.py plan   <source-flow> <new-flow>
  fix-browser-flow.py create <source-flow> <new-flow>
  fix-browser-flow.py show   <flow>

Environment:
  KC_BASE      Keycloak base URL (e.g. https://keycloak.internal)
  KC_HOST      optional Host header (when KC_BASE is an IP)
  KC_REALM     realm (default: master)
  KC_ENV_FILE  file with KC_USER=... and KC_PASS=... (admin-cli password grant),
               or one line with only the password plus KC_USER in the environment
  KC_INSECURE  1 = skip TLS verification (internal IP access only)
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("KC_BASE", "").rstrip("/")
HOST = os.environ.get("KC_HOST", "")
REALM = os.environ.get("KC_REALM", "master")
ENV_FILE = os.environ.get("KC_ENV_FILE", "")
CTX = ssl.create_default_context()
if os.environ.get("KC_INSECURE") == "1":
    CTX.check_hostname = False
    CTX.verify_mode = ssl.CERT_NONE
_TOKEN = None


def q(s):
    return urllib.parse.quote(s, safe="")


def _creds():
    """KC_USER=/KC_PASS= lines, or a single line holding only the password
    (user then from the KC_USER environment variable)."""
    vals = {}
    with open(ENV_FILE) as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    for line in lines:
        k, sep, v = line.partition("=")
        if sep and k in ("KC_USER", "KC_PASS"):
            vals[k] = v
    if "KC_PASS" not in vals and len(lines) == 1:
        vals["KC_PASS"] = lines[0]
    return vals.get("KC_USER", os.environ.get("KC_USER", "")), vals.get("KC_PASS", "")


def token():
    user, pw = _creds()
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                   "username": user, "password": pw}).encode()
    hdr = {"Host": HOST} if HOST else {}
    req = urllib.request.Request(f"{BASE}/realms/{REALM}/protocol/openid-connect/token",
                                 data=data, headers=hdr)
    with urllib.request.urlopen(req, context=CTX, timeout=15) as r:
        return json.load(r)["access_token"]


def api(method, path, body=None, ok=(200, 201, 204)):
    global _TOKEN
    if _TOKEN is None:
        _TOKEN = token()
    hdr = {"Authorization": "Bearer " + _TOKEN, "Content-Type": "application/json"}
    if HOST:
        hdr["Host"] = HOST
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{BASE}/admin/realms/{REALM}{path}", data=data,
                                 headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
            raw = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: HTTP {e.code} {e.read()[:300]!r}")
    if status not in ok:
        raise SystemExit(f"{method} {path}: HTTP {status}")
    return json.loads(raw) if raw else None


def executions(flow_alias):
    return api("GET", f"/authentication/flows/{q(flow_alias)}/executions")


def tree(flow_alias):
    """Nest the flat execution list (level/index) into a tree."""
    flat = executions(flow_alias)
    root, stack = [], []
    for e in flat:
        node = dict(e, children=[])
        lvl = e.get("level", 0)
        while len(stack) > lvl:
            stack.pop()
        (stack[-1]["children"] if stack else root).append(node)
        stack.append(node)
    return root


def show(nodes, ind=0):
    for n in nodes:
        kind = n.get("providerId") or "(sub-flow)"
        print("  " * ind + f"- {n.get('displayName')} | {kind} | {n.get('requirement')}"
              + (" | config" if n.get("authenticationConfig") else ""))
        show(n["children"], ind + 1)


def needs_wrap(nodes):
    reqs = {n.get("requirement") for n in nodes}
    return "ALTERNATIVE" in reqs and bool(reqs & {"REQUIRED", "CONDITIONAL"})


def plan(nodes, new):
    keep = [n for n in nodes if n.get("requirement") in ("ALTERNATIVE", "DISABLED")]
    wrap = [n for n in nodes if n.get("requirement") in ("REQUIRED", "CONDITIONAL")]
    return keep, wrap


def find_new(parent_alias, before_ids):
    for e in executions(parent_alias):
        if e["id"] not in before_ids and e.get("level", 0) == 0:
            return e
    raise SystemExit(f"new execution in {parent_alias} not found")


def direct_ids(parent_alias):
    return {e["id"] for e in executions(parent_alias) if e.get("level", 0) == 0}


def set_requirement(parent_alias, ex, requirement):
    if ex.get("requirement") != requirement:
        ex = dict(ex, requirement=requirement)
        api("PUT", f"/authentication/flows/{q(parent_alias)}/executions", ex)


def copy_node(node, parent_alias, new_prefix):
    before = direct_ids(parent_alias)
    if node.get("authenticationFlow"):
        sub_alias = f"{new_prefix} {node['displayName']}"
        api("POST", f"/authentication/flows/{q(parent_alias)}/executions/flow",
            {"alias": sub_alias, "type": "basic-flow", "provider": "registration-page-form",
             "description": node.get("description", "")})
        ex = find_new(parent_alias, before)
        set_requirement(parent_alias, ex, node["requirement"])
        for child in node["children"]:
            copy_node(child, sub_alias, new_prefix)
    else:
        api("POST", f"/authentication/flows/{q(parent_alias)}/executions/execution",
            {"provider": node["providerId"]})
        ex = find_new(parent_alias, before)
        set_requirement(parent_alias, ex, node["requirement"])
        cfg_id = node.get("authenticationConfig")
        if cfg_id:
            cfg = api("GET", f"/authentication/config/{cfg_id}")
            api("POST", f"/authentication/executions/{ex['id']}/config",
                {"alias": f"{new_prefix} {cfg['alias']}"[:255], "config": cfg.get("config", {})})


def create(src, new):
    flows = {f["alias"] for f in api("GET", "/authentication/flows")}
    if src not in flows:
        raise SystemExit(f"source flow '{src}' not found")
    if new in flows:
        raise SystemExit(f"target flow '{new}' already exists - refusing to overwrite")
    nodes = tree(src)
    keep, wrap = plan(nodes, new)
    api("POST", "/authentication/flows",
        {"alias": new, "providerId": "basic-flow", "topLevel": True, "builtIn": False,
         "description": f"Fixed copy of '{src}': REQUIRED/CONDITIONAL wrapped in ALTERNATIVE forms"})
    forms_done = False
    for n in nodes:
        if n in keep:
            copy_node(n, new, new)
        elif not forms_done:
            forms_alias = f"{new} forms"
            before = direct_ids(new)
            api("POST", f"/authentication/flows/{q(new)}/executions/flow",
                {"alias": forms_alias, "type": "basic-flow", "provider": "registration-page-form",
                 "description": "Username/password and second factor"})
            set_requirement(new, find_new(new, before), "ALTERNATIVE")
            for w in wrap:
                copy_node(w, forms_alias, new)
            forms_done = True
    result = tree(new)
    show(result)
    if needs_wrap(result):
        raise SystemExit("still mixed ALTERNATIVE/REQUIRED at top level")
    print(f"OK: flow '{new}' created")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("plan", "create", "show"):
        raise SystemExit(__doc__)
    if not (BASE and ENV_FILE):
        raise SystemExit("KC_BASE and KC_ENV_FILE are required")
    cmd, src = sys.argv[1], sys.argv[2]
    if cmd == "show":
        show(tree(src))
        return
    new = sys.argv[3]
    nodes = tree(src)
    show(nodes)
    print("mixed top level:", needs_wrap(nodes))
    if cmd == "plan":
        keep, wrap = plan(nodes, new)
        print("keep at top:", [n["displayName"] for n in keep])
        print(f"into '{new} forms' (ALTERNATIVE):", [n["displayName"] for n in wrap])
        return
    create(src, new)


if __name__ == "__main__":
    main()
