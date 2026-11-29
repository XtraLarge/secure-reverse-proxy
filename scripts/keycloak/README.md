# Keycloak helper scripts

## fix-browser-flow.py

Repairs a browser flow where `ALTERNATIVE` executions (Cookie, Identity Provider
Redirector) sit on the same level as `REQUIRED`/`CONDITIONAL` ones. Keycloak then
ignores the alternatives and logs

    REQUIRED and ALTERNATIVE elements at same level! Those alternative executions
    will be ignored: [auth-cookie, identity-provider-redirector]

The effect for the proxy: no SSO via the Keycloak session cookie, every OIDC login
from another vhost/client asks for password and second factor again.

The script never changes the source flow. It creates a new flow with the same
executions and configs and wraps all top-level `REQUIRED`/`CONDITIONAL` executions
in one `ALTERNATIVE` sub-flow `<new> forms` (the layout of Keycloak's built-in
`browser` flow). Switching the clients to the new flow is a separate step and can be
undone by binding the old flow again.

```bash
export KC_BASE=https://keycloak.internal KC_REALM=master KC_ENV_FILE=/root/.kc-admin.env
# optional: KC_HOST=iam.example.com (Host header when KC_BASE is an IP), KC_INSECURE=1
./fix-browser-flow.py plan   "custom browser" "browser-proxy"   # show what would change
./fix-browser-flow.py create "custom browser" "browser-proxy"   # build the new flow
./fix-browser-flow.py show   "browser-proxy"
```

Then bind the new flow per client (Client → Advanced → Authentication flow overrides
→ Browser Flow) or realm-wide, test a login, and keep the old flow until the new one
has proven itself.

`KC_ENV_FILE` holds `KC_USER=...` and `KC_PASS=...` (admin-cli password grant), or a
single line with only the password and `KC_USER` set in the environment.
