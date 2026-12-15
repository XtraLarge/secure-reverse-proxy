#!/bin/bash
set -euo pipefail
shopt -s globstar  # enables ** glob for recursive template scanning

log() { echo "[entrypoint] $*"; }
die() { echo "[entrypoint] ERROR: $*" >&2; exit 1; }

# Debian's Apache packaging expects runtime vars such as APACHE_RUN_DIR from
# /etc/apache2/envvars. Shell logic in this script still uses hardcoded paths
# where appropriate instead of relying on APACHE_LOG_DIR.
export APACHE_CONFDIR="${APACHE_CONFDIR:-/etc/apache2}"
[ -f /etc/apache2/envvars ] && . /etc/apache2/envvars
mkdir -p "${APACHE_RUN_DIR}"

# ── Docker Secrets / _FILE fallback ──────────────────────────────────────────
# For each sensitive variable, if VAR is unset but VAR_FILE points to a file,
# read the value from that file. This supports Docker Swarm secrets and any
# secret management system that mounts secrets as files (e.g. /run/secrets/).
#
# Usage in docker-compose.yml:
#   secrets:
#     - oidc_client_secret
#   environment:
#     - OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
#
_read_secret() {
    local var="$1" file_var="${1}_FILE"
    if [[ -z "${!var:-}" && -n "${!file_var:-}" ]]; then
        [[ -f "${!file_var}" ]] || die "${file_var} is set but '${!file_var}' does not exist"
        export "$var"="$(cat "${!file_var}")"
        log "Loaded ${var} from ${!file_var}"
    fi
}
_read_secret OIDC_CLIENT_SECRET
_read_secret REDIS_PASSWORD
_read_secret OIDC_CRYPTO_PASSPHRASE
_read_secret ACME_EMAIL
_read_secret KEYCLOAK_ADMIN_PASS
_read_secret KEYCLOAK_API_CLIENT_SECRET
_read_secret GEOLOCK_PIN

# ── Required variables ────────────────────────────────────────────────────────
[[ -n "${OIDC_PROVIDER_METADATA_URL:-}" ]] \
    || die "OIDC_PROVIDER_METADATA_URL is required (e.g. https://keycloak/realms/master/.well-known/openid-configuration)"
[[ -n "${OIDC_CLIENT_SECRET:-}" ]] \
    || die "OIDC_CLIENT_SECRET is required"
[[ -n "${OIDC_COOKIE_DOMAIN:-}" ]] \
    || die "OIDC_COOKIE_DOMAIN is required (e.g. example.com)"

# ── Defaults for optional variables ──────────────────────────────────────────
export OIDC_CLIENT_ID="${OIDC_CLIENT_ID:-Proxy}"
export OIDC_PROVIDER_TOKEN_ENDPOINT_AUTH="${OIDC_PROVIDER_TOKEN_ENDPOINT_AUTH:-client_secret_basic}"
export OIDC_REMOTE_USER_CLAIM="${OIDC_REMOTE_USER_CLAIM:-email}"
export OIDC_SCOPE="${OIDC_SCOPE:-openid email}"
# Scope of the admin.<domain> session; add "kc-admin-api" so the admin's own token works for
# the Keycloak Admin REST API (Keycloak >= 26.x). The scope must be an optional client scope.
export OIDC_ADMIN_SCOPE="${OIDC_ADMIN_SCOPE:-${OIDC_SCOPE}}"
# Redirect-URI sync with Keycloak on start/reload:
#   write  (default) register missing URIs with the service account (KEYCLOAK_API_CLIENT_*)
#   check  only check them through the public auth endpoint (no credentials needed); missing
#          URIs are listed in the admin UI and confirmed there with the admin's own login.
export KEYCLOAK_REDIRECT_SYNC="${KEYCLOAK_REDIRECT_SYNC:-write}"
[[ "${KEYCLOAK_REDIRECT_SYNC}" == "write" || "${KEYCLOAK_REDIRECT_SYNC}" == "check" ]] \
    || die "KEYCLOAK_REDIRECT_SYNC='${KEYCLOAK_REDIRECT_SYNC}' must be 'write' or 'check'"
export OIDC_REDIRECT_PATH="${OIDC_REDIRECT_PATH:-/protected}"
# Optional central OIDC callback host per domain (e.g. "auth" -> https://auth.<domain>/protected).
# Empty = one redirect URI per vhost (previous behaviour). See 40-secure-oidc.conf OIDCBASE.
export OIDC_CALLBACK_HOST="${OIDC_CALLBACK_HOST:-}"
if [[ -n "${OIDC_CALLBACK_HOST}" ]]; then
    [[ "${OIDC_CALLBACK_HOST}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
        || die "OIDC_CALLBACK_HOST='${OIDC_CALLBACK_HOST}' is not a valid host label (a-z, 0-9, -)"
    case "${OIDC_CALLBACK_HOST}" in
        toc|logout|admin|geolock|iam|www)
            die "OIDC_CALLBACK_HOST='${OIDC_CALLBACK_HOST}' collides with a built-in vhost (toc/logout/admin/geolock/iam/www)";;
    esac
fi
export HTTPS_PORT="${HTTPS_PORT:-443}"
[[ "${HTTPS_PORT}" == "443" ]] && export HTTPS_PORT_SUFFIX="" || export HTTPS_PORT_SUFFIX=":${HTTPS_PORT}"
# Post-logout target of the OIDC vhosts. Unset: every domain returns to its own
# logout.<domain> help page ($(DOMAINNAME) is expanded by mod_macro in OIDCBASE).
# One fixed target for all domains breaks the IdP logout for the other domains:
# Keycloak rejects a post_logout_redirect_uri outside the client's own domain, so
# the session there was never ended. Set: used unchanged for all domains.
if [[ -n "${OIDC_DEFAULT_LOGOUT_URL:-}" ]]; then
    export OIDC_VHOST_LOGOUT_URL="${OIDC_DEFAULT_LOGOUT_URL}"
else
    export OIDC_VHOST_LOGOUT_URL='https://logout.$(DOMAINNAME)'"${HTTPS_PORT_SUFFIX}"'/help?text=Logout%20successful!'
fi
# iam.<cookie domain> admin console (written below, not a macro): cookie domain.
export OIDC_DEFAULT_LOGOUT_URL="${OIDC_DEFAULT_LOGOUT_URL:-https://logout.${OIDC_COOKIE_DOMAIN}${HTTPS_PORT_SUFFIX}/help?text=Logout%20successful!}"
export APACHE_SERVER_NAME="${APACHE_SERVER_NAME:-localhost}"

export REDIS_HOST="${REDIS_HOST:-redis}"
export REDIS_PORT="${REDIS_PORT:-6379}"
export REDIS_DB="${REDIS_DB:-1}"
export REDIS_PASSWORD="${REDIS_PASSWORD:-}"

# Pipe-separated ISO country codes for GeoIP allow-list (used as regex alternation)
# Example: DE|AT|CH  →  allows Germany, Austria, Switzerland
export GEOIP_ALLOW_COUNTRIES="${GEOIP_ALLOW_COUNTRIES:-DE}"
[[ "${GEOIP_ALLOW_COUNTRIES}" != *","* ]] \
    || die "GEOIP_ALLOW_COUNTRIES='${GEOIP_ALLOW_COUNTRIES}' — Komma statt Pipe als Trennzeichen. Korrektur: ${GEOIP_ALLOW_COUNTRIES//,/|}"

# ── GeoLock PIN hash ──────────────────────────────────────────────────────────
# GEOLOCK_PIN: plain-text PIN set in proxy.env; stored only as SHA256 hash.
GEOLOCK_PIN_FILE="/etc/apache2/conf-runtime/geolock-pin.hash"
if [[ -n "${GEOLOCK_PIN:-}" ]]; then
    printf '%s' "${GEOLOCK_PIN}" | sha256sum | cut -d' ' -f1 > "${GEOLOCK_PIN_FILE}"
    log "GeoLock: PIN hash written"
else
    rm -f "${GEOLOCK_PIN_FILE}"
    log "GeoLock: GEOLOCK_PIN not set — geolock.lua will show 'not configured'"
fi
# Reset lock counter on every container start so a restart clears the PIN lockout.
rm -f "/etc/apache2/conf-runtime/geolock.lock"

# ── GeoLock default countries ─────────────────────────────────────────────────
# GEOLOCK_COUNTRIES: pipe-separated country codes written to extra-countries.conf
# on first start only. Subsequent container restarts keep whatever GeoLock set.
GEOLOCK_EXTRA_CONF="/etc/apache2/config/extra-countries.conf"
# An existing file is always kept, also "# no extra countries" written by the
# GeoLock page when all extra countries were removed. Writing must never stop
# the start: the file belongs to www-data and root has no CAP_DAC_OVERRIDE.
if [[ -n "${GEOLOCK_COUNTRIES:-}" ]]; then
    if [[ ! -f "${GEOLOCK_EXTRA_CONF}" ]]; then
        if printf 'SetEnvIf GEOIP_COUNTRY_CODE "^(%s)$" AllowCountry\n' "${GEOLOCK_COUNTRIES}" \
            > "${GEOLOCK_EXTRA_CONF}" 2>/dev/null; then
            log "GeoLock: default countries written (${GEOLOCK_COUNTRIES})"
        else
            log "WARNING: GeoLock: cannot write ${GEOLOCK_EXTRA_CONF} — default countries not set"
        fi
    else
        log "GeoLock: extra-countries.conf exists — keeping current settings"
    fi
fi

# ── Keycloak Admin API (optional) ─────────────────────────────────────────────
# Enables the admin-kc.lua user management interface.
# The logged-in admin's OIDC access_token is used for all API calls — no
# separate service account needed.  The admin user in Keycloak needs the
# realm-management client roles: view-users, manage-users, query-roles.
#
# KEYCLOAK_REALM       Keycloak realm name.                  Default: master
# KEYCLOAK_ADMIN_URL   Full Admin REST API URL (incl. realm). Auto-derived when unset.
#                      Example: https://iam.example.com/admin/realms/master
# KEYCLOAK_ROLE_PREFIX Only show roles whose name starts with this prefix.
#                      Example: "proxy-"  →  shows only proxy-* roles.
#                      Empty (default)   →  shows all realm roles.
export KEYCLOAK_REALM="${KEYCLOAK_REALM:-master}"
export KEYCLOAK_ROLE_PREFIX="${KEYCLOAK_ROLE_PREFIX:-}"
export KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-}"
export KEYCLOAK_ADMIN_PASS="${KEYCLOAK_ADMIN_PASS:-}"
if [[ -z "${KEYCLOAK_ADMIN_URL:-}" ]]; then
    # Auto-derive from OIDC_PROVIDER_METADATA_URL when it follows the standard
    # Keycloak pattern:  https://host/realms/REALM/.well-known/openid-configuration
    #                 →  https://host/admin/realms/REALM
    _kc_base="${OIDC_PROVIDER_METADATA_URL%%/realms/*}"
    if [[ "$_kc_base" != "$OIDC_PROVIDER_METADATA_URL" ]]; then
        export KEYCLOAK_ADMIN_URL="${_kc_base}/admin/realms/${KEYCLOAK_REALM}"
        log "Keycloak Admin URL (auto-derived): ${KEYCLOAK_ADMIN_URL}"
    else
        export KEYCLOAK_ADMIN_URL=""
        log "Keycloak Admin URL: not set (OIDC_PROVIDER_METADATA_URL is not a standard Keycloak URL — set KEYCLOAK_ADMIN_URL manually to enable admin-kc.lua)"
    fi
else
    log "Keycloak Admin URL: ${KEYCLOAK_ADMIN_URL}"
fi

# ── Keycloak: auto-register OIDC redirect URIs ───────────────────────────────
# On every container start, parse site configs for macro invocations and ensure
# all https://<vhost>${OIDC_REDIRECT_PATH} URIs are registered in Keycloak.
# Idempotent and non-fatal.  Requires KEYCLOAK_ADMIN_USER + KEYCLOAK_ADMIN_PASS.
_kc_register_redirect_uris() {
    if [[ "${KEYCLOAK_REDIRECT_SYNC}" != "check" ]] \
       && [[ -z "${KEYCLOAK_API_CLIENT_ID:-}" || -z "${KEYCLOAK_API_CLIENT_SECRET:-}" ]]; then
        [[ -z "${KEYCLOAK_ADMIN_USER:-}" || -z "${KEYCLOAK_ADMIN_PASS:-}" ]] && return 0
    fi
    [[ -z "${KEYCLOAK_ADMIN_URL:-}" ]] && return 0

    _KC_API="${KEYCLOAK_ADMIN_URL}" \
    _KC_REDIRECT_PATH="${OIDC_REDIRECT_PATH}" \
    _KC_HTTPS_PORT_SUFFIX="${HTTPS_PORT_SUFFIX}" \
    _KC_DEFAULT_CLIENT="${OIDC_CLIENT_ID}" \
    _KC_SYNC_MODE="${KEYCLOAK_REDIRECT_SYNC}" \
    _KC_CALLBACK_HOST="${OIDC_CALLBACK_HOST}" \
    _KC_COOKIE_DOMAIN="${OIDC_COOKIE_DOMAIN}" \
    _KC_ADMIN_USER="${KEYCLOAK_ADMIN_USER}" \
    _KC_ADMIN_PASS="${KEYCLOAK_ADMIN_PASS:-}" \
    _KC_API_CLIENT_ID="${KEYCLOAK_API_CLIENT_ID:-}" \
    _KC_API_CLIENT_SECRET="${KEYCLOAK_API_CLIENT_SECRET:-}" \
    python3 << 'PYEOF'
import json, os, re, glob, ssl
import urllib.request, urllib.parse

kc_raw            = os.environ['_KC_API']
redir_path        = os.environ['_KC_REDIRECT_PATH']
https_port_suffix = os.environ.get('_KC_HTTPS_PORT_SUFFIX', '')
def_client        = os.environ['_KC_DEFAULT_CLIENT']
adm_user          = os.environ['_KC_ADMIN_USER']
adm_pass          = os.environ['_KC_ADMIN_PASS']

# ── Derive ServerNames from macro invocations in site configs ─────────────────
# Site configs use "Use MacroName param1 param2 ..." — not raw ServerName lines.
# Mapping: macro_name_lower → function(params) → list of subdomains
DOMAIN_VALID = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$')
SITE_VALID   = re.compile(r'^[A-Za-z0-9][A-Za-z0-9\-]*$')

def derive_servernames(macro, params):
    # params is a list of positional arguments (quotes stripped)
    m = macro.lower()
    if re.match(r'vhost_(proxy|proxy_open|proxy_oidc_user|proxy_oidc_any|proxy_oidc_group)', m):
        # Use MacroName SITENAME DOMAINNAME ...
        if len(params) >= 2 and SITE_VALID.match(params[0]) and DOMAIN_VALID.match(params[1]):
            return [f"{params[0]}.{params[1]}"]
    elif m == 'admin_vhost':
        # Use Admin_VHost DOMAINNAME ADMINUSER → admin.DOMAINNAME
        if params and DOMAIN_VALID.match(params[0]):
            return [f"admin.{params[0]}"]
    elif m == 'geolock_vhost':
        # Use GeoLock_VHost DOMAINNAME ADMINUSER → geolock.DOMAINNAME
        if params and DOMAIN_VALID.match(params[0]):
            return [f"geolock.{params[0]}"]
    elif m == 'domain_init':
        # Voller Frame: toc./logout./admin./geolock. sind ALLE in Domain_Init gebuendelt.
        # Use Domain_Init DOMAINNAME STDDOMAIN ADMINUSER
        if params and DOMAIN_VALID.match(params[0]):
            return [f"toc.{params[0]}", f"logout.{params[0]}",
                    f"admin.{params[0]}", f"geolock.{params[0]}"]
    return []

servernames = set()
use_re = re.compile(r'^\s*[Uu][Ss][Ee]\s+(\S+)\s+(.*)', re.M)

for conf_dir in ('/etc/apache2/sites/',):
    for fpath in glob.glob(f'{conf_dir}*.conf'):
        try:
            content = open(fpath).read()
        except OSError:
            continue
        for hit in use_re.finditer(content):
            # Skip commented-out lines
            line_start = content.rfind('\n', 0, hit.start()) + 1
            prefix = content[line_start:hit.start()]
            if '#' in prefix:
                continue
            macro = hit.group(1)
            raw_params = hit.group(2)
            # Split params, strip surrounding quotes
            params = [p.strip("'\"") for p in re.split(r'\s+', raw_params.strip()) if p]
            for sn in derive_servernames(macro, params):
                servernames.add(sn)

if not servernames:
    print("[entrypoint] Keycloak: no vhosts found in site configs — skipping redirect URI sync",
          flush=True)
    raise SystemExit(0)

# Central callback: per domain only <callback-host>.<domain> plus the hosts that keep
# their own callback because they use separate session cookies (admin.<domain>, iam).
cb_host = os.environ.get('_KC_CALLBACK_HOST', '')
if cb_host:
    domains = {sn.split('.', 1)[1] for sn in servernames if '.' in sn}
    keep = {sn for sn in servernames if sn.split('.', 1)[0] == 'admin'}
    ck_dom = os.environ.get('_KC_COOKIE_DOMAIN', '')
    if ck_dom and DOMAIN_VALID.match(ck_dom):
        keep.add(f"iam.{ck_dom}")
    servernames = {f"{cb_host}.{d}" for d in domains} | keep
    print(f"[entrypoint] Keycloak: central callback — {len(servernames)} redirect URI(s) "
          f"for {len(domains)} domain(s)", flush=True)

# ── Keycloak API helpers ──────────────────────────────────────────────────────
m = re.match(r'(https?://[^/]+)(?:/admin)?(/realms/[^/?#]+)', kc_raw)
if not m:
    print(f"[entrypoint] Keycloak: cannot parse KEYCLOAK_ADMIN_URL={kc_raw!r}", flush=True)
    raise SystemExit(0)
host, realm_path = m.group(1), m.group(2)
kc_api    = f"{host}/admin{realm_path}"
token_url = f"{host}{realm_path}/protocol/openid-connect/token"

ssl_ctx = ssl.create_default_context()
ssl_ctx.check_hostname = False
ssl_ctx.verify_mode = ssl.CERT_NONE

def http(url, data=None, method=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=10) as r:
            body = r.read()
            return json.loads(body) if body else {}
    except Exception as e:
        print(f"[entrypoint] Keycloak HTTP error: {e}", flush=True)
        return None

api_id  = os.environ.get('_KC_API_CLIENT_ID', '')
api_sec = os.environ.get('_KC_API_CLIENT_SECRET', '')
if api_id and api_sec:
    form = {'grant_type': 'client_credentials', 'client_id': api_id, 'client_secret': api_sec}
elif os.environ.get("_KC_SYNC_MODE") != "check":
    print("[entrypoint] Keycloak: WARNING using KEYCLOAK_ADMIN_USER/PASS (password grant) — "
          "configure a service account via KEYCLOAK_API_CLIENT_ID/_SECRET", flush=True)
    form = {'grant_type': 'password', 'client_id': 'admin-cli',
            'username': adm_user, 'password': adm_pass}
if os.environ.get('_KC_SYNC_MODE') == 'check':
    tok = {'access_token': 'unused-in-check-mode'}   # check mode needs no credentials
else:
    tok = http(token_url, data=urllib.parse.urlencode(form).encode(),
               headers={'Content-Type': 'application/x-www-form-urlencoded'})
if not tok or not tok.get('access_token'):
    print("[entrypoint] Keycloak: admin login failed — skipping redirect URI sync", flush=True)
    raise SystemExit(0)
auth = {'Authorization': f"Bearer {tok['access_token']}", 'Content-Type': 'application/json'}

# ── Build domain → Keycloak client-ID map ────────────────────────────────────
domain_clients = {}
for f in (glob.glob("/etc/apache2/config/oidc-clients/*.conf") +
          glob.glob("/etc/apache2/conf-runtime/oidc-client-*.conf")):
    fname = os.path.basename(f)
    domain = (fname[len("oidc-client-"):] if fname.startswith("oidc-client-") else fname)[:-len(".conf")]
    try:
        for line in open(f):
            hit2 = re.match(r'\s*OIDCClientID\s+(\S+)', line, re.I)
            if hit2:
                domain_clients[domain.lower()] = hit2.group(1)
                break
    except OSError:
        pass

# ── Group required redirect URIs by Keycloak client ID ───────────────────────
client_uris = {}
for sn in servernames:
    uri = f"https://{sn}{https_port_suffix}{redir_path}"
    matched = def_client
    for dom, cid in domain_clients.items():
        if sn.lower() == dom or sn.lower().endswith(f".{dom}"):
            matched = cid
            break
    client_uris.setdefault(matched, set()).add(uri)

# ── Check mode: no credentials, only report what is missing ──────────────────
if os.environ.get('_KC_SYNC_MODE') == 'check':
    missing_file = '/run/apache-proxy/kc-redirects-missing.txt'
    auth_url = f"{host}{realm_path}/protocol/openid-connect/auth"
    missing, unknown = [], 0
    for client_id, needed in sorted(client_uris.items()):
        for uri in sorted(needed):
            q = urllib.parse.urlencode({'response_type': 'code', 'scope': 'openid',
                                        'client_id': client_id, 'redirect_uri': uri})
            try:
                with urllib.request.urlopen(f"{auth_url}?{q}", context=ssl_ctx, timeout=10) as r:
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            except Exception:
                code = 0
            if code == 400:
                missing.append(f"{client_id} {uri}")
            elif code != 200:
                unknown += 1
    os.makedirs('/run/apache-proxy', exist_ok=True)
    tmp = missing_file + '.tmp'
    with open(tmp, 'w') as f:
        f.write(''.join(m + '\n' for m in missing))
    os.chmod(tmp, 0o644)
    os.replace(tmp, missing_file)
    total = sum(len(v) for v in client_uris.values())
    if missing:
        print(f"[entrypoint] Keycloak: {len(missing)} of {total} redirect URI(s) MISSING — confirm them "
              f"in the admin UI (admin.<domain>): {', '.join(m.split(' ', 1)[1] for m in missing)}", flush=True)
    else:
        print(f"[entrypoint] Keycloak: all {total} redirect URI(s) registered (check mode)", flush=True)
    if unknown:
        print(f"[entrypoint] Keycloak: {unknown} redirect URI(s) not checkable (IdP unreachable?)", flush=True)
    raise SystemExit(0)

# ── Update each Keycloak client ───────────────────────────────────────────────
for client_id, needed in client_uris.items():
    clients = http(f"{kc_api}/clients?clientId={urllib.parse.quote(client_id, safe='')}",
                   headers=auth)
    if not clients:
        print(f"[entrypoint] Keycloak: client '{client_id}' not found", flush=True)
        continue
    uuid = clients[0]['id']
    client_obj = http(f"{kc_api}/clients/{uuid}", headers=auth)
    if not client_obj:
        continue
    current = set(client_obj.get('redirectUris', []))
    to_add = needed - current
    if not to_add:
        print(f"[entrypoint] Keycloak: '{client_id}' redirect URIs up to date", flush=True)
        continue
    client_obj['redirectUris'] = sorted(current | needed)
    if http(f"{kc_api}/clients/{uuid}", data=json.dumps(client_obj).encode(),
            method='PUT', headers=auth) is not None:
        print(f"[entrypoint] Keycloak: added {len(to_add)} redirect URI(s) to '{client_id}': "
              f"{sorted(to_add)}", flush=True)
PYEOF
}
_kc_register_redirect_uris

# ── Keycloak token request for the admin UI (admin.lua) ──────────────────────
# Apache workers no longer see secrets in their environment (see end of file).
# admin.lua fetches its Keycloak admin token with:  curl -K <this file> <token_url>
# Service account (client_credentials) preferred; admin password = legacy fallback.
KC_TOKEN_REQ="/etc/apache2/conf-runtime/kc-token.curlrc"
rm -f "$KC_TOKEN_REQ"
if [[ -n "${KEYCLOAK_API_CLIENT_ID:-}" && -n "${KEYCLOAK_API_CLIENT_SECRET:-}" ]] \
   || [[ -n "${KEYCLOAK_ADMIN_USER:-}" && -n "${KEYCLOAK_ADMIN_PASS:-}" ]]; then
    ( umask 077
      _KC_OUT="$KC_TOKEN_REQ" python3 - <<'PYEOF'
import os, urllib.parse
def q(s):  # curl config string quoting
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
cid, sec = os.environ.get('KEYCLOAK_API_CLIENT_ID', ''), os.environ.get('KEYCLOAK_API_CLIENT_SECRET', '')
if cid and sec:
    body = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': cid, 'client_secret': sec})
else:
    body = urllib.parse.urlencode({'grant_type': 'password', 'client_id': 'admin-cli',
                                   'username': os.environ['KEYCLOAK_ADMIN_USER'],
                                   'password': os.environ['KEYCLOAK_ADMIN_PASS']})
with open(os.environ['_KC_OUT'], 'w') as f:
    f.write('data = ' + q(body) + '\n')
PYEOF
    )
    chmod 0640 "$KC_TOKEN_REQ"; chown root:www-data "$KC_TOKEN_REQ"
    if [[ -n "${KEYCLOAK_API_CLIENT_ID:-}" ]]; then
        log "Keycloak admin UI: service account ${KEYCLOAK_API_CLIENT_ID} (client_credentials)"
    else
        log "WARNING: Keycloak admin UI uses KEYCLOAK_ADMIN_USER/PASS — prefer a service account (KEYCLOAK_API_CLIENT_ID/_SECRET)"
    fi
fi

# ── Generate internal networks include ────────────────────────────────────────
# INTERNAL_NETWORKS: comma-separated CIDRs that bypass GeoIP and auth entirely.
# These are injected into an Apache Include file used inside the auth macros.
INTERNAL_NETWORKS="${INTERNAL_NETWORKS:-10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}"
NETWORKS_FILE="/etc/apache2/conf-runtime/internal-networks.conf"

log "Generating internal networks include: ${INTERNAL_NETWORKS}"
> "$NETWORKS_FILE"
IFS=',' read -ra NETS <<< "$INTERNAL_NETWORKS"
for net in "${NETS[@]}"; do
    net="$(echo "$net" | tr -d ' ')"
    [[ "$net" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$ ]] \
        || die "Invalid CIDR in INTERNAL_NETWORKS: '${net}'"
    echo "      Require expr \"%{REMOTE_ADDR} -ipmatch '${net}'\"" >> "$NETWORKS_FILE"
done
# Same networks as an env flag for the GeoLock layer (mod_rewrite, before auth)
NETWORKS_ENV_FILE="/etc/apache2/conf-runtime/internal-env.conf"
> "$NETWORKS_ENV_FILE"
for net in "${NETS[@]}"; do
    net="$(echo "$net" | tr -d ' ')"
    echo "SetEnvIfExpr \"-R '${net}'\" InternalNet=1" >> "$NETWORKS_ENV_FILE"
done

# ── Generate OIDC crypto passphrase include ───────────────────────────────────
# If OIDC_CRYPTO_PASSPHRASE is set, use it as the initial key.
# Otherwise auto-generate a random 32-byte hex key.
# The rotate-oidc-key.sh cron job (03:00 daily) shifts current → previous
# and generates a fresh key, so existing sessions keep working for one day.
PASSPHRASE_FILE="/etc/apache2/conf-runtime/oidc-passphrase.key"
PASSPHRASE_CONF="/etc/apache2/conf-runtime/oidc-passphrase.conf"

if [[ -n "${OIDC_CRYPTO_PASSPHRASE:-}" ]]; then
    log "Using provided OIDC_CRYPTO_PASSPHRASE as initial crypto key"
    CURRENT_KEY="${OIDC_CRYPTO_PASSPHRASE}"
else
    log "Auto-generating OIDC crypto passphrase (rotates daily at 03:00)"
    CURRENT_KEY="$(openssl rand -hex 32)"
fi
echo "${CURRENT_KEY}" > "$PASSPHRASE_FILE"
printf 'OIDCCryptoPassphrase  "%s"\n' "${CURRENT_KEY}" > "$PASSPHRASE_CONF"

# ── Generate Redis password include ──────────────────────────────────────────
REDIS_AUTH_FILE="/etc/apache2/conf-runtime/redis-auth.conf"
if [[ -n "${REDIS_PASSWORD}" ]]; then
    log "Configuring Redis password authentication"
    printf 'OIDCRedisCachePassword  %s\n' "${REDIS_PASSWORD}" > "$REDIS_AUTH_FILE"
else
    > "$REDIS_AUTH_FILE"
fi

# ── Generate the default client secret include ───────────────────────────────
# The secret must not be rendered into the macro file: the macro stays readable for
# the admin UI's configtest (www-data), the secret include is root-only.
CLIENT_DEFAULT_FILE="/etc/apache2/conf-runtime/oidc-client-default.conf"
( umask 077; printf 'OIDCClientSecret  %s\n' "${OIDC_CLIENT_SECRET}" > "$CLIENT_DEFAULT_FILE" )

# ── Generate OIDC config include for iam/admin-console protection ────────────
# Used by AddOn/DOMAIN/iam.preconfig via:
#   Include /etc/apache2/conf-runtime/iam-admin-oidc.conf
# Mirrors the OIDCBASE macro but writes to a file so secrets stay out of the
# volume-mounted AddOn directory.  The <Location /admin> AuthType + Require
# directives still go in the preconfig — only the VHost-level OIDC settings
# (provider URL, client creds, cookie config) live here.
IAM_ADMIN_OIDC_FILE="/etc/apache2/conf-runtime/iam-admin-oidc.conf"
{
printf 'OIDCProviderMetadataURL          %s\n'  "${OIDC_PROVIDER_METADATA_URL}"
printf 'OIDCSSLValidateServer            Off\n'
printf 'OIDCProviderTokenEndpointAuth    %s\n'  "${OIDC_PROVIDER_TOKEN_ENDPOINT_AUTH}"
printf 'OIDCClientID                     %s\n'  "${OIDC_CLIENT_ID}"
printf '<IfDefine !ADMIN_CONFIGTEST>\n  Include /etc/apache2/conf-runtime/oidc-client-default.conf\n</IfDefine>\n'
printf 'OIDCRemoteUserClaim              %s\n'  "${OIDC_REMOTE_USER_CLAIM}"
printf 'OIDCScope                        "%s"\n' "${OIDC_SCOPE}"
printf 'OIDCRedirectURI                  https://iam.%s%s%s\n' "${OIDC_COOKIE_DOMAIN}" "${HTTPS_PORT_SUFFIX}" "${OIDC_REDIRECT_PATH}"
printf '<IfDefine !ADMIN_CONFIGTEST>\n  Include /etc/apache2/conf-runtime/oidc-passphrase.conf\n</IfDefine>\n'
printf 'OIDCDefaultLoggedOutURL          %s\n'  "${OIDC_DEFAULT_LOGOUT_URL}"
printf 'OIDCCookieDomain                 %s\n'  "${OIDC_COOKIE_DOMAIN}"
printf 'OIDCCookie                       %s-IAM-Admin-Session\n'  "${OIDC_COOKIE_DOMAIN}"
printf 'OIDCStateCookiePrefix            %s-IAM-Admin-State-\n'   "${OIDC_COOKIE_DOMAIN}"
printf 'OIDCCookieSameSite               On\n'
printf 'OIDCCookieHTTPOnly               On\n'
printf 'OIDCSessionCacheFallbackToCookie Off\n'
printf 'OIDCCacheType                    redis\n'
printf 'OIDCRedisCacheServer             %s:%s\n' "${REDIS_HOST}" "${REDIS_PORT}"
printf 'OIDCRedisCacheDatabase           %s\n'  "${REDIS_DB}"
printf '<IfDefine !ADMIN_CONFIGTEST>\n  Include /etc/apache2/conf-runtime/redis-auth.conf\n</IfDefine>\n'
printf 'OIDCProviderBackChannelLogoutSupported On\n'
} > "$IAM_ADMIN_OIDC_FILE"
chmod 644 "$IAM_ADMIN_OIDC_FILE"   # no secret inside — only root-only includes
log "Generated iam-admin-oidc.conf (redirect URI: https://iam.${OIDC_COOKIE_DOMAIN}${HTTPS_PORT_SUFFIX}${OIDC_REDIRECT_PATH})"

# ── Generate per-domain OIDC client credential files ─────────────────────────
# Allows each domain to use a separate Keycloak client with its own secret.
#
# For each domain, set env vars using the domain name in UPPER_SNAKE_CASE
# (dots and hyphens replaced by underscores), e.g.:
#
#   OIDC_CLIENT_ID_EXAMPLE_COM=Proxy-example.com
#   OIDC_CLIENT_SECRET_EXAMPLE_COM=<secret>
#   OIDC_CLIENT_ID_HANDAMHUF_DE=Proxy-handamhuf.de
#   OIDC_CLIENT_SECRET_HANDAMHUF_DE=<secret>
#
# If no domain-specific vars are set, the global OIDC_CLIENT_ID /
# OIDC_CLIENT_SECRET remain active (IncludeOptional skips missing files).
#
# The OIDCBASE macro includes these files AFTER the global credentials,
# so they override on a per-domain basis.
_gen_oidc_client_conf() {
    local domain="$1"
    local domain_key
    domain_key=$(echo "$domain" | tr '.-' '_' | tr '[:lower:]' '[:upper:]')
    local id_var="OIDC_CLIENT_ID_${domain_key}"
    local secret_var="OIDC_CLIENT_SECRET_${domain_key}"
    # Use indirect expansion to read variable by name
    local client_id="${!id_var:-}"
    local client_secret="${!secret_var:-}"
    if [[ -n "$client_id" && -n "$client_secret" ]]; then
        local conf="/etc/apache2/conf-runtime/oidc-client-${domain}.conf"
        printf 'OIDCClientID     %s\n' "$client_id"     > "$conf"
        printf 'OIDCClientSecret %s\n' "$client_secret" >> "$conf"
        chmod 600 "$conf"
        log "Generated oidc-client-${domain}.conf (client_id: ${client_id})"
    fi
}

# Scan sites/ for domain names and generate conf files
while IFS= read -r conf_file; do
    domain=$(basename "$conf_file" .conf)
    if ! [[ "$domain" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || [[ "$domain" == *..* ]]; then
        log "WARNING: sites/ file name '${domain//[^A-Za-z0-9._-]/?}' is no domain name — skipped"
        continue
    fi
    _gen_oidc_client_conf "$domain"
done < <(find /etc/apache2/sites \
    -maxdepth 1 -name '*.conf' 2>/dev/null)

# ── GeoIP2 database update ───────────────────────────────────────────────────
# If GEOIP_ACCOUNT_ID and GEOIP_LICENSE_KEY are set, download the current
# GeoLite2-Country database from MaxMind on startup (and via weekly cron).
# Without credentials, the bundled legacy GeoLite database is used as-is.
#
# Free account + license key: https://www.maxmind.com/en/geolite2/signup
_read_secret GEOIP_LICENSE_KEY
GEOIP_DB_DIR="/usr/share/GeoIP"
GEOIP_DB="${GEOIP_DB_DIR}/GeoLite2-Country.mmdb"
_geoip_download() {
    local url="https://download.maxmind.com/app/geoip_download"
    url+="?edition_id=GeoLite2-Country&license_key=${GEOIP_LICENSE_KEY}&suffix=tar.gz"
    local tmp; tmp="$(mktemp -d)"
    if curl -fsSL --retry 3 "$url" | tar -xz -C "$tmp" --wildcards '*.mmdb' 2>/dev/null; then
        find "$tmp" -name '*.mmdb' -exec mv {} "${GEOIP_DB}" \;
        log "GeoIP2 database updated: ${GEOIP_DB}"
    else
        log "WARNING: GeoIP2 download failed — using existing database"
    fi
    rm -rf "$tmp"
}
if [[ -n "${GEOIP_ACCOUNT_ID:-}" && -n "${GEOIP_LICENSE_KEY:-}" ]]; then
    log "GeoIP2: downloading GeoLite2-Country (account ${GEOIP_ACCOUNT_ID})"
    mkdir -p "$GEOIP_DB_DIR"
    # Write env for weekly cron (cron.d/geoip-update sources this file)
    printf 'GEOIP_LICENSE_KEY=%s\n' "${GEOIP_LICENSE_KEY}" > /etc/apache2/conf-runtime/geoip-creds.env
    _geoip_download
else
    log "GeoIP: GEOIP_ACCOUNT_ID/GEOIP_LICENSE_KEY not set — using bundled legacy database (may be stale)"
fi

# ── Generate Apache ServerName include ───────────────────────────────────────
SERVERNAME_FILE="/etc/apache2/conf-runtime/servername.conf"
log "Configuring Apache ServerName: ${APACHE_SERVER_NAME}"
printf 'ServerName %s\n' "${APACHE_SERVER_NAME}" > "$SERVERNAME_FILE"

# ── Central OIDC callback (Defines read by cfgroot.conf before macros/sites) ──
CALLBACK_FILE="/etc/apache2/conf-runtime/oidc-callback.conf"
if [[ -n "${OIDC_CALLBACK_HOST}" ]]; then
    printf 'Define OIDC_CALLBACK_HOST %s\nDefine OIDC_CENTRAL_CALLBACK\n' "${OIDC_CALLBACK_HOST}" > "$CALLBACK_FILE"
    log "OIDC: central callback https://${OIDC_CALLBACK_HOST}.<domain>${HTTPS_PORT_SUFFIX}${OIDC_REDIRECT_PATH} (admin.<domain> and iam keep their own)"
else
    # Placeholder only, keeps \${OIDC_CALLBACK_HOST} defined; OIDC_CENTRAL_CALLBACK stays undefined.
    printf 'Define OIDC_CALLBACK_HOST auth\n' > "$CALLBACK_FILE"
fi
chmod 644 "$CALLBACK_FILE"

# ── Process config templates ──────────────────────────────────────────────────
# envsubst receives an explicit variable list so that Apache mod_macro syntax
# $(MACRO_PARAM) is left untouched — only ${ENV_VAR} placeholders are replaced.
SUBST_VARS='${OIDC_PROVIDER_METADATA_URL}'\
'${OIDC_PROVIDER_TOKEN_ENDPOINT_AUTH}'\
'${OIDC_CLIENT_ID}'\
'${OIDC_REMOTE_USER_CLAIM}'\
'${OIDC_SCOPE}'\
'${OIDC_ADMIN_SCOPE}'\
'${OIDC_REDIRECT_PATH}'\
'${HTTPS_PORT_SUFFIX}'\
'${OIDC_DEFAULT_LOGOUT_URL}'\
'${OIDC_VHOST_LOGOUT_URL}'\
'${OIDC_COOKIE_DOMAIN}'\
'${REDIS_HOST}'\
'${REDIS_PORT}'\
'${REDIS_DB}'\
'${GEOIP_ALLOW_COUNTRIES}'

for tmpl in /etc/apache2/macro/*.template /etc/apache2/conf-available/*.template /var/www/**/*.template; do
    [ -f "$tmpl" ] || continue
    out="${tmpl%.template}"
    log "Processing template: $(basename "$tmpl") -> $(basename "$out")"
    envsubst "$SUBST_VARS" < "$tmpl" > "$out"
done

# Enable the auth_openidc conf (generated from template above)
a2enconf auth_openidc 2>/dev/null || true

# ── ACME (Let's Encrypt) setup ────────────────────────────────────────────────
# Optional: set ACME_EMAIL to enable automatic certificate management.
# ACME_DOMAINS: comma-separated root domains (default: auto-detected from conf files).
if [[ -n "${ACME_EMAIL:-}" ]]; then
    log "ACME enabled (${ACME_EMAIL})"
    # Save to runtime env so the weekly cron can source it
    printf 'ACME_EMAIL=%s\n'    "${ACME_EMAIL}"                            > /etc/apache2/conf-runtime/acme.env
    [[ -n "${ACME_DOMAINS:-}"  ]] && printf 'ACME_DOMAINS=%s\n'  "${ACME_DOMAINS}"  >> /etc/apache2/conf-runtime/acme.env
    [[ -n "${ACME_SERVER:-}"   ]] && printf 'ACME_SERVER=%s\n'   "${ACME_SERVER}"   >> /etc/apache2/conf-runtime/acme.env
    [[ -n "${ACME_INSECURE:-}" ]] && printf 'ACME_INSECURE=%s\n' "${ACME_INSECURE}" >> /etc/apache2/conf-runtime/acme.env
fi

# ── Resolve TLS certificates → /run/apache2/active-ssl/ ──────────────────────
# The SSL macro always reads from /run/apache2/active-ssl/<domain>/.
# This function populates that directory with symlinks (or files for self-signed)
# pointing to the best available cert source, checked in order:
#   1. /etc/letsencrypt/live/<domain>/  — LE cert (ACME_EMAIL set, already obtained)
#   2. /etc/apache2/ssl/<domain>/       — manually mounted via the ssl/ volume
#   3. self-signed placeholder          — ACME first-start; replaced ~10 s after boot
#
# Keeping this separate from the ssl/ volume means ssl/ can be mounted :ro.
# acme-init.sh updates the symlinks after obtaining a real cert, then reloads.
ACTIVE_SSL_DIR="/run/apache2/active-ssl"
# Root-only scratch dir: root never creates or edits files inside the www-data-writable
# /run/apache-proxy (a planted symlink there would redirect root's writes). Results are
# built here and moved into place with mv -T, which replaces a symlink instead of following it.
PRIV_DIR="/run/apache-proxy-private"
mkdir -p "$PRIV_DIR"; chmod 0700 "$PRIV_DIR"
mkdir -p "$ACTIVE_SSL_DIR"

# _link_ssl_all — link every domain used in sites/ to its certificate.
# Runs at start, before every reload and on request of the admin UI ("add domain"),
# so a domain added at runtime gets a certificate without a container restart.
# Order: Let's Encrypt → ssl/ volume → temporary self-signed placeholder (only if the
# domain has none yet). Sets _SSL_NEW_PLACEHOLDER=1 if a placeholder was created.
_link_ssl_all() {
    local _dom _active
    _SSL_NEW_PLACEHOLDER=0
    # domains = 1st argument of Domain_Init*, 2nd argument of VHost_* (only *.conf,
    # the files Apache includes); backend host names are no domains of their own
    mapfile -t _ALL_DOMAINS < <(
        find /etc/apache2/sites -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null \
        | xargs -0 -r timeout 10 grep -h -D skip -iE '^[[:space:]]*use[[:space:]]' 2>/dev/null \
        | awk 'tolower($1) == "use" { m = tolower($2)
               if (m ~ /^domain_init/) print $3; else if (m ~ /^vhost_/) print $4 }' \
        | tr 'A-Z' 'a-z' \
        | grep -E '^[a-z0-9]([a-z0-9-]*\.)+[a-z]{2,}$' \
        | sort -u
    )
    for _dom in "${_ALL_DOMAINS[@]+"${_ALL_DOMAINS[@]}"}"; do
        _active="${ACTIVE_SSL_DIR}/${_dom}"
        mkdir -p "$_active"

        if [[ -f "/etc/letsencrypt/live/${_dom}/cert.pem" ]]; then
            ln -sfn "/etc/letsencrypt/live/${_dom}/cert.pem"      "${_active}/cert.pem"
            ln -sfn "/etc/letsencrypt/live/${_dom}/privkey.pem"   "${_active}/key.pem"
            ln -sfn "/etc/letsencrypt/live/${_dom}/fullchain.pem" "${_active}/fullchain.pem"
            [ "${_SSL_QUIET:-0}" = 1 ] || log "SSL: ${_dom} → letsencrypt"
        elif [[ -f "${APACHE_CONFDIR}/ssl/${_dom}/cert.pem" ]]; then
            ln -sfn "${APACHE_CONFDIR}/ssl/${_dom}/cert.pem"      "${_active}/cert.pem"
            ln -sfn "${APACHE_CONFDIR}/ssl/${_dom}/key.pem"       "${_active}/key.pem"
            ln -sfn "${APACHE_CONFDIR}/ssl/${_dom}/fullchain.pem" "${_active}/fullchain.pem"
            [ "${_SSL_QUIET:-0}" = 1 ] || log "SSL: ${_dom} → ssl/ volume"
        elif [[ -f "${_active}/cert.pem" && ! -L "${_active}/cert.pem" ]] \
             && openssl x509 -checkend 86400 -noout -in "${_active}/cert.pem" >/dev/null 2>&1; then
            :   # placeholder from an earlier run, still valid for > 1 day — keep it
        else
            rm -f "${_active}/cert.pem" "${_active}/key.pem" "${_active}/fullchain.pem"
            # A temporary self-signed certificate keeps Apache startable instead of failing
            # on a missing file. With ACME the real certificate replaces it shortly.
            if [[ -n "${ACME_EMAIL:-}" ]]; then
                log "SSL: ${_dom} → self-signed placeholder (Let's Encrypt certificate follows)"
            else
                log "WARNING: SSL: no certificate for ${_dom} — using a self-signed placeholder; put a certificate into ssl/${_dom}/ or set ACME_EMAIL"
            fi
            ( umask 077
              openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
                  -keyout "${_active}/key.pem" \
                  -out    "${_active}/cert.pem" \
                  -subj   "/CN=${_dom}" \
                  -addext "subjectAltName=DNS:${_dom},DNS:*.${_dom}" 2>/dev/null )
            chmod 644 "${_active}/cert.pem"
            cp "${_active}/cert.pem" "${_active}/fullchain.pem"
            _SSL_NEW_PLACEHOLDER=1
            : > "$PRIV_DIR/acme-pending"   # the next reload requests the real certificate
        fi
    done
}
_link_ssl_all
rm -f "$PRIV_DIR/acme-pending"   # at start acme-init runs anyway (see below)

# ── Secret-free environment for background daemons ───────────────────────────
# Secrets are unset right before exec, but daemons started earlier would keep
# them in their environment. _scrub runs a command without those variables.
_scrub() {
    local _a=() _v
    for _v in $(compgen -e); do
        case "$_v" in
            *_FILE) ;;
            *SECRET*|*PASSWORD|*PASS|*PASSPHRASE|*_PIN|*LICENSE_KEY) _a+=(-u "$_v") ;;
        esac
    done
    env "${_a[@]}" "$@"
}
# _drop_secrets [KEEP...] — for background subshells: unset all secret variables
# except the ones named, so commands they start do not inherit them.
_drop_secrets() {
    local _v _k _keep
    for _v in $(compgen -e); do
        case "$_v" in
            *_FILE) continue ;;
            *SECRET*|*PASSWORD|*PASS|*PASSPHRASE|*_PIN|*LICENSE_KEY) ;;
            *) continue ;;
        esac
        _keep=0; for _k in "$@"; do [[ "$_v" == "$_k" ]] && _keep=1; done
        (( _keep )) || unset "$_v"
    done
}

# ── Start cron for daily key rotation + logrotate ────────────────────────────
# a container restart keeps /run: a pid file of the previous run may name a pid that
# exists again in the new namespace — the daemon then refuses to start (set -e: exit)
rm -f /run/crond.pid
_scrub /usr/sbin/cron -f &
log "cron daemon started (rotate-oidc-key.sh runs at 03:00 daily)"

# ── Configure and start rsyslog ───────────────────────────────────────────────
# LOG_FILE          — path to consolidated log file (default: /var/log/apache2/apache.log)
#                     set to "off" to disable local file logging
# SYSLOG_REMOTE     — remote syslog target, e.g. "udp://10.x.x.x:514" or "tcp://host:514"
#                     empty = no remote forwarding
# LOG_RETENTION_DAYS — days to keep rotated log files (default: 14)
LOG_FILE="${LOG_FILE:-/var/log/apache2/apache.log}"
SYSLOG_REMOTE="${SYSLOG_REMOTE:-}"
LOG_RETENTION_DAYS="${LOG_RETENTION_DAYS:-14}"

RSYSLOG_ROUTING="/etc/rsyslog.d/50-apache-routing.conf"
LOGROTATE_ACTIVE="/etc/logrotate.d/apache-active"

# Build rsyslog routing rule
{
  echo "# Generated by entrypoint.sh — do not edit"
  echo "if \$syslogfacility-text == 'local7' then {"
  if [[ "${LOG_FILE}" != "off" && -n "${LOG_FILE}" ]]; then
    echo "    action(type=\"omfile\" file=\"${LOG_FILE}\" template=\"ApacheFmt\" FileCreateMode=\"0640\")"
  fi
  if [[ -n "${SYSLOG_REMOTE}" ]]; then
    _proto="${SYSLOG_REMOTE%%://*}"          # udp | tcp
    _hostport="${SYSLOG_REMOTE#*://}"        # host:port
    _rhost="${_hostport%%:*}"
    _rport="${_hostport##*:}"
    echo "    action(type=\"omfwd\" target=\"${_rhost}\" port=\"${_rport}\" protocol=\"${_proto}\" Template=\"RSYSLOG_SyslogProtocol23Format\")"
  fi
  echo "    stop"
  echo "}"
} > "$RSYSLOG_ROUTING"
[[ -n "${SYSLOG_REMOTE}" ]] && log "rsyslog: remote forwarding → ${_proto}://${_rhost}:${_rport}"

# ── Geo access-log forwarding ────────────────────────────────────────────
# The geo access log (client IP + GeoIP country) is written to a file for local
# forensics (CustomLog .../geo_access.log, per-vhost). To make that forensic
# stream queryable centrally and survive container rebuilds, rsyslog tails the
# SAME file via imfile (out of Apache's request path) and forwards it to the
# collector. imfile is used instead of a piped CustomLog because Apache spawns
# one logger(1) process PER vhost CustomLog directive (no dedup) — with many
# vhosts that is hundreds of processes. imfile is a single reader.
# Tagged apache_geo on facility local5 so the collector labels it independently
# from the local7 error/consolidated stream.
GEO_ROUTING="/etc/rsyslog.d/21-geo-forward.conf"
if [[ -n "${SYSLOG_REMOTE}" ]]; then
  {
    echo "# Generated by entrypoint.sh — do not edit"
    echo "module(load=\"imfile\")"
    echo "input(type=\"imfile\""
    echo "      File=\"/var/log/apache2/geo_access.log\""
    echo "      Tag=\"apache_geo\""
    echo "      Facility=\"local5\""
    echo "      Severity=\"info\""
    echo "      reopenOnTruncate=\"on\")"
    echo "if \$syslogfacility-text == 'local5' then {"
    echo "    action(type=\"omfwd\" target=\"${_rhost}\" port=\"${_rport}\" protocol=\"${_proto}\" Template=\"RSYSLOG_SyslogProtocol23Format\")"
    echo "    stop"
    echo "}"
  } > "$GEO_ROUTING"
  log "rsyslog: geo access-log forwarding (imfile→local5) → ${_proto}://${_rhost}:${_rport}"
else
  rm -f "$GEO_ROUTING"
fi

# Build logrotate config
if [[ "${LOG_FILE}" != "off" && -n "${LOG_FILE}" ]]; then
  touch "${LOG_FILE}"
  chmod 0640 "${LOG_FILE}"
  cat > "$LOGROTATE_ACTIVE" <<LOGROTATE_EOF
# rsyslog-written consolidated log — reload rsyslog after rotate
${LOG_FILE} {
    daily
    rotate ${LOG_RETENTION_DAYS}
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        pkill -HUP rsyslogd 2>/dev/null || true
    endscript
}

# Apache-native logs — reopen via graceful signal after rotate
/var/log/apache2/geo_access.log
/var/log/apache2/error.log
/var/log/apache2/access.log
/var/log/apache2/other_vhosts_access.log {
    daily
    rotate ${LOG_RETENTION_DAYS}
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        pgrep -x apache2 >/dev/null && kill -USR1 \$(pgrep -o -x apache2) 2>/dev/null || true
    endscript
}
LOGROTATE_EOF
  log "rsyslog: logging to ${LOG_FILE} (logrotate: daily, keep ${LOG_RETENTION_DAYS})"
else
  rm -f "$LOGROTATE_ACTIVE"
  log "rsyslog: file logging disabled (LOG_FILE=off)"
fi

# Start rsyslog — creates /dev/log (Unix socket) that Apache writes to
# (stale pid file of the previous run, see cron above)
rm -f /run/rsyslogd.pid
_scrub /usr/sbin/rsyslogd
sleep 0.3   # give rsyslog time to create /dev/log before Apache starts
log "rsyslog started"

# ── Fix volume-mount permissions for www-data ─────────────────────────────────
# Volume mounts arrive as root:root. Apache (www-data) needs write access to
# specific paths. We fix ownership here at startup so admin.lua can write
# without manual intervention on the host.
_fix_owner() {
    local path="$1" desc="$2" quiet="${3:-}"
    [[ -e "$path" ]] || return 0
    if chown -R www-data:www-data "$path" 2>/dev/null; then
        [ -n "$quiet" ] || log "Permissions OK: ${desc} → www-data"
    else
        log "WARNING: could not set ownership for ${desc} (${path}) — admin writes may fail"
    fi
}
_check_writable() {
    local path="$1" desc="$2"
    [[ -e "$path" ]] || return 0
    if ! su -s /bin/sh www-data -c "test -w '$path'" 2>/dev/null; then
        log "WARNING: ${desc} (${path}) is not writable by www-data — admin writes will fail"
    fi
}

# config/ — writable runtime config: htpasswd, oidc-clients/, extra-countries.conf
_fix_owner  "/etc/apache2/config"         "config/"
# AddOn/ — admin.lua creates/updates preconfig|postconfig snippets
_fix_owner  "/etc/apache2/AddOn"          "AddOn/"
# sites/ — admin.lua reads and writes User-Site conf files
_fix_owner  "/etc/apache2/sites"          "sites/"
# Verify after fix
_check_writable "/etc/apache2/config"         "config/"
_check_writable "/etc/apache2/AddOn"          "AddOn/"
_check_writable "/etc/apache2/sites"          "sites/"

# _build_snapshot — the only configuration root ever parses (see conf-available/cfgroot.conf).
# sites/, AddOn/, config/ are writable by www-data; they are copied into a fresh root-only
# directory (cp -P copies symlinks as symlinks, special files as such — nothing is followed),
# Include paths to the live AddOn/config dirs are pointed at the copy, the config guard
# checks the copy, and only a clean copy replaces /run/apache2/cfg. Changes www-data makes
# afterwards have no effect until the next snapshot — no window between check and parse.
SNAP_DIR="/run/apache2/cfg"
SNAP_SRC="/run/apache2/cfg-src"   # same content in source form (archived)
_build_snapshot() {
    local _src="${1:-/etc/apache2}" _gl="${2:-config guard}"
    local _new="${SNAP_DIR}.new" _old="${SNAP_DIR}.old" _d _out
    local _snew="${SNAP_SRC}.new" _sold="${SNAP_SRC}.old"
    rm -rf -- "$_new" "$_old" "$_snew" "$_sold"
    # a hard link could point at a root-only file (the copy would carry its content);
    # normally fs.protected_hardlinks prevents creating one, this also covers other hosts
    _out="$(find "$_src/sites" "$_src/AddOn" "$_src/config" -type f -links +1 2>/dev/null | head -5)"
    if [ -n "$_out" ]; then
        printf '%s\n' "$_out" | while IFS= read -r _l; do log "${_gl}: $_l: hard links are not allowed here"; done
        return 1
    fi
    # size limit: the copy lives in /run (memory); a huge file must not fill it
    if [ "$(du -sk "$_src/sites" "$_src/AddOn" "$_src/config" 2>/dev/null | awk '{s+=$1} END {print s+0}')" -gt 20480 ]; then
        log "${_gl}: sites/, AddOn/ and config/ exceed 20 MB together — not accepted"
        return 1
    fi
    mkdir -m 0700 "$_new" || return 1
    for _d in sites AddOn config; do
        if [ -d "$_src/$_d" ]; then
            cp -RP --preserve=mode "$_src/$_d" "$_new/$_d" 2>/dev/null || {
                log "${_gl}: $_d/ could not be copied — an entry there is not readable for root after the ownership fix (every file in sites/, AddOn/, config/ must work as www-data-owned; keys belong in /run/secrets)"
                rm -rf -- "$_new"; return 1; }
        else
            mkdir "$_new/$_d"
        fi
    done
    # only what the configuration actually includes stays in the copy: sites/*.conf
    # (top level) and the config files the macros include — everything else would be
    # unchecked content root could be pointed at
    find "$_new/sites" -mindepth 1 \( -type d -o ! -name '*.conf' \) -prune -exec rm -rf -- {} + 2>/dev/null
    find "$_new/config" -mindepth 1 ! -type d -print0 2>/dev/null | while IFS= read -r -d '' _f; do
        case "${_f#"$_new/config/"}" in
            extra-countries.conf) ;;
            oidc-clients/*/*) rm -rf -- "$_f" ;;
            oidc-clients/*.conf) ;;
            geolock/*/*/*) rm -rf -- "$_f" ;;
            geolock/*/*.conf) ;;
            *) rm -rf -- "$_f" ;;
        esac
    done
    # source form (before the Include rewrite) — what gets archived as last known good
    cp -a "$_new" "$_snew" 2>/dev/null || { rm -rf -- "$_new" "$_snew"; return 1; }
    find "$_new/AddOn" -type f -print0 2>/dev/null | xargs -0 -r sed -i -E \
        "s#^([[:space:]]*Include(Optional)?[[:space:]]+\"?)/etc/apache2/(AddOn|config)/#\\1${SNAP_DIR}/\\3/#I"
    if ! _out="$(GUARD_SITES="$_new/sites" GUARD_ADDON="$_new/AddOn" GUARD_CONFIG="$_new/config" \
                 GUARD_INCLUDE_ROOT="$SNAP_DIR" timeout 30 /usr/local/bin/proxy-config-guard.sh 2>&1)"; then
        printf '%s\n' "$_out" | head -20 | sed "s#${_new}#/etc/apache2#" \
            | while IFS= read -r _l; do log "${_gl}: $_l"; done
        rm -rf -- "$_new" "$_snew"
        return 1
    fi
    [ -d "$SNAP_DIR" ] && mv -T "$SNAP_DIR" "$_old"
    mv -T "$_new" "$SNAP_DIR" && rm -rf -- "$_old"
    [ -d "$SNAP_SRC" ] && mv -T "$SNAP_SRC" "$_sold"
    mv -T "$_snew" "$SNAP_SRC" && rm -rf -- "$_sold"
}

# ── Config guard — before root parses the configuration for the first time ────
# (LoadModule & co. would already act during the configtest below; fail closed)
# ── Last known good configuration ─────────────────────────────────────────────
# Every configuration that passed guard + configtest at start or reload is archived
# root-only in $LASTGOOD_DIR (config-<UTC time>-<content hash>.tar.gz, source form:
# sites/ AddOn/ config/ as Apache includes them) — only when it changed, the newest
# $LASTGOOD_KEEP are kept. If the current configuration is rejected at a later start
# (nightly restart, crash, recreate), the newest archive is unpacked and goes through
# the same guard + configtest instead of a crash loop — a broken edit must never take
# every site down. The state is signalled loudly: log, $DEGRADED_FLAG and the response
# header X-Proxy-Config-State (config-state.conf). The next successful reload returns
# to the current configuration. Older archives are for a manual rollback:
#   tar -xzf config-….tar.gz -C <directory that holds sites/ AddOn/ config/>
LASTGOOD_DIR="/var/lib/apache-proxy"
LASTGOOD_KEEP="${LASTGOOD_KEEP:-30}"
case "$LASTGOOD_KEEP" in
    ''|*[!0-9]*|0) log "WARNING: LASTGOOD_KEEP must be a positive number — using 30"; LASTGOOD_KEEP=30 ;;
esac
LASTGOOD_USED=""
DEGRADED_FLAG="/run/apache2/proxy-degraded"
_lastgood_list() { ls -1 "$LASTGOOD_DIR"/config-*.tar.gz 2>/dev/null | LC_ALL=C sort || true; }
_save_lastgood() {
    local _sum _last _tmp _name
    [ -d "$SNAP_SRC" ] || return 0
    if ! { mkdir -p "$LASTGOOD_DIR" && chmod 0700 "$LASTGOOD_DIR"; }; then
        log "WARNING: could not archive the configuration ($LASTGOOD_DIR not writable)"; return 0
    fi
    rm -f -- "$LASTGOOD_DIR"/.tmp-*.tar.gz
    _sum="$(cd "$SNAP_SRC" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-12)" || true
    _last="$(_lastgood_list | tail -n 1)"
    # unchanged since the newest archive (restart, key rotation): nothing to keep
    case "$_last" in *"-${_sum}.tar.gz") return 0 ;; esac
    _name="config-$(date -u +%Y-%m-%dT%H-%M-%SZ)-${_sum}.tar.gz"
    _tmp="$LASTGOOD_DIR/.tmp-$$.tar.gz"
    if tar -C "$SNAP_SRC" -czf "$_tmp" sites AddOn config 2>/dev/null && chmod 0600 "$_tmp" \
       && sync "$_tmp" && mv -f -- "$_tmp" "$LASTGOOD_DIR/$_name"; then
        log "Configuration archived as last known good: $_name"
        _lastgood_list | head -n -"$LASTGOOD_KEEP" | while IFS= read -r _f; do rm -f -- "$_f"; done || true
    else
        rm -f -- "$_tmp"
        log "WARNING: could not archive the configuration"
    fi
    return 0
}
_restore_lastgood() {
    local _last _x="/run/apache2/lastgood-src" _rc=0
    _last="$(_lastgood_list | tail -n 1)"
    [ -n "$_last" ] || return 1
    LASTGOOD_USED="$(basename "$_last")"
    rm -rf -- "$_x" && mkdir -m 0700 "$_x" || return 1
    if tar -C "$_x" -xzf "$_last" 2>/dev/null; then
        _build_snapshot "$_x" "config guard (last known good)" || _rc=1
    else
        log "config guard (last known good): ${LASTGOOD_USED} could not be unpacked"
        _rc=1
    fi
    rm -rf -- "$_x"
    return "$_rc"
}

# ── Config guard + configtest — before root parses the configuration ──────────
# (LoadModule & co. would already act during the configtest; fail closed)
rm -f -- "$DEGRADED_FLAG"
log "Testing Apache configuration..."
_start_reject=""
if ! _build_snapshot; then
    _start_reject="config guard rejected the configuration in sites/, AddOn/ or config/ (see above)"
elif ! apache2ctl configtest; then
    _start_reject="Apache config test failed — check your site configs and env vars"
fi
if [ -z "$_start_reject" ]; then
    _save_lastgood
elif _restore_lastgood && apache2ctl configtest >/dev/null 2>&1; then
    _lg_saved="${LASTGOOD_USED:-unknown}"
    printf 'current configuration rejected at start %s; running last known good configuration %s\n' \
        "$(date -u +%FT%TZ)" "$_lg_saved" > "$DEGRADED_FLAG"
    chmod 0644 "$DEGRADED_FLAG"
    log "ERROR: ${_start_reject}"
    log "ERROR: STARTING WITH THE LAST KNOWN GOOD CONFIGURATION (${_lg_saved}) — fix the configuration, then request a reload."
else
    die "${_start_reject} — no usable last known good configuration"
fi

# ── ACME: obtain real cert after Apache starts ────────────────────────────────
# The self-signed placeholder above lets Apache start; now request the real
# cert in the background.  The 10 s delay gives Apache time to become ready.
if [[ -n "${ACME_EMAIL:-}" ]]; then
    (_drop_secrets; sleep 10 && /usr/local/bin/acme-init.sh) &
fi

# ── Initialer Statuslauf (Hintergrund) ───────────────────────────────────────
# Damit /run/apache-proxy/status.tab nicht erst nach dem ersten Cron-Minutentakt
# existiert. 25 s Verzoegerung gibt Apache Zeit, erreichbar zu werden.
if [ -x /usr/local/bin/status-probe.sh ]; then
    (_drop_secrets; sleep 25 && /usr/local/bin/status-probe.sh) &
fi

log "Starting Apache..."
# ── Reload listener (root background process) ─────────────────────────────────
# www-data cannot signal PID 1 directly (no-new-privileges prevents sudo/setuid).
# A root process started here survives exec and handles the reload on behalf of www-data.
#
# Reload strategy (admin GUI):
#   1. Keycloak redirect-URI sync (same as on container start) so that newly added
#      OIDC vhosts can log in without a container restart.
#   2. configtest — on failure nothing is reloaded; Apache keeps the running config.
#   3. apache2ctl -k graceful — open connections (SSE/MCP, WebSockets) keep running.
#   4. Verify Apache answers; only if it does not, fall back to a full container
#      restart (TERM, then KILL). Graceful requires cap_add KILL: without it the
#      root master cannot signal the www-data mod_cgid daemon and blocks in waitpid().
#
# We use a touch-file instead of a named FIFO so that the Lua writer (admin.lua)
# never blocks — a FIFO open blocks when no reader is present (e.g. listener is
# still processing a previous reload), which would freeze Apache workers and
# make the admin UI completely unresponsive.
RELOAD_TRIGGER="/run/apache-proxy/reload-requested"
# The admin UI asks root for certificates of a new domain via this file (it tests
# the configuration itself, as www-data with -D ADMIN_CONFIGTEST).
SSL_TRIGGER="/run/apache-proxy/ssl-prepare-requested"
mkdir -p /run/apache-proxy
# Dir is root-owned but group-writable by www-data: admin.lua (www-data worker)
# creates the trigger via the group bit, while root (the owner) can delete it.
# This works without CAP_DAC_OVERRIDE, which the hardened prod container drops —
# a www-data-owned dir would make root's rm below fail with EACCES and, under
# set -e, crash-loop the container on every reload.
chown root:www-data /run/apache-proxy
chmod 0770 /run/apache-proxy
rm -rf -- "$RELOAD_TRIGGER" "$SSL_TRIGGER" 2>/dev/null || true
# _ssl_prepare — link certificates for all domains; for a new placeholder with ACME
# configured, request the Let's Encrypt certificate in the background (acme-init.sh
# reloads Apache itself once the certificate is there).
_ssl_prepare() {
    _link_ssl_all
    # placeholder created now or by an earlier configtest of the admin UI
    if [[ -f "$PRIV_DIR/acme-pending" ]]; then
        rm -f "$PRIV_DIR/acme-pending"
        [[ -f /etc/apache2/conf-runtime/acme.env ]] || return 0   # no ACME configured
        log "SSL: requesting Let's Encrypt certificate for new domain(s)"
        ( . /etc/apache2/conf-runtime/acme.env && /usr/local/bin/acme-init.sh ) \
            >> /var/log/apache2/acme-renew.log 2>&1 &
    fi
}
(
  set +e
  trap 'exit 0' TERM
  # Only the Keycloak redirect-URI sync needs a secret here (service account,
  # or the admin password as legacy fallback).
  _drop_secrets KEYCLOAK_API_CLIENT_SECRET KEYCLOAK_ADMIN_PASS
  _SSL_QUIET=1
  while true; do
    if [ -e "$SSL_TRIGGER" ] || [ -L "$SSL_TRIGGER" ]; then
      _plain=0; [ -f "$SSL_TRIGGER" ] && [ ! -L "$SSL_TRIGGER" ] && _plain=1
      rm -rf -- "$SSL_TRIGGER"
      [ "$_plain" = 1 ] && _ssl_prepare     # only a plain file is a request
    fi
    if [ -f "$RELOAD_TRIGGER" ]; then
      rm -f "$RELOAD_TRIGGER"
      APID=$(pgrep -o -x apache2 2>/dev/null) || { sleep 1; continue; }
      # 2 s grace so Apache can flush the HTTP response first
      sleep 2
      log "Reload requested — syncing Keycloak redirect URIs"
      _kc_register_redirect_uris || log "WARNING: Keycloak redirect URI sync failed (continuing)"
      _ssl_prepare
      # same preparation as at container start (ownership of the volumes): a reload
      # must reject what a restart would reject — the running config stays active
      _fix_owner "/etc/apache2/config" "config/" quiet
      _fix_owner "/etc/apache2/AddOn"  "AddOn/"  quiet
      _fix_owner "/etc/apache2/sites"  "sites/"  quiet
      # fresh checked snapshot — the only thing configtest and graceful will parse
      if ! _build_snapshot; then
        log "ERROR: config guard rejected the configuration — reload skipped, Apache keeps running with the previous config"
        sleep 1; continue
      fi
      if ! timeout 60 apache2ctl configtest >/dev/null 2>&1; then
        log "ERROR: configtest failed — reload skipped, Apache keeps running with the previous config"
        apache2ctl configtest 2>&1 | grep -v AH02800 | tail -5
        sleep 1; continue
      fi
      # the reload parses the current configuration: the degraded marker goes now
      # (config-state.conf drops the header with this very graceful)
      rm -f -- "$DEGRADED_FLAG"
      if apache2ctl -k graceful >/dev/null 2>&1; then
        # Old children may still answer for a moment: wait, then require 3 consecutive OKs
        sleep 3
        _ok=0
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
          if curl -fso /dev/null --max-time 2 http://localhost/; then
            _ok=$((_ok + 1)); [ "$_ok" -ge 3 ] && break
          else
            _ok=0
          fi
          sleep 1
        done
        if [ "$_ok" -ge 3 ] && kill -0 "$APID" 2>/dev/null; then
          log "Graceful reload OK (master PID ${APID} unchanged)"
          _save_lastgood
          sleep 1; continue
        fi
        log "WARNING: Apache not answering after graceful reload — falling back to full restart"
      else
        log "WARNING: apache2ctl -k graceful failed — falling back to full restart"
      fi
      kill -TERM "$APID" 2>/dev/null || true
      # Wait up to 5 s for clean shutdown; WebSocket workers may not stop on TERM
      for _ in 1 2 3 4 5; do
        sleep 1
        kill -0 "$APID" 2>/dev/null || break
      done
      # SIGKILL master + any orphaned workers so the container restarts promptly
      kill -0 "$APID" 2>/dev/null && kill -KILL "$APID" 2>/dev/null || true
      pkill -KILL -x apache2 2>/dev/null || true
    fi
    sleep 1
  done
) &
# ── Secret hygiene before Apache starts ──────────────────────────────────────
# All configs are rendered now. Files with secrets: root only; the few files
# www-data needs at runtime: root:www-data 0640.
for f in /etc/apache2/conf-runtime/oidc-passphrase.conf /etc/apache2/conf-runtime/oidc-passphrase.key \
         /etc/apache2/conf-runtime/redis-auth.conf /etc/apache2/conf-runtime/oidc-client-*.conf; do
    [ -f "$f" ] && chown root:root "$f" && chmod 0600 "$f"
done
if [ -f /etc/apache2/conf-runtime/geolock-pin.hash ]; then
    chmod 0640 /etc/apache2/conf-runtime/geolock-pin.hash
    chown root:www-data /etc/apache2/conf-runtime/geolock-pin.hash
fi
# geolock.lua counts failed PINs here; the directory itself is root-only
# (chmod before chown: without CAP_FOWNER root may only chmod its own files)
[ -f /etc/apache2/conf-runtime/geolock.lock ] || printf '0' > /etc/apache2/conf-runtime/geolock.lock
chmod 0600 /etc/apache2/conf-runtime/geolock.lock
chown www-data:www-data /etc/apache2/conf-runtime/geolock.lock
# Background helpers (reload listener, probes) were started above and keep
# their environment; Apache master/workers/CGI must not see any secret.
for v in $(compgen -e); do
    case "$v" in
        *_FILE) ;;
        *SECRET*|*PASSWORD|*PASS|*PASSPHRASE|*_PIN|*LICENSE_KEY) unset "$v" ;;
    esac
done
exec "$@"
