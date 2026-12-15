#!/bin/bash
# Integration test runner for secure-reverse-proxy
# Usage: ./tests/run-tests.sh [image-name]
# Default image: secure-reverse-proxy:test

set -eu
# Note: pipefail is intentionally NOT set here.
# Many tests use:  run ... 2>&1 | grep -q "pattern"
# grep -q exits immediately on first match, giving docker run a SIGPIPE (exit 141).
# With pipefail the pipeline exit would be 141 even though grep found the pattern.
# Without pipefail the exit status is grep's exit code (0=found, 1=not found).

IMAGE="${1:-secure-reverse-proxy:test}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PASS=0
FAIL=0

pass() { echo "  PASS: $*"; ((PASS++)) || true; }
fail() { echo "  FAIL: $*"; ((FAIL++)) || true; }

# Standard env + volume mounts used by most tests
BASE_ARGS=(
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro"
    -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro"
    -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro"
    -v "$SCRIPT_DIR/conf-enabled/zz-lua-test.conf:/etc/apache2/conf-enabled/zz-lua-test.conf:ro"
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/realms/master/.well-known/openid-configuration
    -e OIDC_CLIENT_ID=Proxy
    -e OIDC_CLIENT_SECRET=test-secret-not-real
    -e OIDC_CRYPTO_PASSPHRASE=test-passphrase-not-real
    -e OIDC_COOKIE_DOMAIN=test.example.com
    -e REDIS_HOST=127.0.0.1
    -e INTERNAL_NETWORKS=10.0.0.0/8
    -e TOC_TITLE=Test-Inhaltsverzeichnis
)

run() { docker run --rm "${BASE_ARGS[@]}" "$IMAGE" "$@"; }

echo "============================================"
echo "secure-reverse-proxy integration tests"
echo "Image: $IMAGE"
echo "============================================"


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 1: Apache config syntax
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[1] Apache configtest with all VHost macro types"
if run apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
    pass "apache2ctl configtest: Syntax OK"
else
    fail "apache2ctl configtest failed"
    run apache2ctl configtest 2>&1 || true
fi

echo ""
echo "[1b] AddOn snippets are included by exact name only (no backups)"
# tests/AddOn/test.example.com/monitor.preconfig.bak-regression contains an
# invalid directive; it must not appear in the include list.
if run apache2ctl -t -D DUMP_INCLUDES 2>&1 | grep -q "monitor.preconfig.bak-regression"; then
    fail "AddOn backup file was included — macros must use <site>.preconfig/.postconfig, not a glob"
elif run apache2ctl -t -D DUMP_INCLUDES 2>&1 | grep -q "AddOn/test.example.com/monitor.preconfig"; then
    pass "monitor.preconfig included, monitor.preconfig.bak-regression ignored"
else
    fail "monitor.preconfig not found in DUMP_INCLUDES"
fi

echo ""
echo "[2] Apache configtest with empty sites-enabled"
EMPTY_DIR=$(mktemp -d)
if docker run --rm \
    -v "$EMPTY_DIR:/etc/apache2/sites:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x \
    -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
    pass "configtest OK with empty sites-enabled"
else
    fail "configtest failed with empty sites-enabled"
fi
rm -rf "$EMPTY_DIR"


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 2: Required env var validation
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[3] Entrypoint rejects missing OIDC_PROVIDER_METADATA_URL"
if docker run --rm \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x -e OIDC_COOKIE_DOMAIN=x \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "OIDC_PROVIDER_METADATA_URL is required"; then
    pass "Missing OIDC_PROVIDER_METADATA_URL is rejected"
else
    fail "Missing OIDC_PROVIDER_METADATA_URL was not caught"
fi

echo ""
echo "[4] Entrypoint rejects missing OIDC_CLIENT_SECRET"
if docker run --rm \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CRYPTO_PASSPHRASE=x -e OIDC_COOKIE_DOMAIN=x \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "OIDC_CLIENT_SECRET is required"; then
    pass "Missing OIDC_CLIENT_SECRET is rejected"
else
    fail "Missing OIDC_CLIENT_SECRET was not caught"
fi

echo ""
echo "[5] Entrypoint accepts missing OIDC_CRYPTO_PASSPHRASE (auto-generates key)"
if docker run --rm \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
    -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_COOKIE_DOMAIN=test.example.com \
    "$IMAGE" sh -c "grep -q 'OIDCCryptoPassphrase' /etc/apache2/conf-runtime/oidc-passphrase.conf && echo OK" \
    2>&1 | grep -q "OK"; then
    pass "Auto-generated passphrase written to oidc-passphrase.conf"
else
    fail "Passphrase not auto-generated when OIDC_CRYPTO_PASSPHRASE is unset"
fi

echo ""
echo "[6] Entrypoint rejects missing OIDC_COOKIE_DOMAIN"
if docker run --rm \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "OIDC_COOKIE_DOMAIN is required"; then
    pass "Missing OIDC_COOKIE_DOMAIN is rejected"
else
    fail "Missing OIDC_COOKIE_DOMAIN was not caught"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 3: INTERNAL_NETWORKS CIDR validation
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[7] Entrypoint rejects invalid CIDR in INTERNAL_NETWORKS"
if docker run --rm \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
    -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x -e OIDC_COOKIE_DOMAIN=test.example.com \
    -e INTERNAL_NETWORKS="not-a-cidr,10.0.0.0/8" \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "Invalid CIDR"; then
    pass "Invalid CIDR 'not-a-cidr' is rejected"
else
    fail "Invalid CIDR was not caught"
fi

echo ""
echo "[8] Entrypoint accepts valid multi-CIDR list"
if docker run --rm "${BASE_ARGS[@]}" \
    -e INTERNAL_NETWORKS="10.0.0.0/8,192.168.0.0/16,172.16.0.0/12" \
    "$IMAGE" apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
    pass "Multiple valid CIDRs accepted"
else
    fail "Valid CIDR list was rejected"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 4: TOC page (toc.lua)
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[9] toc.lua is present in image at /var/www/html/toc.lua"
if run sh -c "test -f /var/www/html/toc.lua && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "toc.lua exists in image"
else
    fail "toc.lua missing from image"
fi

echo ""
echo "[10] toc.lua is valid Lua syntax"
if run sh -c "luac -p /var/www/html/toc.lua && echo LUA_OK" 2>&1 | grep -q "LUA_OK"; then
    pass "toc.lua passes Lua syntax check"
else
    fail "toc.lua has Lua syntax errors"
    run sh -c "luac -p /var/www/html/toc.lua" 2>&1 || true
fi

echo ""
echo "[11] mod_lua is enabled in Apache"
if run sh -c "apache2ctl -M 2>/dev/null | grep -q lua_module && echo MOD_LUA" 2>&1 | grep -q "MOD_LUA"; then
    pass "mod_lua is enabled"
else
    fail "mod_lua is not enabled"
fi

echo ""
echo "[12] TableFilter JS library is present"
if run sh -c "test -f /var/www/res/tablefilter/dist/tablefilter/tablefilter.js && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "tablefilter.js exists in image"
else
    fail "tablefilter.js missing from image"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 5: Logout animation page
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[13] Logout help page index.html is present"
if run sh -c "test -f /var/www/help/index.html && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "help/index.html exists in image"
else
    fail "help/index.html missing from image"
fi

echo ""
echo "[14] help4_terminal.js is generated from template on startup"
if run sh -c "test -f /var/www/help/js/help4_terminal.js && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "help4_terminal.js generated from template"
else
    fail "help4_terminal.js not generated (template substitution failed?)"
fi

echo ""
echo "[15] help4_terminal.js contains correct OIDC_COOKIE_DOMAIN (not raw placeholder)"
if run sh -c "grep -q 'test.example.com' /var/www/help/js/help4_terminal.js && echo DOMAIN_OK" 2>&1 | grep -q "DOMAIN_OK"; then
    pass "OIDC_COOKIE_DOMAIN substituted correctly in help4_terminal.js"
else
    fail "OIDC_COOKIE_DOMAIN not substituted in help4_terminal.js"
    run sh -c "grep 'redirect' /var/www/help/js/help4_terminal.js" 2>&1 || true
fi

echo ""
echo "[16] help4_terminal.js does not contain raw \${OIDC_COOKIE_DOMAIN} placeholder"
if run sh -c "grep -q '\${OIDC_COOKIE_DOMAIN}' /var/www/help/js/help4_terminal.js 2>/dev/null && echo RAW || echo CLEAN" 2>&1 | grep -q "CLEAN"; then
    pass "No raw template placeholders left in help4_terminal.js"
else
    fail "Raw placeholder \${OIDC_COOKIE_DOMAIN} still present in help4_terminal.js"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 6: CGI env-dump script
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[17] CGI script echo.pl is present and executable"
if run sh -c "test -x /var/www/cgi/echo.pl && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "cgi/echo.pl exists and is executable"
else
    fail "cgi/echo.pl missing or not executable"
fi

echo ""
echo "[18] mod_cgid is enabled in Apache"
if run sh -c "apache2ctl -M 2>/dev/null | grep -q cgid_module && echo MOD_CGID" 2>&1 | grep -q "MOD_CGID"; then
    pass "mod_cgid is enabled"
else
    fail "mod_cgid is not enabled"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 7: OIDC crypto passphrase rotation
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[19] rotate-oidc-key.sh is present and executable"
if run sh -c "test -x /usr/local/bin/rotate-oidc-key.sh && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "rotate-oidc-key.sh exists and is executable"
else
    fail "rotate-oidc-key.sh missing or not executable"
fi

echo ""
echo "[20] oidc-passphrase.conf is generated by entrypoint"
if run sh -c "test -f /etc/apache2/conf-runtime/oidc-passphrase.conf && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "oidc-passphrase.conf generated at startup"
else
    fail "oidc-passphrase.conf not generated (entrypoint bug?)"
fi

echo ""
echo "[21] oidc-passphrase.conf contains OIDCCryptoPassphrase directive"
if run sh -c "grep -q 'OIDCCryptoPassphrase' /etc/apache2/conf-runtime/oidc-passphrase.conf && echo OK" 2>&1 | grep -q "OK"; then
    pass "oidc-passphrase.conf has OIDCCryptoPassphrase directive"
else
    fail "oidc-passphrase.conf missing OIDCCryptoPassphrase directive"
    run sh -c "cat /etc/apache2/conf-runtime/oidc-passphrase.conf" 2>&1 || true
fi

echo ""
echo "[22] oidc-passphrase.conf uses provided OIDC_CRYPTO_PASSPHRASE when set"
if run sh -c "grep -q 'test-passphrase-not-real' /etc/apache2/conf-runtime/oidc-passphrase.conf && echo OK" 2>&1 | grep -q "OK"; then
    pass "Provided OIDC_CRYPTO_PASSPHRASE written to oidc-passphrase.conf"
else
    fail "Provided OIDC_CRYPTO_PASSPHRASE not found in oidc-passphrase.conf"
fi

echo ""
echo "[23] rotate-oidc-key.sh updates oidc-passphrase.conf with new key"
# rotate-oidc-key.sh ends with kill -TERM 1 (container restart).
# --init makes tini PID 1 so the test sh is not PID 1.
# trap 'true' TERM lets the test sh survive the SIGTERM propagated by tini.
# mod_auth_openidc < 2.4.14 (Debian 12 ships 2.4.12.x) accepts only one passphrase;
# rotation writes the new single key (re-auth required for sessions with old key).
if docker run --rm --init "${BASE_ARGS[@]}" "$IMAGE" sh -c "
    trap 'true' TERM
    /usr/local/bin/rotate-oidc-key.sh >/dev/null 2>&1 || true
    grep -q 'OIDCCryptoPassphrase' /etc/apache2/conf-runtime/oidc-passphrase.conf && echo UPDATED
" 2>&1 | grep -q "UPDATED"; then
    pass "rotate-oidc-key.sh writes new OIDCCryptoPassphrase after rotation"
else
    fail "rotate-oidc-key.sh did not update oidc-passphrase.conf"
    docker run --rm "${BASE_ARGS[@]}" "$IMAGE" sh -c "cat /etc/apache2/conf-runtime/oidc-passphrase.conf" 2>&1 || true
fi

echo ""
echo "[24] cron.d entry for rotate-oidc-key is installed"
if run sh -c "test -f /etc/cron.d/rotate-oidc-key && echo FOUND" 2>&1 | grep -q "FOUND"; then
    pass "/etc/cron.d/rotate-oidc-key installed"
else
    fail "/etc/cron.d/rotate-oidc-key missing"
fi


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 8: Real startup behaviour
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[25] Container stays running with default APACHE_SERVER_NAME"
START_CID="$(docker run -d --rm \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
    -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
    -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x \
    -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com \
    -e REDIS_HOST=127.0.0.1 \
    "$IMAGE")"
sleep 2
if [ "$(docker inspect -f '{{.State.Running}}' "$START_CID" 2>/dev/null || echo false)" = "true" ]; then
    pass "Container starts and stays running"
else
    fail "Container did not stay running"
    docker logs "$START_CID" 2>&1 || true
fi

echo ""
echo "[26] Startup logs do not contain AH00558 when APACHE_SERVER_NAME is unset"
if docker logs "$START_CID" 2>&1 | grep -q "AH00558"; then
    fail "AH00558 still present in startup logs"
    docker logs "$START_CID" 2>&1 || true
else
    pass "No AH00558 warning in startup logs"
fi

docker rm -f "$START_CID" >/dev/null 2>&1 || true

echo ""
echo "[27] Compose-like capabilities allow clean cgid startup"
CAP_CID="$(docker run -d --rm \
    --cap-drop ALL \
    --cap-add CHOWN \
    --cap-add KILL \
    --cap-add NET_BIND_SERVICE \
    --cap-add SETGID \
    --cap-add SETUID \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
    -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
    -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x \
    -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com \
    -e REDIS_HOST=127.0.0.1 \
    "$IMAGE")"
sleep 2
if docker logs "$CAP_CID" 2>&1 | grep -Eq 'AH01238|AH01243|AH02156'; then
    fail "Compose-like startup still logs cgid/setgid errors"
    docker logs "$CAP_CID" 2>&1 || true
else
    pass "Compose-like startup is free of cgid/setgid errors"
fi

echo ""
echo "[27b] Graceful reload with compose-like capabilities keeps serving"
# Without CAP_KILL the root master cannot signal the www-data mod_cgid daemon,
# blocks in waitpid() and stops serving entirely (regression 2026-10-30).
sleep 8
docker exec "$CAP_CID" apache2ctl -k graceful >/dev/null 2>&1 || true
GRACE_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if docker exec "$CAP_CID" curl -so /dev/null --max-time 2 http://localhost/ 2>/dev/null; then GRACE_OK=1; fi
done
if [ "$GRACE_OK" = 1 ] && docker exec "$CAP_CID" curl -so /dev/null --max-time 2 http://localhost/; then
    pass "Apache answers after graceful reload"
else
    fail "Apache stopped answering after graceful reload (missing CAP_KILL?)"
fi

echo ""
echo "[27d] Admin-GUI configtest runs as www-data with -D ADMIN_CONFIGTEST"
# The secret includes are root-only (0600). The admin UI tests the configuration as
# www-data and skips exactly those includes (regression 2026-11-07: every admin change failed).
if docker exec -u www-data "$CAP_CID" timeout 60 apache2ctl -t -D ADMIN_CONFIGTEST 2>&1 | grep -q "Syntax OK"; then
    pass "configtest as www-data with -D ADMIN_CONFIGTEST: Syntax OK"
else
    fail "configtest as www-data with -D ADMIN_CONFIGTEST failed"
    docker exec -u www-data "$CAP_CID" apache2ctl -t -D ADMIN_CONFIGTEST 2>&1 | tail -5 || true
fi
if docker exec -u www-data "$CAP_CID" cat /etc/apache2/conf-runtime/oidc-passphrase.conf >/dev/null 2>&1 \
   || docker exec -u www-data "$CAP_CID" cat /etc/apache2/conf-runtime/oidc-client-default.conf >/dev/null 2>&1; then
    fail "www-data can read a secret include"
else
    pass "secret includes stay unreadable for www-data"
fi

echo ""
echo "[27g] no secret in readable files; secrets included in the real (root) configuration"
MACRO_SECRET="$(docker exec "$CAP_CID" sh -c "grep -ciE '^[[:space:]]*OIDCClientSecret' /etc/apache2/macro/40-secure-oidc.conf /etc/apache2/conf-runtime/iam-admin-oidc.conf | awk -F: '{s+=\$2} END {print s}'" 2>/dev/null || true)"
PERMS="$(docker exec "$CAP_CID" stat -c '%a %U' /etc/apache2/macro/40-secure-oidc.conf /etc/apache2/conf-runtime/iam-admin-oidc.conf /etc/apache2/conf-runtime/oidc-client-default.conf 2>/dev/null | tr '\n' ' ')"
INCL="$(docker exec "$CAP_CID" apache2ctl -t -D DUMP_INCLUDES 2>/dev/null | grep -cE 'oidc-client-default.conf|oidc-passphrase.conf|redis-auth.conf' || true)"
if [ "${MACRO_SECRET:-1}" = 0 ] && [ "$PERMS" = "644 root 644 root 600 root " ] && [ "${INCL:-0}" -ge 3 ]; then
    pass "macro/iam include readable without secrets (644), client secret root-only (600), secret includes active for root"
else
    fail "secret placement wrong (macro hits: $MACRO_SECRET, perms: $PERMS, secret includes in root config: $INCL)"
fi

echo ""
echo "[27e] a site file including a root-only file is rejected and leaks nothing"
LEAK_SITES=$(mktemp -d)
cp "$SCRIPT_DIR/sites-enabled/"*.conf "$LEAK_SITES/"
chmod -R a+rwX "$LEAK_SITES"
LEAK_CID="$(docker run -d --rm \
    --cap-drop ALL --cap-add CHOWN --cap-add KILL --cap-add NET_BIND_SERVICE \
    --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
    -v "$LEAK_SITES:/etc/apache2/sites" \
    -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com -e REDIS_HOST=127.0.0.1 \
    "$IMAGE")"
sleep 8
docker exec -u www-data "$LEAK_CID" sh -c 'echo "Include /etc/shadow" > /etc/apache2/sites/zz-leak.conf' 2>/dev/null || true
GUARD_OUT="$(docker exec -u www-data "$LEAK_CID" /usr/local/bin/proxy-config-guard.sh 2>&1 || true)"
CT_OUT="$(docker exec -u www-data "$LEAK_CID" apache2ctl -t -D ADMIN_CONFIGTEST 2>&1 || true)"
MPID_L1="$(docker exec "$LEAK_CID" pgrep -o -x apache2 2>/dev/null || true)"
docker exec -u www-data "$LEAK_CID" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 8
REJECTED="$(docker logs "$LEAK_CID" 2>&1 | grep -c 'config guard rejected' || true)"
MPID_L2="$(docker exec "$LEAK_CID" pgrep -o -x apache2 2>/dev/null || true)"
if echo "$GUARD_OUT" | grep -q "zz-leak.conf:1:" \
   && ! echo "$CT_OUT" | grep -q "root:" && [ "${REJECTED:-0}" -ge 1 ] \
   && [ -n "$MPID_L1" ] && [ "$MPID_L1" = "$MPID_L2" ]; then
    pass "guard rejects it, www-data configtest shows no content, reload refused, Apache keeps running"
else
    fail "Include of a root-only file not handled (guard: $(echo "$GUARD_OUT" | head -1), reload rejected: $REJECTED)"
    echo "$CT_OUT" | sed 's/root:[^ ]*/root:<cut>/g' | tail -3
fi
docker rm -f "$LEAK_CID" >/dev/null 2>&1 || true
# the container chowned the dir to www-data (uid 33) — remove its content from inside a container
docker run --rm --entrypoint sh -v "$LEAK_SITES:/x" "$IMAGE" -c 'rm -rf /x/* /x/.[!.]*' >/dev/null 2>&1 || true
rm -rf "$LEAK_SITES" 2>/dev/null || true

echo ""
echo "[27f] a planted symlink as certificate request changes nothing"
KEY=/etc/apache2/conf-runtime/oidc-passphrase.key
SUM_BEFORE="$(docker exec "$CAP_CID" sh -c "stat -c '%a %U %G' $KEY; md5sum < $KEY")"
docker exec -u www-data "$CAP_CID" ln -s "$KEY" /run/apache-proxy/ssl-prepare-requested 2>/dev/null || true
sleep 4
SUM_AFTER="$(docker exec "$CAP_CID" sh -c "stat -c '%a %U %G' $KEY; md5sum < $KEY")"
LEFT="$(docker exec "$CAP_CID" sh -c 'ls -A /run/apache-proxy/ | grep -v status.tab' || true)"
if [ -n "$SUM_BEFORE" ] && [ "$SUM_BEFORE" = "$SUM_AFTER" ] && [ -z "$LEFT" ]; then
    pass "protected file unchanged, symlink request removed"
else
    fail "planted symlink changed something (unchanged: $([ "$SUM_BEFORE" = "$SUM_AFTER" ] && echo yes || echo NO), left: $LEFT)"
fi

echo ""
echo "[27h] root parses only the checked snapshot (log-rotation reload ignores later edits)"
SN_SITES=$(mktemp -d)
cp "$SCRIPT_DIR/sites-enabled/"*.conf "$SN_SITES/"
chmod -R a+rwX "$SN_SITES"
SN_CID="$(docker run -d --rm \
    --cap-drop ALL --cap-add CHOWN --cap-add KILL --cap-add NET_BIND_SERVICE \
    --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" -v "$SN_SITES:/etc/apache2/sites" \
    -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com -e REDIS_HOST=127.0.0.1 \
    "$IMAGE")"
sleep 8
docker exec -u www-data "$SN_CID" sh -c 'echo "Use VHost_Proxy snaptest test.example.com http://127.0.0.2:1/" > /etc/apache2/sites/zz-snap.conf' 2>/dev/null || true
# log rotation: USR1 to the master = graceful restart, re-reads the configuration
docker exec "$SN_CID" sh -c 'kill -USR1 $(pgrep -o -x apache2)' 2>/dev/null || true
sleep 4
SN_AFTER_USR1="$(docker exec "$SN_CID" apache2ctl -S 2>/dev/null | grep -c 'snaptest.test.example.com' || true)"
SN_SNAP_PERM="$(docker exec "$SN_CID" stat -c '%a %U' /run/apache2/cfg 2>/dev/null || true)"
docker exec -u www-data "$SN_CID" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 12
SN_AFTER_RELOAD="$(docker exec "$SN_CID" apache2ctl -S 2>/dev/null | grep -c 'snaptest.test.example.com' || true)"
if [ "${SN_AFTER_USR1:-1}" = 0 ] && [ "${SN_AFTER_RELOAD:-0}" -ge 1 ] && [ "$SN_SNAP_PERM" = "700 root" ]; then
    pass "edit invisible after USR1, active after the checked reload; snapshot root-only (700)"
else
    fail "snapshot semantics broken (after USR1: $SN_AFTER_USR1, after reload: $SN_AFTER_RELOAD, perms: $SN_SNAP_PERM)"
fi
docker rm -f "$SN_CID" >/dev/null 2>&1 || true
docker run --rm --entrypoint sh -v "$SN_SITES:/x" "$IMAGE" -c 'rm -rf /x/* /x/.[!.]*' >/dev/null 2>&1 || true
rm -rf "$SN_SITES" 2>/dev/null || true

echo ""
echo "[27c] Admin-GUI reload trigger reloads gracefully (no container restart)"
MPID_BEFORE="$(docker exec "$CAP_CID" pgrep -o -x apache2 2>/dev/null || true)"
docker exec "$CAP_CID" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 12
MPID_AFTER="$(docker exec "$CAP_CID" pgrep -o -x apache2 2>/dev/null || true)"
if [ -n "$MPID_BEFORE" ] && [ "$MPID_BEFORE" = "$MPID_AFTER" ] \
   && docker exec "$CAP_CID" curl -so /dev/null --max-time 2 http://localhost/ \
   && docker logs "$CAP_CID" 2>&1 | grep -q "Graceful reload OK"; then
    pass "Reload trigger handled gracefully (master PID ${MPID_AFTER} unchanged)"
else
    fail "Reload trigger did not reload gracefully (before=${MPID_BEFORE} after=${MPID_AFTER})"
    docker logs "$CAP_CID" 2>&1 | tail -20 || true
fi

docker rm -f "$CAP_CID" >/dev/null 2>&1 || true


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 9: active-ssl certificate resolution
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[28] active-ssl symlink points to ssl/ volume when no letsencrypt cert exists"
if run sh -c "readlink /run/apache2/active-ssl/test.example.com/cert.pem" 2>&1 \
        | grep -q "/etc/apache2/ssl/test.example.com/cert.pem"; then
    pass "active-ssl/test.example.com/cert.pem → ssl/ volume"
else
    fail "active-ssl/test.example.com/cert.pem does not point to ssl/ volume"
fi

echo ""
echo "[29] active-ssl symlink prefers letsencrypt over ssl/ volume"
if docker run --rm \
        -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" \
        -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
        -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
        -v "$SCRIPT_DIR/letsencrypt:/etc/letsencrypt:ro" \
        -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/realms/master/.well-known/openid-configuration \
        -e OIDC_CLIENT_SECRET=test-secret-not-real \
        -e OIDC_CRYPTO_PASSPHRASE=test-passphrase-not-real \
        -e OIDC_COOKIE_DOMAIN=test.example.com \
        -e REDIS_HOST=127.0.0.1 \
        -e INTERNAL_NETWORKS=10.0.0.0/8 \
        "$IMAGE" sh -c "readlink /run/apache2/active-ssl/test.example.com/cert.pem" 2>&1 \
        | grep -q "/etc/letsencrypt/live/"; then
    pass "active-ssl/test.example.com/cert.pem → letsencrypt when LE cert present"
else
    fail "active-ssl/test.example.com/cert.pem does not prefer letsencrypt over ssl/"
fi

echo ""
echo "[30] self-signed placeholder created when ACME_EMAIL set and no cert in ssl/"
EMPTY_SSL_DIR="$(mktemp -d)"
if docker run --rm \
        -v "$EMPTY_SSL_DIR:/etc/apache2/ssl:ro" \
        -v "$SCRIPT_DIR/sites-enabled:/etc/apache2/sites:ro" \
        -v "$SCRIPT_DIR/AddOn:/etc/apache2/AddOn:ro" \
        -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/realms/master/.well-known/openid-configuration \
        -e OIDC_CLIENT_SECRET=test-secret-not-real \
        -e OIDC_CRYPTO_PASSPHRASE=test-passphrase-not-real \
        -e OIDC_COOKIE_DOMAIN=test.example.com \
        -e REDIS_HOST=127.0.0.1 \
        -e INTERNAL_NETWORKS=10.0.0.0/8 \
        -e ACME_EMAIL=test@example.com \
        "$IMAGE" sh -c "test -f /run/apache2/active-ssl/test.example.com/cert.pem && echo SELFSIGNED" 2>&1 \
        | grep -q "SELFSIGNED"; then
    pass "Self-signed placeholder created for test.example.com"
else
    fail "Self-signed placeholder not created when ACME_EMAIL set and no ssl/ cert"
fi
rm -rf "$EMPTY_SSL_DIR"


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 10: acme-init.sh behavior
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[31] acme-init.sh exits 0 when ACME_EMAIL not set"
if docker run --rm \
        --entrypoint /usr/local/bin/acme-init.sh \
        "$IMAGE" 2>&1 | grep -q "ACME_EMAIL not set"; then
    pass "acme-init.sh skips cleanly when ACME_EMAIL not set"
else
    fail "acme-init.sh did not skip when ACME_EMAIL not set"
fi

echo ""
echo "[32] acme-init.sh exits 0 when no domains found in conf files"
EMPTY_SITES_DIR="$(mktemp -d)"
if docker run --rm \
        --entrypoint /usr/local/bin/acme-init.sh \
        -v "$EMPTY_SITES_DIR:/etc/apache2/sites:ro" \
        -v "$EMPTY_SITES_DIR:/etc/apache2/sites-admin:ro" \
        -e ACME_EMAIL=test@example.com \
        "$IMAGE" 2>&1 | grep -q "No domains found"; then
    pass "acme-init.sh skips cleanly when no domains found"
else
    fail "acme-init.sh did not skip when no domains found"
fi
rm -rf "$EMPTY_SITES_DIR"


# ══════════════════════════════════════════════════════════════════════════════
# GROUP 10: Lua module integration — syntax, lfs availability, deadlock check
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[33] admin.lua is valid Lua syntax"
if run sh -c "luac -p /var/www/html/admin.lua && echo LUA_OK" 2>&1 | grep -q "LUA_OK"; then
    pass "admin.lua passes Lua syntax check"
else
    fail "admin.lua has Lua syntax errors"
    run sh -c "luac -p /var/www/html/admin.lua" 2>&1 || true
fi

echo ""
echo "[34] admin-kc.lua is valid Lua syntax"
if run sh -c "luac -p /var/www/html/admin-kc.lua && echo LUA_OK" 2>&1 | grep -q "LUA_OK"; then
    pass "admin-kc.lua passes Lua syntax check"
else
    fail "admin-kc.lua has Lua syntax errors"
    run sh -c "luac -p /var/www/html/admin-kc.lua" 2>&1 || true
fi

echo ""
echo "[35] lua-filesystem available and lfs.dir() replaces popen('ls') for conf scanning"
if run sh -c "lua5.4 -e \"
  local ok, lfs = pcall(require, 'lfs')
  if not ok then io.write('LFS_MISSING'); os.exit(1) end
  local n = 0
  pcall(function()
    for f in lfs.dir('/etc/apache2/sites') do
      if f:match('%.conf$') then n = n + 1 end
    end
  end)
  io.write('LFS_SCAN_OK_' .. n)
\" && echo" 2>&1 | grep -q "LFS_SCAN_OK"; then
    pass "lfs.dir() available and scans sites/ (no popen fork needed)"
else
    fail "lua-filesystem missing or lfs.dir() failed — popen fallback would be used"
fi

echo ""
echo "[36] No zombie Apache workers after first Lua request (LuaScope server deadlock check)"
LUA_CID="$(docker run -d -p 0:80 "${BASE_ARGS[@]}" "$IMAGE")"
LUA_PORT="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "80/tcp") 0).HostPort}}' \
    "$LUA_CID" 2>/dev/null || echo "")"
# Wait for Apache to be up (health check: curl http://localhost/ returns non-5xx)
_lua_up=0
for _i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if docker exec "$LUA_CID" curl -sf --max-time 1 http://localhost/ -o /dev/null 2>/dev/null; then
        _lua_up=1; break
    fi
done
if [ -n "$LUA_PORT" ] && [ "$_lua_up" -eq 1 ]; then
    # Hit the unprotected Lua vhost — forces mod_lua to initialise LuaScope server state
    # including _scan_conf_dirs() (lfs.dir). A popen-based deadlock would leave workers as zombies.
    ZOMBIES_BEFORE="$(docker exec "$LUA_CID" ps aux 2>/dev/null | { grep -c '<defunct>' || true; })"
    curl -sf --max-time 5 "http://localhost:${LUA_PORT}/" \
        -H "Host: lua-test.test.example.com" -o /dev/null 2>/dev/null || true
    sleep 3
    ZOMBIES_AFTER="$(docker exec "$LUA_CID" ps aux 2>/dev/null | { grep -c '<defunct>' || true; })"
    if [ "$ZOMBIES_AFTER" -le "$ZOMBIES_BEFORE" ]; then
        pass "No new zombie workers after Lua request — lfs.dir init is deadlock-free"
    else
        fail "Found $((ZOMBIES_AFTER - ZOMBIES_BEFORE)) new zombie worker(s) after Lua init — possible lfs.dir deadlock"
        docker exec "$LUA_CID" ps aux 2>/dev/null || true
    fi
else
    fail "Container or Apache did not start within 10s for Lua zombie test"
    docker logs "$LUA_CID" 2>&1 | tail -10 || true
fi
echo ""
echo "[36b] TOC top bar links to the Keycloak account page (derived from OIDC_PROVIDER_METADATA_URL)"
# Render the page directly: output() builds the full HTML from the environment.
if run sh -c "cd /tmp && lua5.4 -e \"dofile([[/var/www/html/toc.lua]]); io.write(output([[test.example.com]], [[T]]))\"" 2>&1 \
      | grep -q 'class="topbar-account" href="https://iam.example.com/realms/master/account/"'; then
    pass "TOC shows the account/password link"
else
    fail "TOC account/password link missing or wrong"
fi
docker rm -f "$LUA_CID" >/dev/null 2>&1 || true


# ══════════════════════════════════════════════════════════════════════════════
# GROUP: shipped example configurations
# ══════════════════════════════════════════════════════════════════════════════
# The documented examples must start as they are. No certificates are mounted:
# the entrypoint has to create a temporary self-signed certificate per domain.

REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
EX_DIR=$(mktemp -d)
mkdir -p "$EX_DIR/example" "$EX_DIR/keycloak" "$EX_DIR/setup"
cp "$REPO_DIR/conf/sites-available/example.conf" "$EX_DIR/example/example.com.conf"
sed -n "/<<'SITEEOF'/,/^SITEEOF/p" "$REPO_DIR/examples/keycloak/prepare.sh" | sed '1d;$d' \
    > "$EX_DIR/keycloak/127.0.0.1.nip.io.conf"
sed -n '/<<SITEEOF/,/^SITEEOF/p' "$REPO_DIR/scripts/setup.sh" | sed '1d;$d' \
    | sed 's/\${DOMAIN}/example.org/g; s/\${ADMIN_USER}/alice/g' > "$EX_DIR/setup/example.org.conf"
chmod -R a+rX "$EX_DIR"

for ex in example:example.com keycloak:127.0.0.1.nip.io setup:example.org; do
    name="${ex%%:*}"; dom="${ex#*:}"
    echo ""
    echo "[38-$name] shipped example ($name) passes configtest and creates the frame vhosts"
    if [ ! -s "$EX_DIR/$name/$dom.conf" ]; then
        fail "example $name could not be extracted"
        continue
    fi
    EX_OUT="$(docker run --rm \
        -v "$EX_DIR/$name:/etc/apache2/sites:ro" \
        -e OIDC_PROVIDER_METADATA_URL="https://idp.$dom/realms/master/.well-known/openid-configuration" \
        -e OIDC_CLIENT_ID=Proxy -e OIDC_CLIENT_SECRET=test-secret-not-real \
        -e OIDC_CRYPTO_PASSPHRASE=test-passphrase-not-real -e OIDC_COOKIE_DOMAIN="$dom" \
        -e REDIS_HOST=127.0.0.1 \
        "$IMAGE" sh -c 'apache2ctl -t 2>&1; apache2ctl -S 2>/dev/null' 2>&1 || true)"
    missing=""
    for v in toc logout admin geolock; do
        echo "$EX_OUT" | grep -q "namevhost $v.$dom " || missing="$missing $v"
    done
    if echo "$EX_OUT" | grep -q "Syntax OK" && [ -z "$missing" ]; then
        pass "example $name: Syntax OK, toc/logout/admin/geolock present"
    else
        fail "example $name: configtest failed or frame vhosts missing:$missing"
        echo "$EX_OUT" | grep -vE "AH00558" | tail -5
    fi
done
rm -rf "$EX_DIR" 2>/dev/null || true

echo ""
echo "[39] domain without certificate gets a self-signed placeholder (no failed start)"
NOCERT_DIR=$(mktemp -d)
printf "USE Domain_Init nocert.example.net www 'alice'\nUSE Domain_Final nocert.example.net www\n" \
    > "$NOCERT_DIR/nocert.example.net.conf"
chmod -R a+rX "$NOCERT_DIR"
NC_OUT="$(docker run --rm -v "$NOCERT_DIR:/etc/apache2/sites:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://idp.example.net/realms/master/.well-known/openid-configuration \
    -e OIDC_CLIENT_ID=Proxy -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=nocert.example.net -e REDIS_HOST=127.0.0.1 \
    "$IMAGE" sh -c 'apache2ctl -t 2>&1; stat -c "%a" /run/apache2/active-ssl/nocert.example.net/key.pem' 2>&1 || true)"
if echo "$NC_OUT" | grep -q "Syntax OK" && echo "$NC_OUT" | grep -q "self-signed placeholder" \
   && echo "$NC_OUT" | grep -qx "600"; then
    pass "placeholder certificate created (key 0600), configtest OK"
else
    fail "no placeholder certificate or configtest failed"
    echo "$NC_OUT" | tail -5
fi
rm -rf "$NOCERT_DIR" 2>/dev/null || true


echo ""
echo "[40] config guard: every forbidden case found, allowed ones untouched"
GC_DIR=$(mktemp -d)
cp -r "$SCRIPT_DIR/guard-cases/bad" "$SCRIPT_DIR/guard-cases/good" "$GC_DIR/"
ln -s /etc/shadow "$GC_DIR/bad/sites/link.conf"
chmod -R a+rX "$GC_DIR"
EXPECT_BAD="$(cat "$SCRIPT_DIR/guard-cases/EXPECTED_BAD")"
guard_in() {   # $1 = bad|good
    docker run --rm --entrypoint /usr/local/bin/proxy-config-guard.sh -v "$GC_DIR:/g:ro" \
        -e GUARD_SITES=/g/$1/sites -e GUARD_ADDON=/g/$1/AddOn -e GUARD_CONFIG=/g/$1/config "$IMAGE" 2>&1
}
GOT_BAD="$(guard_in bad | grep -c 'not allowed\|must be\|only ' || true)"
GOOD_OUT="$(guard_in good; echo "rc=$?")"
if [ "$GOT_BAD" = "$EXPECT_BAD" ] && [ "$GOOD_OUT" = "rc=0" ]; then
    pass "guard: $GOT_BAD/$EXPECT_BAD forbidden cases reported, allowed files clean"
else
    fail "guard: $GOT_BAD/$EXPECT_BAD forbidden cases reported; allowed files: $GOOD_OUT"
    guard_in bad | head -50 | sed 's#^/g/##'
fi
rm -rf "$GC_DIR" 2>/dev/null || true

echo ""
echo "[41] start with a forbidden directive is refused (fail closed)"
GS_DIR=$(mktemp -d)
cp "$SCRIPT_DIR/sites-enabled/"*.conf "$GS_DIR/"
printf "ErrorLog \"|/bin/true\"\n" > "$GS_DIR/zz-evil.conf"
chmod -R a+rX "$GS_DIR"
GS_OUT="$(timeout 60 docker run --rm \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" -v "$GS_DIR:/etc/apache2/sites:ro" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com -e REDIS_HOST=127.0.0.1 \
    "$IMAGE" apache2ctl -t 2>&1; echo "rc=$?")"
if echo "$GS_OUT" | grep -q "zz-evil.conf:1:" && echo "$GS_OUT" | grep -q "config guard rejected" && echo "$GS_OUT" | tail -1 | grep -qv "rc=0"; then
    pass "container start refused with the guard's finding"
else
    fail "container started with a forbidden directive"
    echo "$GS_OUT" | tail -3
fi
rm -rf "$GS_DIR" 2>/dev/null || true

echo ""
echo "[42] no mod_info / mod_status, no internal server-info listener"
# The entrypoint logs to stdout before running the command, so only the
# marked result line is evaluated.
MODS="$(docker run --rm "${BASE_ARGS[@]}" "$IMAGE" sh -c 'echo "GUARD42 $(apache2ctl -M 2>/dev/null | grep -cE "info_module|status_module") $(grep -c "127.0.0.1:81" /etc/apache2/ports.conf)"' 2>/dev/null | grep '^GUARD42 ' | tail -1)"
if [ "$MODS" = "GUARD42 0 0" ]; then
    pass "mod_info and mod_status not loaded, port 81 not configured"
else
    fail "server-info/status still possible (modules, listen: $MODS)"
fi

# ══════════════════════════════════════════════════════════════════════════════
# Summary
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[43] Robust start: reload rejects what a restart would reject, start falls back to the last known good config"
# Reproduces the outage pattern: a root-only directory under config/ is accepted by a
# reload without ownership fix but breaks the next start (chown -R www-data + root
# without CAP_DAC_OVERRIDE cannot copy it into the snapshot).
RB_DIR=$(mktemp -d)
mkdir -p "$RB_DIR/sites" "$RB_DIR/AddOn" "$RB_DIR/config"
cp "$SCRIPT_DIR/sites-enabled/"*.conf "$RB_DIR/sites/"
cp -R "$SCRIPT_DIR/AddOn/." "$RB_DIR/AddOn/"
chmod -R a+rwX "$RB_DIR"
RB_NAME="srp-robust-$$"
docker run -d --name "$RB_NAME" \
    --cap-drop ALL --cap-add CHOWN --cap-add KILL --cap-add NET_BIND_SERVICE \
    --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
    -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" -v "$RB_DIR/sites:/etc/apache2/sites" \
    -v "$RB_DIR/AddOn:/etc/apache2/AddOn" -v "$RB_DIR/config:/etc/apache2/config" \
    -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
    -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
    -e OIDC_COOKIE_DOMAIN=test.example.com -e REDIS_HOST=127.0.0.1 \
    "$IMAGE" >/dev/null
sleep 10
rb_up() { docker exec "$RB_NAME" curl -so /dev/null --max-time 3 http://localhost/ 2>/dev/null; }
rb_state() { docker exec "$RB_NAME" sh -c 'curl -sI --max-time 3 http://localhost/ | grep -ci "^X-Proxy-Config-State: last-known-good"' 2>/dev/null || true; }

# [43a] stale pid files of a previous run must not stop the next start
docker exec "$RB_NAME" sh -c 'echo 1 > /run/rsyslogd.pid; echo 1 > /run/crond.pid' 2>/dev/null || true
RB_T0="$(date -u +%FT%TZ)"
docker restart -t 10 "$RB_NAME" >/dev/null 2>&1 || true
sleep 10
if [ "$(docker inspect -f '{{.State.Running}}' "$RB_NAME" 2>/dev/null)" = "true" ] && rb_up \
   && ! docker logs --since "$RB_T0" "$RB_NAME" 2>&1 | grep -q "already exist"; then
    pass "[43a] restart with stale rsyslogd/crond pid files: Apache up"
else
    fail "[43a] restart with stale pid files failed"
    docker logs --since "$RB_T0" "$RB_NAME" 2>&1 | tail -15 || true
fi

# root-only entry under config/ (created by root with all capabilities, like on a host)
docker run --rm --entrypoint sh -v "$RB_DIR/config:/x" "$IMAGE" -c \
    'mkdir -m 0700 /x/rootonly && echo key > /x/rootonly/key.pem && chmod 0600 /x/rootonly/key.pem' >/dev/null 2>&1 || true

# [43b] reload: same preparation as a start -> rejected, running config stays
RB_PID1="$(docker exec "$RB_NAME" pgrep -o -x apache2 2>/dev/null || true)"
RB_T1="$(date -u +%FT%TZ)"
docker exec -u www-data "$RB_NAME" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 12
RB_PID2="$(docker exec "$RB_NAME" pgrep -o -x apache2 2>/dev/null || true)"
if [ -n "$RB_PID1" ] && [ "$RB_PID1" = "$RB_PID2" ] && rb_up \
   && docker logs --since "$RB_T1" "$RB_NAME" 2>&1 | grep -q "could not be copied" \
   && docker logs --since "$RB_T1" "$RB_NAME" 2>&1 | grep -q "reload skipped"; then
    pass "[43b] reload rejects the unreadable config/ entry, Apache keeps running (PID ${RB_PID2})"
else
    fail "[43b] reload did not reject the entry as a restart would (pid ${RB_PID1} -> ${RB_PID2})"
    docker logs --since "$RB_T1" "$RB_NAME" 2>&1 | tail -15 || true
fi

# [43c] restart with the broken config: last known good instead of a crash loop
RB_T2="$(date -u +%FT%TZ)"
docker restart -t 10 "$RB_NAME" >/dev/null 2>&1 || true
sleep 12
if [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$RB_NAME" 2>/dev/null)" = "true 0" ] && rb_up \
   && [ "$(rb_state)" = 1 ] \
   && docker logs --since "$RB_T2" "$RB_NAME" 2>&1 | grep -q "LAST KNOWN GOOD" \
   && docker exec "$RB_NAME" test -s /run/apache2/proxy-degraded; then
    pass "[43c] start with rejected config runs the last known good config (header + marker + log)"
else
    fail "[43c] no fallback to the last known good config"
    docker logs --since "$RB_T2" "$RB_NAME" 2>&1 | tail -20 || true
fi

# [43d] fixed config + reload: back to the current configuration, marker and header gone
docker run --rm --entrypoint sh -v "$RB_DIR/config:/x" "$IMAGE" -c 'rm -rf /x/rootonly' >/dev/null 2>&1 || true
RB_T3="$(date -u +%FT%TZ)"
docker exec -u www-data "$RB_NAME" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 12
if rb_up && [ "$(rb_state)" = 0 ] && ! docker exec "$RB_NAME" test -e /run/apache2/proxy-degraded \
   && docker logs --since "$RB_T3" "$RB_NAME" 2>&1 | grep -q "Graceful reload OK"; then
    pass "[43d] after the fix a reload leaves the degraded state"
else
    fail "[43d] degraded state not cleared by the reload"
    docker logs --since "$RB_T3" "$RB_NAME" 2>&1 | tail -15 || true
fi

# [43e] key rotation reloads gracefully instead of restarting the container
RB_START="$(docker inspect -f '{{.State.StartedAt}}' "$RB_NAME" 2>/dev/null)"
RB_PID3="$(docker exec "$RB_NAME" pgrep -o -x apache2 2>/dev/null || true)"
RB_KEY1="$(docker exec "$RB_NAME" md5sum /etc/apache2/conf-runtime/oidc-passphrase.conf 2>/dev/null | cut -c1-32)"
RB_T4="$(date -u +%FT%TZ)"
docker exec "$RB_NAME" /usr/local/bin/rotate-oidc-key.sh >/dev/null 2>&1 || true
sleep 14
RB_KEY2="$(docker exec "$RB_NAME" md5sum /etc/apache2/conf-runtime/oidc-passphrase.conf 2>/dev/null | cut -c1-32)"
if [ "$(docker inspect -f '{{.State.StartedAt}}' "$RB_NAME" 2>/dev/null)" = "$RB_START" ] \
   && [ "$(docker exec "$RB_NAME" pgrep -o -x apache2 2>/dev/null || true)" = "$RB_PID3" ] \
   && [ -n "$RB_KEY1" ] && [ "$RB_KEY1" != "$RB_KEY2" ] && rb_up \
   && docker logs --since "$RB_T4" "$RB_NAME" 2>&1 | grep -q "Graceful reload OK"; then
    pass "[43e] OIDC key rotation applied by graceful reload (no container restart)"
else
    fail "[43e] key rotation still restarts the container or did not reload"
    docker logs --since "$RB_T4" "$RB_NAME" 2>&1 | tail -15 || true
fi

docker rm -f "$RB_NAME" >/dev/null 2>&1 || true
docker run --rm --entrypoint sh -v "$RB_DIR:/x" "$IMAGE" -c 'rm -rf /x/* /x/.[!.]*' >/dev/null 2>&1 || true
rm -rf "$RB_DIR" 2>/dev/null || true

echo ""
echo "[44] last known good archives: volume, only on change, retention, recreate, guard"
LG_DIR=$(mktemp -d)
mkdir -p "$LG_DIR/sites" "$LG_DIR/AddOn" "$LG_DIR/config"
cp "$SCRIPT_DIR/sites-enabled/"*.conf "$LG_DIR/sites/"
cp -R "$SCRIPT_DIR/AddOn/." "$LG_DIR/AddOn/"
chmod -R a+rwX "$LG_DIR"
LG_NAME="srp-lg-$$"
LG_VOL="srp-lg-$$"
LG_ENV="LG_UNUSED=1"
docker volume create "$LG_VOL" >/dev/null
lg_run() {
    docker rm -f "$LG_NAME" >/dev/null 2>&1 || true
    docker run -d --name "$LG_NAME" \
        --cap-drop ALL --cap-add CHOWN --cap-add KILL --cap-add NET_BIND_SERVICE \
        --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
        -v "$SCRIPT_DIR/ssl:/etc/apache2/ssl:ro" -v "$LG_DIR/sites:/etc/apache2/sites" \
        -v "$LG_DIR/AddOn:/etc/apache2/AddOn" -v "$LG_DIR/config:/etc/apache2/config" \
        -v "$LG_VOL:/var/lib/apache-proxy" -e "$LG_ENV" \
        -e OIDC_PROVIDER_METADATA_URL=https://iam.example.com/.well-known/openid-configuration \
        -e OIDC_CLIENT_SECRET=x -e OIDC_CRYPTO_PASSPHRASE=x \
        -e OIDC_COOKIE_DOMAIN=test.example.com -e REDIS_HOST=127.0.0.1 \
        "$IMAGE" >/dev/null
    sleep 12
}
# helper container on the volume (as root, like the host)
lg_vol() { docker run --rm --entrypoint sh -v "$LG_VOL:/x" -v "$LG_DIR:/src" "$IMAGE" -c "$1" 2>/dev/null; }
lg_count() { lg_vol 'ls /x/config-*.tar.gz 2>/dev/null | wc -l' | tr -d ' '; }
lg_state() { docker exec "$LG_NAME" sh -c 'curl -sI --max-time 3 http://localhost/ | grep -ci "^X-Proxy-Config-State: last-known-good"' 2>/dev/null || true; }

# [44a] the image declares the state directory as a volume
if docker image inspect -f '{{json .Config.Volumes}}' "$IMAGE" 2>/dev/null | grep -q '"/var/lib/apache-proxy"'; then
    pass "[44a] /var/lib/apache-proxy is a volume of the image"
else
    fail "[44a] /var/lib/apache-proxy is not declared as a volume"
fi

# [44b] first good start: one archive, flat in the volume, root-only, source form
lg_run
LG_B="$(lg_vol 'cd /x && f=$(ls config-*.tar.gz) && set -- $f && [ $# = 1 ] && case "$1" in config-????-??-??T??-??-??Z-????????????.tar.gz) ;; *) exit 1;; esac && [ "$(stat -c %a "$1")" = 600 ] && [ "$(stat -c %a /x)" = 700 ] && tar -tzf "$1" | grep -q "^sites/" && tar -tzf "$1" | grep -q "^AddOn/" && tar -tzf "$1" | grep -q "^config/" && ! tar -xzOf "$1" | grep -q "/run/apache2/cfg" && echo OK')"
if [ "$LG_B" = OK ]; then
    pass "[44b] one archive config-<time>-<hash>.tar.gz (0600, dir 0700) with sites/ AddOn/ config/ in source form"
else
    fail "[44b] archive missing or wrong format"
    lg_vol 'ls -la /x' || true
fi

# [44c] unchanged config (restart) -> no new archive; changed config (reload) -> new archive
docker restart -t 10 "$LG_NAME" >/dev/null 2>&1 || true
sleep 12
LG_C1="$(lg_count)"
docker run --rm --entrypoint sh -v "$LG_DIR/AddOn:/x" "$IMAGE" -c \
    'd=$(ls -d /x/*/ | head -1) && echo "# archive test" > "${d}zz-archive-test.preconfig" && chmod 0666 "${d}zz-archive-test.preconfig"' >/dev/null 2>&1 || true
LG_T="$(date -u +%FT%TZ)"
docker exec -u www-data "$LG_NAME" touch /run/apache-proxy/reload-requested 2>/dev/null || true
sleep 14
LG_C2="$(lg_count)"
if [ "$LG_C1" = 1 ] && [ "$LG_C2" = 2 ] && docker logs --since "$LG_T" "$LG_NAME" 2>&1 | grep -q "Configuration archived"; then
    pass "[44c] restart without change keeps 1 archive, reload with change adds one"
else
    fail "[44c] archive count after restart/reload: ${LG_C1}/${LG_C2} (expected 1/2)"
    docker logs --since "$LG_T" "$LG_NAME" 2>&1 | tail -10 || true
fi

# [44d] retention: only the newest LASTGOOD_KEEP archives stay
lg_vol 'for d in 01 02 03; do : > /x/config-2000-01-${d}T00-00-00Z-000000000000.tar.gz; done' >/dev/null || true
docker run --rm --entrypoint sh -v "$LG_DIR/AddOn:/x" "$IMAGE" -c \
    'f=$(ls /x/*/zz-archive-test.preconfig | head -1) && echo "# archive test 2" > "$f"' >/dev/null 2>&1 || true
LG_ENV="LASTGOOD_KEEP=2"
lg_run
LG_ENV="LG_UNUSED=1"
LG_D="$(lg_count)"
if [ "$LG_D" = 2 ] && [ -z "$(lg_vol 'ls /x | grep 2000-01')" ]; then
    pass "[44d] LASTGOOD_KEEP=2 keeps the 2 newest archives, older ones removed"
else
    fail "[44d] retention: ${LG_D} archives (expected 2)"
    lg_vol 'ls -la /x' || true
fi

# [44e] NEW container (recreate) with a rejected config starts with the newest archive
docker rm -f "$LG_NAME" >/dev/null 2>&1 || true
docker run --rm --entrypoint sh -v "$LG_DIR/sites:/x" "$IMAGE" -c \
    'printf "ErrorLog \"|/bin/true\"\n" > /x/zz-evil.conf && chmod 0666 /x/zz-evil.conf' >/dev/null 2>&1 || true
lg_run
if [ "$(docker inspect -f '{{.State.Running}}' "$LG_NAME" 2>/dev/null)" = "true" ] && [ "$(lg_state)" = 1 ] \
   && docker logs "$LG_NAME" 2>&1 | grep -q "LAST KNOWN GOOD CONFIGURATION (config-" \
   && [ "$(lg_count)" = 2 ]; then
    pass "[44e] recreated container with a rejected config runs the newest archive (no new archive)"
else
    fail "[44e] recreated container did not use the newest archive"
    docker logs "$LG_NAME" 2>&1 | tail -15 || true
fi

# [44f] newest archive rejected by this image's guard -> not used, no fallback to older ones
docker rm -f "$LG_NAME" >/dev/null 2>&1 || true
lg_vol 'cd /x && f=$(ls config-*.tar.gz | sort | tail -1) && mkdir /tmp/u && tar -C /tmp/u -xzf "$f" && s=$(ls /tmp/u/sites/*.conf | head -1) && printf "ErrorLog \"|/bin/true\"\n" >> "$s" && tar -C /tmp/u -czf "$f" sites AddOn config' >/dev/null || true
lg_run
if [ "$(docker inspect -f '{{.State.Running}}' "$LG_NAME" 2>/dev/null)" = "false" ] \
   && docker logs "$LG_NAME" 2>&1 | grep -q "config guard (last known good)" \
   && docker logs "$LG_NAME" 2>&1 | grep -q "no usable last known good"; then
    pass "[44f] newest archive rejected by the current guard is not used, start refused"
else
    fail "[44f] an archive the guard rejects was used or the start did not fail"
    docker logs "$LG_NAME" 2>&1 | tail -15 || true
fi

# [44g] unreadable (truncated) archive -> start refused
docker rm -f "$LG_NAME" >/dev/null 2>&1 || true
lg_vol 'cd /x && f=$(ls config-*.tar.gz | sort | tail -1) && : > "$f"' >/dev/null || true
lg_run
if [ "$(docker inspect -f '{{.State.Running}}' "$LG_NAME" 2>/dev/null)" = "false" ] \
   && docker logs "$LG_NAME" 2>&1 | grep -q "could not be unpacked"; then
    pass "[44g] truncated archive is not used, start refused"
else
    fail "[44g] truncated archive not handled"
    docker logs "$LG_NAME" 2>&1 | tail -10 || true
fi

docker rm -f "$LG_NAME" >/dev/null 2>&1 || true
docker volume rm "$LG_VOL" >/dev/null 2>&1 || true
docker run --rm --entrypoint sh -v "$LG_DIR:/x" "$IMAGE" -c 'rm -rf /x/* /x/.[!.]*' >/dev/null 2>&1 || true
rm -rf "$LG_DIR" 2>/dev/null || true

# ══════════════════════════════════════════════════════════════════════════════
# GROUP: central OIDC callback (OIDC_CALLBACK_HOST)
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[45] OIDC_CALLBACK_HOST: invalid or colliding values are rejected"
run_cb() { docker run --rm "${BASE_ARGS[@]}" -e OIDC_CALLBACK_HOST="$1" "$IMAGE" true 2>&1; }
if run_cb admin | grep -q "collides with a built-in vhost" && run_cb 'Auth!' | grep -q "not a valid host label"; then
    pass "[45] OIDC_CALLBACK_HOST=admin and 'Auth!' rejected"
else
    fail "[45] invalid OIDC_CALLBACK_HOST accepted"
fi

# curl <cid> <host> <path>  ->  "<status> <location>" from inside the container
cb_req() { docker exec "$1" curl -sk -o /dev/null --max-time 5 -w '%{http_code} %{redirect_url}' \
    --resolve "$2:443:127.0.0.1" "https://$2$3" 2>/dev/null || true; }
cb_wait() { for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do sleep 1
    docker exec "$1" curl -sf --max-time 1 http://localhost/ -o /dev/null 2>/dev/null && return 0; done; return 1; }

CB_CID="$(docker run -d "${BASE_ARGS[@]}" -e OIDC_CALLBACK_HOST=auth "$IMAGE")"
if cb_wait "$CB_CID"; then
    echo ""
    echo "[45b] central mode: callback vhost exists, Define set"
    if docker exec "$CB_CID" apache2ctl -S 2>/dev/null | grep -q "auth.test.example.com" \
       && docker exec "$CB_CID" grep -q "Define OIDC_CENTRAL_CALLBACK" /etc/apache2/conf-runtime/oidc-callback.conf; then
        pass "[45b] auth.test.example.com defined, OIDC_CENTRAL_CALLBACK set"
    else
        fail "[45b] callback vhost or Define missing"
    fi

    echo ""
    echo "[45c] central mode: /protected of a site goes to the callback host (query kept)"
    R="$(cb_req "$CB_CID" panel.test.example.com '/protected?logout=https%3A%2F%2Ftoc.test.example.com%2F')"
    if [ "$R" = "302 https://auth.test.example.com/protected?logout=https%3A%2F%2Ftoc.test.example.com%2F" ]; then
        pass "[45c] panel/protected -> auth/protected"
    else
        fail "[45c] unexpected answer: $R"
    fi

    echo ""
    echo "[45d] central mode: callback host serves only /protected, rest -> TOC"
    R="$(cb_req "$CB_CID" auth.test.example.com /irgendwas)"
    if [ "$R" = "302 https://toc.test.example.com/" ]; then
        pass "[45d] auth/irgendwas -> toc"
    else
        fail "[45d] unexpected answer: $R"
    fi

    echo ""
    echo "[45e] central mode: admin keeps its own callback (no redirect to the callback host)"
    R="$(cb_req "$CB_CID" admin.test.example.com /protected)"
    case "$R" in
        *auth.test.example.com*) fail "[45e] admin/protected redirected: $R" ;;
        *) pass "[45e] admin/protected not redirected ($R)" ;;
    esac

    echo ""
    echo "[45f] central mode: admin UI configtest as www-data still OK"
    if docker exec -u www-data "$CB_CID" timeout 60 apache2ctl -t -D ADMIN_CONFIGTEST 2>&1 | grep -q "Syntax OK"; then
        pass "[45f] configtest as www-data: Syntax OK"
    else
        fail "[45f] configtest as www-data failed"
        docker exec -u www-data "$CB_CID" apache2ctl -t -D ADMIN_CONFIGTEST 2>&1 | tail -5 || true
    fi
else
    fail "[45b-f] container with OIDC_CALLBACK_HOST=auth did not come up"
    docker logs "$CB_CID" 2>&1 | tail -15 || true
fi
docker rm -f "$CB_CID" >/dev/null 2>&1 || true

echo ""
echo "[45g] default mode (no OIDC_CALLBACK_HOST): unchanged per-vhost callback"
CB_CID="$(docker run -d "${BASE_ARGS[@]}" "$IMAGE")"
if cb_wait "$CB_CID"; then
    R="$(cb_req "$CB_CID" panel.test.example.com /protected)"
    if ! docker exec "$CB_CID" apache2ctl -S 2>/dev/null | grep -q "auth.test.example.com" \
       && ! docker exec "$CB_CID" grep -q "OIDC_CENTRAL_CALLBACK" /etc/apache2/conf-runtime/oidc-callback.conf \
       && [ "${R#*auth.test.example.com}" = "$R" ]; then
        pass "[45g] no callback vhost, panel/protected not redirected ($R)"
    else
        fail "[45g] default mode changed: $R"
    fi
else
    fail "[45g] container in default mode did not come up"
    docker logs "$CB_CID" 2>&1 | tail -15 || true
fi
docker rm -f "$CB_CID" >/dev/null 2>&1 || true

# ══════════════════════════════════════════════════════════════════════════════
# GROUP: Keycloak changes confirmed by the admin (KEYCLOAK_REDIRECT_SYNC, OIDC_ADMIN_SCOPE)
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "[46] KEYCLOAK_REDIRECT_SYNC: invalid value rejected"
if docker run --rm "${BASE_ARGS[@]}" -e KEYCLOAK_REDIRECT_SYNC=yes "$IMAGE" true 2>&1 | grep -q "must be 'write' or 'check'"; then
    pass "[46] KEYCLOAK_REDIRECT_SYNC=yes rejected"
else
    fail "[46] invalid KEYCLOAK_REDIRECT_SYNC accepted"
fi

echo ""
echo "[46b] check mode: starts without credentials, writes the (empty) missing list, IdP unreachable is reported"
KC_CID="$(docker run -d "${BASE_ARGS[@]}" -e KEYCLOAK_REDIRECT_SYNC=check \
    -e OIDC_ADMIN_SCOPE="openid email kc-admin-api" "$IMAGE")"
if cb_wait "$KC_CID"; then
    L="$(docker logs "$KC_CID" 2>&1)"
    if docker exec "$KC_CID" test -f /run/apache-proxy/kc-redirects-missing.txt \
       && grep -q "not checkable" <<<"$L" && ! grep -q "admin login failed" <<<"$L" \
       && ! grep -q "WARNING using KEYCLOAK_ADMIN_USER" <<<"$L"; then
        pass "[46b] check mode without credentials, list file present"
    else
        fail "[46b] check mode behaviour unexpected"
        grep -i keycloak <<<"$L" | tail -5 || true
    fi

    echo ""
    echo "[46c] OIDC_ADMIN_SCOPE is used for the admin vhost only"
    if docker exec "$KC_CID" grep -Eq 'OIDCScope +"openid email kc-admin-api"' /etc/apache2/macro/01-frame-domain.conf \
       && docker exec "$KC_CID" grep -Eq 'OIDCScope +"openid email"$' /etc/apache2/macro/40-secure-oidc.conf; then
        pass "[46c] admin scope substituted, default scope unchanged"
    else
        fail "[46c] scope substitution unexpected"
    fi

    echo ""
    echo "[46d] admin UI lists missing redirect URIs from the check file"
    docker exec "$KC_CID" sh -c 'printf "proxy-test.example.com https://new.test.example.com/protected\n" > /run/apache-proxy/kc-redirects-missing.txt; chmod 644 /run/apache-proxy/kc-redirects-missing.txt'
    if docker exec -u www-data "$KC_CID" lua5.4 -e '
        local f = io.open("/run/apache-proxy/kc-redirects-missing.txt"); local n = 0
        for line in f:lines() do if line:match("^(%S+)%s+(https://%S+)$") then n = n + 1 end end
        os.exit(n == 1 and 0 or 1)' 2>/dev/null; then
        pass "[46d] missing list readable by www-data and in the expected format"
    else
        fail "[46d] missing list not readable/parsable for www-data"
    fi
else
    fail "[46b-d] container in check mode did not come up"
    docker logs "$KC_CID" 2>&1 | tail -15 || true
fi
docker rm -f "$KC_CID" >/dev/null 2>&1 || true

echo ""
echo "[46e] admin-kc.lua builds the Admin REST API URL from a realm URL"
if docker run --rm "${BASE_ARGS[@]}" --entrypoint sh "$IMAGE" -c \
   'grep -q "gsub(\"/realms/\", \"/admin/realms/\", 1)" /var/www/html/admin-kc.lua' 2>/dev/null; then
    pass "[46e] admin-kc.lua normalises KEYCLOAK_ADMIN_URL"
else
    fail "[46e] admin-kc.lua does not normalise KEYCLOAK_ADMIN_URL"
fi

echo ""
echo "[47] X-Forwarded-Host is left to mod_proxy (no duplicate \"host, host\")"
if docker run --rm "${BASE_ARGS[@]}" --entrypoint sh "$IMAGE" -c \
   '! grep -q "RequestHeader set X-Forwarded-Host" /etc/apache2/macro/05-common.conf* && grep -q "RequestHeader unset X-Forwarded-Host" /etc/apache2/macro/05-common.conf*' 2>/dev/null; then
    pass "[47] macro does not set X-Forwarded-Host itself"
else
    fail "[47] macro sets X-Forwarded-Host (backends get it twice)"
fi

echo "[48] admin scripts do not run on the toc vhost, geolock rule is grouped, session cookies are stripped"
T48="$(docker run --rm "${BASE_ARGS[@]}" --entrypoint sh "$IMAGE" -c '
  M=/etc/apache2/macro
  grep -q "(?!toc" $M/01-frame-domain.conf* && echo toc-deny
  grep -q "preferred_username~(?i)^(\$(ADMINUSER))\\$" $M/01-frame-domain.conf.template && echo geolock-group
  [ "$(grep -c "Auth|IAM-Admin" $M/05-common.conf)" = 2 ] && echo cookie-strip
  for f in admin admin-kc geolock; do grep -q "Only run on the vhost" /var/www/html/$f.lua && echo guard-$f; done' 2>/dev/null | tr '\n' ' ')"
if [ "$T48" = "toc-deny geolock-group cookie-strip guard-admin guard-admin-kc guard-geolock " ]; then
    pass "[48] toc deny rule, grouped geolock rule, cookie strip and host guards present"
else
    fail "[48] missing: got '$T48'"
fi
T48B="$(docker run --rm --entrypoint sh "$IMAGE" -c 'cat > /tmp/h.lua <<EOF
apache2 = { OK = 0 }
local function req(host) return { method = "GET", hostname = host, headers_in = {}, subprocess_env = {}, out = {},
  puts = function(self, s) self.out[#self.out + 1] = s end, parseargs = function() return {}, {} end } end
for _, f in ipairs({ "admin", "admin-kc", "geolock" }) do
  dofile("/var/www/html/" .. f .. ".lua")
  local r = req("toc.example.com"); handle(r)
  io.write(f, "=", tostring(r.status), ":", table.concat(r.out), " ")
end
EOF
cd /tmp && lua5.4 h.lua' 2>&1 | tail -1)"
if [ "$T48B" = "admin=403:Forbidden admin-kc=403:Forbidden geolock=403:Forbidden " ]; then
    pass "[48b] admin.lua, admin-kc.lua and geolock.lua answer 403 on a foreign host"
else
    fail "[48b] scripts ran on a foreign host: $T48B"
fi

echo ""
echo "[49] status-probe: external check never falls back to internal DNS"
# Internal DNS pins the domain to a private IP (like an internal wildcard to the proxy).
PROBE_ARGS=(--add-host test.example.com:10.0.0.9 -e STATUS_MAXTIME=1)
probe_tab() {   # $1 = DoH URL template; prints status.tab
    docker run --rm "${BASE_ARGS[@]}" "${PROBE_ARGS[@]}" -e STATUS_DOH_URLS="$1" --entrypoint bash "$IMAGE" -c '
        printf "%s" "{\"Status\":0,\"Answer\":[{\"name\":\"test.example.com.\",\"type\":1,\"TTL\":60,\"data\":\"192.0.2.10\"}]}" > /tmp/doh-test.example.com.json
        /usr/local/bin/status-probe.sh; cat /run/apache-proxy/status.tab' 2>/dev/null
}
T49A="$(probe_tab 'file:///nonexistent-{name}.json')"
N49A="$(printf '%s\n' "$T49A" | grep -vc '^#' || true)"
U49A="$(printf '%s\n' "$T49A" | awk -F'\t' '!/^#/ && $3=="unknown" && $5=="noip"' | wc -l)"
if [ "$N49A" -gt 0 ] && [ "$U49A" = "$N49A" ]; then
    pass "[49a] no public IP -> all $N49A entries extern=unknown/noip (no probe via internal DNS)"
else
    fail "[49a] expected extern=unknown/noip for all entries: $(printf '%s\n' "$T49A" | head -4)"
fi
T49B="$(probe_tab 'file:///tmp/doh-{name}.json')"
if printf '%s\n' "$T49B" | head -1 | grep -q 'pub=test.example.com=192.0.2.10' \
   && ! printf '%s\n' "$T49B" | awk -F'\t' '!/^#/ {print $5}' | grep -q noip; then
    pass "[49b] public IP taken from DNS-over-HTTPS when internal DNS is private"
else
    fail "[49b] DoH fallback not used: $(printf '%s\n' "$T49B" | head -3)"
fi

echo ""
echo "[50] logout: post-logout target per domain unless OIDC_DEFAULT_LOGOUT_URL is set"
# Cookie domain differs from the site domain, so a fixed (cookie-domain) target is visible.
LO_ARGS=()
for a in "${BASE_ARGS[@]}"; do
    case "$a" in OIDC_COOKIE_DOMAIN=*|OIDC_DEFAULT_LOGOUT_URL=*) LO_ARGS+=("${a%%=*}=example.com") ;; *) LO_ARGS+=("$a") ;; esac
done
lo_run() {   # $@ = extra docker args; sets LO_R ("<status> <location>") and LO_ADMIN
    local cid
    LO_R=""; LO_ADMIN=""
    cid="$(docker run -d "${LO_ARGS[@]}" -e OIDC_CALLBACK_HOST=auth "$@" "$IMAGE")"
    if cb_wait "$cid"; then
        LO_R="$(cb_req "$cid" auth.test.example.com '/protected?logout=')"
        LO_ADMIN="$(docker exec "$cid" grep -h OIDCDefaultLoggedOutURL /etc/apache2/conf-runtime/iam-admin-oidc.conf 2>/dev/null || true)"
    else
        LO_R="container did not come up: $(docker logs "$cid" 2>&1 | tail -3)"
    fi
    docker rm -f "$cid" >/dev/null 2>&1 || true
}
lo_run
R50A="$LO_R"
if [ "$R50A" = "302 https://logout.test.example.com/help?text=Logout%20successful!" ]; then
    pass "[50a] unset: logout returns to logout.<site domain>"
else
    fail "[50a] unexpected answer: $R50A"
fi
if printf '%s' "$LO_ADMIN" | grep -q 'https://logout.example.com/help'; then
    pass "[50b] iam admin console keeps the cookie-domain target"
else
    fail "[50b] admin target: $LO_ADMIN"
fi
lo_run -e OIDC_DEFAULT_LOGOUT_URL=https://bye.test.example.com/fixed
R50C="$LO_R"
if [ "$R50C" = "302 https://bye.test.example.com/fixed" ]; then
    pass "[50c] set: fixed target used unchanged"
else
    fail "[50c] unexpected answer: $R50C"
fi

echo ""
echo "============================================"
echo "Results: $PASS passed, $FAIL failed"
echo "============================================"

[ "$FAIL" -eq 0 ]
