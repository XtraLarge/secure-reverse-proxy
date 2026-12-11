#!/bin/bash
# status-probe.sh — Hintergrund-Statusprüfer für den Reverse Proxy.
#
# Läuft minütlich via cron (root) im Container, entkoppelt vom Seitenaufruf.
# Prüft je echtem Reverse-Proxy-Eintrag (Use VHost_Proxy*; KEINE Aliase/Redirects,
# KEIN GeoLock) zwei unabhängige Dimensionen und schreibt das Ergebnis nach
# /run/apache-proxy/status.tab (tab-separiert, von toc.lua nur gelesen).
#
#   INTERN  = Backend gesund?  Probe über die eigene interne IP des Containers
#             -> greift der vorhandene interne Bypass (wie ein interner User)
#             -> erreicht das Backend.  KEIN neuer Allow/Bypass, keine Credentials.
#   EXTERN  = Funktioniert die Proxy-Konfiguration über den öffentlichen Pfad?
#             Probe wird über die *öffentliche* IP der Domain erzwungen
#             (immun gegen interne DNS-/etc-hosts-Pins), MIT Zertifikatsprüfung.
#             OIDC: korrekter 302->IdP = ok.  5xx/000/TLS-Fehler = kaputt.
#
# Sicherheit:
#   - Hostnamen werden strikt validiert (kein Shell-Injection über Conf-Zeilen).
#   - Es werden NUR Status-Codes ausgewertet, keine Response-Bodies gespeichert.
#   - Ausgabe liegt unter /run (nicht im DocumentRoot), Datei-Modus 640.
#   - flock verhindert überlappende Läufe; jede Probe hat ein hartes Timeout.

set -uo pipefail

OUTDIR=/run/apache-proxy
OUT="$OUTDIR/status.tab"
# Temp file in a root-only dir: /run/apache-proxy is writable by www-data, and a
# planted symlink there would redirect root's chown/chmod/write (see entrypoint.sh).
PRIV_DIR=/run/apache-proxy-private
mkdir -p -m 0700 "$PRIV_DIR" 2>/dev/null || true
LOCK="$PRIV_DIR/status.lock"
SITES_DIR=/etc/apache2/sites
PORT=443
MAXTIME="${STATUS_MAXTIME:-5}"
PARALLEL=10
# DNS-over-HTTPS-Abfragen für die öffentliche IP ({name} wird ersetzt). Nötig, wenn das
# interne DNS die Domain per Wildcard auf den Proxy zeigt (dann gibt es intern keine
# öffentliche IP mehr). Überschreibbar für Tests.
# Standard getrennt halten: eine '}' aus '{name}' im ${VAR:-...}-Ausdruck würde ihn beenden.
DOH_DEFAULT='https://cloudflare-dns.com/dns-query?name={name}&type=A https://dns.google/resolve?name={name}&type=A'
DOH_URLS="${STATUS_DOH_URLS:-$DOH_DEFAULT}"
PUBIP_CACHE_MIN=60

mkdir -p "$OUTDIR" 2>/dev/null || true

# Nur ein Lauf gleichzeitig (Lock und Temp-Datei im root-only Verzeichnis)
exec 9>"$LOCK" || exit 0
flock -n 9 || exit 0
TMP="$(mktemp "$PRIV_DIR/status.tab.XXXXXX")" || exit 1
trap 'rm -f "$TMP"' EXIT

# Eigene interne IP (macvlan, in 10.10/20/21.0.0/16) für den Intern-Bypass
SELF_IP="$(hostname -i 2>/dev/null | tr ' ' '\n' | grep -E '^10\.(10|20|21)\.' | head -1)"
[ -z "$SELF_IP" ] && SELF_IP="$(hostname -i 2>/dev/null | awk '{print $1}')"

# Eine Probe; gibt "http_code redirect_url" aus ("000 " bei Fehler/Timeout).
# $1 host, $2 resolve_ip ("" = Standard-DNS).  Ein Retry bei transientem 000.
do_curl() {
  local host="$1" ip="$2" extra=() out
  [ -n "$ip" ] && extra=(--resolve "${host}:${PORT}:${ip}")
  out="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "${extra[@]}" --max-time "$MAXTIME" "https://${host}/" 2>/dev/null)"
  if [ -z "$out" ] || [ "${out%% *}" = "000" ]; then
    out="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "${extra[@]}" --max-time "$((MAXTIME+3))" "https://${host}/" 2>/dev/null)"
  fi
  [ -z "$out" ] && out="000 "
  echo "$out"
}

# Bewertet einen Eintrag; Ausgabe: host \t intern \t extern \t code_int \t code_ext
# spec = "host;macro;pubip"
probe_one() {
  local spec="$1" selfip="$2"
  local host="${spec%%;*}" rest="${spec#*;}"
  local macro="${rest%%;*}" pubip="${rest#*;}"

  case "$host" in
    *[!A-Za-z0-9.-]*|'' ) return 0 ;;
  esac

  local is_oidc=0
  case "$(printf '%s' "$macro" | tr 'A-Z' 'a-z')" in
    vhost_proxy_oidc*) is_oidc=1 ;;
  esac

  # INTERN: über eigene interne IP -> Bypass -> Backend
  local r_int code_int
  r_int="$(do_curl "$host" "$selfip")"
  code_int="${r_int%% *}"
  local intern="warn"
  case "$code_int" in
    2??|3??|401|403) intern="up" ;;
    000|''|5??)      intern="down" ;;
    *)               intern="warn" ;;
  esac

  # EXTERN: über öffentliche IP der Domain (immun gegen interne Pins), MIT Zertprüfung
  local r_ext code_ext redir_ext
  # Ohne öffentliche IP NICHT über das Standard-DNS prüfen: das ist intern der
  # Split-DNS-Pfad und würde "extern ok" vortäuschen.
  if [ -z "$pubip" ]; then
    printf '%s\t%s\t%s\t%s\t%s\n' "$host" "$intern" "unknown" "$code_int" "noip"
    return 0
  fi
  r_ext="$(do_curl "$host" "$pubip")"
  code_ext="${r_ext%% *}"
  redir_ext="${r_ext#* }"
  local extern="warn"
  case "$code_ext" in
    000|'') extern="down" ;;             # nicht erreichbar / TLS kaputt
    5??)    extern="down" ;;             # Gateway-/Proxy-Fehler
    *)
      if [ "$is_oidc" = 1 ]; then
        case "$code_ext" in
          30[1237])
            if printf '%s' "$redir_ext" | grep -qiE 'openid-connect/auth|/realms/'; then
              extern="up"                # OIDC korrekt zum IdP verdrahtet
            else
              extern="warn"              # Redirect, aber unerwartetes Ziel
            fi ;;
          2??)     extern="up" ;;
          401|403) extern="warn" ;;      # Gate ohne Redirect -> verdächtig
          *)       extern="warn" ;;
        esac
      else
        case "$code_ext" in
          2??|3??|401|403|404) extern="up" ;;   # Backend liefert, kein Gateway-Fehler
          *)                   extern="warn" ;;
        esac
      fi ;;
  esac

  printf '%s\t%s\t%s\t%s\t%s\n' "$host" "$intern" "$extern" "$code_int" "$code_ext"
}
export -f probe_one do_curl
export PORT MAXTIME

# Echte Proxy-Einträge sammeln: "host;macro;domain"
# Dazu je Domain die vom Rahmen (Domain_Init) erzeugten Lua-Apps admin, geolock und toc;
# beide verlangen immer Keycloak -> wie OIDC prüfen.
mapfile -t SPECS < <(
  {
    grep -rhiE '^[[:space:]]*Use[[:space:]]+VHost_Proxy' "$SITES_DIR"/*.conf 2>/dev/null \
    | grep -vE '\.bak' \
    | awk '{ macro=$2; name=$3; dom=$4;
             if (name!="" && dom!="") printf "%s.%s;%s;%s\n", name, dom, macro, dom }'
    grep -rhiE '^[[:space:]]*Use[[:space:]]+Domain_Init[[:space:]]' "$SITES_DIR"/*.conf 2>/dev/null \
    | awk '{ dom=$3; if (dom!="") { printf "admin.%s;VHost_Proxy_OIDC_Frame;%s\n", dom, dom;
                                  printf "geolock.%s;VHost_Proxy_OIDC_Frame;%s\n", dom, dom;
                                  printf "toc.%s;VHost_Proxy_OIDC_Frame;%s\n", dom, dom } }'
  } | sort -u
)

# Öffentliche IP je Domain ermitteln. Zuerst über das normale DNS (Hauptdomain, dann
# Site-Name; private/gepinnte IPs werden ignoriert). Liefert das nichts Öffentliches –
# etwa weil intern ein Wildcard *.domain auf den Proxy zeigt –, dann per DNS-over-HTTPS
# bei einem öffentlichen Resolver (Ergebnis PUBIP_CACHE_MIN Minuten zwischengespeichert).
_is_public() {
  case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*|0.*|169.254.*|'') return 1 ;; esac
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  return 0
}
_doh_ip() {
  local name="$1" tpl url ip tpls
  read -ra tpls <<< "$DOH_URLS"     # kein Glob auf '?' in den URLs
  for tpl in "${tpls[@]}"; do
    url="${tpl//\{name\}/$name}"
    ip="$(curl -s --max-time 4 -H 'accept: application/dns-json' "$url" 2>/dev/null \
          | grep -oE '"data" *: *"[0-9]{1,3}(\.[0-9]{1,3}){3}"' | head -1 | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}')"
    if _is_public "$ip"; then echo "$ip"; return 0; fi
  done
  return 1
}
declare -A DOMPUB DOHTRIED
for spec in "${SPECS[@]}"; do
  dom="${spec##*;}"
  [ -n "${DOMPUB[$dom]:-}" ] && continue
  case "$dom" in *[!A-Za-z0-9.-]*|'') continue ;; esac
  # Normales DNS je Site (billig) ...
  for host in "$dom" "${spec%%;*}"; do
    ip="$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1; exit}')"
    if _is_public "$ip"; then DOMPUB[$dom]="$ip"; break; fi
  done
  [ -n "${DOMPUB[$dom]:-}" ] && continue
  # ... DNS-over-HTTPS aber nur einmal je Domain und Lauf (Timeouts summieren sich sonst)
  [ -n "${DOHTRIED[$dom]:-}" ] && continue
  DOHTRIED[$dom]=1
  cache="$PRIV_DIR/pubip.$dom"
  if [ -n "$(find "$cache" -mmin -"$PUBIP_CACHE_MIN" 2>/dev/null)" ] && _is_public "$(cat "$cache" 2>/dev/null)"; then
    DOMPUB[$dom]="$(cat "$cache")"
  elif ip="$(_doh_ip "$dom")"; then
    DOMPUB[$dom]="$ip"; printf '%s\n' "$ip" > "$cache" 2>/dev/null || true
  fi
done
PUBINFO=""
for dom in "${!DOMPUB[@]}"; do PUBINFO="$PUBINFO $dom=${DOMPUB[$dom]}"; done

# Probe-Specs mit Public-IP anreichern: "host;macro;pubip"
PROBESPECS=()
for spec in "${SPECS[@]}"; do
  host="${spec%%;*}"; rest="${spec#*;}"; macro="${rest%%;*}"; dom="${spec##*;}"
  PROBESPECS+=("${host};${macro};${DOMPUB[$dom]:-}")
done

{
  printf '# generated %s  self=%s  entries=%s  pub=%s\n' "$(date -Is)" "$SELF_IP" "${#PROBESPECS[@]}" "${PUBINFO# }"
  if [ "${#PROBESPECS[@]}" -gt 0 ]; then
    printf '%s\n' "${PROBESPECS[@]}" \
      | xargs -P "$PARALLEL" -I{} bash -c 'probe_one "$1" "$2"' _ {} "$SELF_IP" \
      | sort
  fi
} > "$TMP" 2>/dev/null

# status.tab muss von Apache (www-data) gelesen werden -> Gruppe www-data + 640
chown root:www-data "$TMP" 2>/dev/null || chgrp www-data "$TMP" 2>/dev/null || true
chmod 640 "$TMP" 2>/dev/null || true
mv -fT "$TMP" "$OUT" 2>/dev/null || rm -f "$TMP"
