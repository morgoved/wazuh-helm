#!/bin/bash
# Entrypoint of the Wazuh 5.0 agent DaemonSet (official wazuh/wazuh-agent image).
#
# /var/ossec/etc is a hostPath, so the agent keeps its identity (client.keys,
# reenroll.secret, the manager trust anchor in certs/) across pod restarts.
# Without a key it mints a single-use enrollment token on the master API and
# enrolls with wazuh-agent-auth. When the manager no longer knows the key the
# agent drops it and exits; the next start enrolls again under the same name.
# A name that is already registered is never taken over unless agent.replaceExisting is on.
set -u

OSSEC=/var/ossec
ETC=$OSSEC/etc
CONFIG=/agent-config
LOG=$OSSEC/logs/ossec.log

log() { echo "agent.sh: $*"; }

# 1. Seed etc from the image on first start, refresh image-owned files.
cp -an "$OSSEC/data_tmp/permanent$ETC/." "$ETC/"
cp -p "$OSSEC/data_tmp/exclusion$ETC/internal_options.conf" "$ETC/internal_options.conf"
cp "$CONFIG/local_internal_options.conf" "$ETC/local_internal_options.conf"

# Prints a <localfile> block for each log file listed in $1 (agent.localfiles, one
# path per line) that is on this node. One list serves every distribution: a node
# has auth.log and syslog or secure and messages, and logcollector logs an error
# for each file it cannot open. Wildcard and strftime patterns are passed on as
# they are: logcollector expands them itself.
localfile_blocks() {
  local file skipped=""
  while IFS= read -r file || [ -n "$file" ]; do
    [ -n "$file" ] || continue
    case "$file" in
      *\**|*\?*|*\[*|*%*) ;;
      *) [ -e "$file" ] || { skipped="$skipped $file"; continue; } ;;
    esac
    printf '  <localfile>\n    <log_format>syslog</log_format>\n    <location>%s</location>\n  </localfile>\n' "$file"
  done < "$1"
  [ -z "$skipped" ] || log "log files not on this node, not collected:$skipped" >&2
}

# 2. ossec.conf from the chart. The endpoint is the one the agent enrolled to
#    (wazuh-agent-auth writes it), else the configured address. The log files
#    replace the <!-- LOCALFILES --> line.
endpoint="$MANAGER_ADDRESS"
if [ -s "$ETC/client.keys" ] && [ -f "$ETC/ossec.conf" ]; then
  current=$(sed -n 's#.*<endpoint>\(.*\)</endpoint>.*#\1#p' "$ETC/ossec.conf" | head -1)
  [ -n "$current" ] && [ "$current" != "MANAGER_ENDPOINT" ] && endpoint="$current"
fi
localfiles=$(mktemp)
localfile_blocks "$CONFIG/localfiles" > "$localfiles"
sed -e "s#AGENT_NAME#${AGENT_NAME}#" -e "s#MANAGER_ENDPOINT#${endpoint}#" \
  -e "/<!-- LOCALFILES -->/{" -e "r $localfiles" -e "d" -e "}" \
  "$CONFIG/ossec.conf" > "$ETC/ossec.conf"
rm -f "$localfiles"
chown root:wazuh "$ETC/ossec.conf" "$ETC/local_internal_options.conf"
chmod 640 "$ETC/ossec.conf" "$ETC/local_internal_options.conf"

# Every API call goes through here. The API certificate is always verified: the login
# sends an API password, and the token it returns decides which manager is trusted.
# API_CA_FILE is the CA to trust; without it, the system CAs of the image.
api_curl() {
  curl -sSf --max-time 20 ${API_CA_FILE:+--cacert "$API_CA_FILE"} "$@"
}

api_login() {
  api_curl -u "$API_USER:$API_PASSWORD" -X POST "$API_URL/security/user/authenticate?raw=true"
}

# Opt-in (agent.replaceExisting): deletes the registration that holds this agent's name,
# if it has been disconnected (or registered and never connected) for longer than
# REPLACE_DISCONNECTED_FOR. The manager applies both conditions in the DELETE itself, so
# an agent that is connected, or reconnects meanwhile, is kept. Fails if nothing was deleted.
delete_stale_agent() {
  local jwt ids resp
  jwt=$(api_login) || return 1
  ids=$(api_curl -H "Authorization: Bearer $jwt" \
    "$API_URL/agents?name=$AGENT_NAME&select=id&pretty=false" |
    grep -o '"id": *"[0-9]*"' | grep -o '[0-9][0-9]*' | grep -vx 000 | paste -sd, -)
  [ -n "$ids" ] || return 1
  resp=$(api_curl -H "Authorization: Bearer $jwt" -X DELETE \
    "$API_URL/agents?agents_list=$ids&status=disconnected,never_connected&older_than=$REPLACE_DISCONNECTED_FOR") || return 1
  printf '%s' "$resp" | grep -q '"total_affected_items": *[1-9]' || return 1
  log "deleted registration $ids named $AGENT_NAME, disconnected for more than $REPLACE_DISCONNECTED_FOR"
}

mint_token() {
  local jwt resp
  jwt=$(api_login) || return 1
  resp=$(api_curl -H "Authorization: Bearer $jwt" \
    -H "Content-Type: application/json" -X POST "$API_URL/agents/enrollment-tokens" \
    -d "{\"address\":\"$MANAGER_ADDRESS\",\"ttl\":\"1h\",\"max_uses\":1,\"description\":\"DaemonSet agent $AGENT_NAME\"}") || return 1
  printf '%s' "$resp" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p'
}

# 3. Enroll when there is no key.
if [ ! -s "$ETC/client.keys" ]; then
  rm -f "$ETC/reenroll.secret"
  tokfile=$(mktemp)
  enrolled=""
  for attempt in $(seq 1 30); do
    token=$(mint_token)
    if [ -z "$token" ]; then
      log "could not mint an enrollment token on $API_URL (attempt $attempt), retrying"
      sleep 10; continue
    fi
    printf '%s' "$token" > "$tokfile"
    # A fresh token takes a few seconds to reach the workers.
    for try in $(seq 1 6); do
      sleep 5
      out=$("$OSSEC/bin/wazuh-agent-auth" --token-file "$tokfile" 2>&1); rc=$?
      echo "$out"
      [ $rc -eq 0 ] && { enrolled=1; break; }
      if echo "$out" | grep -q "Duplicate name"; then
        if [ -z "${REPLACE_DISCONNECTED_FOR:-}" ]; then
          log "the manager already has an agent named $AGENT_NAME and this node has no key for it. It may be another node's: set agent.namePrefix to tell clusters apart, delete it on the manager if it is stale, or set agent.replaceExisting.enabled"
          exit 1
        fi
        delete_stale_agent || {
          log "kept the existing agent named $AGENT_NAME: it is not disconnected for more than $REPLACE_DISCONNECTED_FOR, or the API refused; trying again after a restart"
          exit 1
        }
        break
      fi
      echo "$out" | grep -q "does not know this token" || break
    done
    [ -n "$enrolled" ] && break
    sleep 5
  done
  rm -f "$tokfile"
  [ -n "$enrolled" ] || { log "enrollment failed"; exit 1; }
fi

# 4. Start and supervise.
mkdir -p "$(dirname "$LOG")"; touch "$LOG"
start_line=$(wc -l < "$LOG")
tail -n0 -F "$LOG" &
TAIL_PID=$!

stop() {
  "$OSSEC/bin/wazuh-control" stop >/dev/null 2>&1 || true
  kill "$TAIL_PID" 2>/dev/null || true
  exit "${1:-0}"
}
trap 'stop 0' TERM INT QUIT

"$OSSEC/bin/wazuh-control" start || stop 1
touch /tmp/agent-started

while true; do
  sleep 15 & wait $!
  # The manager no longer knows this agent (deleted, or a new manager): forget
  # the key so the next start enrolls again.
  if tail -n +"$((start_line + 1))" "$LOG" | grep -q "re-enrollment secret was rejected\|Enrollment rejected by the manager"; then
    log "the manager rejected this agent's key; dropping it and restarting to enroll again"
    rm -f "$ETC/client.keys" "$ETC/reenroll.secret"
    stop 1
  fi
  if timeout 10 "$OSSEC/bin/wazuh-control" status 2>/dev/null | grep -q "not running"; then
    if [ ! -e "$OSSEC/var/start-script-lock/pid" ]; then
      log "a Wazuh daemon is not running, exiting"
      timeout 10 "$OSSEC/bin/wazuh-control" status
      stop 1
    fi
  fi
done
