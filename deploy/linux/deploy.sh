#!/bin/bash
# Wazuh agent deployment for Linux - packaged inside the .deb and usable
# standalone for manual runs. The postinst does NOT call this file: it writes
# its own helper (/usr/local/lib/wazuh-autodeploy/install-agent.sh) plus a
# permanent systemd unit, and defers the install there to escape the dpkg lock.
set -euo pipefail

CONF="${CONF:-/etc/wazuh-autodeploy/autodeploy.conf}"
LOG=/var/log/wazuh-autodeploy.log

log()  { echo "$(date '+%F %T') $*" | tee -a "$LOG"; }
warn() { echo "$(date '+%F %T') WARN: $*" | tee -a "$LOG" >&2; }
die()  { echo "$(date '+%F %T') ERROR: $*" | tee -a "$LOG" >&2; exit 1; }

[ -r "$CONF" ] || die "missing $CONF"
# shellcheck source=/dev/null
. "$CONF"

[ -n "${MANAGER_IP:-}" ] || die "MANAGER_IP empty in $CONF"
MANAGER_PORT="${MANAGER_PORT:-1514}"
ENROLL_PORT="${ENROLL_PORT:-1515}"
AGENT_NAME="${AGENT_NAME:-$(hostname -s)}"
# Pin the agent to the manager's version. Managers refuse agents newer than
# themselves, so an unpinned install can break enrollment on the next upgrade.
AGENT_VERSION="${AGENT_VERSION:-4.14.10}"

log "deploy.sh: manager=$MANAGER_IP agent=$AGENT_NAME"

# reachability
timeout 5 bash -c "cat < /dev/null > /dev/tcp/$MANAGER_IP/$ENROLL_PORT" 2>/dev/null \
  || die "manager $MANAGER_IP:$ENROLL_PORT unreachable"
log "manager reachable on $ENROLL_PORT"

# distro
if   [ -f /etc/debian_version ]; then FAMILY=debian
elif [ -f /etc/redhat-release ]; then FAMILY=rhel
else die "unsupported distro"; fi
log "distro: $FAMILY"

# repo
if [ "$FAMILY" = debian ]; then
  install -d -m 0755 /usr/share/keyrings
  if [ ! -s /usr/share/keyrings/wazuh.gpg ]; then
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import >/dev/null 2>&1
    chmod 644 /usr/share/keyrings/wazuh.gpg
  fi
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
else
  rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH 2>/dev/null || true
  cat > /etc/yum.repos.d/wazuh.repo <<'REPO'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
REPO
fi

# install (env vars drive enrollment - agent-auth is gone in 4.x)
export WAZUH_MANAGER="$MANAGER_IP"
export WAZUH_MANAGER_PORT="$MANAGER_PORT"
export WAZUH_REGISTRATION_PORT="$ENROLL_PORT"
export WAZUH_AGENT_NAME="$AGENT_NAME"
if [ -n "${ENROLL_PASSWORD:-}" ]; then
  export WAZUH_REGISTRATION_PASSWORD="$ENROLL_PASSWORD"
  log "enrollment password supplied"
else
  warn "no ENROLL_PASSWORD - relying on a passwordless manager"
fi

log "installing wazuh-agent ${AGENT_VERSION} (pinned)"
if [ "$FAMILY" = debian ]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "wazuh-agent=${AGENT_VERSION}-1" \
    || die "agent install failed (pinned ${AGENT_VERSION}-1)"
  # The Wazuh repo stays enabled; hold the package so apt upgrade cannot move
  # the agent past the manager.
  apt-mark hold wazuh-agent >/dev/null 2>&1 \
    || warn "could not apt-mark hold wazuh-agent - version may drift"
else
  dnf install -y -q "wazuh-agent-${AGENT_VERSION}" \
    || die "agent install failed (pinned ${AGENT_VERSION})"
  warn "rhel: no hold applied - use 'dnf versionlock add wazuh-agent' if available"
fi

# log collection
CONF_OSSEC=/var/ossec/etc/ossec.conf
if [ -f "$CONF_OSSEC" ]; then
  cp -p "$CONF_OSSEC" "$CONF_OSSEC.bak-$(date +%Y%m%d-%H%M%S)"
  python3 - "$CONF_OSSEC" <<'PYEOF'
import re, sys
p = sys.argv[1]
t = open(p).read()
t = re.sub(r"(?s)\s*<!-- deploy-autodeploy:begin -->.*?<!-- deploy-autodeploy:end -->", "", t)
block = """  <!-- deploy-autodeploy:begin -->
  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/secure</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/messages</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/dpkg.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/yum.log</location></localfile>
  <localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile>
  <!-- deploy-autodeploy:end -->
"""
# The vendor template already ships some of these logfiles. A second
# subscription on the same path delivers every line twice, which shows up as
# duplicate alerts, the same class of bug as the Windows eventchannel dedupe.
# Strip any pre-existing localfile for a path we are about to add, then write
# our own block. This also makes re-runs idempotent.
LOCATIONS = {
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog",
    "/var/log/messages", "/var/log/dpkg.log", "/var/log/yum.log",
    "/var/log/audit/audit.log",
}
FORMATS = {"syslog", "audit"}
removed = 0

def drop_duplicate(m):
    global removed
    body = m.group(0)
    loc = re.search(r"<location>\s*(.*?)\s*</location>", body, re.S)
    fmt = re.search(r"<log_format>\s*(.*?)\s*</log_format>", body, re.S)
    if loc and fmt and loc.group(1) in LOCATIONS and fmt.group(1) in FORMATS:
        removed += 1
        return ""
    return body

t = re.sub(r"(?s)<localfile\b[^>]*>.*?</localfile>", drop_duplicate, t)
if removed:
    sys.stderr.write("removed %d pre-existing localfile entries\n" % removed)

t = t.replace("</ossec_config>", block + "</ossec_config>", 1)
open(p, "w").write(t)
PYEOF
  log "log collection configured"
else
  warn "ossec.conf missing - log collection not configured"
fi

# service
systemctl daemon-reload || true
systemctl enable wazuh-agent >/dev/null 2>&1 || true
systemctl restart wazuh-agent || true
sleep 6
systemctl is-active --quiet wazuh-agent && log "wazuh-agent active" || warn "wazuh-agent not active"

# verify
KEYS=/var/ossec/etc/client.keys
OK=0
for _ in $(seq 1 12); do
  [ -s "$KEYS" ] && { OK=1; break; }
  sleep 5
done

if [ "$OK" -eq 1 ]; then
  log "ENROLLED - verify on manager: sudo /var/ossec/bin/agent_control -l"
else
  log "NOT ENROLLED after 60s"
  tail -15 /var/ossec/logs/ossec.log 2>/dev/null | tee -a "$LOG" >&2 || true
  exit 1
fi
