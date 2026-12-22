#!/usr/bin/env python3
"""
Mini SOAR for Wazuh
-------------------
Watches Wazuh alerts, automatically blocks brute-force attackers through
Wazuh Active Response, sends a Discord notification and keeps an audit log.

Flow:  Wazuh Indexer (alerts) -> decide -> Wazuh API (block) -> Discord -> log
"""
import configparser
import ipaddress
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

import requests
import urllib3

# The lab uses self-signed certificates, so hide the SSL warning
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Files (all kept next to this script)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")
STATE_FILE = os.path.join(BASE_DIR, "blocked_ips.json")
LOG_FILE = os.path.join(BASE_DIR, "soar.log")

# ---------------------------------------------------------------------------
# Settings (passwords live in config.ini, never in the code)
# ---------------------------------------------------------------------------
config = configparser.ConfigParser(interpolation=None)
if not config.read(CONFIG_FILE):
    sys.exit(f"Config file not found: {CONFIG_FILE}")

WAZUH = config["wazuh"]
WEBHOOK_URL = config.get("discord", "webhook_url", fallback="")

API_URL = "https://localhost:55000"
INDEXER_URL = "https://localhost:9200/wazuh-alerts-*/_search"

# Which rules count as an attack worth blocking
RULE_IDS = [r.strip() for r in
            config.get("soar", "rule_ids", fallback="40111,5763").split(",") if r.strip()]

# IPs that must NEVER be blocked (Wazuh server, VMware gateway, laptop/host)
WHITELIST = {ip.strip() for ip in config.get(
    "soar", "whitelist",
    fallback="127.0.0.1,192.168.196.1,192.168.196.2,192.168.196.131").split(",") if ip.strip()}

POLL_INTERVAL = config.getint("soar", "poll_interval", fallback=30)

# dry_run = true -> detect and notify only, do not block (safe testing mode)
DRY_RUN = config.getboolean("soar", "dry_run", fallback=False)

# ---------------------------------------------------------------------------
# Logging: write to soar.log and to the screen
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
)
log = logging.getLogger("soar")


# ---------------------------------------------------------------------------
# State: remember which IPs were already blocked (deduplication)
# ---------------------------------------------------------------------------
def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


# ---------------------------------------------------------------------------
# Wazuh Server API: login token (reused for 10 minutes, tokens expire at 15)
# ---------------------------------------------------------------------------
_token = None
_token_time = 0.0


def get_token():
    global _token, _token_time
    if _token and time.time() - _token_time < 600:
        return _token
    r = requests.post(f"{API_URL}/security/user/authenticate?raw=true",
                      auth=(WAZUH["api_user"], WAZUH["api_pass"]),
                      verify=False, timeout=15)
    r.raise_for_status()
    _token = r.text.strip()
    _token_time = time.time()
    return _token


# ---------------------------------------------------------------------------
# Step 1: DETECT - ask the Wazuh Indexer for new attack alerts
# ---------------------------------------------------------------------------
def fetch_new_alerts(since):
    query = {
        "size": 100,
        "sort": [{"timestamp": {"order": "asc"}}],
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description",
                    "rule.mitre.id", "data.srcip", "agent.id", "agent.name"],
        "query": {
            "bool": {
                "must": [
                    {"terms": {"rule.id": RULE_IDS}},
                    {"range": {"timestamp": {"gt": since}}},
                    {"exists": {"field": "data.srcip"}},
                ]
            }
        },
    }
    r = requests.post(INDEXER_URL, json=query,
                      auth=(WAZUH["indexer_user"], WAZUH["indexer_pass"]),
                      verify=False, timeout=30)
    r.raise_for_status()
    return [hit["_source"] for hit in r.json()["hits"]["hits"]]


# ---------------------------------------------------------------------------
# Step 2: DECIDE - should this IP be blocked?
# ---------------------------------------------------------------------------
def is_safe_to_block(ip):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False, "not a valid IP address"
    if ip in WHITELIST:
        return False, "IP is on the whitelist"
    return True, ""


# ---------------------------------------------------------------------------
# Step 3: RESPOND - block the IP on the victim through Wazuh Active Response
# ---------------------------------------------------------------------------
def block_ip(ip, agent_id):
    body = {"command": "!firewall-drop", "arguments": [],
            "alert": {"data": {"srcip": ip}}}
    r = requests.put(f"{API_URL}/active-response",
                     params={"agents_list": agent_id},
                     headers={"Authorization": f"Bearer {get_token()}"},
                     json=body, verify=False, timeout=15)
    r.raise_for_status()
    return r.json().get("error", 1) == 0


# ---------------------------------------------------------------------------
# Step 4: NOTIFY - send a message to Discord
# ---------------------------------------------------------------------------
def notify_discord(title, description, color, fields):
    if not WEBHOOK_URL:
        return
    payload = {"embeds": [{
        "title": title,
        "description": description,
        "color": color,
        "fields": [{"name": k, "value": str(v), "inline": True} for k, v in fields.items()],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "footer": {"text": "Mini SOAR for Wazuh"},
    }]}
    try:
        r = requests.post(WEBHOOK_URL, json=payload, timeout=15)
        if r.status_code not in (200, 204):
            log.warning("Discord returned HTTP %s", r.status_code)
    except requests.RequestException as e:
        log.warning("Could not send Discord message: %s", e)


# ---------------------------------------------------------------------------
# Playbook: what to do with one alert
# ---------------------------------------------------------------------------
RED, ORANGE, YELLOW = 0xE74C3C, 0xE67E22, 0xF1C40F


def handle_alert(alert, state):
    ip = alert.get("data", {}).get("srcip")
    agent = alert.get("agent", {})
    rule = alert.get("rule", {})
    agent_id, agent_name = agent.get("id", "?"), agent.get("name", "?")

    fields = {
        "Attacker IP": ip,
        "Target": f"{agent_name} (agent {agent_id})",
        "Rule": f"{rule.get('id')} (level {rule.get('level')})",
        "MITRE": ", ".join(rule.get("mitre", {}).get("id", [])) or "n/a",
    }

    # Deduplication: one attacker = one action
    if ip in state:
        log.info("Skip %s: already blocked at %s", ip, state[ip]["blocked_at"])
        return

    ok, reason = is_safe_to_block(ip)
    if not ok:
        log.warning("Not blocking %s: %s", ip, reason)
        notify_discord("Attack detected, NOT blocked",
                       f"{rule.get('description')}\nReason: {reason}", YELLOW, fields)
        return

    # Never send a firewall rule to the Wazuh manager itself (agent 000)
    if agent_id == "000":
        log.warning("Alert on the Wazuh manager from %s: notify only", ip)
        notify_discord("Attack on Wazuh server (notify only)",
                       rule.get("description", ""), ORANGE, fields)
        return

    if DRY_RUN:
        log.info("[DRY RUN] Would block %s on agent %s", ip, agent_id)
        notify_discord("[DRY RUN] Would block attacker",
                       rule.get("description", ""), YELLOW, fields)
        return

    try:
        blocked = block_ip(ip, agent_id)
    except requests.RequestException as e:
        log.error("Block request failed for %s: %s", ip, e)
        notify_discord("Block FAILED", f"{rule.get('description')}\nError: {e}", ORANGE, fields)
        return

    if blocked:
        state[ip] = {"blocked_at": datetime.now(timezone.utc).isoformat(),
                     "agent": agent_name, "rule": rule.get("id")}
        save_state(state)
        log.info("BLOCKED %s on %s (rule %s)", ip, agent_name, rule.get("id"))
        notify_discord("Attacker blocked automatically",
                       rule.get("description", ""), RED, fields)
    else:
        log.error("Wazuh API did not confirm the block for %s", ip)
        notify_discord("Block NOT confirmed", rule.get("description", ""), ORANGE, fields)


# ---------------------------------------------------------------------------
# Main loop: check for new alerts every POLL_INTERVAL seconds
# ---------------------------------------------------------------------------
def main():
    state = load_state()
    since = "now-5m"   # on start, only look at the last 5 minutes (ignore old alerts)
    log.info("Mini SOAR started | rules=%s | poll=%ss | dry_run=%s",
             ",".join(RULE_IDS), POLL_INTERVAL, DRY_RUN)
    notify_discord("Mini SOAR is online",
                   "Watching Wazuh alerts for brute-force attacks.", 0x2ECC71,
                   {"Rules": ", ".join(RULE_IDS), "Dry run": DRY_RUN})

    while True:
        try:
            alerts = fetch_new_alerts(since)
            for alert in alerts:
                handle_alert(alert, state)
                since = alert["timestamp"]   # next time, only newer alerts
        except requests.RequestException as e:
            log.error("Could not reach Wazuh: %s", e)
        except Exception as e:   # keep running even if one alert is malformed
            log.exception("Unexpected error: %s", e)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log.info("Mini SOAR stopped by user")
