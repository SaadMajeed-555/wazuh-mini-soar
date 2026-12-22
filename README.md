# Mini SOAR for Wazuh

A lightweight **Security Orchestration, Automation and Response (SOAR)** script that turns a Wazuh SIEM from *detect only* into *detect and respond*. When Wazuh detects a brute-force attack, the script automatically blocks the attacker's IP on the targeted endpoint, sends a Discord alert and writes an audit log, with no analyst action needed.

Built on top of my [Home SOC Lab](https://github.com/SaadMajeed-555/home-soc-lab) as the next step after detection: automated incident response.

## About Me
Aspiring SOC Analyst | BSCS | CHFI Certified | Currently working as an IT Officer, building hands-on blue-team and automation skills.

## The Problem
In my home SOC lab, Wazuh correctly detected an SSH brute-force attack (rule 40111, level 10), but someone still had to see the alert and react manually. In a real SOC, analysts receive thousands of alerts a day, and slow manual response gives attackers time. SOAR platforms (such as Splunk SOAR or Cortex XSOAR) solve this by automating repeatable response steps. This project builds a small version of that idea with Python and the Wazuh APIs.

## How It Works

```
Kali (attacker) --SSH brute force--> Ubuntu victim (Wazuh agent)
                                          |
                                          v
                              Wazuh Manager + Indexer
                              (rule 40111: Multiple authentication failures)
                                          |
                     every 30s            v
                Mini SOAR  --(Indexer API :9200)--> 1. DETECT  new attack alerts
                           ---------------------->  2. DECIDE  whitelist / duplicate / dry run
                           --(Wazuh API :55000)-->  3. RESPOND firewall-drop on the victim agent
                           --(Discord webhook)--->  4. NOTIFY  alert with IP, target, rule, MITRE
                                                    5. LOG     soar.log + blocked_ips.json
```

## Features
- **Automated detection:** queries the Wazuh Indexer API for new alerts matching configurable rule IDs
- **Automated response:** blocks the attacker through the Wazuh Server API using the built-in `firewall-drop` Active Response, on the exact agent that was attacked
- **Discord notifications:** color-coded embeds with attacker IP, target, rule, level and MITRE ATT&CK ID
- **Safety controls:**
  - **Whitelist** so critical IPs (SIEM server, gateway, analyst machine) can never be blocked
  - **Deduplication** so one attacker triggers one action, even when Wazuh raises many alerts
  - **Manager protection:** never sends a firewall rule to the Wazuh manager itself (notify only)
  - **Dry-run mode** to test detection and notifications without blocking anything
- **Audit trail:** every decision is written to `soar.log`; blocked IPs are stored in `blocked_ips.json`
- **Secrets kept out of code:** credentials live in `config.ini` (permissions `600`, excluded from Git)

## Lab Environment
| VM | Role |
|---|---|
| Ubuntu Server 24.04 | Wazuh 4.14 all-in-one (Manager, Indexer, Dashboard) + Mini SOAR |
| Ubuntu Desktop | Victim endpoint (Wazuh agent, SSH server) |
| Kali Linux | Attacker (Nmap, Hydra) |

## Demo

**1. Attack:** Hydra brute force from Kali against SSH on the victim.

**2. Detection and response (script output):**
```
[INFO] Mini SOAR started | rules=40111,5763 | poll=30s | dry_run=False
[INFO] BLOCKED 192.168.196.128 on Ubuntu-victim (rule 40111)
[INFO] Skip 192.168.196.128: already blocked at ...
```
![Mini SOAR terminal output](soaralert.png)
![Mini SOAR terminal output 2](soaralert1.png)

**3. Discord alert:**
![Discord alert](discord-alert.png)

**4. Proof the block worked (from Kali):**
![Attacker blocked](kali-blocked.png)

Before the response, `nc -znv 192.168.196.130 22` from Kali reported the port **open**; after the automated block it **timed out**.

## Testing Performed
| Test | Expected | Result |
|---|---|---|
| Dry run with a real attack | Detect and notify, no block | Passed |
| Live mode with a real attack | Attacker IP blocked on victim | Passed (Kali lost SSH access) |
| Many alerts from one attacker | Block once, skip the rest | Passed |
| Whitelisted IP | Notify, never block | Passed (simulated alerts) |
| Alert on Wazuh manager (agent 000) | Notify only | Passed (simulated alerts) |
| Invalid IP in alert | Ignore safely | Passed (simulated alerts) |

## Setup
```bash
git clone <this repo>
cd wazuh-mini-soar
cp config.example.ini config.ini
chmod 600 config.ini          # only the owner can read the secrets
nano config.ini               # add your Wazuh credentials and Discord webhook
sudo apt install python3-requests -y
python3 soar.py               # start with dry_run = true
```
To unblock an IP on a Linux agent:
```bash
sudo iptables -D INPUT -s <IP> -j DROP
sudo iptables -D FORWARD -s <IP> -j DROP
```
Then remove the IP from `blocked_ips.json`.

## Challenges and What I Learned
- **Network restrictions:** Telegram's Bot API was unreachable from my network (connection reset and timeouts), so I switched notifications to a Discord webhook. Real projects often need a fallback channel.
- **Credentials handling:** typing long generated passwords caused authentication errors; I moved to reading them from files and a `600`-permission config, which is also the safer practice.
- **Alert noise:** one brute-force attack produced several correlated alerts, which made deduplication essential to avoid repeated actions.
- **Automation needs guardrails:** auto-blocking the wrong IP (for example the SIEM server itself) would cut off monitoring, so whitelisting and dry-run mode were built in from the start.

## Limitations and Future Improvements
- **Polling, not real time:** checks every 30 seconds; Wazuh integrations or webhooks could make it event-driven
- **No automatic unblock yet:** a timed unblock (for example after 1 hour) would match how production blocks usually work
- **Threat-intel enrichment:** look up attacker IPs on AbuseIPDB or VirusTotal before acting
- **More playbooks:** e.g. disable a user account after repeated failed logins on Windows
- **Run as a service:** a `systemd` unit so it starts automatically with the server
- **TLS:** certificate checks are disabled because the lab uses self-signed certificates; production should verify certificates

## Tech Stack
Python, Wazuh 4.14 (Server API, Indexer API, Active Response), iptables, Discord webhooks, Kali Linux (Hydra, Nmap)

## MITRE ATT&CK
- **Detected technique:** T1110 – Brute Force
- **Response:** network-level block of the attacking source IP


