# Write-up 03: SSH brute force against an existing user (and a SIEM that was down)

**Date:** 2026-11-30 (local time, UTC-3). Log timestamps below are in UTC (2026-12-01).
**Type:** Attack simulation + detection validation + troubleshooting (home SOC lab)
**MITRE ATT&CK:** [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Tactic: Credential Access)

## Summary

In write-up 01 I attacked a user that does not exist. This time I targeted a real user (`sofia`) with wrong passwords, which is closer to a real attack: the attacker already knows a valid username.

The detection I expected did fire (rule 5763, level 10), but not the way I expected. When I searched for the alerts, there was nothing. The Wazuh manager had failed during boot, so the SIEM was down during the attack. After I found the cause and restarted it, the agent sent its buffered events about 30 minutes late. Because of that:

- the alert timestamp showed the time the server processed the event, not the time of the attack;
- the brute-force correlation mixed my attack with two legitimate failed logins from an hour earlier.

## Lab

Same lab as write-up 01: Wazuh 4.14.9 (192.168.56.101), Ubuntu Server 24.04 with the Wazuh agent (`ubuntu-lab`, 192.168.56.103), and my Windows host as the "attacker" (192.168.56.1), on an isolated VirtualBox network.

Before the attack, after what happened in write-up 01, I checked the clocks: both VMs showed `System clock synchronized: yes`. I also took a snapshot of both VMs (`antes-ataque2`).

![NTP synchronized on both VMs](../screenshots/w03-01-ntp-synced.png)

## Hypothesis

I read the SSH rules on my own server:

```
sudo grep -n -i -B6 -A2 'authentication failed' /var/ossec/ruleset/rules/0095-sshd_rules.xml | grep -E 'rule id|if_matched|same_source|description'
```

![Rules 5760 and 5763](../screenshots/w03-02-rules-5760-5763.png)

- Rule **5760** (level 5): `sshd: authentication failed.` One wrong password for a valid user. Mapped to T1110.001 and T1021.004.
- Rule **5763** (level 10): `sshd: brute force trying to get access to the system. Authentication failed.` It fires when 5760 matches **8 times from the same source IP within 120 seconds**, with `ignore="60"`.

So 5763 is the "existing user" version of rule 5712 from write-up 01. Rule 5716 is also called "sshd: authentication failed." and could match the same logs.

**Expected result:** 8 or more wrong passwords for `sofia` in under 2 minutes should trigger 5763 at level 10.

## Attack

From my Windows host I ran `ssh sofia@192.168.56.103` three times and typed a wrong password at all three prompts each time: 9 failures between **02:17:56 and 02:18:52 UTC** (23:17 to 23:18 local), less than one minute.

![Attacker side: 9 failed attempts](../screenshots/w03-03-attack-attempts.png)

On the target, `auth.log` recorded the failures:

![Victim auth.log](../screenshots/w03-04-victim-authlog.png)

One detail I noticed: `auth.log` shows `message repeated 2 times: [ Failed password for sofia ... ]` instead of three separate lines. I was worried this would make Wazuh count fewer failures. It did not: the agent reads from **journald**, which keeps every line. The grouping only happens in `auth.log`.

## The alert was not there

In Threat Hunting (`agent.name:ubuntu-lab`, last 15 minutes): **no results**.

Same lesson as write-up 01: no results does not mean nothing happened. I checked the pipeline step by step.

**1. Agent.** `wazuh-agent` was `active (running)`, but its own log showed it could not reach the server:

```
ERROR: (1216): Unable to connect to '[192.168.56.101]:1514/tcp'
ERROR: (1208): Unable to connect to enrollment service at '[192.168.56.101]:1515'
```

![Agent cannot reach the manager](../screenshots/w03-05-agent-disconnected.png)

**2. Manager.** `wazuh-manager` had failed when the VM booted, about 20 minutes before the attack:

```
Active: failed (Result: exit-code) since Tue 2026-12-01 01:57:55 UTC
```

![wazuh-manager failed](../screenshots/w03-06-manager-failed.png)

This also explained the problems I had in the dashboard earlier ("Error getting the authorization token" and an Agents Summary that never loaded).

**3. Why it failed.** `api.log` had nothing from that day (the API died before it could log). The service journal had the real message:

```
sudo journalctl -u wazuh-manager -b --no-pager -l | tail -15
```
```
/var/ossec/bin/wazuh-apid: line 45:  2296 Killed   ${WAZUH_PATH}/${WPYTHON_BIN} ${PYTHON_SCRIPT} $@
wazuh-apid did not start correctly.
```

![wazuh-apid killed during startup](../screenshots/w03-07-apid-killed.png)

I tested three hypotheses:

| Hypothesis | Check | Result |
|---|---|---|
| Disk full (it happened before in this VM) | `df -h /` | 34% used. Ruled out. |
| Out of memory (OOM killer) | `journalctl -k -b \| grep -i -E "out of memory\|killed process"` and `free -h` | No OOM messages in the kernel log. 5.8 GiB RAM, 1.7 GiB available, no swap. Not confirmed. |
| Startup timeout: the API took too long to start while the indexer and dashboard were also booting, and the start script killed it | Restart the service with the VM idle | The service started normally. Most likely cause, but not proven. |

![No OOM messages, memory usage](../screenshots/w03-08-no-oom-free.png)

My first guess was OOM, because "Killed" without a reason usually means that. The kernel log did not support it, so I kept it as "not confirmed" instead of writing it as the cause.

**4. Fix.** `sudo systemctl restart wazuh-manager` → `active (running)` at 02:48:28 UTC.

![wazuh-manager running after restart](../screenshots/w03-09-manager-restarted.png)

## The events arrived 30 minutes late

About two minutes after the restart, the agent reconnected and sent what it had buffered. Searching `agent.name:ubuntu-lab and rule.id:(5716 or 5760 or 5763)` in the last hour returned 11 events, **all with timestamps between 23:48:27 and 23:48:29** (local time). The attack happened at 23:17.

![Events with arrival timestamps](../screenshots/w03-10-events-arrived-late.png)

The 5763 alert did fire:

| Field | Value |
|---|---|
| `rule.id` / `rule.level` | 5763 / 10 |
| `rule.mitre` | T1110 Brute Force, Credential Access |
| `timestamp` | 2026-11-30 23:48:29 local (02:48:29 UTC): when the server processed it |
| `full_log` / `predecoder.timestamp` | `Dec 01 02:18:33 ... Failed password for sofia from 192.168.56.1 port 62119 ssh2`: when it actually happened |
| `location` | journald |

![Rule 5763 alert details](../screenshots/w03-11-alert-5763-details.png)

So the `timestamp` field is not the time of the attack. For the timeline, the event time is in `full_log` (or `predecoder.timestamp`). In write-up 01 a wrong clock broke the timeline; here the clocks were right and the timeline was still misleading.

Note: the base rule 5760 maps to the specific sub-technique T1110.001, while the correlation rule 5763 maps only to T1110.

## The correlation mixed two unrelated events

`previous_output` lists the 7 failures that, together with the one in `full_log`, reached the frequency of 8:

```
Dec 01 02:18:30 ... Failed password for sofia from 192.168.56.1 port 62119 ssh2
Dec 01 02:18:24 ... Failed password for sofia from 192.168.56.1 port 62119 ssh2
Dec 01 02:18:03 ... Failed password for sofia from 192.168.56.1 port 62124 ssh2
Dec 01 02:17:59 ... Failed password for sofia from 192.168.56.1 port 62124 ssh2
Dec 01 02:17:56 ... Failed password for sofia from 192.168.56.1 port 62124 ssh2
Dec 01 01:15:00 ... Failed password for sofia from 192.168.56.1 port 49879 ssh2
Dec 01 01:14:38 ... Failed password for sofia from 192.168.56.1 port 49879 ssh2
```

![full_log and previous_output](../screenshots/w03-12-full-log-previous-output.png)

The last two lines are from **01:14 and 01:15 UTC** (22:14 local), an hour before the attack. Those were legitimate failed logins from my own host earlier that night, not part of the attack.

What happened: the 120-second window of rule 5763 is counted by **processing time**, not by the time in the log. Since the buffered events were all processed at the same moment, my legitimate failures and the attack fell into the same window. The alert was correct (there was a brute force), but 2 of the 8 events that built it had nothing to do with it. If the SIEM had been up, the attack alone (9 failures in under a minute) would have triggered it.

## Timeline (UTC)

| Time | Event |
|---|---|
| 01:12 | Target VM boots, agent starts |
| 01:14:38 to 01:15:00 | Legitimate failed logins from my host (not part of the attack) |
| 01:57:55 | `wazuh-manager` fails during boot (`wazuh-apid` killed) |
| 01:58 | NTP checked on both VMs |
| 02:17:56 to 02:18:52 | Attack: 9 failed passwords for `sofia` |
| ~02:24 | Search in the dashboard: no results |
| 02:28:55 | Agent log: unable to connect to 1514 and 1515 |
| 02:48:28 | `wazuh-manager` restarted |
| 02:48:27 to 02:48:29 | Buffered events processed; rule 5763 fires |

Detection delay caused by the outage: about **30 minutes**.

## Verdict

Brute force against `sofia`: true positive, simulated and authorized. The two failures at 01:14 and 01:15: benign, legitimate failed logins from my own host. Detection worked only after the SIEM was restored.

## Recommendations

**Monitor the monitor.** The most dangerous part of this lab was not the attack, it was the silence. The SIEM was down for about 50 minutes and nothing told me.

- After booting the Wazuh VM, check `systemctl status wazuh-manager` before any test.
- Set up an external health check for the manager (it cannot alert about itself if it is down), and alert when agents stop reporting.
- Consider a systemd restart policy for the manager and more memory or swap for the all-in-one VM, since everything starts at the same time.

**Timelines and correlation after an outage**

- Build timelines from the event time (`full_log` / `predecoder.timestamp`), not from `timestamp`.
- After a SIEM outage, review correlation alerts manually: events delivered in bulk can be correlated even if they were hours apart.

**Hardening** (same as write-up 01): key-only SSH authentication, `MaxAuthTries`, rate limiting (for example fail2ban) and SSH allowed only from the management network.

## Lessons learned

- No results is a question, not an answer. Check the pipeline: agent, manager, then the search.
- Two of my own guesses were wrong (`auth.log` grouping, OOM). Testing them before writing them down kept them out of the conclusions.
- A detection can be correct and still be built on the wrong evidence. Read `previous_output`, not only the rule name.

## Next steps

- Find out which base rule (5716 or 5760) matched each failure.
- Confirm the startup-timeout hypothesis by checking the manager status after several cold boots.
- Repeat the attack with the SIEM healthy to measure the normal detection delay.
