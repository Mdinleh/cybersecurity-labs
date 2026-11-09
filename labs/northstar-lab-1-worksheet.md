# Northstar Lab 1 Security Baseline Worksheet

**Muhammad Ali** · Guided cybersecurity practice

I reviewed the synthetic authentication log and process snapshot for the Northstar support host. I flagged repeated sign-in failures followed by success and an unapproved Python process for investigation. [Authentication log](../evidence/northstar/auth.log) · [Process snapshot](../evidence/northstar/processes.csv)

## Process review

| PID | Process | Baseline status | Action |
|---:|---|---|---|
| 1 | `systemd` | Approved | Continue routine monitoring. |
| 742 | `sshd` | Approved | Continue monitoring SSH authentication events. |
| 911 | `rsyslogd` | Approved | Continue monitoring log delivery and service health. |
| 1182 | `cron` | Approved | Compare scheduled jobs with approved maintenance. |
| 2247 | `python3 /tmp/update-check.py` | Unapproved | Investigate who owns the script, what launched it, and whether it matches a documented deployment. |

## Baseline record

| Item | Normal or expected | Investigation trigger |
|---|---|---|
| Authentication | An approved account signs in from a known source during its expected hours. | Multiple failures followed by a success for the same account from an unfamiliar source. |
| Approved processes | `systemd`, `sshd`, `rsyslogd`, `cron`, and `NetworkManager` are on the approved list. | An unapproved process, an unexpected parent process, or an executable running from a temporary directory. |
| Log timestamps | System clocks are synchronized and log times can be compared in UTC. | Clock drift, loss of synchronization, or unexplained gaps. |
| Critical files and activity | Changes to system files and scheduled tasks correspond to approved maintenance. | A new script in a writable temporary directory or an unexpected change to a critical file. |

## Evidence observations

1. On June 10 at 08:58 UTC, the known source `192.0.2.25` had one failed SSH attempt for `svc_helpdesk`, followed by a success nine seconds later. That isolated failure fits a possible mistyped password.
2. At 22:14 UTC, `203.0.113.77` had three failed SSH attempts for `svc_helpdesk` and then a successful sign-in. The first failure was at 22:14:03 and the success at 22:14:32, a span of 29 seconds. I would review what the account did after signing in.

## Monitoring recommendation

Create an alert when three failed SSH sign-ins are followed by a success for the same source and account within one minute. Include the source, account, hostname, and UTC timestamps so an analyst can quickly review related activity.

## Check your understanding

1. **Why synchronize clocks?** A shared time reference lets analysts put events from different systems in the correct order.
2. **Which sign-in pattern merits closer review?** Several failures followed by a success merit closer review because someone may have found a valid credential. The single failure could be a typo.
3. **What would you collect for the unapproved process?** I would collect the file owner, parent process, launch time, file hash, and deployment record, then compare those details with approved activity.

This worksheet uses synthetic evidence from the [Northstar training exercise](northstar.md#lab-1-security-baseline). The exercise was adapted from the course guide with AI-assisted setup.
