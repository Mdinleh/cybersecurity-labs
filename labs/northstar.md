# Northstar Health Services CySA+ Labs

## Lab 1 Security baseline

[Completed baseline worksheet](northstar-lab-1-worksheet.md)

**Evidence** · [Authentication log](../evidence/northstar/auth.log) · [Process snapshot](../evidence/northstar/processes.csv)

Read the first five lines to identify the UTC timestamp, hostname, process, and message. Filter authentication failures and successes and group them by source and account.

```powershell
Get-Content evidence/northstar/auth.log -TotalCount 5
Select-String -Path evidence/northstar/auth.log -Pattern 'Failed password','Accepted password'
Import-Csv evidence/northstar/processes.csv
```

| Area | Expected baseline | Investigation trigger |
|---|---|---|
| SSH authentication | Known source, approved account and normal hours | Several failures followed by success from a new source |
| Services | `systemd`, `sshd`, `cron`, `rsyslogd` and `NetworkManager` on the approved list | A new executable, unknown owner, unexpected parent or unusual launch path |
| Time | Synchronized UTC timestamps | Clock drift, loss of synchronization or unexplained gaps |
| Critical files | Package-managed paths and logged maintenance | An executable in a writable temporary directory with no known deployment owner |

**Worked finding.** At 08:58 UTC, a known source had one failed login followed by a success. At 22:14 UTC, `203.0.113.77` had three failures followed by a success for `svc_helpdesk` over 29 seconds. Investigate PID 2247, `python3 /tmp/update-check.py`. Collect its owner, parent, file hash, launch time, and deployment record before assigning intent. Alert on repeated SSH failures followed by success for the same account and source, and retain synchronized logs to support correlation.

## Lab 2 Decode and correlate a web request

**Evidence** · [Web log](../evidence/northstar/web.log) · [Authentication log](../evidence/northstar/auth.log)

Find `/support/export`, copy the `data` parameter and apply **From Base64** in [CyberChef](https://gchq.github.io/CyberChef/). Apply URL decoding first if percent escapes appear. The offline verifier parses the query parameter and decodes it without executing the output.

```text
export inventory to collector.example.test
```

The decoded string describes an inventory export and a destination. Base64 changes the representation of the text and can be reversed without a key. At 22:15:05 UTC on June 12, the web server returned HTTP 403 to the same source seen in the June 10 SSH sequence. **Decision: escalate.** The repeated source and the unexpected export request support investigation. The HTTP status records that this request was denied.

## Lab 3 Analyze network evidence

**Evidence** · [Offline packet capture](../evidence/northstar/network.pcap)

Open the capture in Wireshark. Use UTC display time and apply these filters in order. The last filter includes the suspect source so it excludes the unrelated control packet.

```text
ip.addr == 203.0.113.77
ip.addr == 203.0.113.77 && tcp
ip.src == 203.0.113.77 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

| Observation | Evidence |
|---|---|
| Suspect traffic | Six of seven frames involve the suspect. The display filter leaves the original capture intact. |
| Expected service | Frames 1–3 show a TCP handshake with `192.0.2.10:443`. |
| Unexpected ports | Frame 4 targets TCP 8080. Frames 5–6 repeat the same initial SYN to TCP 8443, consistent with a retransmission. |
| Time correlation | The handshake begins five seconds before the denied web request. |

**Incident update.** The same source authenticated after three failures, sent a denied export request two days later, and attempted connections to two additional ports around the time of the request. The pattern is consistent with credential abuse followed by probing, with the available evidence supporting escalation. Preserve the logs and capture, review the service account's activity and ownership, and consider restricting its access pending the investigation.
