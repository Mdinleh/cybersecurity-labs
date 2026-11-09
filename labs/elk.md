# Sentinel Forge ELK Labs

## Lab 1 Build and verify a logging stack

**Evidence** · [Raw events](../evidence/sentinel/events.ndjson) · [Elasticsearch bulk import](../evidence/sentinel/elastic-events.bulk.ndjson) · [Replay and setup walkthrough](tool-walkthrough.md#elastic)

For a live build, install matching versions of Elasticsearch, Logstash and Kibana in an isolated lab. Use Filebeat for Linux logs and Winlogbeat for Windows Security and Sysmon channels. Send the Beats output to Logstash with TLS and configure authenticated Elasticsearch output. Run each shipper's configuration and output tests, then confirm new events arrive in Kibana Discover. Use the walkthrough to replay the supplied dataset when live endpoints are unavailable.

**Worked validation.** The bulk export contains 10 documents, with eight Windows events and two Linux events. Representative rows are `win-01` (approved logon), `lin-01` (service start), and `win-07` (unexpected outbound attempt). Build a Kibana Lens dashboard with logins over time filtered to IDs 4624 and 4625, errors filtered to `log.level: "error"`, and network events filtered to ID 3. The fixture yields four logon events, one Linux error, and two network events. These are the expected dashboard counts after replay.

## Lab 2 Detect indicators of suspicious activity

**Evidence** · [Raw events](../evidence/sentinel/events.ndjson) · [Elastic replay](tool-walkthrough.md#elastic)

In Discover select the `sf-lab-events` data view and search the fixture time range. Run these Kibana Query Language filters individually.

| Investigation | Filter | Worked findings |
|---|---|---|
| Authentication | `winlog.event_id: (4624 or 4625) and user.name: "svc_ops"` | `win-02` and `win-03` were failures. `win-04` was a success from the same address. |
| Process creation | `winlog.event_id: 1` | PowerShell with an encoded case marker (`win-05`) started an unapproved executable from Windows Temp (`win-06`). |
| Outbound traffic | `winlog.event_id: 3 and destination.port: 8443` | `win-07` and `win-08` show repeated attempts to the same destination. |

**Analyst summary.** The account had two unusual failures followed by a success. Two process events then show an encoded PowerShell launch and a child executable in a temporary directory. That child generated two connection attempts to an unapproved destination on TCP 8443. CyberChef's **From Base64 → Parse JSON** recipe reveals the case marker `SF-001`. Both unfamiliar addresses are from a reserved documentation block, so public reputation, location, and abuse scores are inapplicable. Escalate the process chain for triage and keep the claims bounded to the observed fixture. [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)

## Lab 3 Import and prioritize vulnerability findings

**Evidence** · [Scan export](../evidence/sentinel/openvas-sample.ndjson) · [Elastic bulk import](../evidence/sentinel/elastic-vulnerabilities.bulk.ndjson) · [Asset inventory](../evidence/sentinel/asset-inventory.json)

Read the [scanner and validation walkthrough](graylog.md#lab-2-vulnerability-scanning-and-prioritization) for the three candidates. Import the bulk file, create the `sf-lab-vulnerabilities` data view, and filter `asset: "sf-web01"` in Discover. Compare the three indexed rows with the source scan export. The stable document IDs are `scan-01`, `scan-02`, and `scan-03`.

**Worked priority.** The fixture's 2.4.50 server enables CGI on an alias and lacks default denial, making CVE-2021-42013 the first remediation priority. The CVSS v3.1 score is 9.8, and FIRST's historical EPSS probability was 99.964% on June 15, 2026. Upgrade to a patched release, tighten default access rules and rerun validation. Close the other two alerts based on the observed version and configuration. [Saved FIRST score](../evidence/sentinel/epss-2026-06-15.json)

## Lab 4 Correlate, contain and report

**Evidence** · [Alert](../evidence/sentinel/alert.json) · [Packet capture](../evidence/sentinel/incident.pcap) · [Host events](../evidence/sentinel/events.ndjson)

Set the Kibana window to June 15, 2026, 22:00–22:05 UTC. Start with the lab dashboard, then filter Discover to `host.name: "sf-ws01" and process.entity_id: "sf-ws01-3177-a"`. In Wireshark use `ip.src == 192.0.2.35 && ip.dst == 198.51.100.91 && tcp.dstport == 8443`.

| UTC | Source | Evidence |
|---|---|---|
| 22:01:00–22:01:25 | Windows Security | Two `svc_ops` failures, then a success from the same IP |
| 22:02:01 | Sysmon process | PowerShell starts and includes a Base64 case marker |
| 22:02:07 | Sysmon process | PowerShell's child starts `update-check.exe` from Windows Temp |
| 22:03:10 and 22:03:25 | Sysmon network and PCAP | Both connection attempts align by timestamp and endpoint |

**Worked incident report.** Repeated outbound attempts triggered case `SF-001`. Kibana links the same process entity to the temporary executable and both network events. Wireshark independently shows two SYNs to the same endpoint. Decoding the parent process's payload yields the synthetic inventory marker. The likely execution chain supports containment, with the evidence linking the connection attempts to the process. Simulate isolating `sf-ws01`, preserve the event and packet artifacts, and review the account and executable before recovery.
