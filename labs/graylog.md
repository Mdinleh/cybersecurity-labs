# Sentinel Forge Graylog Labs

## Lab 1 Log analysis foundations

**Evidence** · [Event records](../evidence/sentinel/events.ndjson) · [Graylog GELF replay](../evidence/sentinel/graylog-gelf.ndjson) · [Replay walkthrough](tool-walkthrough.md#graylog)

Use the synthetic Windows records to distinguish Security authentication events from Sysmon process and network telemetry. In a lab with Windows Event Viewer, the relevant channels are **Windows Logs → Security**, **System**, and **Application**. After replaying the fixture, select June 15, 2026, 09:00–22:05 UTC in Graylog and search for `event_id:(4624 OR 4625)`. Search `event_ref:"win-05"` for a Base64 field to decode with CyberChef using **From Base64** and **Parse JSON**.

**Worked finding.** There are four authentication records. On `sf-ws01`, `svc_ops` failed twice from `198.51.100.42` between 22:01:00 and 22:01:10 UTC, then authenticated at 22:01:25 UTC. The unfamiliar source, time of day, and failure-to-success pattern merit triage. The later process record's decoded JSON contains `{"action":"synthetic-inventory","case":"SF-001"}`. Eight Windows records are available for replay.

## Lab 2 Vulnerability scanning and prioritization

**Evidence** · [Nmap-style output](../evidence/sentinel/nmap-sample.txt) · [OpenVAS-style findings](../evidence/sentinel/openvas-sample.ndjson) · [Asset inventory](../evidence/sentinel/asset-inventory.json)

Identify the services on 22, 80, and 443. Compare each candidate against the installed version, active modules, and access controls. If an instructor provides an authorized, isolated target, run `nmap -sV AUTHORIZED_LAB_IP` against that target and configure an OpenVAS task for the same host. The fixture IP is a documentation address.

| Finding | Validation | Disposition |
|---|---|---|
| CVE-2021-42013 | Apache 2.4.50 is affected. The fixture enables CGI on an alias and lacks default denial outside the alias. | Applicable in the scenario. Prioritize patching and restrict exposure. |
| CVE-2021-41773 | Apache lists 2.4.49 for the original vulnerability. The installed version is 2.4.50. | Close the original version-specific alert and track the incomplete fix as CVE-2021-42013. |
| CVE-2023-25690 | The version falls in the affected range. The fixture disables the required proxy module. | Close for the current configuration and reassess if proxying is enabled. |

**Worked priority.** For the CGI-enabled CVE-2021-42013 scenario, the CVSS v3.1 vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` gives a base score of **9.8**. [Apache advisories](https://httpd.apache.org/security/vulnerabilities_24) · [NIST vulnerability record](https://nvd.nist.gov/vuln/detail/cve-2021-42013) · [FIRST CVSS calculator](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

On June 15, 2026, FIRST estimated a **99.964%** probability of exploitation activity in the wild over the following 30 days for CVE-2021-42013. This is a historical estimate. For a new assessment, record the score and date you retrieve. [Dated FIRST API response](https://api.first.org/data/v1/epss?cve=CVE-2021-42013&date=2026-06-15) · [Saved score](../evidence/sentinel/epss-2026-06-15.json) · [FIRST EPSS FAQ](https://www.first.org/epss/faq.html)

Upgrade to a supported patched release. While scheduling the change, disable unnecessary CGI, restrict access to the exposed service and enforce default denial outside allowed paths. Recheck the version and the active configuration after remediation.

## Lab 3 Incident response

**Evidence** · [Alert](../evidence/sentinel/alert.json) · [Packet capture](../evidence/sentinel/incident.pcap) · [Windows events](../evidence/sentinel/events.ndjson)

Triage case `SF-001`. In Wireshark use `ip.src == 192.0.2.35 && ip.dst == 198.51.100.91 && tcp.dstport == 8443`. In Graylog search `process_entity:"sf-ws01-3177-a"` over the alert window. Preserve the originals and work from a copy when practicing evidence handling.

**Worked incident report.** The alert fired at 22:03:25 UTC for repeated outbound connection attempts from `sf-ws01`. Wireshark shows two initial TCP SYN packets to `198.51.100.91:8443` at 22:03:10 and 22:03:25 UTC. Host records `win-06`, `win-07`, and `win-08` link the same process entity to the executable in Windows Temp and both attempts. Its parent PowerShell process carried the synthetic inventory case marker. The available telemetry supports investigating a possible unauthorized execution chain. The two SYNs establish connection attempts. Isolate the workstation in the simulated response, preserve host and network evidence, and review `svc_ops` for related activity before restoring access.
