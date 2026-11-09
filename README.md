# Cybersecurity Labs Portfolio

Ten worked exercises based on the Northstar Health Services CySA+ and Sentinel Forge Security Solutions student guides. Each exercise includes a workflow, a worked finding, and the files needed to reproduce the analysis.

| Track | Exercises | Portfolio evidence |
|---|---:|---|
| [Northstar CySA+](labs/northstar.md) | 3 | Linux authentication baseline, decoded web request, Wireshark packet analysis |
| [Sentinel Forge with Graylog](labs/graylog.md) | 3 | Windows event triage, vulnerability validation and prioritization, incident summary |
| [Sentinel Forge with ELK](labs/elk.md) | 4 | Event ingestion, detection queries, scan import, correlated incident report |

## Run the verification

From this folder, run with Python 3.10 or newer:

```console
python verify.py
```

On Windows, use `py -3 verify.py` if the Python launcher is available. The check requires only Python's standard library. It reads both PCAP files, checks IPv4 and TCP checksums, decodes the two payloads, verifies event relationships and import formats, and checks local Markdown links. Use `python verify.py --build` to regenerate the PCAP and SIEM import files from the included evidence.

## Scope

The source folder supplied assignment guides. The packet captures, logs, scanner records, and worked findings here are synthetic training evidence. All capture addresses are from documentation ranges. Live-tool replay is described in the [tool walkthrough](labs/tool-walkthrough.md). The offline verification covers the data and worked findings. Live Graylog, Elastic, scanner, and dashboard checks require an authorized lab environment.
