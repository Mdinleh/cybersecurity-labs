"""Build and verify the synthetic portfolio evidence without third-party packages."""

import argparse
import base64
import csv
import ipaddress
import json
import re
import struct
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent
NORTH = ROOT / "evidence" / "northstar"
SENTINEL = ROOT / "evidence" / "sentinel"
NORTH_SOURCE = "203.0.113.77"
NORTH_SERVER = "192.0.2.10"
PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def ndjson(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def encode_rows(rows):
    return "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows).encode()


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(value for (value,) in struct.iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return 0xFFFF ^ total


def tcp_capture(packets):
    records = [PCAP_HEADER]
    for number, (time, source, destination, sport, dport, flags, seq, ack) in enumerate(packets, 1):
        src, dst = (ipaddress.IPv4Address(address).packed for address in (source, destination))
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), number, 0x4000, 64, 6, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        mac = bytes.fromhex("0200000000020200000000010800")
        frame = (mac + ip + tcp).ljust(60, b"\0")
        records.append(struct.pack("<IIII", int(stamp(time).timestamp()), 0, len(frame), len(frame)) + frame)
    return b"".join(records)


def packets_from(path):
    data = path.read_bytes()
    check(data[:24] == PCAP_HEADER, f"{path.name}: invalid Ethernet PCAP header")
    pos = 24
    while pos < len(data):
        check(len(data) - pos >= 16, f"{path.name}: partial packet record")
        seconds, micros, captured, original = struct.unpack_from("<IIII", data, pos)
        frame = data[pos + 16:pos + 16 + captured]
        pos += 16 + captured
        check(micros < 1_000_000 and len(frame) == captured == original and captured >= 54,
              f"{path.name}: packet length or timestamp is invalid")
        check(frame[12:14] == b"\x08\x00" and frame[14] == 0x45 and frame[23] == 6,
              f"{path.name}: expected Ethernet/IPv4/TCP")
        ip_length = int.from_bytes(frame[16:18], "big")
        tcp = frame[34:14 + ip_length]
        check(40 <= ip_length <= len(frame) - 14 and tcp[12] >> 4 == 5,
              f"{path.name}: invalid IPv4 or TCP header length")
        addresses = frame[26:34]
        pseudo = addresses + b"\x00\x06" + len(tcp).to_bytes(2, "big")
        check(checksum(frame[14:34]) == checksum(pseudo + tcp) == 0, f"{path.name}: checksum failed")
        yield {
            "time": seconds,
            "source": str(ipaddress.IPv4Address(addresses[:4])),
            "destination": str(ipaddress.IPv4Address(addresses[4:])),
            "source_port": int.from_bytes(tcp[:2], "big"),
            "destination_port": int.from_bytes(tcp[2:4], "big"),
            "flags": tcp[13],
        }


def elastic_rows(index, rows):
    for row in rows:
        yield {"index": {"_index": index, "_id": row["id"]}}
        yield row


def gelf_row(event):
    return {
        "version": "1.1",
        "host": event["host"]["name"],
        "short_message": event["message"],
        "timestamp": stamp(event["@timestamp"]).timestamp(),
        "_event_ref": event["id"],
        "_event_id": event["winlog"]["event_id"],
        "_src_ip": event.get("source", {}).get("ip", ""),
        "_dst_ip": event.get("destination", {}).get("ip", ""),
        "_dst_port": event.get("destination", {}).get("port", 0),
        "_process_entity": event.get("process", {}).get("entity_id", ""),
        "_payload": event.get("payload", ""),
    }


def build():
    north_packets = [
        ("2026-06-12T22:15:00Z", NORTH_SOURCE, NORTH_SERVER, 51000, 443, 0x02, 10, 0),
        ("2026-06-12T22:15:01Z", NORTH_SERVER, NORTH_SOURCE, 443, 51000, 0x12, 50, 11),
        ("2026-06-12T22:15:02Z", NORTH_SOURCE, NORTH_SERVER, 51000, 443, 0x10, 11, 51),
        ("2026-06-12T22:15:08Z", NORTH_SOURCE, NORTH_SERVER, 51001, 8080, 0x02, 20, 0),
        ("2026-06-12T22:15:10Z", NORTH_SOURCE, NORTH_SERVER, 51002, 8443, 0x02, 30, 0),
        ("2026-06-12T22:15:13Z", NORTH_SOURCE, NORTH_SERVER, 51002, 8443, 0x02, 30, 0),
        ("2026-06-12T22:16:00Z", "192.0.2.25", NORTH_SERVER, 51009, 443, 0x02, 40, 0),
    ]
    sentinel_packets = [
        ("2026-06-15T22:03:10Z", "192.0.2.35", "198.51.100.91", 52100, 8443, 0x02, 10, 0),
        ("2026-06-15T22:03:25Z", "192.0.2.35", "198.51.100.91", 52101, 8443, 0x02, 20, 0),
        ("2026-06-15T22:03:30Z", "192.0.2.35", "192.0.2.53", 52102, 443, 0x02, 30, 0),
    ]
    events = ndjson(SENTINEL / "events.ndjson")
    scans = ndjson(SENTINEL / "openvas-sample.ndjson")
    (NORTH / "network.pcap").write_bytes(tcp_capture(north_packets))
    (SENTINEL / "incident.pcap").write_bytes(tcp_capture(sentinel_packets))
    (SENTINEL / "graylog-gelf.ndjson").write_bytes(
        encode_rows(gelf_row(row) for row in events if "winlog" in row)
    )
    (SENTINEL / "elastic-events.bulk.ndjson").write_bytes(
        encode_rows(elastic_rows("sf-lab-events", events))
    )
    (SENTINEL / "elastic-vulnerabilities.bulk.ndjson").write_bytes(
        encode_rows(elastic_rows("sf-lab-vulnerabilities", scans))
    )


def verify_northstar():
    auth_pattern = re.compile(r"^(\S+).*?: (Failed|Accepted) password for (\S+) from (\S+) ")
    log = (NORTH / "auth.log").read_text(encoding="utf-8").splitlines()
    ssh = [match.groups() for line in log if (match := auth_pattern.search(line))]
    flagged = [row for row in ssh if row[3] == NORTH_SOURCE]
    check([row[1] for row in flagged] == ["Failed"] * 3 + ["Accepted"], "Unexpected SSH timeline")
    check({row[2] for row in flagged} == {"svc_helpdesk"}, "SSH attempts used different accounts")
    check(stamp(flagged[-1][0]) > stamp(flagged[0][0]), "SSH events were out of order")
    with (NORTH / "processes.csv").open(encoding="utf-8", newline="") as source:
        unknown = [row for row in csv.DictReader(source) if row["approved"] == "false"]
    check(len(unknown) == 1 and unknown[0]["pid"] == "2247", "Process baseline mismatch")
    print("PASS Northstar 1: three failures, one later success, one unapproved process")

    requests = (NORTH / "web.log").read_text(encoding="utf-8").splitlines()
    time, source, _, uri, status = next(line.split() for line in requests if "/support/export?" in line)
    value = parse_qs(urlsplit(uri).query)["data"][0]
    decoded = base64.b64decode(value, validate=True).decode()
    check(decoded == "export inventory to collector.example.test", "Decoded web evidence mismatch")
    check(source == flagged[-1][3] and status == "403" and stamp(time) > stamp(flagged[-1][0]),
          "Cross-source web evidence mismatch")
    print("PASS Northstar 2: decoded export request, matching SSH source, HTTP 403")

    packets = list(packets_from(NORTH / "network.pcap"))
    related = [p for p in packets if NORTH_SOURCE in (p["source"], p["destination"])]
    attempts = [p for p in related if p["source"] == NORTH_SOURCE and p["flags"] & 0x12 == 0x02]
    check(len(packets) == 7 and len(related) == 6, "Northstar packet count mismatch")
    check([p["destination_port"] for p in attempts] == [443, 8080, 8443, 8443],
          "Unexpected Northstar TCP attempts")
    check(all(p["destination"] == NORTH_SERVER for p in attempts), "Northstar destination mismatch")
    check(any(abs(p["time"] - stamp(time).timestamp()) <= 5 for p in related),
          "Northstar PCAP does not line up with the web log")
    print("PASS Northstar 3: six matching packets, repeated SYN to 8443, TCP/IP checksums")


def verify_bulk(path, index, expected):
    raw = path.read_bytes()
    check(raw.endswith(b"\n"), f"{path.name}: missing final newline")
    rows = ndjson(path)
    check(len(rows) == 2 * len(expected), f"{path.name}: bulk line count mismatch")
    check(rows[1::2] == expected, f"{path.name}: indexed documents do not match evidence")
    for action, row in zip(rows[::2], expected):
        check(action == {"index": {"_index": index, "_id": row["id"]}}, "Unexpected bulk action")
    check(len({row["id"] for row in expected}) == len(expected), "Duplicate bulk document ID")


def verify_sentinel():
    events = ndjson(SENTINEL / "events.ndjson")
    scans = ndjson(SENTINEL / "openvas-sample.ndjson")
    windows = [row for row in events if "winlog" in row]
    auth = [row for row in windows if row.get("user", {}).get("name") == "svc_ops"]
    check([row["winlog"]["event_id"] for row in auth] == [4625, 4625, 4624], "Windows auth mismatch")
    check({row["source"]["ip"] for row in auth} == {"198.51.100.42"}, "Windows auth source mismatch")
    gelf = ndjson(SENTINEL / "graylog-gelf.ndjson")
    check(len(gelf) == len(windows) == 8, "Graylog import count mismatch")
    check(gelf == [gelf_row(event) for event in windows], "Graylog replay lost fields")
    print("PASS Graylog 1: eight replay records and two failures followed by a success")

    asset = json.loads((SENTINEL / "asset-inventory.json").read_text(encoding="utf-8"))
    nmap = (SENTINEL / "nmap-sample.txt").read_text(encoding="utf-8")
    ports = [int(port) for port in re.findall(r"^(\d+)/tcp\s+open", nmap, re.MULTILINE)]
    check(ports == [22, 80, 443] == [row["port"] for row in asset["services"]], "Service scan mismatch")
    check({row["observed_version"] for row in scans} == {asset["httpd"]["version"]},
          "Scanner versions do not match the inventory")
    check({row["cve"] for row in scans} == {"CVE-2021-42013", "CVE-2021-41773", "CVE-2023-25690"},
          "Vulnerability inventory mismatch")
    config = asset["httpd"]
    check(config["version"] == "2.4.50" and config["alias_enabled"] and config["cgi_enabled_on_alias"]
          and not config["default_deny_outside_alias"] and not config["proxy_module_enabled"],
          "Asset configuration no longer supports the written triage")
    epss = json.loads((SENTINEL / "epss-2026-06-15.json").read_text(encoding="utf-8"))
    check(epss["cve"] == "CVE-2021-42013" and epss["date"] == "2026-06-15"
          and epss["epss"] == "0.999640000", "Dated FIRST EPSS score mismatch")
    print("PASS Graylog 2: three ports, three scan candidates, version/config and dated EPSS evidence")

    alert = json.loads((SENTINEL / "alert.json").read_text(encoding="utf-8"))
    processes = [row for row in windows if row["winlog"]["event_id"] == 1]
    outbound = [row for row in windows if row["winlog"]["event_id"] == 3]
    check([row["process"]["name"] for row in processes] == ["powershell.exe", "update-check.exe"],
          "Unexpected process events")
    decoded = json.loads(base64.b64decode(processes[0]["payload"], validate=True))
    check(decoded == {"action": "synthetic-inventory", "case": alert["case"]}, "Incident payload mismatch")
    check(processes[1]["process"]["parent"]["pid"] == processes[0]["process"]["pid"],
          "Process parent relationship mismatch")
    packets = list(packets_from(SENTINEL / "incident.pcap"))
    matching = [p for p in packets if (p["source"], p["destination"], p["destination_port"]) ==
                (alert["source_ip"], alert["destination_ip"], alert["destination_port"])]
    check(len(outbound) == len(matching) == 2 and all(p["flags"] == 2 for p in matching),
          "Unexpected Sentinel TCP attempts")
    for event, packet in zip(outbound, matching):
        check(event["host"]["name"] == alert["host"] and
              event["process"]["entity_id"] == processes[1]["process"]["entity_id"] and
              packet["time"] == stamp(event["@timestamp"]).timestamp() and
              (event["source"]["ip"], event["destination"]["ip"], event["destination"]["port"]) ==
              (packet["source"], packet["destination"], packet["destination_port"]),
              "Host and packet records did not correlate")
    check(stamp(alert["timestamp"]).timestamp() == matching[-1]["time"], "Alert timestamp mismatch")
    print("PASS Graylog 3: alert, decoded payload, process chain and two packet timestamps align")

    verify_bulk(SENTINEL / "elastic-events.bulk.ndjson", "sf-lab-events", events)
    check({row["host"]["os"]["type"] for row in events} == {"linux", "windows"} and len(events) == 10,
          "ELK event coverage mismatch")
    check(sum(row.get("winlog", {}).get("event_id") in (4624, 4625) for row in events) == 4
          and sum(row.get("log", {}).get("level") == "error" for row in events) == 1,
          "Expected dashboard counts changed")
    print("PASS ELK 1: bulk format and stable IDs for ten Windows/Linux events")
    check(len(processes) == 2 and len(outbound) == 2, "Detection view event counts changed")
    check(all(ipaddress.ip_address(ip) in ipaddress.ip_network("198.51.100.0/24")
              for ip in [auth[0]["source"]["ip"], alert["destination_ip"]]), "Training IP range mismatch")
    print("PASS ELK 2: two process events, two network events and documentation-range indicators")
    verify_bulk(SENTINEL / "elastic-vulnerabilities.bulk.ndjson", "sf-lab-vulnerabilities", scans)
    print("PASS ELK 3: three vulnerability records with stable bulk IDs")
    check(stamp(processes[1]["@timestamp"]) < stamp(outbound[0]["@timestamp"]),
          "Incident process starts after the connection")
    check(len(packets) == 3, "Incident capture should include one unrelated control packet")
    print("PASS ELK 4: host-to-packet timeline and unrelated control packet")


def verify_links():
    count = 0
    for document in ROOT.rglob("*.md"):
        for target in re.findall(r"\]\(([^ )]+)\)", document.read_text(encoding="utf-8")):
            if target.startswith(("https://", "http://", "#")):
                continue
            name, _, anchor = target.partition("#")
            destination = document.parent / name
            check(destination.is_file(), f"{document.name}: broken relative link {target}")
            if anchor:
                headings = re.findall(r"^#+ (.+)$", destination.read_text(encoding="utf-8"), re.MULTILINE)
                slugs = {re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-") for heading in headings}
                check(anchor in slugs, f"{document.name}: broken heading link {target}")
            count += 1
    check(count >= 10, "The portfolio index is missing lab links")
    print(f"PASS portfolio: {count} relative links resolve")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", action="store_true", help="Regenerate derived PCAP and import files.")
    args = parser.parse_args()
    if args.build:
        build()
    verify_northstar()
    verify_sentinel()
    verify_links()


if __name__ == "__main__":
    main()
