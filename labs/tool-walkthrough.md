# Live Tool Walkthrough

The offline checks use the files in this portfolio. Use the steps below with authorized lab installations for hands-on tool verification. Run the examples from the repository root. The fixture timestamps use UTC.

## Graylog

1. In Graylog, launch a **GELF HTTP** input bound to the loopback interface on port 12201. Use an isolated lab with the shell on the same machine as the input, and use a clean stream or index to make counts easy to compare.
2. In PowerShell, send each synthetic event to the input.

   ```powershell
   Get-Content evidence/sentinel/graylog-gelf.ndjson | ForEach-Object {
       $reply = Invoke-WebRequest -Uri 'http://127.0.0.1:12201/gelf' -Method Post -ContentType 'application/json' -Body $_
       if ($reply.StatusCode -ne 202) { throw "Graylog did not accept an event" }
   }
   ```

3. Set the absolute search range to June 15, 2026, 09:00–22:05 UTC. Search `source:sf-ws01` for eight messages in a clean replay. Filter `event_id:(4624 OR 4625)` for four logon events. Search `event_ref:"win-05"` for the encoded payload. Replaying sends new copies.

See [Graylog GELF inputs](https://go2docs.graylog.org/current/getting_in_log_data/gelf.html).

## Elastic

1. For a live setup, follow the [Elastic system log setup](https://www.elastic.co/docs/solutions/observability/logs/get-started-with-system-logs) and [Winlogbeat with Logstash](https://www.elastic.co/docs/reference/logstash/working-with-winlogbeat-modules) documentation for your stack version. Configure TLS, enable the lab's Windows Security and Sysmon channels, and run the Filebeat and Winlogbeat config/output tests. Verify recent events in Discover before using them in the dashboard exercise.
2. For replay, use a secured Elasticsearch instance on the same lab machine. Set `SF_ELASTIC_CA` to the lab's HTTP CA certificate path and `SF_ELASTIC_USER` to a user with write privileges on `sf-lab-*`. Curl prompts for the password.

   ```powershell
   curl.exe --fail-with-body --cacert "$env:SF_ELASTIC_CA" --user "$env:SF_ELASTIC_USER" -H "Content-Type: application/x-ndjson" --data-binary "@evidence/sentinel/elastic-events.bulk.ndjson" "https://localhost:9200/_bulk?refresh=wait_for"
   curl.exe --fail-with-body --cacert "$env:SF_ELASTIC_CA" --user "$env:SF_ELASTIC_USER" -H "Content-Type: application/x-ndjson" --data-binary "@evidence/sentinel/elastic-vulnerabilities.bulk.ndjson" "https://localhost:9200/_bulk?refresh=wait_for"
   ```

3. Confirm each response has `"errors": false`. In Kibana, create data views for `sf-lab-events` and `sf-lab-vulnerabilities` with `@timestamp` as the time field. Set the Discover date range to June 15, 2026, 09:00–22:05 UTC. The event index should show 10 documents and the vulnerability index three. Replaying the same files updates the existing document IDs.

See [Elasticsearch Bulk API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk) and [Kibana data views](https://www.elastic.co/docs/explore-analyze/find-and-organize/data-views/create-data-view).

## Verification evidence to collect in a live lab

| Tool | Evidence to retain |
|---|---|
| Graylog | Search showing the replayed records, with the UTC window and event IDs visible |
| Kibana | Discover counts for each index, the Lens dashboard, and the incident query showing the process entity |
| Wireshark | The saved filter and matching frame numbers from the supplied PCAP files |
| Nmap and OpenVAS | Output from an authorized target, affected version/configuration, and a dated FIRST EPSS result |
