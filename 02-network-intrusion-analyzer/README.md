# Network Intrusion Detection Analyzer
**Level:** Beginner–Intermediate | **Domain:** Network security, traffic analysis

Analyze a CSV of network flow records offline. The tool groups traffic by source IP, detects many distinct destination ports, flags selected risky service ports, and highlights unusually large byte counts.

## Requirements
Python 3.9+. Install with `python -m pip install -r requirements.txt`.

## Run
```bash
python src/network_analyzer.py --input data/sample_flows.csv --output reports/flow_findings.json
```
Input columns: `timestamp,src_ip,dst_ip,dst_port,protocol,bytes`. Use your own authorized NetFlow/Zeek-derived CSV after mapping to these fields.

## Tests
`python -m unittest discover -s tests -v`

## Dataset and findings
`data/sample_flows.csv` is fully synthetic and uses documentation IP ranges. See `findings/sample-investigation.md`.

## Safety
This project analyzes recorded metadata only. It does not sniff networks, scan hosts, or transmit packets. Obtain authorization before collecting network data.
