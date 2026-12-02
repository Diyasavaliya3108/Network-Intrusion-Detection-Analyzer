import argparse,csv,json
from collections import defaultdict
from pathlib import Path

def analyze(rows, port_scan_threshold=5, byte_threshold=1000000):
    by_src=defaultdict(list)
    for r in rows:
        try: r["dst_port_int"]=int(r.get("dst_port",0)); r["bytes_int"]=int(r.get("bytes",0))
        except ValueError: continue
        by_src[r.get("src_ip","unknown")].append(r)
    findings=[]
    for src,items in by_src.items():
        ports=sorted({x["dst_port_int"] for x in items})
        total=sum(x["bytes_int"] for x in items)
        if len(ports)>=port_scan_threshold:
            findings.append({"severity":"MEDIUM","type":"possible_port_scan","source":src,
                             "distinct_destination_ports":len(ports),"ports":ports})
        risky=[x for x in items if x["dst_port_int"] in (21,23,445,3389,5900)]
        if risky:
            findings.append({"severity":"LOW","type":"sensitive_service_traffic","source":src,
                             "ports":sorted({x["dst_port_int"] for x in risky}),"count":len(risky)})
        if total>byte_threshold:
            findings.append({"severity":"INFO","type":"high_source_byte_volume","source":src,"total_bytes":total})
    return findings

def main():
    p=argparse.ArgumentParser();p.add_argument("--input",required=True);p.add_argument("--output",default="findings.json")
    a=p.parse_args()
    with open(a.input,newline="",encoding="utf-8-sig") as f: rows=list(csv.DictReader(f))
    out={"flows_analyzed":len(rows),"findings":analyze(rows)}
    Path(a.output).parent.mkdir(parents=True,exist_ok=True);Path(a.output).write_text(json.dumps(out,indent=2))
    print(f'Analyzed {len(rows)} flows; findings: {len(out["findings"])}')
    for x in out["findings"]: print(x["severity"],x["type"],x["source"])
if __name__=="__main__":main()
