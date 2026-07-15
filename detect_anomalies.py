
import csv, sys, statistics
from collections import defaultdict

admin_ports = {22, 3389, 445, 5985, 5986}

def format(path):
    rows = []
    with open(path) as f:
        for row in csv.DictReader(f):
            if row["ts"].startswith("#") or not row.get("src_ip"):
                continue
            row["bytes_out"] = int(row["bytes_out"]); row["dst_port"] = int(row["dst_port"])
            rows.append(row)
    return rows

def find_p95(rows):
    out = defaultdict(list)
    for r in rows:
        out[r["src_ip"]].append(r["bytes_out"])
    return {h: max(v) if len(v) < 3 else statistics.quantiles(v, n=20)[-1]
        for h, v in out.items()}
    
def detectAnomalies(baseline, logs):
    p95 = find_p95(baseline)
    hits = []
    scan = defaultdict(set)       
    beacon = defaultdict(list)
    for r in logs:
        comp = p95.get(r["src_ip"], 10_000)
        if r["bytes_out"] > 10 * comp and r["bytes_out"] > 1_000_000:
            hits.append(("exfil", r["src_ip"], r["dst_ip"], r["bytes_out"]))
    for r in logs:
        if r["dst_port"] in admin_ports:
            scan[r["src_ip"]].add(r["dst_ip"])
    for src, dst in scan.items():
        if len(dst) >= 4:
            hits.append(("port_scan", src, f"{len(dst)}" , sorted(admin_ports)))
    for r in logs:
        beacon[(r["src_ip"], r["dst_ip"], r["dst_port"])].append(r["bytes_out"])
    for (src_ip, dst_ip, dst_port), bytes in beacon.items():
        if len(bytes) >= 4 and statistics.pstdev(bytes) < 50:
            hits.append(("beaconing", src_ip, f"{dst_ip} : {dst_port}", f"{len(bytes)} hits, low jitter"))
    return hits

def main():
    baseline= format(sys.argv[1])
    window = format(sys.argv[2])
    hits = detectAnomalies(baseline, window)
    if not hits:
        print("No anomalies detected")
    for cls, src, dst, detail in hits:
        print(f"[{cls:9}] src={src:<13} dst={dst}  ::  {detail}")
    print(f"\n{len(hits)} candidate(s).")

main()

