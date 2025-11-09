# Melrose Networks (Melrose Labs Ltd) - https://melrosenetworks.com
# Date: 2025-11-08
# Support: support@melrosenetworks.com
# Disclaimer: Provided "as is" without warranty; use at your own risk.
# Title: s1ap_stats.py
# Description: Compute S1AP capture statistics via tshark: counts by procedure
# code, IP addresses sent/received, and cell identifiers.

import argparse
import subprocess
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple, Set


def normalize_proc_code(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip().strip('"')
    if not s:
        return None
    digits = "".join(ch for ch in s if ch.isdigit())
    return digits if digits else s


def normalize_cell_id(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    s = str(value).strip().strip('"').replace(":", "").replace(" ", "").upper()
    return s or None


def get_available_fields() -> set:
    out = subprocess.run(["tshark", "-G", "fields"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if out.returncode != 0:
        return set()
    names = set()
    for line in out.stdout.splitlines():
        # Format: F<tab>field_name<tab>...
        if not line or line[0] != "F":
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            names.add(parts[1])
    return names


def run_tshark_stats(input_file: str) -> Tuple[int, Optional[float], Optional[float], Counter, Dict[str, int], Dict[str, int], Counter]:
    if not shutil.which("tshark"):
        raise RuntimeError("tshark not found on PATH")
    # Discover available preferences to conditionally enable reassembly
    def get_available_prefs() -> Set[str]:
        out = subprocess.run(["tshark", "-G", "defaultprefs"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        prefs: Set[str] = set()
        if out.returncode != 0:
            return prefs
        for line in out.stdout.splitlines():
            if ":" in line:
                key = line.split(":", 1)[0].strip()
                if key:
                    prefs.add(key)
        return prefs
    prefs = get_available_prefs()
    # Discover available fields to avoid invalid-field failures
    avail = get_available_fields()
    time_field = "frame.time_epoch" if "frame.time_epoch" in avail else None
    proc_candidates = ["s1ap.procedureCode", "s1ap.procedure_code"]
    proc_fields = [f for f in proc_candidates if f in avail]
    ip_src_fields = [f for f in ("ip.src", "ipv6.src") if f in avail]
    ip_dst_fields = [f for f in ("ip.dst", "ipv6.dst") if f in avail]
    # Broad set of likely cell-id fields; we will include only those actually present
    cell_candidates = [
        "s1ap.eutran_cgi.cell_id",
        "s1ap.eutran_cgi.eutran_cell_id",
        "s1ap.ecgi.cell_identity",
        "s1ap.cell_id",
        "s1ap.CellIdentity",
        "s1ap.cellIdentity",
        "s1ap.EUTRAN-CGI.cell_ID",
        "s1ap.eUTRAN-CGI.cell_ID",
        "s1ap.eutran_cgi.cellIdentity",
    ]
    cell_fields = [f for f in cell_candidates if f in avail]

    def run_and_parse(with_fields: list) -> Tuple[int, Optional[float], Optional[float], Counter, Dict[str, int], Dict[str, int], Counter]:
        nonlocal time_field, proc_fields, ip_src_fields, ip_dst_fields, cell_fields
        # Recompute the categories restricted to provided list
        local_time_field = "frame.time_epoch" if "frame.time_epoch" in with_fields else None
        local_proc_fields = [f for f in proc_candidates if f in with_fields]
        local_ip_src_fields = [f for f in ("ip.src", "ipv6.src") if f in with_fields]
        local_ip_dst_fields = [f for f in ("ip.dst", "ipv6.dst") if f in with_fields]
        local_cell_fields = [f for f in cell_candidates if f in with_fields]

        cmd = ["tshark", "-r", input_file, "-Y", "s1ap", "-n", "-T", "fields"]
        # Enable SCTP reassembly if supported and decode S1AP on standard port
        if "sctp.desegment_sctp_streams" in prefs:
            cmd.extend(["-o", "sctp.desegment_sctp_streams:true"])
        if "sctp.reassemble_user_messages" in prefs:
            cmd.extend(["-o", "sctp.reassemble_user_messages:true"])
        cmd.extend(["-d", "sctp.port==36412,s1ap"])
        for f in with_fields:
            cmd.extend(["-e", f])
        cmd.extend(["-E", "separator=\t", "-E", "quote=d", "-E", "occurrence=f"])

        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"exit {proc.returncode}")

        lines = proc.stdout.splitlines()
        count = 0
        t_min = None
        t_max = None
        proc_counts: Counter = Counter()
        ip_sent: Dict[str, int] = defaultdict(int)
        ip_recv: Dict[str, int] = defaultdict(int)
        cell_counts: Counter = Counter()

        for line in lines:
            if not line:
                continue
            parts = line.split("\t")
            vals = {with_fields[i]: (parts[i] if i < len(parts) else "") for i in range(len(with_fields))}
            # time range
            if local_time_field:
                # tshark may quote fields when -E quote=d; strip quotes before float()
                raw_time = vals.get(local_time_field, "")
                s_time = str(raw_time).strip().strip('"')
                try:
                    t = float(s_time) if s_time else None
                except Exception:
                    t = None
                if t is not None and not (t != t):
                    if t_min is None or t < t_min:
                        t_min = t
                    if t_max is None or t > t_max:
                        t_max = t
            # procedure codes
            for pf in local_proc_fields:
                p_raw = vals.get(pf, "")
                if p_raw:
                    p_norm = normalize_proc_code(p_raw)
                    if p_norm is not None:
                        proc_counts[p_norm] += 1
                    break
            # ip sent/received
            for key in local_ip_src_fields:
                v = vals.get(key, "")
                v = str(v).strip().strip('"')
                if v:
                    ip_sent[v] += 1
            for key in local_ip_dst_fields:
                v = vals.get(key, "")
                v = str(v).strip().strip('"')
                if v:
                    ip_recv[v] += 1
            # cell ids (collect from any available cell fields; may be comma separated)
            for cf in local_cell_fields:
                cell_val = vals.get(cf, "")
                if cell_val:
                    for item in str(cell_val).split(","):
                        norm = normalize_cell_id(item)
                        if norm:
                            cell_counts[norm] += 1
            count += 1
        return count, t_min, t_max, proc_counts, dict(ip_sent), dict(ip_recv), cell_counts

    # Preferred path using discovered fields
    fields: list = []
    if time_field:
        fields.append(time_field)
    fields.extend(proc_fields)
    fields.extend(ip_src_fields)
    fields.extend(ip_dst_fields)
    fields.extend(cell_fields)
    if fields:
        # Try to include time if possible even if discovery missed it
        if "frame.time_epoch" not in fields:
            try:
                return run_and_parse(fields + ["frame.time_epoch"])
            except Exception:
                # fall back to without time
                return run_and_parse(fields)
        else:
            return run_and_parse(fields)

    # Fallback: try several robust field combinations until one succeeds
    fallback_attempts = [
        ["frame.time_epoch", "s1ap.procedureCode", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "s1ap.CellIdentity"],
        ["frame.time_epoch", "s1ap.procedure_code", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "s1ap.CellIdentity"],
        ["s1ap.procedureCode", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "s1ap.CellIdentity"],
        ["s1ap.procedure_code", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "s1ap.CellIdentity"],
        ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst"],
        ["ip.src", "ip.dst"],
    ]
    last_err: Optional[str] = None
    has_epoch = "frame.time_epoch" in avail
    for attempt in fallback_attempts:
        # Prefer attempting with epoch time if supported
        if has_epoch and "frame.time_epoch" not in attempt:
            try:
                return run_and_parse(attempt + ["frame.time_epoch"])
            except Exception as e:
                last_err = str(e)
                # fall through to try without time
        try:
            return run_and_parse(attempt)
        except Exception as e:
            last_err = str(e)
            continue
    raise RuntimeError(f"No compatible fields found in tshark for S1AP stats (last error: {last_err})")


def main():
    parser = argparse.ArgumentParser(description="S1AP capture statistics")
    parser.add_argument("-i", "--input", required=True, help="Input PCAP/PCAPNG file")
    parser.add_argument("--top", type=int, default=0, help="Only show top N items for long lists (0 = all)")
    args = parser.parse_args()

    try:
        count, t_min, t_max, proc_counts, ip_sent, ip_recv, cell_counts = run_tshark_stats(args.input)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)

    print("=== S1AP Statistics ===")
    print(f"- Number of S1AP packets: {count}")
    if t_min is not None and t_max is not None:
        start_dt = datetime.fromtimestamp(t_min, tz=timezone.utc).isoformat()
        end_dt = datetime.fromtimestamp(t_max, tz=timezone.utc).isoformat()
        span = t_max - t_min
        print(f"- Time period: {start_dt} to {end_dt} (duration {span:.2f}s)")
    else:
        print("- Time period: n/a")

    def maybe_slice(items):
        if args.top and args.top > 0:
            return items[: args.top]
        return items

    # Procedure codes
    print("- Procedure codes (code=count):")
    proc_list = sorted(((k, v) for k, v in proc_counts.items()), key=lambda x: (int(x[0]) if x[0].isdigit() else 9999, x[0]))
    for code, cnt in maybe_slice(proc_list):
        print(f"  {code}={cnt}")

    # IPs sent/received
    print("- IP addresses sent (ip=count):")
    sent_list = sorted(ip_sent.items(), key=lambda x: (-x[1], x[0]))
    for ip, cnt in maybe_slice(sent_list):
        print(f"  {ip}={cnt}")
    print("- IP addresses received (ip=count):")
    recv_list = sorted(ip_recv.items(), key=lambda x: (-x[1], x[0]))
    for ip, cnt in maybe_slice(recv_list):
        print(f"  {ip}={cnt}")

    # Cell IDs
    print("- Cell IDs (id=count):")
    cell_list = sorted(cell_counts.items(), key=lambda x: (-x[1], x[0]))
    for cid, cnt in maybe_slice(cell_list):
        print(f"  {cid}={cnt}")


if __name__ == "__main__":
    main()


