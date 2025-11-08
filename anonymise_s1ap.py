# Melrose Networks (Melrose Labs Ltd) - https://melrosenetworks.com
# Date: 2025-11-08
# Support: support@melrosenetworks.com
# Disclaimer: Provided "as is" without warranty; use at your own risk.
# Title: anonymise_s1ap.py
# Description: Stream PCAP/PCAPNG, anonymise IMSIs in S1AP (incl. NAS where
# possible), with options to strip or anonymise NAS and filter by procedure.

import argparse
import hashlib
import time
from typing import Dict, List, Optional, Set, Tuple

import pyshark
import os
import subprocess
import shutil
from scapy.utils import PcapReader, PcapWriter
try:
    # Optional NAS decoder
    from pycrate_mobile.NAS import parse_NAS  # type: ignore
    _PYCRATE_AVAILABLE = True
except Exception:
    _PYCRATE_AVAILABLE = False
try:
    # Available in newer Scapy for pcapng
    from scapy.utils import PcapNgReader  # type: ignore
except Exception:
    PcapNgReader = None  # type: ignore
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.sctp import SCTP, SCTPChunkData
from datetime import datetime, timezone

# Global IMSI mapping (original -> anonymised)
imsi_map: Dict[str, str] = {}
anonymise_mcc: str = "999"
anonymise_mnc: str = "99"

def normalize_proc_code(proc_val: Optional[str]) -> Optional[str]:
    """Normalize Wireshark S1AP procedure_code to a comparable string.
    Prefer the decimal digits if present; otherwise return stripped original.
    """
    if proc_val is None:
        return None
    s = str(proc_val).strip()
    if not s:
        return None
    digits = "".join(ch for ch in s if ch.isdigit())
    return digits if digits else s


def anonymise_imsi_same_length(imsi: str) -> str:
    """Generate a numeric anonymised IMSI of the same length as input.

    The anonymised IMSI will start with the configured MCC and MNC (defaults: MCC 999, MNC 99),
    and the remaining digits are deterministically derived from a hash of the original IMSI.
    """
    if imsi in imsi_map: return imsi_map[imsi]

    h = hashlib.sha256(imsi.encode()).digest()
    digits: List[str] = []
    for b in h:
        # map each byte to two decimal digits (0..9) deterministically
        d1 = (b // 16) % 10
        d2 = (b % 16) % 10
        digits.append(str(d1))
        if len(digits) >= len(imsi) - 1:
            break
        digits.append(str(d2))
        if len(digits) >= len(imsi) - 1:
            break

    # Build prefix from configured MCC/MNC, then fill remaining with hashed digits
    prefix = f"{anonymise_mcc}{anonymise_mnc}"
    remaining_len = max(0, len(imsi) - len(prefix))
    anonymised = (prefix + ("".join(digits))[:remaining_len])[:len(imsi)]
    imsi_map[imsi] = anonymised
    return anonymised


def tbcd_encode(digits: str) -> bytes:
    """Encode decimal digits into TBCD (Telephony BCD) as used for IMSI.

    Low nibble = first digit, high nibble = second digit; pad high nibble of
    last octet with 0xF if odd number of digits.
    """
    out = bytearray()
    n = len(digits)
    i = 0
    while i < n:
        d1 = int(digits[i])
        if i + 1 < n:
            d2 = int(digits[i + 1])
            out.append((d2 << 4) | d1)
            i += 2
        else:
            out.append((0xF << 4) | d1)
            i += 1
    return bytes(out)

def tbcd_encode_high_first(digits: str) -> bytes:
    """Encode decimal digits into BCD with first digit in high nibble (variant seen in some stacks)."""
    out = bytearray()
    n = len(digits)
    i = 0
    while i < n:
        d1 = int(digits[i])
        if i + 1 < n:
            d2 = int(digits[i + 1])
            out.append((d1 << 4) | d2)
            i += 2
        else:
            out.append((d1 << 4) | 0xF)
            i += 1
    return bytes(out)

def build_nas_imsi_identity_content(imsi_digits: str) -> Optional[bytes]:
    """Build NAS 'Mobile identity - IMSI' content octets (excluding the preceding length octet).
    Layout per 3GPP TS 24.301:
      - Octet 1: high nibble: odd/even + type (IMSI=001b), low nibble: first digit
      - Octets 2..N: subsequent digits packed low/high nibbles; pad high nibble of last octet with 0xF if odd.
    Returns None if input invalid.
    """
    if not imsi_digits or not imsi_digits.isdigit():
        return None
    digits = imsi_digits
    odd = (len(digits) % 2 == 1)
    # high nibble: 0b1ooo where o=odd/even bit at b3, and type '001' for IMSI
    # Even=0, Odd=1 in b3. Thus high nibble = 0x9 if odd else 0x1
    high = 0x9 if odd else 0x1
    first_octet = (high << 4) | int(digits[0])
    out = bytearray([first_octet])
    i = 1
    while i < len(digits):
        d_low = int(digits[i])
        if i + 1 < len(digits):
            d_high = int(digits[i + 1])
            out.append((d_high << 4) | d_low)
            i += 2
        else:
            out.append((0xF << 4) | d_low)
            i += 1
    return bytes(out)

def find_all(haystack: bytes, needle: bytes) -> List[int]:
    """Return all start offsets of needle in haystack."""
    offsets: List[int] = []
    start = 0
    if not needle:
        return offsets
    while True:
        idx = haystack.find(needle, start)
        if idx == -1:
            break
        offsets.append(idx)
        start = idx + 1
    return offsets


def extract_sctp_data_chunks(pkt) -> List[SCTPChunkData]:
    """Return list of SCTP DATA chunks within packet (if any), traversing payload chain without relying on SCTPChunk base type."""
    chunks: List[SCTPChunkData] = []
    if SCTP not in pkt:
        return chunks
    layer = pkt[SCTP].payload
    # Traverse chained SCTP chunks via payload relation; be tolerant of Scapy versions
    hops = 0
    while layer is not None and hops < 64:
        name = getattr(layer, "name", "")
        clsname = layer.__class__.__name__
        # Heuristic: SCTP chunk layers usually have 'SCTP' in name/class or a 'chunk_type' attribute
        if not ("SCTP" in name or "SCTP" in clsname or hasattr(layer, "chunk_type")):
            break
        if isinstance(layer, SCTPChunkData) and hasattr(layer, "data") and layer.data is not None:
            chunks.append(layer)
        layer = getattr(layer, "payload", None)
        hops += 1
    return chunks


def collect_s1ap_metadata_tshark(
    input_file: str,
    include_set: Optional[Set[str]],
    exclude_set: Optional[Set[str]],
) -> Optional[Dict[int, Dict[str, object]]]:
    """Fast path: use tshark to extract metadata quickly.
    Tries multiple field sets to accommodate Wireshark versions. Returns None if all attempts fail.
    """
    if not shutil.which("tshark"):
        return None
    attempts: List[List[str]] = [
        ["frame.number", "e212.imsi", "s1ap.NAS_PDU", "s1ap.procedureCode"],
        ["frame.number", "e212.imsi", "s1ap.nAS_PDU", "s1ap.procedureCode"],
        ["frame.number", "e212.imsi", "s1ap.NAS_PDU", "s1ap.procedure_code"],
        ["frame.number", "e212.imsi", "s1ap.nAS_PDU", "s1ap.procedure_code"],
        ["frame.number", "e212.imsi", "s1ap.procedureCode"],
        ["frame.number", "e212.imsi", "s1ap.procedure_code"],
        ["frame.number", "e212.imsi", "s1ap.NAS_PDU"],
        ["frame.number", "e212.imsi", "s1ap.nAS_PDU"],
        ["frame.number", "e212.imsi"],
    ]
    proc = None
    used_fields: Optional[List[str]] = None
    last_err: Optional[Exception] = None
    last_err_msg: Optional[str] = None
    for fields in attempts:
        cmd = [
            "tshark",
            "-r", input_file,
            "-Y", "s1ap",
            "-n",
            "-T", "fields",
        ]
        for f in fields:
            cmd.extend(["-e", f])
        # Common output formatting
        cmd.extend([
            "-E", "separator=\t",
            "-E", "quote=d",
            "-E", "occurrence=f",
        ])
        try:
            print(f"Scanning S1AP metadata (tshark fast path, fields: {', '.join(fields)})...")
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode == 0:
                used_fields = fields
                break
            else:
                # If error mentions unknown preference, retry without any -o options (none currently used)
                last_err_msg = proc.stderr.strip() or f"exit {proc.returncode}"
                proc = None
                used_fields = None
                continue
        except Exception as e:
            last_err = e
            continue
    if proc is None or used_fields is None:
        msg = last_err_msg or str(last_err)
        print(f"tshark fast path failed ({msg}); falling back to PyShark.")
        return None

    meta: Dict[int, Dict[str, object]] = {}
    lines = proc.stdout.splitlines()
    seen = 0
    t0 = time.time()
    last_log = t0
    for line in lines:
        if not line:
            continue
        parts = line.split("\t")
        # Map parts by used_fields
        vals: Dict[str, str] = {}
        for i, f in enumerate(used_fields):
            vals[f] = parts[i] if i < len(parts) else ""
        frame_s = vals.get("frame.number", "")
        imsi_s = vals.get("e212.imsi", "")
        nas_s = vals.get("s1ap.NAS_PDU", "") or vals.get("s1ap.nAS_PDU", "")
        proc_s = vals.get("s1ap.procedureCode", "") or vals.get("s1ap.procedure_code", "")
        try:
            frame_no = int(frame_s.strip().strip('"'))
        except Exception:
            continue

        proc_val_raw = proc_s.strip().strip('"') or None
        proc_val_norm = normalize_proc_code(proc_val_raw)
        allowed = True
        if include_set is not None:
            # If procedure code is unknown, do not drop the packet; keep it (best-effort)
            if proc_val_norm is not None:
                allowed = (proc_val_norm in include_set) or (proc_val_raw in include_set)
        if exclude_set is not None and allowed:
            if (proc_val_norm in exclude_set) or (proc_val_raw in exclude_set):
                allowed = False

        imsis: Set[str] = set()
        nas_payloads: List[bytes] = []

        # e212.imsi can be a comma-joined list when multiple are present
        imsi_s = imsi_s.strip().strip('"')
        if imsi_s:
            for item in imsi_s.split(","):
                digits = "".join(ch for ch in item if ch.isdigit())
                if 5 <= len(digits) <= 16:
                    imsis.add(digits)

        # s1ap.nas_pdu may be comma-joined; each element may be colon/space separated hex
        nas_s = nas_s.strip().strip('"')
        if nas_s:
            for item in nas_s.split(","):
                hexstr = item.replace(":", "").replace(" ", "")
                if len(hexstr) >= 2 and len(hexstr) % 2 == 0:
                    try:
                        nas_payloads.append(bytes.fromhex(hexstr))
                    except Exception:
                        pass

        meta[frame_no] = {
            "allowed": allowed,
            "procedure_code": proc_val_norm,
            "procedure_code_raw": proc_val_raw,
            "imsis": imsis,
            "nas_payloads": nas_payloads,
        }

        seen += 1
        now = time.time()
        if now - last_log >= 2.0:
            rate = seen / (now - t0) if (now - t0) > 0 else 0.0
            print(f"Metadata: {seen} S1AP frames scanned ({rate:.1f} pkt/s)")
            last_log = now

    return meta


def collect_s1ap_metadata_pyshark(
    input_file: str,
    include_set: Optional[Set[str]],
    exclude_set: Optional[Set[str]],
) -> Dict[int, Dict[str, object]]:
    """Use PyShark to collect per-frame metadata: pass/filter, IMSIs, NAS-PDU bytes."""
    meta: Dict[int, Dict[str, object]] = {}
    cap = pyshark.FileCapture(
        input_file,
        display_filter="s1ap",
        keep_packets=False,  # stream to reduce memory
    )
    print("Scanning S1AP metadata (PyShark)...")
    seen = 0
    t0 = time.time()
    last_log = t0
    for pkt in cap:
        try:
            frame_no = int(pkt.number)
        except Exception:
            continue
        seen += 1
        now = time.time()
        if now - last_log >= 2.0:
            rate = seen / (now - t0) if (now - t0) > 0 else 0.0
            print(f"Metadata: {seen} S1AP frames scanned ({rate:.1f} pkt/s)")
            last_log = now

        # Determine procedure code if available
        proc_val: Optional[str] = None
        try:
            if hasattr(pkt, "s1ap"):
                if hasattr(pkt.s1ap, "procedure_code"):
                    proc_val = str(getattr(pkt.s1ap, "procedure_code"))
                elif hasattr(pkt.s1ap, "procedureCode"):
                    proc_val = str(getattr(pkt.s1ap, "procedureCode"))
        except Exception:
            proc_val = None
        proc_val_norm = normalize_proc_code(proc_val)

        allowed = True
        if include_set is not None:
            # If procedure code is unknown, do not drop the packet; keep it (best-effort)
            if proc_val_norm is not None or proc_val is not None:
                allowed = (proc_val_norm in include_set) or (proc_val in include_set)
        if exclude_set is not None and allowed:
            if (proc_val_norm in exclude_set) or (proc_val in exclude_set):
                allowed = False

        imsis: Set[str] = set()
        nas_payloads: List[bytes] = []

        # Collect IMSIs from any layer fields that contain 'imsi'
        try:
            for lyr in pkt.layers:
                if not hasattr(lyr, "field_names"):
                    continue
                for fname in getattr(lyr, "field_names", []) or []:
                    if "imsi" in fname.lower():
                        try:
                            val = getattr(lyr, fname)
                            if val is None:
                                continue
                            digits = "".join(ch for ch in str(val) if ch.isdigit())
                            if 5 <= len(digits) <= 16:  # sanity bounds
                                imsis.add(digits)
                        except Exception:
                            continue
        except Exception:
            pass

        # Explicitly check e212 layer (Wireshark generic IMSI decoder)
        try:
            if hasattr(pkt, "e212") and hasattr(pkt.e212, "imsi"):
                val = getattr(pkt.e212, "imsi")
                if val:
                    digits = "".join(ch for ch in str(val) if ch.isdigit())
                    if 5 <= len(digits) <= 16:
                        imsis.add(digits)
        except Exception:
            pass

        # Attempt to fetch NAS-PDU bytes as hex and decode to bytes for later zeroing
        # The field is often exposed on the s1ap layer as 'nas_pdu' (derived from 'NAS-PDU')
        try:
            if hasattr(pkt, "s1ap"):
                candidates = []
                for cand in ["nas_pdu", "nas_eps", "nas_pdu_value", "nas_pdu_bytes"]:
                    if hasattr(pkt.s1ap, cand):
                        candidates.append(getattr(pkt.s1ap, cand))
                for c in candidates:
                    if not c:
                        continue
                    hexstr = str(c).replace(":", "").replace(" ", "")
                    if all(ch in "0123456789abcdefABCDEF" for ch in hexstr) and len(hexstr) % 2 == 0 and len(hexstr) >= 2:
                        try:
                            nas_payloads.append(bytes.fromhex(hexstr))
                        except Exception: continue
        except Exception:
            pass

        meta[frame_no] = {
            "allowed": allowed,
            "procedure_code": proc_val_norm,
            "procedure_code_raw": proc_val,
            "imsis": imsis,
            "nas_payloads": nas_payloads,
        }

    cap.close()
    return meta


def collect_s1ap_metadata(
    input_file: str,
    include_set: Optional[Set[str]],
    exclude_set: Optional[Set[str]],
) -> Dict[int, Dict[str, object]]:
    meta = collect_s1ap_metadata_tshark(input_file, include_set, exclude_set)
    if meta is not None:
        return meta
    return collect_s1ap_metadata_pyshark(input_file, include_set, exclude_set)


def try_open_reader(input_file: str):
    """Open a streaming reader that supports the input (pcap/pcapng)."""
    if PcapNgReader is not None:
        try:
            return PcapNgReader(input_file)
        except Exception:
            pass
    return PcapReader(input_file)

def process_pcap(
    input_file: str,
    output_file: str,
    imsi_map_file: str,
    include: Optional[Set[str]] = None,
    exclude: Optional[Set[str]] = None,
    strip_nas: bool = False,
    anonymise_nas: bool = False,
    drop_encrypted_nas: bool = False,
):
    start = time.time()

    # File size for byte-based progress (works for local files)
    try:
        file_size = os.path.getsize(input_file)
    except Exception:
        file_size = None

    # Discover S1AP frames, IMSIs, NAS-PDUs, and filters using PyShark
    meta = collect_s1ap_metadata(input_file, include, exclude)

    # Stream read/write with Scapy to avoid loading entire capture
    reader = try_open_reader(input_file)
    writer = PcapWriter(output_file, append=False, sync=False)
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    pps_by_second: Dict[int, int] = {}
    pps_all_by_second: Dict[int, int] = {}
    scanned_total = 0
    scanned_s1ap_total = 0
    processed_total = 0
    processed_s1ap = 0
    last_progress_time = start
    progress_every_pkts = 5000  # adjust as needed
    progress_every_secs = 2.0
    # Try to access underlying file pointer for byte offset
    reader_fp = getattr(reader, "f", None) or getattr(reader, "fd", None) or getattr(reader, "fh", None)

    for idx, pkt in enumerate(reader, start=1):
        # Track capture time range from Scapy timestamps
        try:
            ts = float(pkt.time) if hasattr(pkt, "time") else None
        except Exception:
            ts = None
        if ts is not None:
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts
            # Count ALL frames per-second
            sec_key_all = int(ts)
            pps_all_by_second[sec_key_all] = pps_all_by_second.get(sec_key_all, 0) + 1

        # Bump scanned count for every frame read
        scanned_total += 1

        info = meta.get(idx)
        if info is None:
            # Non-S1AP frame: do not include in output
            # periodic progress based on bytes read (even if nothing written)
            now = time.time()
            if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                elapsed = now - start
                rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
                pct = None
                if file_size and reader_fp and hasattr(reader_fp, "tell"):
                    try:
                        pos = reader_fp.tell()
                        pct = (pos / file_size * 100.0)
                    except Exception:
                        pct = None
                if pct is not None:
                    print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
                else:
                    print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
                last_progress_time = now
            continue
        # S1AP frame: always count per-second S1AP/all stats
        scanned_s1ap_total += 1
        if ts is not None:
            sec_key = int(ts)
            pps_by_second[sec_key] = pps_by_second.get(sec_key, 0) + 1
            pps_all_by_second[sec_key] = pps_all_by_second.get(sec_key, 0) + 1
        if not info.get("allowed", True):
            # Filter out disallowed S1AP frames: do not write to output
            continue

        # Gather planned replacements from IMSIs (TBCD-encoded in NAS)
        replacements: List[Tuple[bytes, bytes]] = []
        for imsi in sorted(info.get("imsis", set())):
            fake = anonymise_imsi_same_length(imsi)
            if len(fake) != len(imsi):
                continue
            old_tbcd = tbcd_encode(imsi)
            new_tbcd = tbcd_encode(fake)
            if old_tbcd and len(old_tbcd) == len(new_tbcd):
                replacements.append((old_tbcd, new_tbcd))
            # Try variant nibble ordering
            old_tbcd_h = tbcd_encode_high_first(imsi)
            new_tbcd_h = tbcd_encode_high_first(fake)
            if old_tbcd_h and len(old_tbcd_h) == len(new_tbcd_h):
                replacements.append((old_tbcd_h, new_tbcd_h))
            # Also replace any ASCII decimal representation if present
            try:
                old_ascii = imsi.encode("ascii")
                new_ascii = fake.encode("ascii")
                replacements.append((old_ascii, new_ascii))
            except Exception:
                pass

        # NAS processing
        nas_payloads = info.get("nas_payloads", [])
        # Optionally drop frames that carry security protected NAS
        if drop_encrypted_nas:
            should_drop = False
            for nas_bytes in nas_payloads:
                if nas_bytes and ((nas_bytes[0] >> 4) & 0x0F) != 0x0:
                    should_drop = True
                    break
            if should_drop:
                continue
        if strip_nas:
            # zero NAS payloads
            for nas_bytes in nas_payloads:
                if nas_bytes:
                    replacements.append((nas_bytes, b"\x00" * len(nas_bytes)))
        elif anonymise_nas and nas_payloads:
            # attempt NAS decode and IMSI anonymisation, then re-encode (length-preserving)
            for nas_bytes in nas_payloads:
                new_nas = None
                if _PYCRATE_AVAILABLE:
                    try:
                        msg = parse_NAS(nas_bytes)
                        # Brute-force walk: convert to bytes, then replace any IMSI digit sequences
                        # using known IMSIs for this frame; ensures length stays constant.
                        enc = bytes(msg.to_bytes()) if hasattr(msg, "to_bytes") else None
                        if enc is None:
                            # fallback to original bytes
                            enc = nas_bytes
                    except Exception:
                        enc = nas_bytes
                else:
                    enc = nas_bytes
                # Determine security header and inner plain NAS offset (if present)
                sec_type = (enc[0] >> 4) & 0x0F if len(enc) > 0 else 0
                if sec_type in (2, 4):
                    # Ciphered NAS: cannot anonymise without keys; leave as-is (or drop earlier if configured)
                    pass
                inner_off = 0
                if sec_type in (1, 3):
                    # Integrity protected (or integrity+ciphered for 3, but then payload is ciphered)
                    inner_off = 6
                elif sec_type in (2, 4):
                    inner_off = 2  # sequence number present; but payload is ciphered
                work = enc[inner_off:] if inner_off < len(enc) else enc

                # Apply TBCD and ASCII replacements for IMSIs detected in frame within inner plain NAS
                for imsi in sorted(info.get("imsis", set())):
                    fake = anonymise_imsi_same_length(imsi)
                    # TBCD
                    try:
                        old_tb = tbcd_encode(imsi)
                        new_tb = tbcd_encode(fake)
                        if old_tb and len(old_tb) == len(new_tb) and old_tb in work:
                            work = work.replace(old_tb, new_tb)
                        # variant nibble ordering
                        old_tb_h = tbcd_encode_high_first(imsi)
                        new_tb_h = tbcd_encode_high_first(fake)
                        if old_tb_h and len(old_tb_h) == len(new_tb_h) and old_tb_h in work:
                            work = work.replace(old_tb_h, new_tb_h)
                        # ASCII
                        old_a = imsi.encode("ascii")
                        new_a = fake.encode("ascii")
                        if old_a in work:
                            work = work.replace(old_a, new_a)
                    except Exception:
                        pass
                # Handle EPS mobile identity IE (IEI 0x77) anywhere in NAS (Attach/TAU/etc.)
                try:
                    i = 0
                    while i + 2 <= len(work):
                        iei = work[i]
                        if iei == 0x77 and i + 1 < len(work):
                            L = work[i + 1]
                            if i + 2 + L <= len(work) and L > 0:
                                first = work[i + 2]
                                id_type = (first >> 4) & 0x7  # IMSI if equals 1
                                if id_type == 0x1:
                                    for imsi in sorted(info.get("imsis", set())):
                                        fake = anonymise_imsi_same_length(imsi)
                                        ident = build_nas_imsi_identity_content(fake)
                                        if ident is not None and len(ident) == L:
                                            work = work[: i + 2] + ident + work[i + 2 + L :]
                                            break
                            i += 2 + L
                        else:
                            i += 1
                except Exception:
                    pass
                # If this is an Identity Response (0x56) with a Mobile identity IE, rebuild it precisely
                try:
                    if len(work) >= 3 and (work[0] & 0x0F) == 0x7 and work[1] == 0x56:
                        L = work[2]
                        if 3 + L <= len(work):
                            # Build new identity content from the first IMSI found
                            for imsi in sorted(info.get("imsis", set())):
                                fake = anonymise_imsi_same_length(imsi)
                                ident = build_nas_imsi_identity_content(fake)
                                if ident is not None and len(ident) == L:
                                    rebuilt = work[:3] + ident + work[3 + L:]
                                    work = rebuilt
                                    break
                except Exception:
                    pass
                # Handle Attach Request (0x41), TAU Request (0x48), Detach Request (0x45): EPS mobile identity located at fixed offset
                try:
                    if len(work) >= 4 and (work[0] & 0x0F) == 0x7 and work[1] in (0x41, 0x48, 0x45):
                        # Octet 2: type+KSI, Octet 3: length of EPS mobile identity, then content
                        L = work[3]
                        if 4 + L <= len(work) and L > 0:
                            for imsi in sorted(info.get("imsis", set())):
                                fake = anonymise_imsi_same_length(imsi)
                                ident = build_nas_imsi_identity_content(fake)
                                if ident is not None and len(ident) == L:
                                    rebuilt = work[:4] + ident + work[4 + L:]
                                    work = rebuilt
                                    break
                except Exception:
                    pass
                # If modified, reassemble with preserved header/prefix
                if inner_off and work != enc[inner_off:] and len(work) == (len(enc) - inner_off):
                    enc = enc[:inner_off] + work
                elif inner_off == 0 and work != enc and len(work) == len(enc):
                    # plain NAS: adopt modified payload
                    enc = work
                if enc != nas_bytes and len(enc) == len(nas_bytes):
                    new_nas = enc
                if new_nas:
                    replacements.append((nas_bytes, new_nas))

        # If no replacements needed for this frame, write and continue (fast path)
        if not replacements:
            # If we are asked to strip NAS and an IMSI is present but we have no safe replacement, drop the frame
            if strip_nas and info.get("imsis"):
                continue
            else:
                writer.write(pkt)
                processed_total += 1
                processed_s1ap += 1
                now = time.time()
                if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                    elapsed = now - start
                    rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
                    pct = None
                    if file_size and reader_fp and hasattr(reader_fp, "tell"):
                        try:
                            pos = reader_fp.tell()
                            pct = (pos / file_size * 100.0)
                        except Exception:
                            pct = None
                    if pct is not None:
                        print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
                    else:
                        print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
                    last_progress_time = now
                continue

        # Apply replacements only within SCTP DATA chunks
        chunks = extract_sctp_data_chunks(pkt)
        if not chunks:
            # If we cannot locate SCTP DATA, include packet as-is
            writer.write(pkt)
            processed_total += 1
            processed_s1ap += 1
            now = time.time()
            if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                elapsed = now - start
                rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
                pct = None
                if file_size and reader_fp and hasattr(reader_fp, "tell"):
                    try:
                        pos = reader_fp.tell()
                        pct = (pos / file_size * 100.0)
                    except Exception:
                        pct = None
                if pct is not None:
                    print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
                else:
                    print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
                last_progress_time = now
            continue

        # Perform replacements across concatenated DATA payload to handle cross-chunk boundaries
        original_segments: List[bytes] = []
        for ch in chunks:
            try:
                segment = bytes(ch.data)
            except Exception:
                segment = ch.data if isinstance(ch.data, (bytes, bytearray)) else b""
            original_segments.append(segment)

        joined = b"".join(original_segments)
        new_joined = joined
        for old, new in replacements:
            if not old or len(old) != len(new):
                continue
            if old in new_joined:
                new_joined = new_joined.replace(old, new)

        if new_joined != joined:
            # Redistribute back into original chunk sizes
            cursor = 0
            for ch, seg in zip(chunks, original_segments):
                seg_len = len(seg)
                updated_seg = new_joined[cursor:cursor + seg_len]
                cursor += seg_len
                ch.data = updated_seg
                if hasattr(ch, "len"):
                    try:
                        delattr(ch, "len")
                    except Exception:
                        pass
        # If IMSI TBCD sequences remain after attempted replacement (or we could not match), drop frame when stripping
        if strip_nas and info.get("imsis"):
            still_present = False
            for imsi in info.get("imsis", set()):
                tb = tbcd_encode(imsi)
                if tb and tb in new_joined:
                    still_present = True
                    break
            if still_present:
                continue

        if SCTP in pkt:
            try:
                delattr(pkt[SCTP], "chksum")
            except Exception:
                pass

        writer.write(pkt)
        processed_total += 1
        processed_s1ap += 1
        now = time.time()
        if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
            elapsed = now - start
            rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
            pct = None
            if file_size and reader_fp and hasattr(reader_fp, "tell"):
                try:
                    pos = reader_fp.tell()
                    pct = (pos / file_size * 100.0)
                except Exception:
                    pct = None
            if pct is not None:
                print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
            else:
                print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
            last_progress_time = now

    try:
        reader.close()
    except Exception:
        pass
    try:
        writer.close()
    except Exception:
        pass

    # Always emit a final progress line after processing completes
    now = time.time()
    elapsed_total = now - start
    final_rate = (scanned_total / elapsed_total) if elapsed_total > 0 else 0.0
    if file_size is not None:
        # We reached EOF; consider this 100% of bytes scanned
        print(f"Progress: {scanned_total} packets (~100.0% bytes) at {final_rate:.1f} pkt/s")
    else:
        print(f"Progress: {scanned_total} packets at {final_rate:.1f} pkt/s")

    # Write IMSI map (only those we actually generated)
    with open(imsi_map_file, "w") as f:
        for orig, fake in imsi_map.items():
            f.write(f"{orig} -> {fake}\n")

    duration = time.time() - start
    rate_all = (scanned_total / duration) if duration > 0 else 0.0
    rate_s1ap = (scanned_s1ap_total / duration) if duration > 0 else 0.0
    print(f"Processed {scanned_s1ap_total} S1AP packets in {duration:.2f}s ({rate_s1ap:.1f} S1AP pkt/s)")
    print(f"Overall: {scanned_total} packets scanned ({rate_all:.1f} pkt/s)")
    if first_ts is not None and last_ts is not None:
        start_dt = datetime.fromtimestamp(first_ts, tz=timezone.utc).isoformat()
        end_dt = datetime.fromtimestamp(last_ts, tz=timezone.utc).isoformat()
        span = last_ts - first_ts
        print(f"Capture time range: {start_dt} to {end_dt} (duration {span:.2f}s)")
        # Per-second S1AP packet statistics
        total_secs = max(1, int(last_ts) - int(first_ts) + 1)
        if pps_by_second:
            max_pps = max(pps_by_second.values())
            # If there are seconds without S1AP, their count is zero
            min_pps = 0 if total_secs > len(pps_by_second) else min(pps_by_second.values())
            avg_pps = scanned_s1ap_total / total_secs
            print(f"S1AP packets/sec: min {min_pps}, max {max_pps}, avg {avg_pps:.2f} across {total_secs} seconds")
        # Per-second ALL packet statistics
        if pps_all_by_second:
            max_pps_all = max(pps_all_by_second.values())
            min_pps_all = 0 if total_secs > len(pps_all_by_second) else min(pps_all_by_second.values())
            avg_pps_all = scanned_total / total_secs
            print(f"All packets/sec: min {min_pps_all}, max {max_pps_all}, avg {avg_pps_all:.2f} across {total_secs} seconds")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Anonymise IMSIs in S1AP PCAPs")
    parser.add_argument("-i", "--input", required=True, help="Input PCAP file")
    parser.add_argument("-o", "--output", default="output.pcap", help="Output anonymised PCAP")
    parser.add_argument("-m", "--map", default="imsi_map.txt", help="IMSI mapping output")
    parser.add_argument("--mcc", default="999", help="MCC to use for anonymised IMSIs (default: 999)")
    parser.add_argument("--mnc", default="99", help="MNC to use for anonymised IMSIs (default: 99)")
    parser.add_argument("--include", nargs="+", help="Include only these S1AP procedure codes")
    parser.add_argument("--exclude", nargs="+", help="Exclude these S1AP procedure codes")
    parser.add_argument("--strip-nas", action="store_true", help="Remove NAS PDUs from messages")
    # NAS anonymisation defaults to ON; use --no-anonymise-nas to disable
    parser.add_argument("--anonymise-nas", dest="anonymise_nas", action="store_true", default=True, help="Decode NAS and anonymise IMSIs inside (unencrypted NAS only) [default]")
    parser.add_argument("--no-anonymise-nas", dest="anonymise_nas", action="store_false", help="Disable NAS anonymisation")
    parser.add_argument("--drop-encrypted-nas", action="store_true", help="Drop frames carrying security-protected NAS (cannot anonymise without keys)")
    args = parser.parse_args()

    include_set = set(args.include) if args.include else None
    exclude_set = set(args.exclude) if args.exclude else None

    # Configure anonymised IMSI prefix
    anonymise_mcc = args.mcc
    anonymise_mnc = args.mnc

    process_pcap(args.input, args.output, args.map, include_set, exclude_set, args.strip_nas, args.anonymise_nas, args.drop_encrypted_nas)
