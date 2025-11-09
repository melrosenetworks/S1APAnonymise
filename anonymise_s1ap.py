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
from collections import deque
import concurrent.futures

import pyshark
import os
import subprocess
import shutil
import tempfile
from scapy.utils import PcapReader, RawPcapWriter, RawPcapReader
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
# Cache of precomputed replacement pairs per IMSI:
# Each entry maps original IMSI -> list of (old_bytes, new_bytes) pairs to replace
_imsi_replacement_cache: Dict[str, List[Tuple[bytes, bytes]]] = {}
anonymise_mcc: str = "999"
anonymise_mnc: str = "99"
# Per-IMSI-length allocation counters for monotonic anonymised values
imsi_length_to_next_counter: Dict[int, int] = {}
_TSHARK_PREFS_CACHE: Optional[Set[str]] = None
s1ap_decode_port: int = 36412  # default SCTP port for S1AP decode-as; overridden by --s1ap-port

def _get_tshark_prefs() -> Set[str]:
    """Return set of available tshark preference keys (from -G defaultprefs)."""
    global _TSHARK_PREFS_CACHE
    if _TSHARK_PREFS_CACHE is not None:
        return _TSHARK_PREFS_CACHE
    prefs: Set[str] = set()
    if not shutil.which("tshark"):
        _TSHARK_PREFS_CACHE = prefs
        return prefs
    try:
        out = subprocess.run(["tshark", "-G", "defaultprefs"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                if ":" in line:
                    key = line.split(":", 1)[0].strip()
                    if key:
                        prefs.add(key)
        _TSHARK_PREFS_CACHE = prefs
    except Exception:
        _TSHARK_PREFS_CACHE = prefs
    return prefs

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
    and the remaining digits are filled using a monotonically increasing counter for the
    given IMSI length. This is faster than computing a hash.
    """
    if imsi in imsi_map: return imsi_map[imsi]

    # Build prefix from configured MCC/MNC, then fill remaining with a zero-padded counter
    prefix = f"{anonymise_mcc}{anonymise_mnc}"
    imsi_len = len(imsi)
    remaining_len = max(0, imsi_len - len(prefix))

    # Allocate next counter for this IMSI length
    next_counter = imsi_length_to_next_counter.get(imsi_len, 0)
    counter_str = str(next_counter).zfill(remaining_len) if remaining_len > 0 else ""
    anonymised = (prefix + counter_str)[:imsi_len]

    # Store mapping and bump counter
    imsi_map[imsi] = anonymised
    imsi_length_to_next_counter[imsi_len] = next_counter + 1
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

def _build_pairs_for_imsi_with_fake(imsi: str, fake: str) -> List[Tuple[bytes, bytes]]:
    """Build (old_bytes, new_bytes) replacement pairs for a given IMSI using provided fake."""
    pairs: List[Tuple[bytes, bytes]] = []
    try:
        old_tbcd = tbcd_encode(imsi)
        new_tbcd = tbcd_encode(fake)
        if old_tbcd and len(old_tbcd) == len(new_tbcd):
            pairs.append((old_tbcd, new_tbcd))
    except Exception:
        pass
    try:
        old_tbcd_h = tbcd_encode_high_first(imsi)
        new_tbcd_h = tbcd_encode_high_first(fake)
        if old_tbcd_h and len(old_tbcd_h) == len(new_tbcd_h):
            pairs.append((old_tbcd_h, new_tbcd_h))
    except Exception:
        pass
    try:
        pairs.append((imsi.encode("ascii"), fake.encode("ascii")))
    except Exception:
        pass
    # Add NAS 'Mobile identity - IMSI' content (excluding preceding length octet)
    try:
        old_ident = build_nas_imsi_identity_content(imsi)
        new_ident = build_nas_imsi_identity_content(fake)
        if old_ident and new_ident and len(old_ident) == len(new_ident):
            pairs.append((old_ident, new_ident))
    except Exception:
        pass
    return pairs

def compute_nas_replacements_worker(args) -> List[Tuple[bytes, bytes]]:
    """Top-level worker: compute NAS anonymisation replacements for a frame (picklable)."""
    nas_payloads, imsis_in_frame, fake_by_imsi = args
    replacements_local: List[Tuple[bytes, bytes]] = []
    if not nas_payloads:
        return replacements_local
    for nas_bytes in nas_payloads:
        if not nas_bytes:
            continue
        enc = nas_bytes
        try:
            sec_type = (enc[0] >> 4) & 0x0F if len(enc) > 0 else 0
            if sec_type in (2, 4):
                # Ciphered NAS: cannot anonymise
                continue
            inner_off = 0
            if sec_type in (1, 3):
                inner_off = 6
            elif sec_type in (2, 4):
                inner_off = 2
            work = enc[inner_off:] if inner_off < len(enc) else enc
            # Apply IMSI replacements using provided fake values
            for imsi in imsis_in_frame:
                fake = fake_by_imsi.get(imsi, imsi)
                for old_b, new_b in _build_pairs_for_imsi_with_fake(imsi, fake):
                    if old_b and len(old_b) == len(new_b) and old_b in work:
                        work = work.replace(old_b, new_b)
            # Handle EPS mobile identity IE (IEI 0x77)
            try:
                i = 0
                while i + 2 <= len(work):
                    iei = work[i]
                    if iei == 0x77 and i + 1 < len(work):
                        L = work[i + 1]
                        if i + 2 + L <= len(work) and L > 0:
                            first = work[i + 2]
                            id_type = (first >> 4) & 0x7
                            if id_type == 0x1:
                                for imsi in imsis_in_frame:
                                    fake = fake_by_imsi.get(imsi, imsi)
                                    ident = build_nas_imsi_identity_content(fake)
                                    if ident is not None and len(ident) == L:
                                        work = work[: i + 2] + ident + work[i + 2 + L :]
                                        break
                        i += 2 + L
                    else:
                        i += 1
            except Exception:
                pass
            # Identity Response (0x56)
            try:
                if len(work) >= 3 and (work[0] & 0x0F) == 0x7 and work[1] == 0x56:
                    L = work[2]
                    if 3 + L <= len(work):
                        for imsi in imsis_in_frame:
                            fake = fake_by_imsi.get(imsi, imsi)
                            ident = build_nas_imsi_identity_content(fake)
                            if ident is not None and len(ident) == L:
                                work = work[:3] + ident + work[3 + L:]
                                break
            except Exception:
                pass
            # Attach/TAU/Detach fixed offset
            try:
                if len(work) >= 4 and (work[0] & 0x0F) == 0x7 and work[1] in (0x41, 0x48, 0x45):
                    L = work[3]
                    if 4 + L <= len(work) and L > 0:
                        for imsi in imsis_in_frame:
                            fake = fake_by_imsi.get(imsi, imsi)
                            ident = build_nas_imsi_identity_content(fake)
                            if ident is not None and len(ident) == L:
                                work = work[:4] + ident + work[4 + L:]
                                break
            except Exception:
                pass
            # Reassemble
            if inner_off and work != enc[inner_off:] and len(work) == (len(enc) - inner_off):
                enc = enc[:inner_off] + work
            elif inner_off == 0 and work != enc and len(work) == len(enc):
                enc = work
            if enc != nas_bytes and len(enc) == len(nas_bytes):
                replacements_local.append((nas_bytes, enc))
        except Exception:
            continue
    return replacements_local

def _get_replacements_for_imsi(imsi: str) -> List[Tuple[bytes, bytes]]:
    """Return cached list of (old_bytes, new_bytes) pairs for this IMSI.
    Includes TBCD (both nibble orderings) and ASCII representations.
    """
    cached = _imsi_replacement_cache.get(imsi)
    if cached is not None:
        return cached
    fake = anonymise_imsi_same_length(imsi)
    pairs: List[Tuple[bytes, bytes]] = []
    try:
        old_tbcd = tbcd_encode(imsi)
        new_tbcd = tbcd_encode(fake)
        if old_tbcd and len(old_tbcd) == len(new_tbcd):
            pairs.append((old_tbcd, new_tbcd))
    except Exception:
        pass
    try:
        old_tbcd_h = tbcd_encode_high_first(imsi)
        new_tbcd_h = tbcd_encode_high_first(fake)
        if old_tbcd_h and len(old_tbcd_h) == len(new_tbcd_h):
            pairs.append((old_tbcd_h, new_tbcd_h))
    except Exception:
        pass
    try:
        pairs.append((imsi.encode("ascii"), fake.encode("ascii")))
    except Exception:
        pass
    # Add precise NAS 'Mobile identity - IMSI' content replacement (excluding length octet)
    try:
        old_ident = build_nas_imsi_identity_content(imsi)
        new_ident = build_nas_imsi_identity_content(fake)
        if old_ident and new_ident and len(old_ident) == len(new_ident):
            pairs.append((old_ident, new_ident))
    except Exception:
        pass
    _imsi_replacement_cache[imsi] = pairs
    return pairs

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

def _ipv6_next_header_len(nh: int, data: bytes, offset: int) -> Tuple[int, int]:
    """Return (next_header, header_len) for a known IPv6 extension header starting at offset."""
    # Known extension headers with Hdr Ext Len at byte 1 (length in 8-octet units, not including first 8 bytes)
    if nh in (0, 43, 60):  # Hop-by-Hop, Routing, Destination Options
        if offset + 2 > len(data):
            return (59, 0)  # No Next Header
        next_h = data[offset]
        hdr_ext_len = data[offset + 1]
        hdr_len = (hdr_ext_len + 1) * 8
        return (next_h, hdr_len)
    if nh == 44:  # Fragment
        if offset + 8 > len(data):
            return (59, 0)
        next_h = data[offset]
        hdr_len = 8
        return (next_h, hdr_len)
    # Unknown: stop
    return (nh, 0)

def _locate_sctp_and_chunks(raw: bytes) -> List[Tuple[int, int]]:
    """Best-effort parse to find SCTP DATA chunk payload segments as (offset, length) within raw bytes.
    Supports Ethernet II + IPv4/IPv6 with limited IPv6 extension headers. Returns empty list on failure.
    """
    p = 0
    if len(raw) < 14:
        return []
    eth_type = int.from_bytes(raw[12:14], "big")
    p = 14
    # VLAN tagging (802.1Q/AD)
    if eth_type in (0x8100, 0x88A8) and len(raw) >= p + 4:
        eth_type = int.from_bytes(raw[p + 2:p + 4], "big")
        p += 4
    # IPv4
    if eth_type == 0x0800:
        if len(raw) < p + 20:
            return []
        ver_ihl = raw[p]
        if (ver_ihl >> 4) != 4:
            return []
        ihl = (ver_ihl & 0x0F) * 4
        if len(raw) < p + ihl:
            return []
        proto = raw[p + 9]
        if proto != 132:  # SCTP
            return []
        p += ihl
    # IPv6
    elif eth_type == 0x86DD:
        if len(raw) < p + 40:
            return []
        if (raw[p] >> 4) != 6:
            return []
        nh = raw[p + 6]
        p += 40
        # parse extension headers up to a limit
        limit = 0
        while nh in (0, 43, 44, 60) and limit < 8:
            next_h, hdr_len = _ipv6_next_header_len(nh, raw, p)
            if hdr_len <= 0 or len(raw) < p + hdr_len:
                return []
            nh = next_h
            p += hdr_len
            limit += 1
        if nh != 132:
            return []
    else:
        return []
    # SCTP header
    if len(raw) < p + 12:
        return []
    sctp_start = p
    p += 12
    segments: List[Tuple[int, int]] = []
    # Parse chunks with 4-byte alignment
    while p + 4 <= len(raw):
        ctype = raw[p]
        # flags = raw[p+1]
        clen = int.from_bytes(raw[p+2:p+4], "big")
        if clen < 4 or p + clen > len(raw):
            break
        if ctype == 0:  # DATA
            if clen >= 16:
                payload_off = p + 16
                payload_len = clen - 16
                if payload_len > 0 and payload_off + payload_len <= len(raw):
                    segments.append((payload_off, payload_len))
        # 4-byte padding to next chunk
        pad = (4 - (clen % 4)) % 4
        p += clen + pad
    return segments

def _anonymise_nas_bytes_with_imsis(enc: bytes, imsis_in_frame: List[str]) -> Optional[bytes]:
    """Attempt NAS anonymisation on raw NAS bytes using IMSIs; length must remain identical."""
    if not enc:
        return None
    try:
        sec_type = (enc[0] >> 4) & 0x0F if len(enc) > 0 else 0
    except Exception:
        sec_type = 0
    # Cannot modify ciphered payloads
    if sec_type in (2, 4):
        return None
    inner_off = 0
    if sec_type in (1, 3):
        inner_off = 6
    elif sec_type in (2, 4):
        inner_off = 2
    work = enc[inner_off:] if inner_off < len(enc) else enc
    # Replace TBCD/ASCII/identity content for each IMSI
    for imsi in imsis_in_frame:
        try:
            fake = anonymise_imsi_same_length(imsi)
            # TBCD low-first
            old_tb = tbcd_encode(imsi)
            new_tb = tbcd_encode(fake)
            if old_tb and len(old_tb) == len(new_tb) and old_tb in work:
                work = work.replace(old_tb, new_tb)
            # TBCD high-first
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
    # EPS mobile identity IE (IEI 0x77)
    try:
        i = 0
        while i + 2 <= len(work):
            iei = work[i]
            if iei == 0x77 and i + 1 < len(work):
                L = work[i + 1]
                if i + 2 + L <= len(work) and L > 0:
                    first = work[i + 2]
                    id_type = (first >> 4) & 0x7
                    if id_type == 0x1:
                        for imsi in imsis_in_frame:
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
    # Identity Response (0x56)
    try:
        if len(work) >= 3 and (work[0] & 0x0F) == 0x7 and work[1] == 0x56:
            L = work[2]
            if 3 + L <= len(work):
                for imsi in imsis_in_frame:
                    fake = anonymise_imsi_same_length(imsi)
                    ident = build_nas_imsi_identity_content(fake)
                    if ident is not None and len(ident) == L:
                        work = work[:3] + ident + work[3 + L:]
                        break
    except Exception:
        pass
    # Attach/TAU/Detach (0x41, 0x48, 0x45)
    try:
        if len(work) >= 4 and (work[0] & 0x0F) == 0x7 and work[1] in (0x41, 0x48, 0x45):
            L = work[3]
            if 4 + L <= len(work) and L > 0:
                for imsi in imsis_in_frame:
                    fake = anonymise_imsi_same_length(imsi)
                    ident = build_nas_imsi_identity_content(fake)
                    if ident is not None and len(ident) == L:
                        work = work[:4] + ident + work[4 + L:]
                        break
    except Exception:
        pass
    # Reassemble if modified and same overall length
    if inner_off and work != enc[inner_off:] and len(work) == (len(enc) - inner_off):
        enc2 = enc[:inner_off] + work
    elif inner_off == 0 and work != enc and len(work) == len(enc):
        enc2 = work
    else:
        enc2 = enc
    if enc2 != enc and len(enc2) == len(enc):
        return enc2
    return None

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
        # Enable SCTP reassembly if supported; ensure S1AP is decoded on the configured port
        prefs = _get_tshark_prefs()
        if "sctp.desegment_sctp_streams" in prefs:
            cmd.extend(["-o", "sctp.desegment_sctp_streams:true"])
        if "sctp.reassemble_user_messages" in prefs:
            cmd.extend(["-o", "sctp.reassemble_user_messages:true"])
        cmd.extend(["-d", f"sctp.port=={s1ap_decode_port},s1ap"])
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
        # Enable SCTP reassembly if supported; decode on standard port
        override_prefs=(
            {
                k: "TRUE"
                for k in ("sctp.desegment_sctp_streams", "sctp.reassemble_user_messages")
                if k in _get_tshark_prefs()
            } or None
        ),
        decode_as={f"sctp.port=={s1ap_decode_port}": "s1ap"},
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


def prefilter_with_tshark(input_file: str) -> Optional[str]:
    """Use tshark to write only S1AP frames to a temporary PCAP to reduce processing.
    Returns the path to the temporary file, or None if tshark not available or on failure.
    """
    if not shutil.which("tshark"):
        return None
    # Skip prefilter when SCTP reassembly prefs are unavailable; avoids dropping PDUs
    # that only decode as S1AP with reassembly on older tshark versions.
    prefs_probe = _get_tshark_prefs()
    if ("sctp.desegment_sctp_streams" not in prefs_probe) and ("sctp.reassemble_user_messages" not in prefs_probe):
        print("Skipping tshark prefilter: SCTP reassembly preferences not available in tshark.")
        return None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="s1ap_prefilter_", suffix=".pcap")
        os.close(fd)
    except Exception:
        return None
    cmd = ["tshark", "-r", input_file, "-Y", "s1ap", "-n"]
    # Conditionally add SCTP reassembly and decode-as options
    prefs = _get_tshark_prefs()
    if "sctp.desegment_sctp_streams" in prefs:
        cmd.extend(["-o", "sctp.desegment_sctp_streams:true"])
    if "sctp.reassemble_user_messages" in prefs:
        cmd.extend(["-o", "sctp.reassemble_user_messages:true"])
    cmd.extend(["-d", f"sctp.port=={s1ap_decode_port},s1ap"])
    cmd.extend(["-F", "pcap", "-w", tmp_path])
    try:
        print("Prefiltering S1AP frames with tshark to speed up processing...")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
            return None
        return tmp_path
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        return None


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
    enable_prefilter: bool = True,
    experimental_workers: int = 0,
    experimental_inflight: int = 0,
    fast_raw_mode: bool = False,
):
    start = time.time()

    # File size for byte-based progress (works for local files)
    try:
        file_size = os.path.getsize(input_file)
    except Exception:
        file_size = None

    # Optional prefilter to S1AP frames only (greatly reduces Scapy workload)
    prefiltered_path: Optional[str] = None
    source_file = input_file
    if enable_prefilter:
        prefiltered_path = prefilter_with_tshark(input_file)
        if prefiltered_path is not None:
            source_file = prefiltered_path
            try:
                file_size = os.path.getsize(source_file)
            except Exception:
                pass

    # Discover S1AP frames, IMSIs, NAS-PDUs, and filters
    meta = collect_s1ap_metadata(source_file, include, exclude)

    # Optional fast raw mode: operate on raw bytes without Scapy dissection
    if fast_raw_mode:
        # Determine linktype for writer
        linktype = 1
        try:
            _tmp_rr = RawPcapReader(source_file)
            lt = getattr(_tmp_rr, "linktype", None)
            if isinstance(lt, int):
                linktype = lt
        except Exception:
            linktype = 1
        try:
            _tmp_rr.close()
        except Exception:
            pass
        writer = RawPcapWriter(output_file, linktype=linktype, append=False, sync=False)

        scanned_total = 0
        scanned_s1ap_total = 0
        processed_total = 0
        processed_s1ap = 0
        # Processing phase start (after metadata)
        progress_start = time.time()
        last_progress_time = progress_start
        progress_every_pkts = 20000
        progress_every_secs = 5.0
        first_ts: Optional[float] = None
        last_ts: Optional[float] = None
        pps_by_second: Dict[int, int] = {}
        pps_all_by_second: Dict[int, int] = {}

        raw_reader = RawPcapReader(source_file)
        for idx, (raw_bytes, meta_hdr) in enumerate(raw_reader, start=1):
            # Timestamp
            try:
                sec = getattr(meta_hdr, "sec", None)
                usec = getattr(meta_hdr, "usec", None)
                ts = (float(sec) + (float(usec) / 1_000_000.0)) if (sec is not None and usec is not None) else None
            except Exception:
                ts = None
            if ts is not None:
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                sec_key_all = int(ts)
                pps_all_by_second[sec_key_all] = pps_all_by_second.get(sec_key_all, 0) + 1
            scanned_total += 1

            info = meta.get(idx)
            if info is None:
                # Skip non-S1AP frames
                now = time.time()
                if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                    elapsed = now - progress_start
                    rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
                    pct = None
                    try:
                        # RawPcapReader.offset is bytes read so far
                        offset = getattr(raw_reader, "offset", None)
                        if offset is not None and file_size:
                            pct = (offset / file_size * 100.0)
                    except Exception:
                        pct = None
                    if pct is not None:
                        print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
                    else:
                        print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
                    last_progress_time = now
                continue

            scanned_s1ap_total += 1
            if ts is not None:
                sec_key = int(ts)
                pps_by_second[sec_key] = pps_by_second.get(sec_key, 0) + 1
                pps_all_by_second[sec_key] = pps_all_by_second.get(sec_key, 0) + 1
            if not info.get("allowed", True):
                continue

            # Build replacements based on IMSIs and NAS metadata
            replacements: List[Tuple[bytes, bytes]] = []
            imsis_in_frame: List[str] = sorted(info.get("imsis", set()))
            for imsi in imsis_in_frame:
                for old_b, new_b in _get_replacements_for_imsi(imsi):
                    if old_b and len(old_b) == len(new_b):
                        replacements.append((old_b, new_b))
            nas_payloads = info.get("nas_payloads", [])
            if drop_encrypted_nas:
                should_drop = False
                for nas_bytes in nas_payloads:
                    if nas_bytes and ((nas_bytes[0] >> 4) & 0x0F) != 0x0:
                        should_drop = True
                        break
                if should_drop:
                    continue
            if strip_nas:
                for nas_bytes in nas_payloads:
                    if nas_bytes:
                        replacements.append((nas_bytes, b"\x00" * len(nas_bytes)))

            # Early skip based on joined SCTP DATA will be handled below; no raw-frame early skip here

            # Apply replacements across concatenated SCTP DATA payload to handle cross-chunk boundaries
            segments = _locate_sctp_and_chunks(raw_bytes)
            if segments:
                original_segments: List[bytes] = []
                for off, ln in segments:
                    original_segments.append(raw_bytes[off:off+ln])
                joined = b"".join(original_segments)
                new_joined = joined
                # If NAS anonymisation is enabled and we have NAS-PDU bytes from metadata, run NAS-aware rewrite first
                if anonymise_nas and nas_payloads:
                    for nas_bytes in nas_payloads:
                        if not nas_bytes or len(nas_bytes) < 3:
                            continue
                        new_enc = _anonymise_nas_bytes_with_imsis(nas_bytes, imsis_in_frame)
                        if new_enc is not None and len(new_enc) == len(nas_bytes) and nas_bytes in new_joined:
                            new_joined = new_joined.replace(nas_bytes, new_enc)
                for old_b, new_b in replacements:
                    if not old_b or len(old_b) != len(new_b):
                        continue
                    if old_b in new_joined:
                        new_joined = new_joined.replace(old_b, new_b)
                # Optional drop when stripping NAS and IMSI still present
                if strip_nas and imsis_in_frame:
                    still_present = False
                    for imsi in imsis_in_frame:
                        tb = tbcd_encode(imsi)
                        if tb and tb in new_joined:
                            still_present = True
                            break
                    if still_present:
                        # Drop frame
                        continue
                if new_joined != joined:
                    # Write back into raw bytes preserving chunk boundaries
                    buf = bytearray(raw_bytes)
                    cursor = 0
                    for (off, ln) in segments:
                        buf[off:off+ln] = new_joined[cursor:cursor+ln]
                        cursor += ln
                    new_bytes = bytes(buf)
                else:
                    new_bytes = raw_bytes
            else:
                # Fallback: whole-frame replacement (may miss cross-chunk IMSIs)
                new_bytes = raw_bytes
                for old_b, new_b in replacements:
                    if not old_b or len(old_b) != len(new_b):
                        continue
                    if old_b in new_bytes:
                        new_bytes = new_bytes.replace(old_b, new_b)

            if ts is not None and hasattr(writer, "_write_packet"):
                try:
                    writer._write_packet(ts, new_bytes)  # type: ignore[attr-defined]
                except Exception:
                    writer.write(new_bytes)
            else:
                writer.write(new_bytes)
            processed_total += 1
            processed_s1ap += 1
            now = time.time()
            if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                elapsed = now - progress_start
            if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                elapsed = now - progress_start
                rate = (scanned_total / elapsed) if elapsed > 0 else 0.0
                pct = None
                try:
                    offset = getattr(raw_reader, "offset", None)
                    if offset is not None and file_size:
                        pct = (offset / file_size * 100.0)
                except Exception:
                    pct = None
                if pct is not None:
                    print(f"Progress: {scanned_total} packets (~{pct:.1f}% bytes) at {rate:.1f} pkt/s")
                else:
                    print(f"Progress: {scanned_total} packets at {rate:.1f} pkt/s")
                last_progress_time = now

        try:
            raw_reader.close()
        except Exception:
            pass
        try:
            writer.close()
        except Exception:
            pass

        # Cleanup prefiltered file if created
        if prefiltered_path:
            try:
                os.unlink(prefiltered_path)
            except Exception:
                pass

        # Final summary and IMSI map
        now = time.time()
        elapsed_total = now - progress_start
        final_rate = (scanned_total / elapsed_total) if elapsed_total > 0 else 0.0
        if file_size is not None:
            print(f"Progress: {scanned_total} packets (~100.0% bytes) at {final_rate:.1f} pkt/s")
        else:
            print(f"Progress: {scanned_total} packets at {final_rate:.1f} pkt/s")
        with open(imsi_map_file, "w") as f:
            for orig, fake in imsi_map.items():
                f.write(f"{orig} -> {fake}\n")
        duration = time.time() - progress_start
        rate_all = (scanned_total / duration) if duration > 0 else 0.0
        rate_s1ap = (scanned_s1ap_total / duration) if duration > 0 else 0.0
        print(f"Processed {scanned_s1ap_total} S1AP packets in {duration:.2f}s ({rate_s1ap:.1f} S1AP pkt/s)")
        print(f"Overall: {scanned_total} packets scanned ({rate_all:.1f} pkt/s)")
        if first_ts is not None and last_ts is not None:
            start_dt = datetime.fromtimestamp(first_ts, tz=timezone.utc).isoformat()
            end_dt = datetime.fromtimestamp(last_ts, tz=timezone.utc).isoformat()
            span = last_ts - first_ts
            print(f"Capture time range: {start_dt} to {end_dt} (duration {span:.2f}s)")
            total_secs = max(1, int(last_ts) - int(first_ts) + 1)
            if pps_by_second:
                max_pps = max(pps_by_second.values())
                min_pps = 0 if total_secs > len(pps_by_second) else min(pps_by_second.values())
                avg_pps = scanned_s1ap_total / total_secs
                print(f"S1AP packets/sec: min {min_pps}, max {max_pps}, avg {avg_pps:.2f} across {total_secs} seconds")
            if pps_all_by_second:
                max_pps_all = max(pps_all_by_second.values())
                min_pps_all = 0 if total_secs > len(pps_all_by_second) else min(pps_all_by_second.values())
                avg_pps_all = scanned_total / total_secs
                print(f"All packets/sec: min {min_pps_all}, max {max_pps_all}, avg {avg_pps_all:.2f} across {total_secs} seconds")
        return
    # Stream read/write with Scapy to avoid loading entire capture
    reader = try_open_reader(source_file)
    # Prefer RawPcapWriter for fast pass-through of unmodified frames
    linktype = getattr(reader, "linktype", None)
    if not isinstance(linktype, int):
        # Default to Ethernet if unknown
        linktype = 1
    writer = RawPcapWriter(output_file, linktype=linktype, append=False, sync=False)
    executor: Optional[concurrent.futures.ProcessPoolExecutor] = None
    max_inflight = 0
    if experimental_workers and experimental_workers > 1:
        try:
            executor = concurrent.futures.ProcessPoolExecutor(max_workers=experimental_workers)
            # Allow a deeper queue to keep workers busy even with variable task times
            max_inflight = experimental_workers * 16
        except Exception:
            executor = None
            max_inflight = 0
    # Allow CLI override
    if experimental_inflight and experimental_inflight > 0:
        max_inflight = experimental_inflight
    pending_order: deque = deque()
    pending_map: Dict[int, Dict[str, object]] = {}
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    pps_by_second: Dict[int, int] = {}
    pps_all_by_second: Dict[int, int] = {}
    scanned_total = 0
    scanned_s1ap_total = 0
    processed_total = 0
    processed_s1ap = 0
    # Progress phase starts after prefilter/metadata and I/O setup
    progress_start = time.time()
    last_progress_time = progress_start
    progress_every_pkts = 20000  # reduce logging overhead on large captures
    progress_every_secs = 5.0
    # Try to access underlying file pointer for byte offset
    reader_fp = getattr(reader, "f", None) or getattr(reader, "fd", None) or getattr(reader, "fh", None)

    def _flush_pending():
        nonlocal processed_total, processed_s1ap, last_progress_time
        while pending_order:
            idx_head = pending_order[0]
            entry = pending_map.get(idx_head)
            if entry is None:
                pending_order.popleft()
                continue
            fut = entry.get("nas_future")
            if fut is not None:
                if not fut.done():
                    break
                try:
                    nas_pairs = fut.result()
                except Exception:
                    nas_pairs = []
                entry["replacements"].extend(nas_pairs)
                entry["nas_future"] = None
            # Prepare bytes if not yet ready
            if "ready_bytes" not in entry:
                raw_bytes = entry["raw_bytes"]  # type: ignore
                ts_local = entry["ts"]  # type: ignore
                pkt_local = entry["pkt"]  # type: ignore
                replacements_local: List[Tuple[bytes, bytes]] = entry["replacements"]  # type: ignore
                info_local = entry["info"]  # type: ignore
                any_present = False
                if raw_bytes and replacements_local:
                    for old_b, _ in replacements_local:
                        if old_b and (old_b in raw_bytes):
                            any_present = True
                            break
                if not replacements_local or not any_present:
                    entry["ready_bytes"] = raw_bytes
                else:
                    chunks = extract_sctp_data_chunks(pkt_local)
                    if not chunks:
                        entry["ready_bytes"] = raw_bytes
                    else:
                        original_segments: List[bytes] = []
                        for ch in chunks:
                            try:
                                segment = bytes(ch.data)
                            except Exception:
                                segment = ch.data if isinstance(ch.data, (bytes, bytearray)) else b""
                            original_segments.append(segment)
                        joined = b"".join(original_segments)
                        new_joined = joined
                        for old, new in replacements_local:
                            if not old or len(old) != len(new):
                                continue
                            if old in new_joined:
                                new_joined = new_joined.replace(old, new)
                        if strip_nas and info_local.get("imsis"):
                            still_present = False
                            for imsi in info_local.get("imsis", set()):
                                tb = tbcd_encode(imsi)
                                if tb and tb in new_joined:
                                    still_present = True
                                    break
                            if still_present:
                                entry["ready_bytes"] = None
                            else:
                                if new_joined != joined:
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
                                    if SCTP in pkt_local:
                                        try:
                                            delattr(pkt_local[SCTP], "chksum")
                                        except Exception:
                                            pass
                                    try:
                                        entry["ready_bytes"] = bytes(pkt_local)
                                    except Exception:
                                        entry["ready_bytes"] = raw_bytes
                                else:
                                    entry["ready_bytes"] = raw_bytes
                        else:
                            if new_joined != joined:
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
                            if SCTP in pkt_local:
                                try:
                                    delattr(pkt_local[SCTP], "chksum")
                                except Exception:
                                    pass
                            try:
                                entry["ready_bytes"] = bytes(pkt_local)
                            except Exception:
                                entry["ready_bytes"] = raw_bytes
            # Write (unless dropped)
            ts_local = entry["ts"]  # type: ignore
            ready = entry.get("ready_bytes", b"")
            if ready is not None:
                if ts_local is not None and hasattr(writer, "_write_packet"):
                    try:
                        writer._write_packet(ts_local, ready)  # type: ignore[attr-defined]
                    except Exception:
                        writer.write(ready)
                else:
                    writer.write(ready)
                processed_total += 1
                processed_s1ap += 1
                now_local = time.time()
                if (scanned_total % progress_every_pkts == 0) or (now_local - last_progress_time >= progress_every_secs):
                    elapsed = now_local - progress_start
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
                    last_progress_time = now_local
            pending_order.popleft()
            pending_map.pop(idx_head, None)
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
                elapsed = now - progress_start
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
        # Experimental multiprocessing path
        if executor is not None:
            imsis_in_frame: List[str] = sorted(info.get("imsis", set()))
            fake_by_imsi: Dict[str, str] = {imsi: anonymise_imsi_same_length(imsi) for imsi in imsis_in_frame}
            base_replacements: List[Tuple[bytes, bytes]] = []
            for imsi in imsis_in_frame:
                fake = fake_by_imsi[imsi]
                base_replacements.extend(_build_pairs_for_imsi_with_fake(imsi, fake))
            nas_payloads = info.get("nas_payloads", [])
            if drop_encrypted_nas:
                should_drop = False
                for nas_bytes in nas_payloads:
                    if nas_bytes and ((nas_bytes[0] >> 4) & 0x0F) != 0x0:
                        should_drop = True
                        break
                if should_drop:
                    continue
            if strip_nas:
                for nas_bytes in nas_payloads:
                    if nas_bytes:
                        base_replacements.append((nas_bytes, b"\x00" * len(nas_bytes)))
            nas_future = None
            if anonymise_nas and nas_payloads:
                try:
                    nas_future = executor.submit(compute_nas_replacements_worker, (nas_payloads, imsis_in_frame, fake_by_imsi))
                except Exception:
                    nas_future = None
            raw_bytes = getattr(pkt, "original", None)
            if raw_bytes is None:
                try:
                    raw_bytes = bytes(pkt)
                except Exception:
                    raw_bytes = b""
            pending_order.append(idx)
            pending_map[idx] = {
                "ts": ts,
                "pkt": pkt,
                "raw_bytes": raw_bytes,
                "replacements": base_replacements,
                "nas_future": nas_future,
                "info": info,
            }
            _flush_pending()
            while max_inflight and len(pending_order) >= max_inflight:
                _flush_pending()
                if pending_order:
                    head = pending_map.get(pending_order[0], None)
                    fut = head.get("nas_future") if head else None  # type: ignore
                    if fut is not None:
                        try:
                            concurrent.futures.wait([fut], timeout=0.05)
                        except Exception:
                            pass
            continue

        # Gather planned replacements from IMSIs (TBCD-encoded in NAS)
        replacements: List[Tuple[bytes, bytes]] = []
        imsis_in_frame: List[str] = sorted(info.get("imsis", set()))
        for imsi in imsis_in_frame:
            # Use cached encodings and ASCII once per IMSI
            pairs = _get_replacements_for_imsi(imsi)
            if pairs:
                replacements.extend(pairs)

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
                for imsi in imsis_in_frame:
                    try:
                        for old_b, new_b in _get_replacements_for_imsi(imsi):
                            if old_b and len(old_b) == len(new_b) and old_b in work:
                                work = work.replace(old_b, new_b)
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
                                    for imsi in imsis_in_frame:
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
                            for imsi in imsis_in_frame:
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
                            for imsi in imsis_in_frame:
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

        # If replacements are planned but none of the needles appear in raw bytes, skip deeper parsing
        if replacements:
            raw_bytes = getattr(pkt, "original", None)
            if raw_bytes is None:
                try:
                    raw_bytes = bytes(pkt)
                except Exception:
                    raw_bytes = b""
            any_present = False
            if raw_bytes:
                for old_b, _ in replacements:
                    if old_b and (old_b in raw_bytes):
                        any_present = True
                        break
            if not any_present:
                if ts is not None and hasattr(writer, "_write_packet"):
                    try:
                        writer._write_packet(ts, raw_bytes)  # type: ignore[attr-defined]
                    except Exception:
                        writer.write(raw_bytes)
                else:
                    writer.write(raw_bytes)
                processed_total += 1
                processed_s1ap += 1
                now = time.time()
                if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                    elapsed = now - progress_start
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

        # If no replacements needed for this frame, write and continue (fast path)
        if not replacements:
            # If we are asked to strip NAS and an IMSI is present but we have no safe replacement, drop the frame
            if strip_nas and info.get("imsis"):
                continue
            else:
                # Fast path: write original bytes with preserved timestamp
                raw_bytes = getattr(pkt, "original", None)
                if raw_bytes is None:
                    try:
                        raw_bytes = bytes(pkt)
                    except Exception:
                        raw_bytes = b""
                if ts is not None and hasattr(writer, "_write_packet"):
                    try:
                        writer._write_packet(ts, raw_bytes)  # type: ignore[attr-defined]
                    except Exception:
                        writer.write(raw_bytes)
                else:
                    writer.write(raw_bytes)
                processed_total += 1
                processed_s1ap += 1
                now = time.time()
                if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                    elapsed = now - progress_start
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
            raw_bytes = getattr(pkt, "original", None)
            if raw_bytes is None:
                try:
                    raw_bytes = bytes(pkt)
                except Exception:
                    raw_bytes = b""
            if ts is not None and hasattr(writer, "_write_packet"):
                try:
                    writer._write_packet(ts, raw_bytes)  # type: ignore[attr-defined]
                except Exception:
                    writer.write(raw_bytes)
            else:
                writer.write(raw_bytes)
            processed_total += 1
            processed_s1ap += 1
            now = time.time()
            if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
                elapsed = now - progress_start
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

        # Write modified packet bytes; Scapy will rebuild bytes with updated checksums where needed
        try:
            modified_bytes = bytes(pkt)
        except Exception:
            # Fallback to original bytes if rebuild fails
            modified_bytes = getattr(pkt, "original", None) or b""
        if ts is not None and hasattr(writer, "_write_packet"):
            try:
                writer._write_packet(ts, modified_bytes)  # type: ignore[attr-defined]
            except Exception:
                writer.write(modified_bytes)
        else:
            writer.write(modified_bytes)
        processed_total += 1
        processed_s1ap += 1
        now = time.time()
        if (scanned_total % progress_every_pkts == 0) or (now - last_progress_time >= progress_every_secs):
            elapsed = now - progress_start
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
        # Flush any remaining pending work and shutdown executor
        if executor is not None:
            _flush_pending()
            while pending_order:
                _flush_pending()
                if pending_order:
                    head = pending_map.get(pending_order[0], None)
                    fut = head.get("nas_future") if head else None  # type: ignore
                    if fut is not None:
                        try:
                            concurrent.futures.wait([fut], timeout=0.05)
                        except Exception:
                            pass
            try:
                executor.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
        writer.close()
    except Exception:
        pass

    # Cleanup prefiltered file if created
    if prefiltered_path:
        try:
            os.unlink(prefiltered_path)
        except Exception:
            pass

    # Always emit a final progress line after processing completes
    now = time.time()
    elapsed_total = now - progress_start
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

    duration = time.time() - progress_start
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
    parser.add_argument("--no-prefilter", dest="enable_prefilter", action="store_false", help="Disable Tshark prefilter (S1AP-only) step")
    parser.set_defaults(enable_prefilter=True)
    parser.add_argument("--s1ap-port", type=int, default=36412, help="SCTP port to decode as S1AP for tshark/pyshark (default: 36412)")
    parser.add_argument("--experimental-workers", type=int, default=0, help="Experimental: number of worker processes for NAS anonymisation")
    parser.add_argument("--experimental-inflight", type=int, default=0, help="Experimental: max in-flight frames queued (default: workers*16)")
    parser.add_argument("--fast-raw-mode", action="store_true", default=True, help="Fast path: raw-byte replacements without Scapy dissection (no checksum fixups) [default]")
    parser.add_argument("--no-fast-raw-mode", dest="fast_raw_mode", action="store_false", help="Disable fast raw mode; use Scapy-based processing")
    args = parser.parse_args()

    include_set = set(args.include) if args.include else None
    exclude_set = set(args.exclude) if args.exclude else None

    # Configure anonymised IMSI prefix
    anonymise_mcc = args.mcc
    anonymise_mnc = args.mnc
    # Configure decode-as port for S1AP
    s1ap_decode_port = int(args.s1ap_port)

    process_pcap(
        args.input,
        args.output,
        args.map,
        include_set,
        exclude_set,
        args.strip_nas,
        args.anonymise_nas,
        args.drop_encrypted_nas,
        args.enable_prefilter,
        args.experimental_workers,
        args.experimental_inflight,
        args.fast_raw_mode,
    )
