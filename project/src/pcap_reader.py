"""
pcap_reader.py: A pure-standard-library pcap and pcapng file reader.

Damaged captures are read up to the first damaged record instead of failing:
the reader logs a warning and, when the caller passes an `info` dict, records
`capture_truncated` / `capture_damage` there so the loss is visible in results.
"""

import logging
import os
import struct
import io
from typing import Generator, Tuple, List, Optional, Dict, Any
from dataclasses import dataclass

# --- Exceptions ---

class PcapReaderError(Exception):
    """Base exception for pcap reader errors."""
    pass

class InvalidCaptureFormatError(PcapReaderError):
    """Raised when the file magic number is unrecognized."""
    pass

class TruncatedCaptureError(PcapReaderError):
    """Raised when the file ends before its global header is complete."""
    pass

class UnsupportedBlockError(PcapReaderError):
    """Raised when a required PCAPNG block cannot be processed."""
    pass

# --- Data Models ---

@dataclass
class InterfaceInfo:
    link_type: int
    ts_divisor: int    # ticks per second (10**n or 2**n from if_tsresol)
    ts_offset: int = 0  # if_tsoffset, seconds added to every timestamp
    snaplen: int = 0

# --- Internal Helpers ---

def _read_exactly(stream: io.BufferedIOBase, n: int) -> bytes:
    data = stream.read(n)
    if len(data) < n:
        raise TruncatedCaptureError(f"Expected {n} bytes, got {len(data)}")
    return data


def _remaining(stream) -> int:
    return os.fstat(stream.fileno()).st_size - stream.tell()


def _stop(info: Optional[Dict[str, Any]], path_hint: str, reason: str, truncated: bool) -> None:
    """Record why reading stopped early; earlier packets stay valid."""
    logging.warning("Capture %s: %s; analysing the records read before this point.", path_hint, reason)
    if info is not None:
        info['capture_truncated'] = info.get('capture_truncated', False) or truncated
        info['capture_damage'] = reason

# --- Classic PCAP Parser ---

def _read_classic_pcap(stream, first_4: bytes, info=None) -> Generator[Tuple[float, int, bytes], None, None]:
    magics = {
        0xa1b2c3d4: ('>', 10**6),
        0xd4c3b2a1: ('<', 10**6),
        0xa1b23c4d: ('>', 10**9),
        0x4d3cb2a1: ('<', 10**9),
    }
    m = struct.unpack('>I', first_4)[0]
    if m not in magics:
        if first_4.startswith(b'RIFF'):
            raise InvalidCaptureFormatError(
                f"File is a RIFF audio/media container (.wav/.avi/.webp), not a PCAP network packet capture (magic: 0x{m:08x})."
            )
        raise InvalidCaptureFormatError(
            f"Unknown Classic PCAP magic: 0x{m:08x}. Expected PCAP (0xa1b2c3d4, 0xd4c3b2a1) or PCAPNG header."
        )
    endian, ts_divisor = magics[m]

    # Remaining global header: version(2+2) thiszone(4) sigfigs(4) snaplen(4) network(4)
    header_remainder = _read_exactly(stream, 20)
    snaplen, network = struct.unpack(f"{endian}II", header_remainder[12:20])
    # Wireshark rejects records above 256 KiB unless the header allows more.
    max_record = max(snaplen, 262144)

    record_fmt = f"{endian}IIII"
    name = getattr(stream, 'name', '?')
    while True:
        buf = stream.read(16)
        if not buf:
            break
        if len(buf) < 16:
            _stop(info, name, "partial packet header at end of file", truncated=True)
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(record_fmt, buf)
        if incl_len > max_record:
            _stop(info, name, f"record length {incl_len} exceeds limit {max_record}", truncated=False)
            break
        data = stream.read(incl_len)
        if len(data) < incl_len:
            _stop(info, name, "partial packet data at end of file", truncated=True)
            break
        yield (ts_sec + (ts_frac / ts_divisor), network, data, orig_len)

# --- PCAPNG Parser ---

_KNOWN_BLOCKS = {1, 2, 3, 5, 6}


def _parse_idb(body: bytes, endian: str) -> InterfaceInfo:
    link_type, _reserved, snaplen = struct.unpack(f"{endian}HHI", body[:8])
    iface = InterfaceInfo(link_type=link_type, ts_divisor=10**6, snaplen=snaplen)
    options, idx = body[8:], 0
    while idx + 4 <= len(options):
        opt_code, opt_len = struct.unpack(f"{endian}HH", options[idx:idx + 4])
        value = options[idx + 4:idx + 4 + opt_len]
        if opt_code == 0:  # opt_endofopt
            break
        if opt_code == 9 and len(value) >= 1:  # if_tsresol: MSB set means base 2
            res = value[0]
            iface.ts_divisor = 2 ** (res & 0x7F) if res & 0x80 else 10 ** res
        elif opt_code == 14 and len(value) >= 8:  # if_tsoffset
            iface.ts_offset = struct.unpack(f"{endian}q", value[:8])[0]
        idx += 4 + ((opt_len + 3) & ~3)
    return iface


def _read_pcapng(stream, info=None) -> Generator[Tuple[float, int, bytes], None, None]:
    interfaces: List[InterfaceInfo] = []
    endian = '<'
    last_ts = 0.0
    name = getattr(stream, 'name', '?')
    skipped_unknown_iface = 0

    while True:
        buf = stream.read(8)
        if not buf:
            break
        if len(buf) < 8:
            _stop(info, name, "partial block header at end of file", truncated=True)
            break

        if buf[:4] == b'\x0a\x0d\x0d\x0a':  # SHB type is byte-order independent
            bom = stream.read(4)
            if bom == b'\x1a\x2b\x3c\x4d':
                endian = '>'
            elif bom == b'\x4d\x3c\x2b\x1a':
                endian = '<'
            elif len(bom) < 4:
                _stop(info, name, "partial section header at end of file", truncated=True)
                break
            else:
                raise InvalidCaptureFormatError(f"Invalid PCAPNG byte-order magic: 0x{bom.hex()}")
            total_len = struct.unpack(f"{endian}I", buf[4:8])[0]
            if total_len < 28 or total_len % 4:
                _stop(info, name, f"invalid section header length {total_len}", truncated=False)
                break
            if total_len - 12 > _remaining(stream):
                _stop(info, name, "partial section header at end of file", truncated=True)
                break
            stream.read(total_len - 12)
            # Interface IDs are section-local.
            interfaces.clear()
            continue

        block_type, total_len = struct.unpack(f"{endian}II", buf)
        if block_type not in _KNOWN_BLOCKS:
            # Releases before this fix wrote block types big-endian in little-endian
            # sections; keep that previously exported evidence readable.
            swapped = struct.unpack('>I', buf[:4])[0]
            if swapped in _KNOWN_BLOCKS:
                block_type = swapped
        if total_len < 12 or total_len % 4:
            _stop(info, name, f"invalid block length {total_len}", truncated=False)
            break
        if total_len - 8 > _remaining(stream):
            _stop(info, name, "partial block at end of file", truncated=True)
            break
        body = stream.read(total_len - 8)[:-4]  # drop trailing length copy

        if block_type == 1:  # Interface Description Block
            if len(body) < 8:
                _stop(info, name, "short interface description block", truncated=False)
                break
            interfaces.append(_parse_idb(body, endian))
            continue

        if block_type in (6, 2):  # Enhanced Packet Block / legacy Packet Block
            if len(body) < 20:
                _stop(info, name, "short packet block", truncated=False)
                break
            if block_type == 6:
                if_id, ts_high, ts_low, incl_len, orig_len = struct.unpack(f"{endian}IIIII", body[:20])
            else:
                if_id, _drops, ts_high, ts_low, incl_len, orig_len = struct.unpack(f"{endian}HHIIII", body[:20])
            if if_id >= len(interfaces):
                skipped_unknown_iface += 1
                continue
            iface = interfaces[if_id]
            last_ts = ((ts_high << 32) | ts_low) / iface.ts_divisor + iface.ts_offset
            yield (last_ts, iface.link_type, body[20:20 + incl_len], orig_len)
            continue

        if block_type == 3:  # Simple Packet Block: interface 0, no timestamp
            if not interfaces or len(body) < 4:
                skipped_unknown_iface += 1
                continue
            orig_len = struct.unpack(f"{endian}I", body[:4])[0]
            snaplen = interfaces[0].snaplen
            data_len = min(orig_len, snaplen) if snaplen else orig_len
            # SPB carries no timestamp; reuse the previous one to keep ordering.
            yield (last_ts, interfaces[0].link_type, body[4:4 + data_len], orig_len)
            continue
        # Other blocks (statistics, name resolution, custom) are skipped.

    if skipped_unknown_iface:
        logging.warning("Capture %s: skipped %d packet blocks with no matching interface.", name, skipped_unknown_iface)
        if info is not None:
            info['capture_skipped_blocks'] = skipped_unknown_iface

# --- Public API ---

def read_packets(path: str, info: Optional[Dict[str, Any]] = None) -> Generator[Tuple[float, int, bytes, int], None, None]:
    """
    Reads packets from a pcap or pcapng file.

    Yields:
        (timestamp, link_type, raw_frame, original_length)

    If `info` is given, early stops are recorded in it (see module docstring).
    """
    with open(path, 'rb') as f:
        first_4 = f.read(4)
        if len(first_4) < 4:
            return
        if first_4 == b'\x0a\x0d\x0d\x0a':
            f.seek(0)
            yield from _read_pcapng(f, info)
        else:
            yield from _read_classic_pcap(f, first_4, info)
