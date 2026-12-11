"""Capture metadata extraction and deterministic filtered-PCAP writers."""
import json
import os
import struct
from typing import Dict, Iterable, Set, Tuple, Optional

from src.pcap_reader import read_packets


def capture_metadata(path: str, file_format: str) -> Dict[str, object]:
    if file_format in ('json', 'csv'):
        return {}
    count, first, last = 0, None, None
    link_types = set()
    for timestamp, link_type, _frame, _orig_len in read_packets(path):
        count += 1
        first = timestamp if first is None or timestamp < first else first
        last = timestamp if last is None or timestamp > last else last
        link_types.add(link_type)
    if count == 0:
        raise ValueError('Capture contains no readable packet records.')
    return {
        'capture_start_ts': first, 'capture_end_ts': last, 'capture_packet_count': count,
        'capture_duration_s': max(0.0, last - first),
        'timestamp_precision': ('pcapng interface-defined' if file_format == 'pcapng'
                                else ('nanoseconds' if _is_nanosecond_capture(path, file_format) else 'microseconds')),
        'link_types': json.dumps(sorted(link_types)),
    }


_PCAP_MAGICS = {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'}


def detect_upload_format(path: str, filename: str) -> Optional[str]:
    """Format from the file's content: 'pcap', 'pcapng', 'json', 'csv' or None.

    Captures are recognised by magic bytes whatever their name; JSON and CSV
    must be text with the matching extension. Anything else is refused.
    """
    with open(path, 'rb') as handle:
        head = handle.read(4096)
    if head[:4] == b'\x0a\x0d\x0d\x0a':
        return 'pcapng'
    if head[:4] in _PCAP_MAGICS:
        return 'pcap'
    if not head or b'\x00' in head:
        return None
    extension = os.path.splitext(filename)[1].lower()
    text = head.decode('utf-8', errors='ignore').lstrip('\ufeff \t\r\n')
    if extension == '.json' and text[:1] in ('{', '['):
        return 'json'
    if extension == '.csv':
        return 'csv'
    return None


def _is_nanosecond_capture(path: str, file_format: str) -> bool:
    with open(path, 'rb') as handle:
        magic = handle.read(4)
    return magic in (b'\xa1\xb2\x3c\x4d', b'\x4d\x3c\xb2\xa1')


def _pad(data: bytes) -> bytes:
    return data + b'\x00' * ((-len(data)) % 4)


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    total = 12 + len(body)
    # Every field follows the little-endian section byte order declared in the SHB.
    return struct.pack('<II', block_type, total) + body + struct.pack('<I', total)


def write_filtered_capture(source_path: str, destination_path: str, packet_numbers: Set[int], output_format: str, expected_source_count: Optional[int] = None) -> int:
    """Re-read raw evidence and write selected frames only. Returns written packet count."""
    os.makedirs(os.path.dirname(destination_path), exist_ok=True)
    
    source_count = 0
    selected = []
    for number, record in enumerate(read_packets(source_path), 1):
        source_count += 1
        if number in packet_numbers:
            selected.append(record)
            
    if expected_source_count is not None and source_count != expected_source_count:
        import logging
        logging.warning(f"Re-read frame count ({source_count}) differs from parse count ({expected_source_count}) for {source_path}")
    if not selected:
        return 0
    if output_format == 'pcapng':
        _write_pcapng(destination_path, selected)
    else:
        try:
            _write_pcap(destination_path, selected)
        except ValueError as exc:
            if 'multiple link types' in str(exc).lower():
                _write_pcapng(destination_path, selected)
            else:
                raise
    # Re-read validation also confirms the output is consumable by this application.
    if sum(1 for _ in read_packets(destination_path)) != len(selected):
        raise ValueError('Filtered capture validation failed: output packet count differs.')
    return len(selected)


def _write_pcap(path: str, packets: Iterable[Tuple[float, int, bytes, int]]) -> None:
    packets = list(packets)
    link_type = packets[0][1]
    if any(link != link_type for _, link, _, _ in packets):
        raise ValueError('Classic PCAP output cannot represent multiple link types; write PCAPNG instead.')
    with open(path, 'wb') as handle:
        handle.write(struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, link_type))
        for timestamp, _link, frame, orig_len in packets:
            seconds = int(timestamp)
            micros = max(0, int(round((timestamp - seconds) * 1_000_000)))
            if micros >= 1_000_000: seconds, micros = seconds + 1, 0
            handle.write(struct.pack('<IIII', seconds, micros, len(frame), orig_len))
            handle.write(frame)


def _write_pcapng(path: str, packets: Iterable[Tuple[float, int, bytes, int]]) -> None:
    packets = list(packets)
    link_map: Dict[int, int] = {}
    with open(path, 'wb') as handle:
        # Section Header Block (little endian, version 1.0, unspecified length).
        handle.write(_pcapng_block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)))
        for _timestamp, link, _frame, _orig_len in packets:
            if link not in link_map:
                link_map[link] = len(link_map)
                # IDB with nanosecond resolution; keeps packet timestamps precise.
                options = struct.pack('<HHB3x', 9, 1, 9) + struct.pack('<HH', 0, 0)
                handle.write(_pcapng_block(1, struct.pack('<HHI', link, 0, 262144) + options))
        for timestamp, link, frame, orig_len in packets:
            raw_ts = max(0, int(round(timestamp * 1_000_000_000)))
            body = struct.pack('<IIIII', link_map[link], raw_ts >> 32, raw_ts & 0xffffffff, len(frame), orig_len) + _pad(frame)
            handle.write(_pcapng_block(6, body))
