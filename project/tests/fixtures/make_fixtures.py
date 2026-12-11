"""Regenerate the capture fixtures: `python tests/fixtures/make_fixtures.py`.

`sample.pcap` is synthetic. `sample_wireshark.pcapng` is that file converted by
Wireshark's own editcap, so it is a real Wireshark-written little-endian PCAPNG.
"""
import os
import shutil
import socket
import struct
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))


def _ipv4(src, dst, proto, transport):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + transport


def tcp_frame(src, dst, sport, dport, flags, payload=b"", seq=1):
    return _ipv4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload)


def udp_frame(src, dst, sport, dport, payload):
    return _ipv4(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)


FRAMES = [
    (1700000000.000001, tcp_frame("192.168.1.5", "157.240.1.1", 40000, 5222, 0x02)),
    (1700000000.250000, tcp_frame("157.240.1.1", "192.168.1.5", 5222, 40000, 0x12)),
    (1700000000.500000, tcp_frame("192.168.1.5", "157.240.1.1", 40000, 5222, 0x18, b"WA\x06\x03")),
]


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, round((ts - sec) * 1e6), len(frame), len(frame)) + frame)


if __name__ == "__main__":
    pcap = os.path.join(HERE, "sample.pcap")
    write_pcap(pcap, FRAMES)
    editcap = shutil.which("editcap") or r"C:\Program Files\Wireshark\editcap.exe"
    subprocess.check_call([editcap, "-F", "pcapng", pcap, os.path.join(HERE, "sample_wireshark.pcapng")])
