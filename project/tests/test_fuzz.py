"""Seeded mutation fuzzing of everything that reads attacker-controlled bytes.

Hostile or damaged captures must never crash the analyzer: the reader may
only raise its own PcapReaderError, and the protocol parsers must not raise
at all. Set WA_FUZZ_ITERATIONS to run longer locally (CI uses the default).
"""
import os
import random
import struct
import tempfile
import unittest
from pathlib import Path

from src.packet_parser import parse_packet
from src.pcap_reader import PcapReaderError, read_packets
from src.pipeline import process_pcap_to_whatsapp_packets
from src.quic_decrypt import QUIC_V1, crypto_frames, decrypt_initial_packets
from src.tls_crypto_analyzer import analyze_flow_handshakes, parse_tls_client_hello, parse_tls_server_hello
from tests.fixtures.make_fixtures import tcp_frame, udp_frame

ITERATIONS = int(os.environ.get("WA_FUZZ_ITERATIONS", "300"))
FIXTURES = Path(__file__).parent / "fixtures"
LINK_TYPES = (0, 1, 12, 101, 108, 113, 276)
PORTS = (53, 80, 443, 3478, 5222)


def mutate(rng: random.Random, data: bytes) -> bytes:
    data = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        choice = rng.random()
        position = rng.randrange(len(data)) if data else 0
        if choice < 0.4 and data:
            data[position] = rng.randrange(256)  # flip a byte
        elif choice < 0.7:
            # Plant an extreme 32-bit value, the usual way to break length fields.
            value = rng.choice((0, 1, 0x7FFFFFFF, 0xFFFFFFFF, rng.randrange(1 << 32)))
            data[position:position + 4] = struct.pack(rng.choice("<>") + "I", value)
        elif choice < 0.85:
            del data[position:]  # truncate
        else:
            data[position:position] = rng.randbytes(rng.randint(1, 16))
    return bytes(data)


class CaptureFuzzTests(unittest.TestCase):
    def test_reader_and_pipeline_survive_mutated_captures(self):
        rng = random.Random(1234)
        seeds = [(FIXTURES / name).read_bytes() for name in ("sample.pcap", "sample_wireshark.pcapng")]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fuzz.cap")
            for i in range(ITERATIONS):
                data = mutate(rng, rng.choice(seeds))
                with open(path, "wb") as handle:
                    handle.write(data)
                with self.subTest(iteration=i):
                    try:
                        records = list(read_packets(path, {}))
                        if i % 10 == 0:  # the full pipeline is slower; sample it
                            _stats, packets, _flows, _crypto = process_pcap_to_whatsapp_packets(path)
                            list(packets)
                    except PcapReaderError:
                        continue
                    for number, (ts, link, frame, orig_len) in enumerate(records, 1):
                        parse_packet(number, ts, link, frame, orig_len)


class ParserFuzzTests(unittest.TestCase):
    def test_parse_packet_never_raises(self):
        rng = random.Random(99)
        for i in range(ITERATIONS * 5):
            if i % 2:
                frame = rng.randbytes(rng.randint(0, 120))
                link = rng.choice(LINK_TYPES)
            else:  # well-formed IP/transport headers, hostile payload on interesting ports
                payload = rng.randbytes(rng.randint(0, 200))
                builder = tcp_frame if rng.random() < 0.5 else udp_frame
                port = rng.choice(PORTS)
                frame = (builder("10.0.0.2", "157.240.1.1", 40000, port, 0x18, payload) if builder is tcp_frame
                         else udp_frame("10.0.0.2", "157.240.1.1", 40000, port, payload))
                frame, link = mutate(rng, frame) if rng.random() < 0.3 else frame, 1
            with self.subTest(iteration=i):
                parse_packet(i, 0.0, link, frame, rng.choice((None, len(frame), 1 << 31)))

    def test_handshake_parsers_never_raise(self):
        rng = random.Random(7)
        for i in range(ITERATIONS * 3):
            blob = bytes([rng.choice((1, 2))]) + rng.randbytes(rng.randint(0, 300))
            with self.subTest(iteration=i):
                parse_tls_client_hello(blob)
                parse_tls_server_hello(blob)
                crypto_frames(rng.randbytes(rng.randint(0, 80)))
                quic = bytes([0xC0 | rng.randrange(64)]) + struct.pack("!I", QUIC_V1) + rng.randbytes(rng.randint(0, 120))
                decrypt_initial_packets(quic, rng.randbytes(8), rng.random() < 0.5)

    def test_flow_handshake_analysis_never_raises(self):
        rng = random.Random(11)
        for i in range(ITERATIONS):
            tcp = rng.random() < 0.5
            packets = []
            for n in range(rng.randint(1, 6)):
                outbound = rng.random() < 0.5
                packet = {"src_ip": "10.0.0.2" if outbound else "157.240.1.1",
                          "dst_ip": "157.240.1.1" if outbound else "10.0.0.2",
                          "src_port": 40000 if outbound else 443, "dst_port": 443 if outbound else 40000,
                          "timestamp": float(n), "packet_no": n + 1}
                if tcp:
                    start = rng.choice((b"\x16\x03\x01", b"ED\x00\x01", b"WA\x06\x03", b""))
                    packet.update(tcp_seq=rng.randrange(1 << 32), tcp_udp_flags=rng.choice(("SYN", "ACK", "")),
                                  _raw_tcp_payload=start + rng.randbytes(rng.randint(0, 200)))
                else:
                    packet.update(quic_version="0x00000001",
                                  _quic_initial=bytes([0xC0 | rng.randrange(16)]) + struct.pack("!I", QUIC_V1)
                                  + rng.randbytes(rng.randint(0, 150)))
                packets.append(packet)
            flow = {"protocol_type": "TCP" if tcp else "UDP", "packets": packets,
                    "client_ip": "10.0.0.2", "client_port": 40000, "server_ip": "157.240.1.1", "server_port": 443}
            with self.subTest(iteration=i):
                analyze_flow_handshakes(flow)


if __name__ == "__main__":
    unittest.main()
