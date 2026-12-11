"""Regression tests for the Phase 0-2 robustness fixes (docs/ROBUSTNESS_PLAN.md)."""
import copy
import os
import random
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from src import flow_builder
from src import whatsapp_filter as wf
from src.capture_evidence import write_filtered_capture
from src.webapp import job_queue
from src.os_fingerprint import detect_os_hint
from src.packet_parser import is_whatsapp_stun
from src.pcap_reader import read_packets
from src.pipeline import process_pcap_to_whatsapp_packets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.quic_decrypt import QUIC_V1, QUIC_V2, initial_keys
from src.tls_crypto_analyzer import HRR_RANDOM, extract_crypto_flows, tcp_stream_prefix
from tests.fixtures.make_fixtures import tcp_frame, udp_frame, write_pcap

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
SAMPLE_PCAP = os.path.join(FIXTURES, "sample.pcap")
SAMPLE_PCAPNG = os.path.join(FIXTURES, "sample_wireshark.pcapng")
CAPINFOS = shutil.which("capinfos") or r"C:\Program Files\Wireshark\capinfos.exe"


def _blk(block_type, body, type_fmt="<I"):
    total = 12 + len(body)
    return struct.pack(type_fmt, block_type) + struct.pack("<I", total) + body + struct.pack("<I", total)


SHB = _blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _file(self, data):
        path = os.path.join(self.tmp, "capture.bin")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_wireshark_pcapng_matches_source_pcap(self):
        classic = list(read_packets(SAMPLE_PCAP))
        ng = list(read_packets(SAMPLE_PCAPNG))
        self.assertEqual(len(ng), 3)
        for (ts_a, *rest_a), (ts_b, *rest_b) in zip(classic, ng):
            self.assertAlmostEqual(ts_a, ts_b, places=6)
            self.assertEqual(rest_a, rest_b)

    def test_truncated_last_record_keeps_earlier_packets(self):
        with open(SAMPLE_PCAP, "rb") as handle:
            data = handle.read()[:-10]
        info = {}
        self.assertEqual(len(list(read_packets(self._file(data), info))), 2)
        self.assertTrue(info["capture_truncated"])

    def test_invalid_and_oversized_block_lengths_stop_cleanly(self):
        with open(SAMPLE_PCAPNG, "rb") as handle:
            good = handle.read()
        for bad_block, reason in ((struct.pack("<II", 6, 13), "invalid block length"),
                                  (struct.pack("<II", 6, 0x7FFFFFF0), "partial block")):
            info = {}
            self.assertEqual(len(list(read_packets(self._file(good + bad_block), info))), 3)
            self.assertIn(reason, info["capture_damage"])

    def test_base2_resolution_and_offset(self):
        options = struct.pack("<HHB3x", 9, 1, 0x80 | 10) + struct.pack("<HHq", 14, 8, 100) + struct.pack("<HH", 0, 0)
        idb = _blk(1, struct.pack("<HHI", 1, 0, 0) + options)
        frame = b"\x00" * 16
        epb = _blk(6, struct.pack("<IIIII", 0, 0, 1024, len(frame), len(frame)) + frame)
        record, = read_packets(self._file(SHB + idb + epb))
        self.assertEqual(record, (101.0, 1, frame, len(frame)))

    def test_simple_packet_block(self):
        idb = _blk(1, struct.pack("<HHI", 1, 0, 0))
        frame = b"\x01" * 20
        spb = _blk(3, struct.pack("<I", len(frame)) + frame)
        self.assertEqual([p[2] for p in read_packets(self._file(SHB + idb + spb))], [frame])

    def test_previous_release_pcapng_output_still_reads(self):
        frame = b"\x02" * 16
        idb = _blk(1, struct.pack("<HHI", 1, 0, 0), type_fmt=">I")
        epb = _blk(6, struct.pack("<IIIII", 0, 0, 5, len(frame), len(frame)) + frame, type_fmt=">I")
        self.assertEqual(len(list(read_packets(self._file(SHB + idb + epb)))), 1)

    def test_filtered_pcapng_is_readable_by_wireshark(self):
        destination = os.path.join(self.tmp, "filtered.pcapng")
        self.assertEqual(write_filtered_capture(SAMPLE_PCAP, destination, {1, 3}, "pcapng"), 2)
        self.assertEqual(len(list(read_packets(destination))), 2)
        if not os.path.isfile(CAPINFOS):
            self.skipTest("capinfos not installed")
        output = subprocess.check_output([CAPINFOS, "-c", destination], text=True)
        self.assertRegex(output, r"Number of packets:\s+2\b")


def _client_hello(sni):
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class ConfidenceRuleTests(unittest.TestCase):
    """Ports and Meta addresses are shared; neither alone may give 'high'."""

    def _confidences(self, frames):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.pcap")
            write_pcap(path, [(1700000000 + i, frame) for i, frame in enumerate(frames)])
            _stats, packets, _flows, _crypto = process_pcap_to_whatsapp_packets(path)
            return {(p["whatsapp_confidence"], p["acceptance_reason"]) for p in packets}

    def test_push_services_are_not_whatsapp(self):
        for server, port in (("142.250.4.188", 5228), ("17.57.144.10", 5223)):
            self.assertEqual(self._confidences([tcp_frame("192.168.1.5", server, 40000, port, 0x02)]), set())

    def test_meta_address_with_non_whatsapp_sni_is_rejected(self):
        frames = [tcp_frame("192.168.1.5", "157.240.1.1", 40000, 443, 0x18, _client_hello("i.instagram.com"))]
        self.assertEqual(self._confidences(frames), set())

    def test_meta_address_alone_is_medium(self):
        frames = [tcp_frame("192.168.1.5", "157.240.1.1", 40000, 443, 0x10)]
        self.assertEqual(self._confidences(frames), {("medium", "corroborating_signal")})

    def test_meta_address_with_whatsapp_port_is_high(self):
        frames = [tcp_frame("192.168.1.5", "157.240.1.1", 40000, 5222, 0x02)]
        self.assertEqual(self._confidences(frames), {("high", "cidr_corroborated")})

    def test_whatsapp_sni_is_high_on_any_address(self):
        frames = [tcp_frame("192.168.1.5", "203.0.113.9", 40000, 443, 0x18, _client_hello("g.whatsapp.net"))]
        self.assertEqual(self._confidences(frames), {("high", "domain_strong")})


def _flow(packets, transport_packets_tcp=True):
    return {
        "flow_id": "f1", "protocol_type": "TCP" if transport_packets_tcp else "UDP",
        "client_ip": "192.168.1.5", "client_port": 40000,
        "server_ip": "157.240.1.1", "server_port": 443,
        # Canonical sort puts the server first here, so roles must not come from it.
        "endpoint_a_ip": "157.240.1.1", "endpoint_a_port": 443,
        "endpoint_b_ip": "192.168.1.5", "endpoint_b_port": 40000,
        "first_seen": 0.0, "last_seen": 1.0, "packets": packets,
    }


C2S = {"src_ip": "192.168.1.5", "dst_ip": "157.240.1.1", "length": 100}
S2C = {"src_ip": "157.240.1.1", "dst_ip": "192.168.1.5", "length": 100}


class CryptoAnalysisTests(unittest.TestCase):
    def test_roles_come_from_inferred_client_not_sort_order(self):
        (row,), _events = extract_crypto_flows([_flow([dict(C2S), dict(S2C)])], "u1")
        self.assertEqual((row["client_ip"], row["server_ip"]), ("192.168.1.5", "157.240.1.1"))
        self.assertEqual((row["client_port"], row["server_port"]), (40000, 443))

    def test_hello_retry_uses_real_server_hello(self):
        ch1 = client_hello("g.whatsapp.net", [(0x001D, b"\x01" * 32)], [0x11EC, 0x001D])
        ch2 = client_hello("g.whatsapp.net", [(0x11EC, b"\x02" * 1216)], [0x11EC, 0x001D])
        client = tls_record(22, ch1) + tls_record(20, b"\x01") + tls_record(22, ch2)
        server = (tls_record(22, server_hello(0x11EC, hrr=True)) + tls_record(20, b"\x01")
                  + tls_record(22, server_hello(0x11EC, 1120)) + tls_record(23, b"\x00" * 40))
        _packets, rows = run_capture(tcp_exchange("203.0.113.9", 443, [client], [server]))
        row, = rows
        self.assertEqual(row["pqc_state"], "server_selected")
        self.assertEqual(row["sh_key_share_len"], 1120)
        self.assertNotIn("size_mismatch", row)
        self.assertEqual((row["hrr_seen"], row["sh_is_hrr_only"], row["kex_class"]), (1, 0, "hybrid_pqc"))


# --- Phase 1: handshakes rebuilt from TCP segments and QUIC CRYPTO frames ---

def _ext(ext_type, data):
    return struct.pack("!HH", ext_type, len(data)) + data


def client_hello(sni, shares, groups):
    """TLS 1.3 ClientHello message; SNI goes last so a split puts it in a later segment."""
    key_shares = b"".join(struct.pack("!HH", group, len(key)) + key for group, key in shares)
    name = sni.encode()
    extensions = (_ext(0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups))
                  + _ext(0x0033, struct.pack("!H", len(key_shares)) + key_shares)
                  + _ext(0x002B, b"\x04\x03\x04\x03\x03")
                  + _ext(0x0000, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name))
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack("!H", len(extensions)) + extensions)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(group, share_len=0, hrr=False):
    random = HRR_RANDOM if hrr else b"\x22" * 32
    key_share = struct.pack("!H", group) if hrr else struct.pack("!HH", group, share_len) + b"\x33" * share_len
    extensions = _ext(0x002B, b"\x03\x04") + _ext(0x0033, key_share)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(extensions)) + extensions
    return b"\x02" + len(body).to_bytes(3, "big") + body


def tls_record(content_type, message):
    return bytes([content_type]) + b"\x03\x03" + struct.pack("!H", len(message)) + message


CLIENT = ("192.168.1.5", 40000)


def tcp_exchange(server_ip, server_port, client_chunks, server_chunks, client_isn=1000, server_isn=5000):
    """Handshake + client segments (as (offset, bytes) or bytes) + server segments."""
    frames = [tcp_frame(CLIENT[0], server_ip, CLIENT[1], server_port, 0x02, seq=client_isn),
              tcp_frame(server_ip, CLIENT[0], server_port, CLIENT[1], 0x12, seq=server_isn)]
    for isn, src, dst, sport, dport, chunks in ((client_isn, CLIENT[0], server_ip, CLIENT[1], server_port, client_chunks),
                                                (server_isn, server_ip, CLIENT[0], server_port, CLIENT[1], server_chunks)):
        offset = 0
        for chunk in chunks:
            if isinstance(chunk, tuple):
                offset, chunk = chunk
            frames.append(tcp_frame(src, dst, sport, dport, 0x18, chunk, seq=isn + 1 + offset))
            offset += len(chunk)
    return frames


def run_capture(frames):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "c.pcap")
        write_pcap(path, [(1700000000 + i * 0.01, frame) for i, frame in enumerate(frames)])
        _stats, packets, _flows, crypto = process_pcap_to_whatsapp_packets(path)
        packets = list(packets)
        return packets, crypto[0]


class TcpReassemblyTests(unittest.TestCase):
    def test_split_reordered_retransmitted_pq_client_hello(self):
        record = tls_record(22, client_hello("g.whatsapp.net", [(0x11EC, b"\x05" * 1216), (0x001D, b"\x06" * 32)],
                                            [0x11EC, 0x001D]))
        self.assertGreater(len(record), 1300)
        head, tail = record[:1000], record[1000:]
        # Second half first, then the first half twice (a retransmission).
        frames = tcp_exchange("203.0.113.9", 443, [(1000, tail), (0, head), (0, head)],
                              [tls_record(22, server_hello(0x11EC, 1120)) + tls_record(23, b"\x00" * 40)])
        packets, rows = run_capture(frames)
        self.assertEqual({(p["whatsapp_confidence"], p["acceptance_reason"]) for p in packets},
                         {("high", "domain_strong")})  # SNI exists only in the second segment
        row, = rows
        self.assertEqual((row["server_name"], row["client_hello_complete"]), ("g.whatsapp.net", 1))
        self.assertEqual(row["ch_key_share_groups_json"], '["0x11EC", "0x001D"]')
        self.assertEqual((row["pqc_state"], row["sh_key_share_len"]), ("server_selected", 1120))
        self.assertEqual(row["ch_frame_no"], 4)  # first copy of the segment holding offset 0
        self.assertEqual(row["flag_offers_tls12"], 1)

    def test_gap_stops_reassembly_instead_of_guessing(self):
        sender = {"src_ip": CLIENT[0], "src_port": CLIENT[1]}
        packets = [dict(sender, tcp_seq=0xFFFFFF00, tcp_udp_flags="SYN"),  # sequence wraps past 2**32
                   dict(sender, tcp_seq=0xFFFFFF01, _raw_tcp_payload=b"a" * 1000, packet_no=2),
                   dict(sender, tcp_seq=(0xFFFFFF01 + 1100) & 0xFFFFFFFF, _raw_tcp_payload=b"c" * 50, packet_no=3)]
        stream, frame_map = tcp_stream_prefix(packets, *CLIENT)
        self.assertEqual(stream, b"a" * 1000)  # the lost 100 bytes are not papered over
        self.assertEqual(frame_map, [(0, 2), (1100, 3)])


class NoiseHandshakeTests(unittest.TestCase):
    def test_edge_routing_prologue_on_meta_443_is_whatsapp(self):
        client = (b"ED\x00\x01" + (5).to_bytes(3, "big") + b"route" + b"WA\x06\x03"
                  + (36).to_bytes(3, "big") + b"\x00" * 36)
        server = (900).to_bytes(3, "big") + b"\x01" * 900
        packets, rows = run_capture(tcp_exchange("157.240.1.1", 443, [client], [server]))
        self.assertEqual({(p["whatsapp_confidence"], p["acceptance_reason"]) for p in packets},
                         {("high", "cidr_corroborated")})
        row, = rows
        self.assertEqual((row["transport"], row["wa_max_opaque_len"], row["pqc_state"]),
                         ("wa_framed", 900, "unresolved"))

    def test_prologue_must_be_at_stream_start(self):
        client = b"GET /WA\x06\x03" + b"\x00" * 40
        packets, _rows = run_capture(tcp_exchange("157.240.1.1", 443, [client], []))
        self.assertEqual({p["whatsapp_confidence"] for p in packets}, {"medium"})


def _varint(value):
    return struct.pack("!H", 0x4000 | value)


def _crypto(offset, data):
    return b"\x06" + _varint(offset) + _varint(len(data)) + data


def quic_initial(header_dcid, scid, payload, key_dcid, is_client, version=QUIC_V1, pn=0):
    """Build one protected QUIC Initial packet (RFC 9001 section 5)."""
    key, iv, hp = initial_keys(key_dcid, version, is_client)
    initial_type = 0 if version == QUIC_V1 else 1
    payload = payload + b"\x00" * max(0, 20 - len(payload))
    header = bytearray([0xC0 | (initial_type << 4) | 0x01]) + struct.pack("!I", version)
    header += bytes([len(header_dcid)]) + header_dcid + bytes([len(scid)]) + scid + b"\x00"
    header += _varint(2 + len(payload) + 16)
    pn_offset = len(header)
    header += struct.pack("!H", pn)
    nonce = bytearray(iv)
    nonce[-2] ^= pn >> 8
    nonce[-1] ^= pn & 0xFF
    ciphertext = AESGCM(key).encrypt(bytes(nonce), payload, bytes(header))
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(ciphertext[2:18])
    header[0] ^= mask[0] & 0x0F
    header[pn_offset] ^= mask[1]
    header[pn_offset + 1] ^= mask[2]
    return bytes(header) + ciphertext


class QuicTests(unittest.TestCase):
    def test_rfc_9369_v2_client_initial_keys(self):
        key, iv, hp = initial_keys(bytes.fromhex("8394c8f03e515708"), QUIC_V2, is_client=True)
        self.assertEqual((key.hex(), iv.hex(), hp.hex()),
                         ("8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f",
                          "45b95e15235d6f45a6b19cbcb0294ba9"))

    def _run(self, version):
        dcid, client_scid, server_scid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08", b"\xc1" * 8, b"\x5e" * 8
        hello = client_hello("g.whatsapp.net", [(0x11EC, b"\x07" * 1216)], [0x11EC, 0x001D])
        a, b, c = hello[:300], hello[300:800], hello[800:]
        # Chrome-style: CRYPTO frames out of order, split across packets, with PING/PADDING and a duplicate.
        first = _crypto(800, c) + b"\x01" + _crypto(0, a)
        second = b"\x00\x00" + _crypto(300, b) + _crypto(0, a)
        ack_ecn = b"\x03" + bytes([0, 0, 0, 0, 1, 2, 3])
        reply = ack_ecn + _crypto(0, server_hello(0x11EC, 1120))
        frames = [udp_frame(CLIENT[0], "157.240.1.1", 50000, 443,
                            quic_initial(dcid, client_scid, first, dcid, True, version, pn=0)),
                  udp_frame(CLIENT[0], "157.240.1.1", 50000, 443,
                            quic_initial(dcid, client_scid, second, dcid, True, version, pn=1)),
                  udp_frame("157.240.1.1", CLIENT[0], 443, 50000,
                            quic_initial(client_scid, server_scid, reply, dcid, False, version, pn=0))]
        return run_capture(frames)

    def test_scrambled_crypto_frames_v1_and_v2(self):
        for version in (QUIC_V1, QUIC_V2):
            with self.subTest(version=hex(version)):
                packets, rows = self._run(version)
                self.assertEqual({p["acceptance_reason"] for p in packets}, {"domain_strong"})
                row, = rows
                self.assertEqual((row["transport"], row["quic_version"]), ("quic", f"0x{version:08X}"))
                self.assertEqual((row["server_name"], row["client_hello_complete"]), ("g.whatsapp.net", 1))
                self.assertEqual((row["pqc_state"], row["sh_key_share_len"]), ("server_selected", 1120))


# --- Phase 2: bounded memory, linear-time windows, original lengths, jobs ---

def _pkt(ts, src="10.0.0.2", dst="198.51.100.7", sport=50000, dport=50001, proto="UDP", length=100, **extra):
    return dict({"timestamp": ts, "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
                 "protocol": proto, "length": length, "tcp_udp_flags": None}, **extra)


class FlowTableTests(unittest.TestCase):
    def test_idle_flow_is_released_before_the_capture_ends(self):
        consumed = []

        def stream():
            yield _pkt(0.0, dport=40000)  # flow A, then silence (UDP timeout 10 s)
            for i in range(1, 101):
                consumed.append(i)
                yield _pkt(float(i))  # flow B keeps the capture going
        for flow in flow_builder.rebuild_flows_stream(stream(), "cap"):
            if flow["server_port"] == 40000 or flow["client_port"] == 40000:
                self.assertLess(len(consumed), 20)  # yielded mid-capture, not at EOF
                break
        else:
            self.fail("flow A was never yielded")

    def test_sweep_does_not_change_flow_boundaries(self):
        packets = [_pkt(t * 0.7, dport=40000 + (t % 7), proto=("TCP" if t % 3 else "UDP"))
                   for t in range(400)] + [_pkt(400.0 + t * 15, dport=40001) for t in range(10)]

        def boundaries():
            return sorted((f["key"], f["packet_count"], f["first_seen"])
                          for f in flow_builder.rebuild_flows_stream(iter(copy.deepcopy(packets)), "cap"))
        swept = boundaries()
        with patch.object(flow_builder, "SWEEP_INTERVAL_S", float("inf")):
            self.assertEqual(swept, boundaries())

    def test_payload_dropped_after_handshake_window(self):
        packets = [_pkt(i * 0.001, proto="TCP", dport=443, tcp_seq=i * 1000, _raw_tcp_payload=b"x" * 1000)
                   for i in range(300)]
        flow, = flow_builder.rebuild_flows_stream(iter(packets), "cap")
        kept = sum(len(p.get("_raw_tcp_payload", b"")) for p in flow["packets"])
        # The packet that crosses the limit is still kept, so allow one packet of overshoot.
        self.assertTrue(flow_builder.HANDSHAKE_PAYLOAD_BYTES <= kept < flow_builder.HANDSHAKE_PAYLOAD_BYTES + 1000)
        self.assertEqual(len(flow["packets"]), 300)  # packets stay; only their payload bytes go

    def test_os_hint_can_be_detected_while_reading(self):
        packets = [_pkt(0.0, proto="TCP", dport=443), _pkt(200.0, proto="TCP", dport=443)]
        hint = {"value": "unknown"}  # unknown: 300 s chat timeout; ios: 180 s
        self.assertEqual(len(list(flow_builder.rebuild_flows_stream(iter(copy.deepcopy(packets)), "c",
                                                                    os_hint=lambda: hint["value"]))), 1)
        hint["value"] = "ios"
        self.assertEqual(len(list(flow_builder.rebuild_flows_stream(iter(copy.deepcopy(packets)), "c",
                                                                    os_hint=lambda: hint["value"]))), 2)


class BitrateWindowTests(unittest.TestCase):
    @staticmethod
    def naive(packets, start, end):
        """The previous O(n * windows) loop, kept as the reference."""
        out, t = [], start
        while t + wf._WINDOW_SECONDS <= end:
            window = [p for p in packets if t <= p["timestamp"] < t + wf._WINDOW_SECONDS]
            out.append(sum(p["length"] for p in window) * 8 / (wf._WINDOW_SECONDS * 1000))
            t += wf._WINDOW_SLIDE_STEP
        return out

    def test_matches_previous_implementation(self):
        rng = random.Random(7)
        for _ in range(50):
            packets = [{"timestamp": rng.uniform(0, 40), "length": rng.randint(40, 1400)}
                       for _ in range(rng.randint(5, 400))]
            packets += [{"timestamp": float(rng.randint(0, 40)), "length": 60} for _ in range(10)]  # window edges
            start = min(p["timestamp"] for p in packets)
            end = max(p["timestamp"] for p in packets)
            self.assertEqual(wf._window_bitrates(packets, start, end), self.naive(packets, start, end))

    def test_one_hour_call_is_fast(self):
        packets = [{"timestamp": i / 50, "length": 120} for i in range(50 * 3600)]
        began = time.monotonic()
        self.assertEqual(wf.detect_voip_by_bitrate(packets), "voice_call")
        self.assertLess(time.monotonic() - began, 5.0)


class OriginalLengthTests(unittest.TestCase):
    def test_snaplen_truncated_packet_keeps_wire_length(self):
        frame = tcp_frame("192.168.1.5", "157.240.1.1", 40000, 5222, 0x18, b"\x00" * 1400)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "snap.pcap")
            with open(path, "wb") as handle:
                handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1))
                handle.write(struct.pack("<IIII", 1700000000, 0, 96, len(frame)) + frame[:96])
            (_ts, _link, data, orig_len), = read_packets(path)
            self.assertEqual((len(data), orig_len), (96, len(frame)))
            _stats, packets, _flows, _crypto = process_pcap_to_whatsapp_packets(path)
            packet, = list(packets)
            self.assertEqual((packet["length"], packet["captured_length"]), (len(frame), 96))
            for fmt in ("pcap", "pcapng"):
                destination = os.path.join(tmp, f"out.{fmt}")
                write_filtered_capture(path, destination, {1}, fmt)
                self.assertEqual(next(read_packets(destination))[3], len(frame))


class ProgressAndJobTests(unittest.TestCase):
    def test_pipeline_reports_progress(self):
        calls = []
        with patch("src.pipeline.PROGRESS_EVERY_PACKETS", 1):
            _stats, packets, _flows, _crypto = process_pcap_to_whatsapp_packets(SAMPLE_PCAP, progress=calls.append)
            list(packets)
        self.assertEqual(calls, [1, 2, 3])

    def test_orphaned_job_is_marked_and_resumes_remaining_files(self):
        orphan, mine = str(uuid.uuid4()), str(uuid.uuid4())
        with tempfile.TemporaryDirectory() as tmp, patch.object(job_queue, "JOBS_DIR", tmp), \
                patch.object(job_queue, "_submit") as submit:
            job_queue._write_job(orphan, {"job_id": orphan, "status": "running", "upload_ids": ["a", "b", "c"],
                                            "outcomes": [{"upload_id": "a", "status": "imported"}],
                                            "errors": [], "stats": {"bypass_mode": False}})
            job_queue._write_job(mine, {"job_id": mine, "status": "running"})
            job_queue._owned_jobs.add(mine)
            self.assertEqual(job_queue.recover_interrupted_jobs(), 1)
            self.assertEqual(job_queue.get_job_status(mine)["status"], "running")
            self.assertEqual(job_queue.get_job_status(orphan)["status"], "interrupted")
            self.assertTrue(job_queue.resume_job(orphan))
            submit.assert_called_once_with(orphan, ["b", "c"], False)
            self.assertFalse(job_queue.resume_job(orphan))  # now queued, not interrupted


# --- Real-capture findings (2026-08 WhatsApp calls): STUN fingerprint and call sockets ---

def _stun(msg_type, attr_type, txn=b"\x11" * 12):
    return struct.pack("!HHI", msg_type, 8, 0x2112A442) + txn + struct.pack("!HH", attr_type, 4) + b"\x00" * 4


class WhatsAppCallTests(unittest.TestCase):
    def test_stun_fingerprint(self):
        self.assertTrue(is_whatsapp_stun(0x0801, b""))  # custom message type
        self.assertTrue(is_whatsapp_stun(0x0001, struct.pack("!HH", 0x4002, 4) + b"\x00" * 4))  # custom attribute
        self.assertFalse(is_whatsapp_stun(0x0001, struct.pack("!HH", 0x0024, 4) + b"\x00" * 4 +
                                          struct.pack("!HH", 0x8028, 4) + b"\x00" * 4))  # standard ICE

    def test_isp_relay_and_p2p_candidates_are_whatsapp_but_plain_stun_is_not(self):
        local, relay, peer, meet = 39240, "116.119.91.224", "106.192.204.254", "74.125.250.1"
        frames = [udp_frame(CLIENT[0], relay, local, 3478, _stun(0x0801, 0x4003)),
                  udp_frame(relay, CLIENT[0], 3478, local, b"\x90" * 80),  # call media on the relay
                  udp_frame(CLIENT[0], peer, local, 65079, _stun(0x0001, 0x0008)),  # P2P check, same socket
                  udp_frame(CLIENT[0], meet, 50000, 3478, _stun(0x0001, 0x0024))]  # another app's STUN
        packets, _rows = run_capture(frames)
        verdicts = {p["dst_ip"] if p["src_ip"] == CLIENT[0] else p["src_ip"]: (p["whatsapp_confidence"], p["acceptance_reason"])
                    for p in packets}
        self.assertEqual(verdicts, {relay: ("high", "whatsapp_stun_fingerprint"),
                                    peer: ("medium", "same_call_socket")})


class RealCaptureLabelTests(unittest.TestCase):
    """Labels corrected against real 2026-08 captures (docs/REAL_CAPTURE_FINDINGS.md)."""

    def test_hostname_tags(self):
        expected = {"mmg.whatsapp.net": "media_transfer", "media-del3-2.cdn.whatsapp.net": "media_transfer",
                    "scontent.whatsapp.net": "media_transfer", "mmv2.whatsapp.net": "video",
                    "graph.whatsapp.com": "api", "api.whatsapp.net": "api", "whatsapp.com": "api",
                    "c.whatsapp.net": "chat_control", "g.whatsapp.net": "chat_control", "e12.whatsapp.net": "chat_control"}
        self.assertEqual({host: wf.check_domain_matching(host, None)[2] for host in expected}, expected)

    @staticmethod
    def labels(packets):
        return {(p["whatsapp_media_guess"], p["sub_activity"]) for p in packets}

    def test_http_chat_tunnel_is_the_chat_channel(self):
        request = (b"POST /chat HTTP/1.1\r\nHost: c.whatsapp.net\r\n"
                   b"User-Agent: Mozilla/5.0 (compatible; WAChat/1.2)\r\nTransfer-Encoding: chunked\r\n\r\n")
        packets, _rows = run_capture(tcp_exchange("57.144.147.33", 80, [request, b"a0\r\n" + b"\x00" * 160], []))
        self.assertEqual({(p["whatsapp_confidence"], p["acceptance_reason"]) for p in packets}, {("high", "domain_strong")})
        self.assertEqual(self.labels(packets), {("xmpp_multiplex", "xmpp_multiplex")})

    def test_noise_channel_label_does_not_depend_on_port(self):
        client = b"ED\x00\x01" + (0).to_bytes(3, "big") + b"WA\x06\x03" + (36).to_bytes(3, "big") + b"\x00" * 36
        for port in (443, 5222):
            with self.subTest(port=port):
                packets, _rows = run_capture(tcp_exchange("57.144.147.33", port, [client], [b"\x00\x00\x10" + b"\x01" * 16]))
                self.assertEqual(self.labels(packets), {("xmpp_multiplex", "xmpp_multiplex")})

    def test_media_cdn_download_is_media_not_a_call(self):
        hello = tls_record(22, client_hello("mmg.whatsapp.net", [(0x001D, b"\x01" * 32)], [0x001D]))
        reply = [tls_record(22, server_hello(0x001D, 32))] + [tls_record(23, b"\x00" * 1400) for _ in range(60)]
        packets, _rows = run_capture(tcp_exchange("57.144.41.32", 443, [hello], reply))
        self.assertEqual(self.labels(packets), {("media_transfer", "media_download")})

    def test_late_packets_after_reset_stay_in_the_flow(self):
        packets = [_pkt(0.0, proto="TCP", dport=443, tcp_udp_flags="SYN"),
                   _pkt(0.1, proto="TCP", dport=443, tcp_udp_flags="RST"),
                   _pkt(0.6, src="198.51.100.7", dst="10.0.0.2", sport=443, dport=50000, proto="TCP",
                        tcp_udp_flags="ACK"),  # in-flight reply
                   _pkt(9.0, proto="TCP", dport=443, tcp_udp_flags="ACK")]  # well after the linger
        counts = sorted(f["packet_count"] for f in flow_builder.rebuild_flows_stream(iter(packets), "c"))
        self.assertEqual(counts, [1, 3])

    def test_native_noise_on_443_is_not_whatsapp_web(self):
        packets = [dict(_pkt(float(i), proto="TCP", dport=443), ip_ttl=64, wa_header_seen=(i == 0)) for i in range(5)]
        self.assertNotEqual(detect_os_hint(packets)[0], "whatsapp_web")
        for p in packets:
            p["wa_header_seen"] = False
        self.assertEqual(detect_os_hint(packets)[0], "whatsapp_web")  # the old rule still applies without it


if __name__ == "__main__":
    unittest.main()
