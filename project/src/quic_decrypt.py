"""QUIC Initial packet decryption (RFC 9001, RFC 9369) for handshake inspection.

Initial keys are public: they derive from the client's chosen Destination
Connection ID. Everything here is stateless; callers pass that DCID in, so no
secrets are shared between flows or uploads.
"""
import struct
from typing import List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")

# version -> (initial salt, key label prefix, Initial packet type, Retry packet type)
_VERSIONS = {
    QUIC_V1: (QUIC_V1_SALT, "quic ", 0, 3),
    QUIC_V2: (QUIC_V2_SALT, "quicv2 ", 1, 0),
}


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    label_bytes = label.encode("ascii")
    hkdf_label = struct.pack("!H", length) + struct.pack("B", 6 + len(label_bytes)) + b"tls13 " + label_bytes + struct.pack("B", len(context)) + context
    hkdf = HKDFExpand(algorithm=hashes.SHA256(), length=length, info=hkdf_label)
    return hkdf.derive(secret)


def decode_varint(data, offset):
    v = data[offset]
    length = 1 << (v >> 6)
    if offset + length > len(data):
        raise IndexError("truncated varint")
    val = v & 0x3F
    for i in range(1, length):
        val = (val << 8) + data[offset + i]
    return val, offset + length


def initial_keys(dcid: bytes, version: int, is_client: bool) -> Tuple[bytes, bytes, bytes]:
    """Return (key, iv, hp_key) protecting Initial packets sent by one side."""
    salt, prefix, _initial, _retry = _VERSIONS[version]
    initial_secret = hkdf_extract(salt, dcid)
    secret = hkdf_expand_label(initial_secret, "client in" if is_client else "server in", b"", 32)
    return (hkdf_expand_label(secret, prefix + "key", b"", 16),
            hkdf_expand_label(secret, prefix + "iv", b"", 12),
            hkdf_expand_label(secret, prefix + "hp", b"", 16))


def initial_version(datagram: bytes) -> Optional[int]:
    """Version number if the datagram starts with a supported Initial packet."""
    if len(datagram) < 7 or (datagram[0] & 0xC0) != 0xC0:
        return None
    version = struct.unpack("!I", datagram[1:5])[0]
    if version not in _VERSIONS:
        return None
    return version if (datagram[0] >> 4) & 0x03 == _VERSIONS[version][2] else None


def long_header_dcid(datagram: bytes) -> Optional[bytes]:
    if len(datagram) < 6 or len(datagram) < 6 + datagram[5]:
        return None
    return datagram[6:6 + datagram[5]]


def _decrypt_one(packet: bytes, pn_offset: int, keys: Tuple[bytes, bytes, bytes]) -> Optional[bytes]:
    key, iv, hp_key = keys
    sample = packet[pn_offset + 4:pn_offset + 20]
    if len(sample) < 16:
        return None
    mask = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor().update(sample)[:5]
    header = bytearray(packet[:pn_offset + 4])
    header[0] ^= mask[0] & 0x0F
    pn_len = (header[0] & 0x03) + 1
    for i in range(pn_len):
        header[pn_offset + i] ^= mask[i + 1]
    nonce = bytearray(iv)
    for i in range(pn_len):
        nonce[12 - pn_len + i] ^= header[pn_offset + i]
    try:
        return AESGCM(key).decrypt(bytes(nonce), packet[pn_offset + pn_len:],
                                   bytes(header[:pn_offset + pn_len]))
    except Exception:
        return None


def decrypt_initial_packets(datagram: bytes, dcid: bytes, is_client: bool) -> List[bytes]:
    """Decrypt every Initial packet coalesced in one UDP datagram.

    Returns an empty list when the keys do not fit (wrong side or wrong DCID).
    """
    out: List[bytes] = []
    i = 0
    try:
        while i + 7 <= len(datagram):
            first = datagram[i]
            if first & 0x80 == 0:
                break  # short header: the rest of the datagram is 1-RTT
            version = struct.unpack("!I", datagram[i + 1:i + 5])[0]
            if version not in _VERSIONS:
                break
            _salt, _prefix, initial_type, retry_type = _VERSIONS[version]
            ptype = (first >> 4) & 0x03
            if ptype == retry_type:
                break  # Retry carries no length field and no CRYPTO data
            idx = i + 6 + datagram[i + 5]
            idx += 1 + datagram[idx]  # SCID
            if ptype == initial_type:
                token_len, idx = decode_varint(datagram, idx)
                idx += token_len
            length, pn_offset = decode_varint(datagram, idx)
            end = pn_offset + length
            if end > len(datagram):
                break
            if ptype == initial_type:
                clear = _decrypt_one(datagram[i:end], pn_offset - i, initial_keys(dcid, version, is_client))
                if clear is None:
                    break
                out.append(clear)
            i = end
    except IndexError:
        pass
    return out


def crypto_frames(cleartext: bytes) -> List[Tuple[int, bytes]]:
    """Return (offset, data) for each CRYPTO frame; order is as sent, not by offset."""
    frames: List[Tuple[int, bytes]] = []
    idx = 0
    try:
        while idx < len(cleartext):
            frame_type = cleartext[idx]
            idx += 1
            if frame_type in (0x00, 0x01):  # PADDING, PING
                continue
            if frame_type == 0x06:  # CRYPTO
                offset, idx = decode_varint(cleartext, idx)
                length, idx = decode_varint(cleartext, idx)
                frames.append((offset, cleartext[idx:idx + length]))
                idx += length
            elif frame_type in (0x02, 0x03):  # ACK, ACK_ECN
                _, idx = decode_varint(cleartext, idx)  # largest acknowledged
                _, idx = decode_varint(cleartext, idx)  # ack delay
                ranges, idx = decode_varint(cleartext, idx)
                _, idx = decode_varint(cleartext, idx)  # first range
                for _ in range(ranges * 2):
                    _, idx = decode_varint(cleartext, idx)
                if frame_type == 0x03:
                    for _ in range(3):  # ECT0, ECT1, ECN-CE counts
                        _, idx = decode_varint(cleartext, idx)
            else:
                break  # CONNECTION_CLOSE or a frame not allowed in Initial packets
    except IndexError:
        pass
    return frames


def reassemble(chunks, limit: int = 65536) -> bytes:
    """Join (offset, data) chunks into the contiguous prefix starting at 0.

    Out-of-order chunks, duplicates and overlaps are handled; reassembly stops
    at the first gap. Used for both QUIC CRYPTO frames and TCP segments.
    """
    buf = bytearray()
    for offset, data in sorted(chunks, key=lambda chunk: chunk[0]):
        if offset > len(buf) or len(buf) >= limit:
            break
        if offset + len(data) > len(buf):
            buf += data[len(buf) - offset:]
    return bytes(buf[:limit])
