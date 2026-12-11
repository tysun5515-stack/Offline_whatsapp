# Real-capture validation, 2026-08

These are the first checks of the analyzer against real WhatsApp traffic. Every
number below was produced by the analyzer (after the Phase 0 to 2 fixes) and
cross-checked with Wireshark/tshark 4.6.

## Captures

All four captures come from one Android phone on one ISP network (Bharti
Airtel, India). They are raw-IP pcap files with a 32 KiB snaplen, recorded by
a per-app VPN capture tool; the phone's address inside the VPN is
`10.215.173.1`.

Nearly every flow is WhatsApp. The only exception is one Android NTP flow,
which the analyzer correctly leaves unclassified. That means these captures
measure **recall** (does the analyzer find WhatsApp traffic?) but not
**precision** (does it reject other apps?).

| File | Activity | Packets | Duration | SHA-256 (prefix) |
|---|---|---|---|---|
| text_chat.pcap | text chat | 665 | 300 s | b965ad37b66a |
| media.pcap | media sent | 1,106 | 64 s | 2418725cfce8 |
| voice_call.pcap | voice call | 4,493 | 212 s | 80d9842ec24c |
| video_call.pcap | video call | 44,907 | 215 s | 1f6eb2aebd11 |

## Identification: WhatsApp flows found

| Capture | Before the call fix | After the call fix |
|---|---|---|
| text_chat | 7 of 7 | 7 of 7 |
| media | 7 of 7 | 7 of 7 |
| voice_call | 13 of 26 flows; 27% of bytes | **26 of 26** |
| video_call | 32 of 36 flows; 24% of bytes | **36 of 36** |

**Regression found and fixed.** Phase 0 stopped treating UDP port 3478 as
WhatsApp evidence, because Google Meet, Zoom and WebRTC also use it. In these
captures the call media ran through a relay in the **ISP's** network (AS9498),
outside every Meta range. The original code had caught that relay only by
accident, through the port. The fix uses evidence that is specific to
WhatsApp:

- **STUN fingerprint.** WhatsApp sends custom STUN message types
  `0x0801`–`0x0805` and unregistered attributes `0x4002`, `0x4003`, `0x4004`
  and `0x4007`, all in plaintext. Standard ICE/TURN stacks use neither.
- **Shared call socket.** Peer-to-peer ICE checks (to the other party's LAN,
  carrier-NAT and public candidates) use the same local UDP socket as the
  fingerprinted relay. Those flows are marked medium confidence with reason
  `same_call_socket`.
- Meta range `163.70.128.0/17` (AS32934) was missing from
  `resources/meta_ip_ranges.txt`. It serves WhatsApp media CDN and STUN.

## Activity labels after the fixes

| Flow | Ground truth | Before | Now |
|---|---|---|---|
| QUIC to `mmg.whatsapp.net`, 9.8 MB, 2.2 Mbps down (in video_call) | media download | `video_call` | `media_transfer`, shown as Media Download |
| QUIC to `media-del*.cdn.whatsapp.net`, 4.6 Mbps up (in media) | media upload | `media_generic` | `media_transfer`, shown as Media Upload |
| QUIC to `graph.whatsapp.com`, `api.whatsapp.net`, `whatsapp.com` | service/API request | `call_stream_unresolved` or `message` | `api` |
| Noise chat channel on 443 and on 5222 | chat channel | `message` on 443, `call_signaling` on 5222 | `xmpp_multiplex` on both |
| `POST /chat` on TCP/80 (`Host: c.whatsapp.net`) | chat channel over HTTP | `message`, medium confidence | `xmpp_multiplex`, high (`domain_strong`) |
| Call relay inside the ISP network | voice / video call | unclassified | `voice_call` / `video_call` |
| One-packet flows after a RST | part of the closed flow | separate flows | merged: the flow stays open 2 s after a RST |
| OS hint on text_chat | Android | `whatsapp_web` | `android_or_ios` |

How the fixes work:
- **Hostname rules.** `mmg`, `media-*.cdn` and `scontent` count as media;
  `graph`, `api`, `v`, `whatsapp.com` and `www` count as API; `c`, `g` and
  `d/e<n>` count as the chat channel. A WhatsApp host name read from an HTTP
  `Host` header counts the same as one from TLS SNI.
- **Media type.** On media-CDN flows the analyzer no longer guesses photo
  versus audio from size: the old rule called the 9.8 MB download a "photo".
  It labels these `media_transfer` and reports the direction instead.
- **QUIC.** A QUIC flow with a WhatsApp host name is never treated as a call.
  In these captures, call media never carried a TLS server name.

Still unresolved:
- Two short TLS-over-TCP/443 flows to Meta (no SNI, ALPN `http/1.1`) are
  labelled `message`. Their purpose is unknown.
- Peer-to-peer call candidates stay `call_stream_unresolved` at medium
  confidence.

The bitrate heuristics themselves gave the right answer on the real calls once
the flows were identified:

| Call relay | Upload | Download | Packets/s | Median size | Heuristic |
|---|---|---|---|---|---|
| Voice | 3.4 kbps | 10.8 kbps | 17 | 67 B | `voice_call` |
| Video | 934 kbps | 538 kbps | 197 | 1,041 B | `video_call` |

## Cryptography and post-quantum observations

These are dated observations from one device, not general claims about
WhatsApp.

- **TLS and QUIC: no post-quantum key exchange.**
  - Wireshark found 15 ClientHellos across the four captures: 13 over QUIC
    (ALPN `h3-alias-02`) and 2 over TLS on TCP/443 (ALPN `http/1.1`, no SNI).
    The analyzer extracted the same ones.
  - Every ClientHello offered only `x25519`, `secp256r1` and, in some,
    `secp384r1`. No ML-KEM codepoint appeared, not even in
    `supported_groups`.
  - Every ServerHello selected `x25519`.
  - So all of this traffic is exposed to "harvest now, decrypt later" by a
    future quantum computer.
- **WhatsApp's own chat channel (Noise): no sign of ML-KEM.**
  - Both chat channels whose handshake was captured begin with the
    edge-routing prologue `ED 00 01`.
  - The largest Noise handshake frame was 343 B. An ML-KEM-768 public key
    alone is 1,184 B, so a post-quantum handshake is ruled out by size
    (`size_bounded_negative`).
- **Calls:** the media runs over a custom STUN/relay protocol whose content
  is opaque; no TLS handshake is visible on the call path.
- **Chat transport fallback:** in both call captures, short two-packet
  TCP/5222 connections come before a long `POST /chat` channel on TCP/80.
  This is consistent with the app falling back to its HTTP tunnel when 5222
  does not connect. It was not confirmed beyond these flows.

## What these captures cannot show

- **Precision.** There is no other-app traffic to reject. A capture of the
  whole device, with Meet, Zoom, Instagram and so on running alongside, is
  needed.
- **Generality.** This is one device, one ISP and one app version. The STUN
  fingerprint and the ISP-relay behaviour should be re-checked on other
  networks and on iOS.
