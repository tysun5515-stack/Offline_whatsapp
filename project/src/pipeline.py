import sys
import os
import logging
from typing import Callable, List, Dict, Any, Tuple, Optional

# Ensure src is in the path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.pcap_reader import read_packets
from src.packet_parser import parse_packet
from src.whatsapp_filter import (
    check_domain_matching, check_cidr_matching, 
    check_inference_matching, check_port_matching,
    guess_media_type, ConfirmedServerRegistry,
    resolve_activity_labels, resolve_final_label, STRONG_DOMAINS,
    _domain_matches_suffix, is_whatsapp_anchored,
)
from src.os_fingerprint import detect_os_hint
from src.tls_crypto_analyzer import analyze_flow_handshakes


def _check_flow_cidr_matching(flow: Dict[str, Any]) -> Tuple[str, List[str], Any]:
    """Match both endpoints so a role-inference failure cannot hide a Meta peer."""
    for endpoint in (flow.get("server_ip"), flow.get("client_ip")):
        confidence, signals = check_cidr_matching(endpoint)
        if confidence == "high":
            return confidence, signals, endpoint
    return "none", [], None

def _dns_correlation_index(records: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    index: Dict[str, List[Dict[str, Any]]] = {}
    for packet in records:
        timestamp = packet.get("timestamp")
        for answer in packet.get("dns_answers", []):
            hostname = answer.get("name", "")
            if timestamp is None or not any(_domain_matches_suffix(hostname, suffix) for suffix in STRONG_DOMAINS):
                continue
            if answer.get("type") in (1, 28):
                index.setdefault(answer["value"], []).append({"hostname": hostname, "response_time": timestamp, "expires_at": timestamp + answer["ttl"]})
    return index


CLOCK_SKEW_TOLERANCE_S = 5.0
PROGRESS_EVERY_PACKETS = 50000

def _flow_dns_correlation(flow: Dict[str, Any], index: Dict[str, List[Dict[str, Any]]]) -> Any:
    for endpoint in (flow.get("server_ip"), flow.get("client_ip")):
        for record in index.get(endpoint, []):
            if (record["response_time"] - CLOCK_SKEW_TOLERANCE_S <= flow.get("first_seen", 0) <= record["expires_at"]):
                return {**record, "ip": endpoint}
    return None

def _transfer_direction(flow: Dict[str, Any]) -> Optional[str]:
    """media_upload / media_download when >70% of bytes go one way from the subscriber."""
    subscriber = flow.get("local_subscriber_ip")
    total = sum(p.get("length", 0) for p in flow["packets"])
    if not subscriber or not total:
        return None
    up = sum(p.get("length", 0) for p in flow["packets"] if p.get("src_ip") == subscriber) / total
    return "media_upload" if up > 0.7 else "media_download" if up < 0.3 else None


def _emit_flow_packets(
    flow: Dict[str, Any],
    all_whatsapp_packets: List[Dict[str, Any]],
    keep_all_traffic: bool,
    labels: Dict[str, Any],
    final_media_guess: str,
    display_activity: Optional[str]
) -> None:
    is_wa_flow = flow.get("whatsapp_confidence") in ["high", "medium", "infrastructure"]
    for p in flow["packets"]:
        if keep_all_traffic and not is_wa_flow:
            p["whatsapp_confidence"] = "unclassified"
            p["whatsapp_media_guess"] = "unclassified"
            p["sub_activity"] = "generic_network_traffic"
        else:
            p["whatsapp_confidence"] = flow.get("whatsapp_confidence")
            p["whatsapp_media_guess"] = final_media_guess
            p["sub_activity"] = display_activity
        p["sub_activity_source"] = labels.get("display_activity_source")
        p["endpoint_role_source"] = flow.get("endpoint_role_source")
        p["matched_meta_ip"] = flow.get("matched_meta_ip")
        p["whatsapp_signals"] = flow.get("whatsapp_signals")
        p["acceptance_reason"] = flow.get("acceptance_reason")
        if flow.get("dns_correlation"):
            p["dns_correlated_hostname"] = flow["dns_correlation"]["hostname"]
            p["dns_correlated_ip"] = flow["dns_correlation"]["ip"]
            p["dns_response_timestamp"] = flow["dns_correlation"]["response_time"]
            p["dns_expires_at"] = flow["dns_correlation"]["expires_at"]
        if labels.get("is_infrastructure") and is_wa_flow:
            p["is_infrastructure"] = True
            p["whatsapp_confidence"] = "infrastructure"
        p["tls_cipher_suite"] = p.get("tls_cipher_suite")
        p["quic_version"] = p.get("quic_version")
        p["flow_id"] = str(flow["flow_id"])
        p["flow_instance"] = flow.get("flow_instance")
        p["capture_id"] = flow.get("pcap_id")
        p["endpoint_a_ip"] = flow.get("endpoint_a_ip")
        p["endpoint_a_port"] = flow.get("endpoint_a_port")
        p["endpoint_b_ip"] = flow.get("endpoint_b_ip")
        p["endpoint_b_port"] = flow.get("endpoint_b_port")
        p["local_subscriber_ip"] = flow.get("local_subscriber_ip")
        p["subscriber_resolution_source"] = flow.get("subscriber_resolution_source")
        p["subscriber_resolution_confidence"] = flow.get("subscriber_resolution_confidence")
        p["session_start_confirmed"] = flow.get("session_start_confirmed", False)
        all_whatsapp_packets.append(p)

def process_pcap_to_whatsapp_packets(
    pcap_path: str,
    keep_all_traffic: bool = False,
    capture_id: Optional[str] = None,
    explicit_subscriber_ips: Optional[List[str]] = None,
    progress: Optional[Callable[[int], None]] = None,
) -> Tuple[Dict[str, Any], Any, List[Dict[str, Any]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
    """
    Process a PCAP file through the packet filtering and flow reconstruction pipeline.

    GENERATOR CONTRACT:
        Returns `(stats, packet_generator, flows_container, crypto_data_container)`.
        `packet_generator` is a streaming generator that yields individual parsed
        WhatsApp packets. `stats`, `flows_container`, and `crypto_data_container`
        are mutable references populated incrementally as `packet_generator` is consumed.
        Callers MUST iterate over or consume `packet_generator` (e.g., via `list(generator)`)
        before reading final counts such as `stats['whatsapp_count']` or `stats['packet_count']`.
    """
    import os
    from src.flow_builder import rebuild_flows_stream
    
    stats = {
        'packet_count': 0, 'total_raw_packets': 0, 'flow_count': 0, 'whatsapp_flow_count': 0,
        'whatsapp_count': 0, 'detected_os': 'unknown', 'os_timeout_used': 'dynamic',
        'pass1_accepted': 0, 'pass2_dns_accepted': 0, 'rejected_no_signal': 0,
        'non_ip_count': 0, 'reconciliation_ok': True,
    }
    crypto_data_container = ([], [])
    flows_container = []
    
    def packet_generator():
        nonlocal stats
        dns_index = {}
        wa_call_sockets = set()  # UDP endpoints seen carrying WhatsApp-fingerprinted STUN
        registry = ConfirmedServerRegistry(pcap_id=capture_id or os.path.basename(pcap_path))
        os_packets_sample = []
        os_hint = 'unknown'
        
        packet_no = 0

        def detect_os():
            nonlocal os_hint
            os_hint, os_conf = detect_os_hint(os_packets_sample)
            stats['detected_os'] = f"{os_hint} — {os_conf} confidence" if os_hint != 'unknown' else "unknown"
            os_packets_sample.clear()  # the sample packets also live in flows; drop the extra references

        def inner_stream():
            nonlocal packet_no, os_hint
            for ts, link, data, orig_len in read_packets(pcap_path, info=stats):
                packet_no += 1
                if progress and packet_no % PROGRESS_EVERY_PACKETS == 0:
                    try:
                        progress(packet_no)
                    except Exception:
                        logging.exception("Progress callback failed; analysis continues")
                try:
                    packet = parse_packet(packet_no, ts, link, data, orig_len)
                except Exception as exc:
                    stats['parse_errors'] = stats.get('parse_errors', 0) + 1
                    if stats.get('parse_errors', 0) <= 5:
                        import logging
                        logging.warning(f"Frame {packet_no} parse error in {pcap_path}: {exc}")
                    continue
                    
                if not packet.get('src_ip'):
                    stats['non_ip_count'] += 1
                    if keep_all_traffic:
                        packet["protocol"] = packet.get("protocol") or "NON-IP"
                        packet["whatsapp_confidence"] = "unclassified"
                        packet["whatsapp_media_guess"] = "unclassified"
                        packet["sub_activity"] = "generic_network_traffic"
                        packet["sub_activity_source"] = None
                        packet["flow_id"] = None
                        stats['whatsapp_count'] += 1
                        yield packet
                    continue
                    
                if packet_no < 50000:
                    os_packets_sample.append(packet)
                elif packet_no == 50000:
                    detect_os()
                    
                if packet.get("stun_whatsapp"):
                    wa_call_sockets.add((packet["src_ip"], packet["src_port"]))
                    wa_call_sockets.add((packet["dst_ip"], packet["dst_port"]))
                for answer in packet.get("dns_answers", []):
                    hostname = answer.get("name", "")
                    if any(_domain_matches_suffix(hostname, suffix) for suffix in STRONG_DOMAINS):
                        if answer.get("type") in (1, 28):
                            dns_index.setdefault(answer["value"], []).append({"hostname": hostname, "response_time": ts, "expires_at": ts + answer["ttl"]})
                
                yield packet
            if os_packets_sample:  # captures shorter than the 50,000-packet sample
                detect_os()

        # The flow table reads the hint through a callable: it is detected mid-capture.
        for flow in rebuild_flows_stream(inner_stream(), pcap_id=capture_id or os.path.basename(pcap_path), burst_threshold=1.0, os_hint=lambda: os_hint, explicit_subscriber_ips=explicit_subscriber_ips):
            stats['flow_count'] += 1
            
            sni, dns = None, None
            for p in flow["packets"]:
                if p.get("sni"): sni = p["sni"]
                if p.get("dns_query"): dns = p["dns_query"]
            # Reassembled handshake: finds SNI in multi-segment and QUIC ClientHellos.
            handshakes = analyze_flow_handshakes(flow)
            http_host = next((p["http_host"] for p in flow["packets"] if p.get("http_host")), None)
            sni = handshakes["sni"] or sni or http_host  # all three name the server the client asked for
                
            conf_domain, sig_domain, sub_activity_domain = check_domain_matching(sni, dns)
            conf_cidr, sig_cidr, matched_meta_ip = _check_flow_cidr_matching(flow)
            inference_ip = matched_meta_ip or flow["server_ip"]
            conf_port, sig_port, port_activity = check_port_matching(flow["server_port"], flow["protocol_type"])
            
            dns_correlation = _flow_dns_correlation(flow, dns_index)
            if dns_correlation:
                sig_dns_correlation = ["dns_correlated_whatsapp"]
            else:
                sig_dns_correlation = []
                
            conf_inf, sig_inf = check_inference_matching(inference_ip, registry)
            signals = sig_domain + sig_cidr + sig_inf + sig_port + sig_dns_correlation
            
            # "high" needs a WhatsApp hostname (SNI/DNS) or a Meta address plus an
            # independent WhatsApp-specific signal. Meta edge IPs also serve
            # Facebook/Instagram, and ports are shared with FCM/APNs/STUN apps.
            meta_peer = conf_cidr == "high"
            corroborated = (port_activity in ("xmpp_multiplex", "call_signaling")
                            or handshakes["transport"] == "wa_framed")
            sni_contradicts = bool(sni) and conf_domain == "none" and not dns_correlation
            # Calls: WhatsApp's STUN fingerprint marks relays even inside ISP networks
            # (non-Meta IPs); P2P candidates share the same local ICE socket.
            wa_stun = any(p.get("stun_whatsapp") for p in flow["packets"])
            same_call_socket = flow["protocol_type"] == "UDP" and not wa_stun and (
                (flow["client_ip"], flow["client_port"]) in wa_call_sockets
                or (flow["server_ip"], flow["server_port"]) in wa_call_sockets)
            if conf_domain == "high" or dns_correlation:
                flow["whatsapp_confidence"] = "high"
                reason = "dns_correlated_whatsapp" if dns_correlation else "domain_strong"
            elif wa_stun:
                flow["whatsapp_confidence"] = "high"
                reason = "whatsapp_stun_fingerprint"
            elif sni_contradicts:
                flow["whatsapp_confidence"] = "none"
                reason = "non_whatsapp_sni"
            elif meta_peer and corroborated:
                flow["whatsapp_confidence"] = "high"
                reason = "cidr_corroborated"
            elif meta_peer or same_call_socket or conf_domain == "low" or conf_inf == "medium":
                flow["whatsapp_confidence"] = "medium"
                reason = "same_call_socket" if same_call_socket else "corroborating_signal"
            else:
                flow["whatsapp_confidence"] = "none"
                reason = "no_whatsapp_signal"
            if flow["whatsapp_confidence"] == "high":
                registry.seed(inference_ip)

            flow["whatsapp_signals"] = ",".join(signals)
            flow["matched_meta_ip"] = matched_meta_ip
            flow["dns_correlation"] = dns_correlation
            flow["acceptance_reason"] = reason

            flow["sub_activity"] = sub_activity_domain or port_activity
            flow["sni_sub_activity"] = sub_activity_domain
            flow["port_activity"] = port_activity
            
            flow_duration = (flow.get("last_seen", 0) - flow.get("first_seen", 0)) or 1.0
            # A confirmed call peer may use the call-media heuristics like a Meta address.
            cidr_confirmed = conf_cidr == "high" or wa_stun or same_call_socket
            
            if is_whatsapp_anchored(sub_activity_domain, port_activity, cidr_confirmed):
                flow["media_type"] = guess_media_type(flow["packets"], flow["protocol_type"], flow_duration, sni_sub_activity=sub_activity_domain, port_activity=port_activity, cidr_confirmed=cidr_confirmed, client_ip=flow.get('client_ip'))
            else:
                flow["media_type"] = "unclassified"
                
            is_wa_flow = flow["whatsapp_confidence"] in ["high", "medium", "infrastructure"]
            
            if keep_all_traffic or is_wa_flow:
                if is_wa_flow:
                    stats['whatsapp_flow_count'] += 1
                    
                labels = resolve_activity_labels(sub_activity_domain, port_activity, flow["protocol_type"], media_guess=flow.get("media_type"))
                final_media_guess = resolve_final_label(flow["media_type"], port_activity, flow["protocol_type"], sni_sub_activity=sub_activity_domain)
                display_activity = labels.get("display_activity")
                
                if port_activity == "dns_resolution":
                    dns_queries = [p["dns_query"] for p in flow["packets"] if p.get("dns_query")]
                    wa_queries = [q for q in dns_queries if any(_domain_matches_suffix(q, d) for d in STRONG_DOMAINS)]
                    if not wa_queries and not keep_all_traffic:
                        continue
                    display_activity = f"dns→{wa_queries[0]}" if wa_queries else "dns_resolution"
                    
                # One label for the chat channel however it travels: Noise on any
                # port, the HTTP /chat tunnel, or a c./g.whatsapp.net host.
                if final_media_guess != "dns" and (
                        handshakes["transport"] == "wa_framed" or sub_activity_domain == "chat_control"):
                    final_media_guess = display_activity = "xmpp_multiplex"
                elif final_media_guess == "media_transfer":
                    display_activity = _transfer_direction(flow) or display_activity

                if display_activity == "call_media_candidate":
                    display_activity = "call_signaling"
                if final_media_guess == "call_media_candidate":
                    final_media_guess = "call_signaling"
                    
                emitted_packets = []
                _emit_flow_packets(flow, emitted_packets, keep_all_traffic, labels, final_media_guess, display_activity)
                stats['whatsapp_count'] += len(emitted_packets)
                stats['pass1_accepted'] += len(emitted_packets)
                for p in emitted_packets:
                    yield p
                    
                try:
                    from src.tls_crypto_analyzer import extract_crypto_flows
                    c_flows, c_events = extract_crypto_flows([flow], upload_id=capture_id or os.path.basename(pcap_path))
                    crypto_data_container[0].extend(c_flows)
                    crypto_data_container[1].extend(c_events)
                except Exception:
                    pass
                
        stats['packet_count'] = packet_no
        stats['total_raw_packets'] = packet_no

    return stats, packet_generator(), flows_container, crypto_data_container

FLOW_COLUMNS = ["flow_id", "protocol", "endpoint_a", "endpoint_b", "subscriber_ip", "first_seen", "last_seen",
                "packets", "bytes", "whatsapp_confidence", "acceptance_reason", "label", "activity", "signals"]


def _tool_version() -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("whatsapp-offline-analyzer")
    except PackageNotFoundError:
        return "unknown"


def run_pipeline(pcap_path: str, output_dir: str, keep_all_traffic: bool = False) -> Dict[str, Any]:
    """Analyse one capture and write summary.json, flows.csv and crypto.csv to output_dir."""
    import csv
    import json
    from collections import Counter
    from src.webapp.db_registry import sha256_file

    os.makedirs(output_dir, exist_ok=True)
    stats, packets, _flows, crypto = process_pcap_to_whatsapp_packets(pcap_path, keep_all_traffic=keep_all_traffic)
    flows: Dict[str, Dict[str, Any]] = {}
    for p in packets:
        row = flows.get(p.get("flow_id") or "non_ip")
        if row is None:
            row = flows[p.get("flow_id") or "non_ip"] = {
                "flow_id": p.get("flow_id") or "non_ip", "protocol": p.get("protocol"),
                "endpoint_a": f'{p.get("endpoint_a_ip")}:{p.get("endpoint_a_port")}' if p.get("flow_id") else None,
                "endpoint_b": f'{p.get("endpoint_b_ip")}:{p.get("endpoint_b_port")}' if p.get("flow_id") else None,
                "subscriber_ip": p.get("local_subscriber_ip"), "first_seen": p["timestamp"], "last_seen": p["timestamp"],
                "packets": 0, "bytes": 0, "whatsapp_confidence": p.get("whatsapp_confidence"),
                "acceptance_reason": p.get("acceptance_reason"), "label": p.get("whatsapp_media_guess"),
                "activity": p.get("sub_activity"), "signals": p.get("whatsapp_signals")}
        row["packets"] += 1
        row["bytes"] += p.get("length") or 0
        row["first_seen"] = min(row["first_seen"], p["timestamp"])
        row["last_seen"] = max(row["last_seen"], p["timestamp"])

    by_label, by_confidence = Counter(), Counter()
    for row in flows.values():
        by_label[row["label"] or "none"] += row["bytes"]
        by_confidence[row["whatsapp_confidence"] or "none"] += row["bytes"]
    summary = {
        "tool": "whatsapp-offline-analyzer", "version": _tool_version(),
        "capture": os.path.basename(pcap_path), "sha256": sha256_file(pcap_path),
        "all_traffic": keep_all_traffic, "stats": stats,
        "bytes_by_label": dict(by_label.most_common()), "bytes_by_confidence": dict(by_confidence.most_common()),
        "flows_written": len(flows), "crypto_rows_written": len(crypto[0]),
    }
    with open(os.path.join(output_dir, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, default=str)
    with open(os.path.join(output_dir, "flows.csv"), "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, FLOW_COLUMNS)
        writer.writeheader()
        writer.writerows(sorted(flows.values(), key=lambda row: row["first_seen"]))
    crypto_columns = list(dict.fromkeys(key for row in crypto[0] for key in row))
    with open(os.path.join(output_dir, "crypto.csv"), "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, crypto_columns, restval="")
        writer.writeheader()
        writer.writerows(crypto[0])
    return summary
