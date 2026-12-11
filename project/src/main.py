"""
main.py — Command-line interface for the WhatsApp Offline Traffic Analyser.
Analyses one PCAP/PCAPNG capture and writes summary.json, flows.csv and
crypto.csv to an output folder.
"""
import sys
import os
import argparse

# Ensure src is in the path when run as a script
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.pipeline import run_pipeline


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="wa-pcap",
        description="WhatsApp Offline Traffic Analyser: classify a capture and record its handshake cryptography."
    )
    parser.add_argument("pcap_file", help="Path to the input PCAP/PCAPNG capture file")
    parser.add_argument("--output-dir", "-o", default="results",
                        help="Folder for summary.json, flows.csv and crypto.csv (default: results)")
    parser.add_argument("--all-traffic", action="store_true",
                        help="Also write flows that are not WhatsApp")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.pcap_file):
        print(f"Error: capture file not found: {args.pcap_file}", file=sys.stderr)
        return 1
    try:
        summary = run_pipeline(args.pcap_file, args.output_dir, keep_all_traffic=args.all_traffic)
    except Exception as exc:
        print(f"Error analysing {args.pcap_file}: {exc}", file=sys.stderr)
        return 1

    stats = summary["stats"]
    print(f"{summary['capture']}: {stats['packet_count']} packets, {stats['flow_count']} flows, "
          f"{stats['whatsapp_flow_count']} WhatsApp flows.")
    if stats.get("capture_damage"):
        print(f"Warning: capture damaged ({stats['capture_damage']}); results cover the packets before it.")
    print(f"Results written to {os.path.abspath(args.output_dir)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
