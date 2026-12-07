#!/usr/bin/env python3
"""CLI entry point for NetPulse."""

import argparse
import json
import sys
from pathlib import Path

from netpulse.checker import inspect_target


def render_html(results: list[dict]) -> str:
    rows = []
    for item in results:
        status_badge = "OK" if item["reachable"] else "FAIL"
        ssl_days = item["ssl_days_remaining"] if item["ssl_days_remaining"] is not None else "N/A"
        rows.append(
            f"<tr>"
            f"<td>{item['target']}</td>"
            f"<td>{item['port']}</td>"
            f"<td>{status_badge}</td>"
            f"<td>{item['latency_ms'] if item['latency_ms'] is not None else '-'}</td>"
            f"<td>{ssl_days}</td>"
            f"<td>{', '.join(item['resolved_ips']) or '-'}</td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NetPulse Diagnostic Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #1f2937; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
    th, td {{ border: 1px solid #d1d5db; padding: 8px 12px; text-align: left; }}
    th {{ background: #f3f4f6; }}
  </style>
</head>
<body>
  <h1>NetPulse Diagnostic Report</h1>
  <table>
    <thead>
      <tr>
        <th>Target</th>
        <th>Port</th>
        <th>Status</th>
        <th>Latency (ms)</th>
        <th>SSL Days Left</th>
        <th>Resolved IPs</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check TCP ports, DNS resolution, and TLS/SSL certificate expiry."
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Target hostnames or IPs (e.g. example.com 8.8.8.8:53)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="Default TCP port when not specified as host:port (default: 443)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Socket timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "--ssl-warn-days",
        type=int,
        default=14,
        help="Warn if SSL certificate expires within N days (default: 14)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional output path for JSON report",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        help="Optional output path for HTML report",
    )

    args = parser.parse_args()
    results = []
    has_failure = False

    print(f"{'TARGET':<28} {'PORT':<6} {'STATUS':<8} {'MS':<8} {'SSL_DAYS':<10} {'ERROR'}")
    print("-" * 85)

    for raw_target in args.targets:
        if ":" in raw_target and raw_target.count(":") == 1:
            host, port_str = raw_target.split(":", 1)
            port = int(port_str)
        else:
            host, port = raw_target, args.port

        report = inspect_target(
            host=host,
            port=port,
            timeout=args.timeout,
            ssl_warn_days=args.ssl_warn_days,
        ).__dict__
        results.append(report)

        status = "PASS" if report["healthy"] else "WARN/FAIL"
        if not report["healthy"]:
            has_failure = True

        ms_str = f"{report['latency_ms']:.1f}" if report["latency_ms"] is not None else "-"
        ssl_str = (
            str(report["ssl_days_remaining"])
            if report["ssl_days_remaining"] is not None
            else "-"
        )
        err_str = report["error"] or ""

        print(f"{host:<28} {port:<6} {status:<8} {ms_str:<8} {ssl_str:<10} {err_str}")

    if args.json_out:
        args.json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report to: {args.json_out}")

    if args.html_out:
        args.html_out.write_text(render_html(results), encoding="utf-8")
        print(f"Saved HTML report to: {args.html_out}")

    return 1 if has_failure else 0


if __name__ == "__main__":
    sys.exit(main())