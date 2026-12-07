\# NetPulse CLI



A lightweight, zero-dependency command-line diagnostic tool for checking \*\*DNS resolution\*\*, \*\*TCP port reachability\*\*, and \*\*TLS/SSL certificate expiration\*\* across multiple hosts, with optional \*\*JSON\*\* and \*\*HTML\*\* reporting.



\## Features



\- Resolves hostnames and reports discovered IP addresses.

\- Measures TCP connection latency in milliseconds.

\- Checks TLS/SSL certificate remaining days on HTTPS/TLS ports (`443`, `8443`) and flags expiring/expired certificates.

\- Exports structured reports in \*\*JSON\*\* or \*\*HTML\*\* for automation and incident triage.

\- Uses Python standard library modules with no external runtime dependencies.



\## Quick Start



```bash

python netpulse\_cli.py github.com cloudflare.com:443 1.1.1.1:53

