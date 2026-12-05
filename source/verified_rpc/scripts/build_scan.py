"""Build scan (plan 5.9 AB2): endpoint addresses embedded in a built binary.

TUNABLE PARAMETERS
    PROVIDER_MARKERS  host fragments of execution providers; any match fails
    MIN_STRING        shortest printable run inspected
The reviewed allow-list (host, justification) is scripts/build_scan_allow.txt.

Usage:  python3 -I scripts/build_scan.py <binary> [allow-list]
Exit 0 when every embedded URL host is on the allow-list and no provider
marker appears anywhere in the binary; 1 otherwise. Reads the file only; no
network access.
"""

import re
import sys

PROVIDER_MARKERS = [
    "publicnode", "infura", "alchemy", "ankr.com", "quiknode", "quicknode", "llamarpc", "tenderly",
    "ethpandaops", "blastapi", "drpc.org", "chainstack", "getblock.io", "cloudflare-eth", "1rpc.io",
    "nodereal", "etherscan", "rpc.sepolia.org", "sepolia.drpc", "omniatech", "onfinality",
]
MIN_STRING = 6
URL = re.compile(rb"https?://([A-Za-z0-9.-]+)")


def printable_runs(data):
    return re.findall(rb"[\x20-\x7e]{%d,}" % MIN_STRING, data)


def load_allow(path):
    allowed = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host, _, why = line.partition(" ")
        assert why.strip(), "every allowed host needs a justification: " + host
        allowed[host.lower()] = why.strip()
    return allowed


def scan(binary, allowed):
    data = open(binary, "rb").read()
    runs = printable_runs(data)
    hosts = {}
    for run in runs:
        for match in URL.finditer(run):
            host = match.group(1).decode().lower().rstrip(".")
            # A URL glued to the next string ends with that string's text.
            hosts[host] = hosts.get(host, 0) + 1
    findings = []
    lowered = data.lower()
    for marker in PROVIDER_MARKERS:
        if marker.encode() in lowered:
            findings.append("provider marker present: " + marker)
    for host, count in sorted(hosts.items()):
        if not any(host == allow or host.startswith(allow) for allow in allowed):
            findings.append("unreviewed endpoint host: %s (%d occurrences)" % (host, count))
    return hosts, findings


def main(args):
    binary = args[0]
    allow_path = args[1] if len(args) > 1 else "scripts/build_scan_allow.txt"
    allowed = load_allow(allow_path)
    hosts, findings = scan(binary, allowed)
    for host, count in sorted(hosts.items()):
        print("host %-40s %4d  %s" % (host, count, next((why for allow, why in allowed.items() if host.startswith(allow)), "NOT ALLOWED")))
    for finding in findings:
        print("FINDING: " + finding)
    print("build scan: %s" % ("FAILED" if findings else "passed"))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
