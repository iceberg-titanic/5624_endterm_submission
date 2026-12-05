# TUNABLE PARAMETERS
DEFAULT_RPC = "http://127.0.0.1:8000/rpc"   # the local crawler; this script contacts nothing else
TIMEOUT_S = 120

"""Evidence by file (plan E-7, gate G5): carry state evidence between two participants without a network link.

    1. receiver:  python3 -I scripts/evidence_file.py request  requests.json  0xCONTRACT[:whole] ...
    2. provider:  python3 -I scripts/evidence_file.py answer   requests.json  bundle.json
    3. receiver:  python3 -I scripts/evidence_file.py import   bundle.json

Step 1 asks the receiver's crawler for the request it would send (bound to a block it holds). Step 2 answers
each request from the provider's own stored evidence only (`crawler_exportEvidence`); nothing is fetched for it.
Step 3 hands the bundle to the receiver's crawler, which verifies every entry against its own headers and its
own request, exactly as it verifies an answer from a participant. A forged, mismatched or too old entry is
refused and reported; where the file came from earns no trust.

`--rpc URL` selects the crawler (loopback only). Standard library only.
"""
import argparse
import json
import sys
import urllib.parse
import urllib.request


def rpc(url: str, method: str, params: list):
    host = urllib.parse.urlsplit(url).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("this script talks to a crawler on this computer only")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=TIMEOUT_S) as response:
        reply = json.loads(response.read())
    if "error" in reply:
        sys.exit(f"{method}: {reply['error'].get('message')}")
    return reply["result"]


def main():
    parser = argparse.ArgumentParser(description="Evidence by file between two participants (plan E-7, gate G5).")
    parser.add_argument("--rpc", default=DEFAULT_RPC)
    commands = parser.add_subparsers(dest="command", required=True)
    request = commands.add_parser("request")
    request.add_argument("out")
    request.add_argument("contracts", nargs="+", help="0xADDRESS (account and code) or 0xADDRESS:whole (with its whole storage)")
    answer = commands.add_parser("answer")
    answer.add_argument("requests")
    answer.add_argument("out")
    imported = commands.add_parser("import")
    imported.add_argument("bundle")
    args = parser.parse_args()

    if args.command == "request":
        requests = []
        for contract in args.contracts:
            address, _, kind = contract.partition(":")
            requests.append(rpc(args.rpc, "crawler_evidenceRequest", [address, "whole" if kind == "whole" else "point", []]))
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "requests": requests}, f, indent=1)
        print(f"{len(requests)} request(s) written to {args.out}")
    elif args.command == "answer":
        with open(args.requests, encoding="utf-8") as f:
            requests = json.load(f)["requests"]
        entries, unavailable = [], 0
        for request in requests:
            exported = rpc(args.rpc, "crawler_exportEvidence", [request])
            if exported.get("status") == "ok":
                entries.append({"request": request, "group": exported["group"]})
            else:
                unavailable += 1
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "entries": entries}, f)
        print(f"{len(entries)} answered, {unavailable} not held; bundle written to {args.out}")
    else:
        with open(args.bundle, encoding="utf-8") as f:
            report = rpc(args.rpc, "crawler_importEvidence", [json.load(f)])
        print(json.dumps(report, indent=1))
        sys.exit(1 if report.get("refused") else 0)


if __name__ == "__main__":
    main()
