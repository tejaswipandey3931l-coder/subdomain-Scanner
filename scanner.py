#!/usr/bin/env python3
"""
Professional Subdomain Scanner
Combines brute-force enumeration with Certificate Transparency log discovery.
"""

import argparse
import time
from modules.crt_enum import enumerate_ct
from modules.subdomain_scanner import scan_subdomains
from modules.wordlist_manager import ensure_wordlist
from modules.api_enum import enumerate_api


def print_banner():
    print("""
╔══════════════════════════════════════════╗
║       SUBDOMAIN SCANNER v2.0             ║
║       Brute-Force + CT Logs              ║
╚══════════════════════════════════════════╝
    """)


def print_summary(target, ct_results, brute_results, api_results, elapsed):
    all_subs = ct_results | brute_results | api_results
    overlap = (ct_results & brute_results) | (ct_results & api_results) | (brute_results & api_results)

    print(f"\n{'='*50}")
    print(f"  SCAN SUMMARY — {target}")
    print(f"{'='*50}")
    print(f"  Total unique subdomains : {len(all_subs)}")
    if ct_results:
        print(f"  From CT logs            : {len(ct_results)}")
    if brute_results:
        print(f"  From brute-force        : {len(brute_results)}")
    if api_results:
        print(f"  From API                : {len(api_results)}")
    if overlap:
        print(f"  Overlap (deduplicated)  : {len(overlap)}")
    print(f"  Execution time          : {elapsed:.2f}s")
    print(f"{'='*50}\n")

    if all_subs:
        print("  Discovered subdomains:\n")
        for sub in sorted(all_subs):
            source = []
            if sub in ct_results:
                source.append("CT")
            if sub in brute_results:
                source.append("BF")
            if sub in api_results:
                source.append("API")
            print(f"    → {sub}  [{', '.join(source)}]")
    else:
        print("  No subdomains discovered.")
    print()


def main():
    parser = argparse.ArgumentParser(description="Professional Subdomain Scanner")
    parser.add_argument("target", help="Target domain (e.g., example.com)")
    parser.add_argument("-s", "--subdomains", action="store_true", help="Run brute-force subdomain scan")
    parser.add_argument("-w", "--wordlist", default=None, help="Path to custom wordlist")
    parser.add_argument("--wl", default="top5000", choices=["top5000", "top20000"], help="Built-in wordlist size")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of threads (default: 50)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--no-http", action="store_true", help="Skip HTTP checks for faster scanning")
    parser.add_argument("--ct", action="store_true", help="Enable Certificate Transparency log enumeration")
    parser.add_argument("--full", action="store_true", help="Enable both brute-force and CT enumeration")
    parser.add_argument("--api", action="store_true", help="Enable API-based enumeration (requires --api-key)")
    parser.add_argument("--api-key", default=None, help="API key for external services (e.g., SecurityTrails)")
    args = parser.parse_args()

    # Require at least one scan mode
    if not (args.subdomains or args.ct or args.full or args.api):
        parser.print_help()
        print("\n  [!] Specify a scan mode: -s (brute), --ct, --api, or --full\n")
        return

    print_banner()
    print(f"  [*] Target: {args.target}")
    start_time = time.time()

    ct_results = set()
    brute_results = set()
    api_results = set()

    # CT enumeration
    if args.ct or args.full:
        print("  [*] Running CT log enumeration...")
        ct_results = enumerate_ct(args.target)

    # API enumeration
    if args.api or args.full:
        print("  [*] Running API-based enumeration...")
        api_results = enumerate_api(args.target, args.api_key)

    # Brute-force enumeration
    if args.subdomains or args.full:
        wordlist = args.wordlist or ensure_wordlist(args.wl)
        print(f"  [*] Running brute-force scan ({args.threads} threads)...")
        found = scan_subdomains(args.target, wordlist, args.threads, args.verbose, args.no_http)
        brute_results = set(found) if found else set()

    elapsed = time.time() - start_time
    print_summary(args.target, ct_results, brute_results, api_results, elapsed)


if __name__ == "__main__":
    main()
