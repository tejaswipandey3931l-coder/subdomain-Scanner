import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import tldextract

from modules.dns_resolver import resolve_subdomain, detect_wildcard, thread_safe_print
from modules.http_checker import check_http

DEFAULT_SUBDOMAINS = [
    "www", "mail", "ftp", "api", "dev", "staging", "admin", "blog",
    "test", "portal", "cpanel", "shop", "vpn", "webmail", "remote",
    "dashboard", "ns1", "ns2", "mx", "smtp", "pop", "imap", "cdn",
    "static", "assets", "media", "images", "app", "m", "mobile",
    "secure", "login", "sso", "auth", "git", "svn", "jenkins",
    "ci", "jira", "wiki", "docs", "help", "support", "status",
    "monitor", "grafana", "prometheus", "elastic", "kibana", "logs",
]

def load_wordlist(filepath=None):
    """Load subdomains from file or use defaults."""
    if filepath:
        try:
            with open(filepath, 'r') as f:
                words = []
                for line in f:
                    word = line.strip()
                    if word and not word.startswith('#'):
                        words.append(word)
            return words
        except FileNotFoundError:
            thread_safe_print(f"[!] Wordlist not found: {filepath}, using defaults")
    return DEFAULT_SUBDOMAINS

def extract_root_domain(target):
    """Extract the root domain using tldextract."""
    ext = tldextract.extract(target)
    if not ext.domain or not ext.suffix:
        return target
    return f"{ext.domain}.{ext.suffix}"

def scan_subdomains(target, wordlist_path=None, threads=10, verbose=False, no_http=False):
    """Main scanning orchestrator. Prints only once, thread-safe."""
    root_domain = extract_root_domain(target)
    subdomains = load_wordlist(wordlist_path)
    
    # --- Print setup info ONCE ---
    print(f"\n{'='*60}")
    print(f"  Subdomain Scanner")
    print(f"{'='*60}")
    print(f"  Target:      {target}")
    print(f"  Root Domain: {root_domain}")
    print(f"  Wordlist:    {len(subdomains)} entries")
    print(f"  Threads:     {threads}")
    print(f"{'='*60}\n")

    # --- Wildcard detection ---
    print("[*] Checking for wildcard DNS...")
    wildcard_ips = detect_wildcard(root_domain)
    if wildcard_ips:
        print(f"[!] Wildcard DNS detected! IPs: {', '.join(wildcard_ips)}")
        print("[!] Results may contain false positives (filtered automatically)\n")
    else:
        print("[OK] No wildcard DNS detected\n")

    # --- Scan ---
    found = []
    tested = 0
    tested_lock = threading.Lock()
    start_time = time.time()

    def check_one(prefix):
        nonlocal tested
        fqdn = f"{prefix}.{root_domain}"
        
        ips = resolve_subdomain(fqdn, wildcard_ips)
        if ips is None:
            with tested_lock:
                tested += 1
            return None

        http_result = None
        if not no_http:
            http_result = check_http(fqdn)
        status_str = ""
        if http_result:
            _, status_code = http_result
            status_str = f" [HTTP {status_code}]"

        result = {
            'subdomain': fqdn,
            'ips': ips,
            'http_status': http_result[1] if http_result else None,
        }

        thread_safe_print(f"  [+] {fqdn} → {', '.join(ips)}{status_str}")
        
        with tested_lock:
            tested += 1
        return result

    print(f"[*] Scanning {len(subdomains)} subdomains...\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check_one, sub): sub for sub in subdomains}
        completed_count = 0
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
            completed_count += 1
            if completed_count % 500 == 0:
                thread_safe_print(f"[*] Progress: {completed_count}/{len(subdomains)} tested, {len(found)} found so far...")

    elapsed = time.time() - start_time

    # --- Summary ---
    print(f"\n{'='*60}")
    print(f"  Scan Complete")
    print(f"{'='*60}")
    print(f"  Tested:   {tested}")
    print(f"  Found:    {len(found)}")
    print(f"  Time:     {elapsed:.2f}s")
    print(f"{'='*60}\n")

    if found:
        print("  Discovered Subdomains:")
        print(f"  {'-'*50}")
        for r in sorted(found, key=lambda x: x['subdomain']):
            status = f" [HTTP {r['http_status']}]" if r['http_status'] else ""
            print(f"    {r['subdomain']} → {', '.join(r['ips'])}{status}")
        print()

    return found
