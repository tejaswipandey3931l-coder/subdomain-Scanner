"""
Certificate Transparency Log Enumeration Module
Discovers subdomains via crt.sh CT log database.
"""

import json
import urllib.request
import urllib.error
import re
import time
from typing import Set

# crt.sh JSON endpoint
CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
REQUEST_TIMEOUT = 30
MAX_RETRIES = 3
RETRY_DELAY = 2  # seconds


def enumerate_ct(domain: str) -> Set[str]:
    """
    Query crt.sh for subdomains of the given domain.
    Returns a deduplicated set of clean subdomain strings.
    """
    domain = domain.strip().lower()
    url = CRT_SH_URL.format(domain=domain)
    subdomains: Set[str] = set()

    for attempt in range(MAX_RETRIES):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")

                if not raw or raw.strip() == "":
                    print(f"[CT] Empty response from crt.sh for {domain}")
                    return subdomains

                entries = json.loads(raw)
                break  # Success, exit retry loop

        except urllib.error.HTTPError as e:
            if e.code == 502 and attempt < MAX_RETRIES - 1:
                print(f"[CT] 502 Bad Gateway, retrying in {RETRY_DELAY}s (attempt {attempt + 1}/{MAX_RETRIES})")
                time.sleep(RETRY_DELAY)
                continue
            else:
                print(f"[CT] HTTP error querying crt.sh: {e}")
                return subdomains
        except urllib.error.URLError as e:
            if attempt < MAX_RETRIES - 1:
                print(f"[CT] Network error querying crt.sh: {e}, retrying in {RETRY_DELAY}s (attempt {attempt + 1}/{MAX_RETRIES})")
                time.sleep(RETRY_DELAY)
                continue
            else:
                print(f"[CT] Network error querying crt.sh: {e}")
                return subdomains
        except json.JSONDecodeError:
            print(f"[CT] Invalid JSON response from crt.sh")
            return subdomains
        except TimeoutError:
            if attempt < MAX_RETRIES - 1:
                print(f"[CT] Request to crt.sh timed out after {REQUEST_TIMEOUT}s, retrying in {RETRY_DELAY}s (attempt {attempt + 1}/{MAX_RETRIES})")
                time.sleep(RETRY_DELAY)
                continue
            else:
                print(f"[CT] Request to crt.sh timed out after {REQUEST_TIMEOUT}s")
                return subdomains
        except Exception as e:
            print(f"[CT] Unexpected error: {e}")
            return subdomains

    # Extract and normalize subdomains

    # Extract and normalize subdomains
    for entry in entries:
        name_value = entry.get("name_value", "")
        # crt.sh can return multiple domains separated by newlines
        for name in name_value.split("\n"):
            name = name.strip().lower()
            # Skip wildcards and empty strings
            if not name or name.startswith("*"):
                continue
            # Validate it's actually a subdomain of target
            if name.endswith(f".{domain}") or name == domain:
                subdomains.add(name)

    print(f"[CT] Found {len(subdomains)} unique subdomains via CT logs")
    return subdomains
