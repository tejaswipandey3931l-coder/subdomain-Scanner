"""
API-based Subdomain Enumeration Module
Queries external APIs (e.g., SecurityTrails) for subdomains.
"""

import requests
import os
from typing import Set

SECURITYTRAILS_URL = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"


from typing import Optional

DEFAULT_SECURITYTRAILS_KEY = "TI0zZjs6Gk1cd1nsZYR4yrjuSrWdyICO"


def enumerate_api(domain: str, api_key: Optional[str] = None) -> Set[str]:
    """
    Query SecurityTrails API for subdomains.

    Priority:
    1. api_key parameter (if provided and non-empty)
    2. SECURITYTRAILS_API_KEY environment variable
    3. DEFAULT_SECURITYTRAILS_KEY hard‑coded in this module

    Returns a deduplicated set of clean subdomain strings.
    """

    domain = domain.strip().lower()
    subdomains: Set[str] = set()

    # Get API key securely, falling back to the built‑in default
    key = api_key or os.environ.get("SECURITYTRAILS_API_KEY") or DEFAULT_SECURITYTRAILS_KEY

    if not key:
        print("[API] No SecurityTrails API key provided. Skipping API enumeration.")
        return subdomains

    headers = {
        "APIKEY": key,
        "User-Agent": "ReconTool/1.0"
    }

    url = SECURITYTRAILS_URL.format(domain=domain)

    try:
        response = requests.get(url, headers=headers, timeout=15)

        if response.status_code == 401:
            print("[API] 401 Unauthorized - Invalid or expired API key.")
            return subdomains

        if response.status_code == 403:
            print("[API] 403 Forbidden - Your plan may not allow this endpoint.")
            return subdomains

        if response.status_code != 200:
            print(f"[API] Unexpected status code: {response.status_code}")
            return subdomains

        data = response.json()

        for sub in data.get("subdomains", []):
            full_sub = f"{sub}.{domain}".strip().lower()
            subdomains.add(full_sub)

        print(f"[API] Found {len(subdomains)} unique subdomains via SecurityTrails")

    except requests.exceptions.Timeout:
        print("[API] Request timed out.")
    except requests.exceptions.RequestException as e:
        print(f"[API] Network error: {e}")
    except ValueError:
        print("[API] Invalid JSON response received.")
    except Exception as e:
        print(f"[API] Unexpected error: {e}")

    return subdomains