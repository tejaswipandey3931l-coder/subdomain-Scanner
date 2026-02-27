import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def check_http(subdomain, timeout=2):
    """Check HTTP/HTTPS status for a subdomain. Returns (url, status_code) or None."""
    for scheme in ['https', 'http']:
        url = f"{scheme}://{subdomain}"
        try:
            resp = requests.head(url, timeout=timeout, allow_redirects=True, verify=False)
            return url, resp.status_code
        except requests.exceptions.RequestException:
            continue
    return None
