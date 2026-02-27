# modules/wordlist_manager.py
import os
import urllib.request

WORDLIST_DIR = os.path.join(os.path.dirname(__file__), "..", "wordlists")
DEFAULT_WORDLIST = os.path.join(WORDLIST_DIR, "subdomains-top5000.txt")

WORDLIST_URLS = {
    "top5000": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
    "top20000": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-20000.txt",
     "top110000": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt",
    "top1000000":"https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-razor.txt",
    "assetnote9m":"https://wordlists.assetnote.io/data/manual/best-dns-wordlist.txt",
}

def ensure_wordlist(name="top5000"):
    os.makedirs(WORDLIST_DIR, exist_ok=True)
    path = os.path.join(WORDLIST_DIR, f"subdomains-{name}.txt")
    if os.path.exists(path):
        return path
    url = WORDLIST_URLS.get(name)
    if not url:
        raise ValueError(f"Unknown wordlist: {name}")
    print(f"[*] Downloading {name} wordlist...")
    urllib.request.urlretrieve(url, path)
    print(f"[+] Saved to {path}")
    return path
