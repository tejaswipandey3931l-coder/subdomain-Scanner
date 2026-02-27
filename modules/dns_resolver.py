import dns.resolver
import random
import string
import threading

print_lock = threading.Lock()

def thread_safe_print(msg):
    with print_lock:
        print(msg)

def detect_wildcard(domain):
    """Check if domain has wildcard DNS by resolving a random subdomain."""
    random_sub = ''.join(random.choices(string.ascii_lowercase + string.digits, k=16))
    test_domain = f"{random_sub}.{domain}"
    try:
        answers = dns.resolver.resolve(test_domain, 'A', lifetime=2)
        wildcard_ips = {r.address for r in answers}
        return wildcard_ips
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    except Exception:
        return None

def resolve_subdomain(subdomain, wildcard_ips=None):
    """Resolve a subdomain's A records. Returns list of IPs or None."""
    try:
        answers = dns.resolver.resolve(subdomain, 'A', lifetime=2)
        ips = [r.address for r in answers]
        if wildcard_ips and set(ips) == wildcard_ips:
            return None  # Skip wildcard match
        return ips
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoAnswer:
        return None
    except dns.resolver.NoNameservers:
        return None
    except dns.exception.Timeout:
        return None
    except Exception:
        return None
