import requests


def fetch_urlhaus_recent(limit=50):
    # Placeholder stub; returns empty list by default
    # Implement authenticated fetching if desired and map to IOC records
    try:
        r = requests.get('https://urlhaus.abuse.ch/feeds/csv/', timeout=10)
        if r.status_code == 200:
            return []
    except Exception:
        return []
    return []


def fetch_custom_feed(url):
    if not url:
        return []
    try:
        r = requests.get(url, timeout=10)
        if r.status_code == 200:
            return r.json() if 'application/json' in (r.headers.get('content-type') or '') else []
    except Exception:
        return []
    return []


