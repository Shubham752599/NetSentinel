
from urllib.parse import urlsplit


def extract_hostname(url):
    """Extract only the actual hostname from a URL."""
    try:
        value = str(url).strip()

        if not value:
            return ""

        if "://" not in value:
            value = "https://" + value

        parsed = urlsplit(value)
        return (parsed.hostname or "").lower()

    except (ValueError, TypeError):
        return ""


def normalize_url_for_model(urls):
    """
    Keep hostname and path.
    Remove query parameters and fragments because they can
    contain misleading brand names or email addresses.
    """
    normalized = []

    for url in urls:
        try:
            value = str(url).strip()

            if "://" not in value:
                value = "https://" + value

            parsed = urlsplit(value)

            hostname = (parsed.hostname or "").lower()
            path = parsed.path.lower()

            normalized.append(hostname + path)

        except (ValueError, TypeError):
            normalized.append("")

    return normalized
