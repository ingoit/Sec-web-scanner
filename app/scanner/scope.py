"""Scope enforcement: every outbound request must stay inside the declared target.

Nothing in the crawler or scanner may touch a host outside this scope.
"""
import ipaddress
import socket
from urllib.parse import urlsplit


class ScopeViolation(Exception):
    pass


class Scope:
    def __init__(self, target_url: str, include_subdomains: bool = False):
        parts = urlsplit(target_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Ongeldige target URL: {target_url!r}")
        self.scheme = parts.scheme
        self.host = parts.hostname.lower()
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.include_subdomains = include_subdomains

    def allows_host(self, hostname: str) -> bool:
        hostname = (hostname or "").lower().rstrip(".")
        if hostname == self.host:
            return True
        if self.include_subdomains and hostname.endswith("." + self.host):
            return True
        return False

    def check_url(self, url: str):
        """Validate a URL against the scope. Returns normalized (scheme, host, port) or raises."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeViolation(f"Scheme niet toegestaan: {url}")
        host = (parts.hostname or "").lower()
        if not self.allows_host(host):
            raise ScopeViolation(f"Buiten scope (ander domein): {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return parts.scheme, host, port


def resolve_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})
    except socket.gaierror as exc:
        raise ScopeViolation(f"DNS-resolutie mislukt voor {host}: {exc}")


def assert_public_ip(host: str, allow_private: bool = False):
    """Refuse targets that resolve to private/loopback/reserved ranges (SSRF-bescherming)."""
    if allow_private:
        return
    for ip in resolve_ips(host):
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            raise ScopeViolation(
                f"Target {host} resolveert naar een privé/gereserveerd adres ({ip}) - geweigerd."
            )
