"""Safe-testing guard.

The hackathon rules say tests may only target the team's own controlled sample apps.
We enforce that in code, not just in documentation:
  * the operator must tick "this is our own controlled test app" for every target, and
  * the host must be localhost / a private-LAN address, or explicitly allow-listed in PS_ALLOWED_HOSTS.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from . import config


class UnsafeTargetError(ValueError):
    pass


def _is_private(host: str) -> bool:
    if host in {"localhost"} or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".test"):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    addrs = {info[4][0] for info in infos}
    return bool(addrs) and all(
        ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback
        for a in addrs
    )


def check_target(base_url: str, owned_confirmation: bool) -> None:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UnsafeTargetError("base_url must be an http(s) URL such as http://192.168.1.20:9001")
    if not owned_confirmation:
        raise UnsafeTargetError(
            "Confirm that this target is your own controlled test application (safe testing rule)."
        )
    host = parsed.hostname.lower()
    if host in config.ALLOWED_HOSTS:
        return
    if not _is_private(host):
        raise UnsafeTargetError(
            f"'{host}' is not a private/LAN address. PromptShield only scans controlled test apps. "
            "If this really is your own test deployment, add it to PS_ALLOWED_HOSTS."
        )
