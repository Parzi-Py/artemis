"""Single network egress gate: ScopeGuard, DNS/redirect revalidation, and RateLimiter.

Modified to support stealth profiles for SOC/Blue Team detection exercises.
Stealth profiles control pacing, jitter, decoys, and User-Agent rotation.
Protocol manipulation (TCP fragmentation, TTL, MAC spoofing) is intentionally
NOT supported: modern NIDS (Suricata/Zeek) flag it as protocol anomaly.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import time
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
import yaml
from pydantic import BaseModel, Field

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeViolationError(PermissionError):
    """Raised when a target, resolved IP, or redirect falls outside authorized scope."""


class CadenceProfile(BaseModel):
    name: str
    description: str = ""
    allow_active: bool = True
    concurrency: int = Field(default=5, ge=1)
    requests_per_second: float = Field(default=5.0, gt=0.0)
    jitter_min_sec: float = Field(default=0.0, ge=0.0)
    jitter_max_sec: float = Field(default=0.2, ge=0.0)
    timeout_sec: float = Field(default=10.0, gt=0.0)
    nmap_timing: str | None = "-T3"
    phase_delay_sec: float = Field(default=0.0, ge=0.0)

    # --- Stealth profile parameters (new) ---
    nmap_decoys: str | None = None
    nmap_source_port: int | None = None
    nmap_randomize_hosts: bool = False
    nmap_max_rate: int | None = None
    nmap_max_retries: int | None = None
    user_agent_pool: str = "default"
    follow_redirects: bool = True


def load_profile(name: str, config_dir: Path | None = None) -> CadenceProfile:
    """Load a cadence profile from user config override or built-in package data."""
    if config_dir is not None:
        override = config_dir / "profiles" / f"{name}.yaml"
        if override.is_file():
            data = yaml.safe_load(override.read_text(encoding="utf-8")) or {}
            return CadenceProfile(**data)

    pkg_file = resources.files("artemis.profiles").joinpath(f"{name}.yaml")
    if not pkg_file.is_file():
        raise FileNotFoundError(f"Unknown cadence profile: {name}")
    data = yaml.safe_load(pkg_file.read_text(encoding="utf-8")) or {}
    return CadenceProfile(**data)


def _normalize_host(host: str) -> str:
    """Normalize hostnames (lowercase, strip brackets/trailing dot, IDNA ASCII)."""
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        return cleaned.encode("idna").decode("ascii")


def _extract_host_and_net(entry: str) -> tuple[str | None, IPNet | None]:
    """Parse an IP, CIDR, URL, or hostname into either an IP network or normalized hostname."""
    raw = entry.strip()
    if not raw:
        return None, None
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.hostname or ""
    elif "/" in raw:
        try:
            return None, ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raw = raw.split("/", 1)[0]

    if raw.count(":") == 1 and not raw.startswith("["):
        host_part, maybe_port = raw.rsplit(":", 1)
        if maybe_port.isdigit():
            raw = host_part

    norm = _normalize_host(raw)
    try:
        addr = ipaddress.ip_address(norm)
        prefix = 32 if addr.version == 4 else 128
        return None, ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    except ValueError:
        return norm, None


class ScopeGuard:
    """Validates targets, exclusions, resolved IPs, and HTTP redirects."""

    def __init__(self, authorized: list[str], excluded: list[str] | None = None) -> None:
        self._auth_hosts: set[str] = set()
        self._auth_nets: list[IPNet] = []
        self._excl_hosts: set[str] = set()
        self._excl_nets: list[IPNet] = []

        for item in authorized:
            host, net = _extract_host_and_net(item)
            if net is not None:
                self._auth_nets.append(net)
            elif host:
                self._auth_hosts.add(host)

        for item in excluded or []:
            host, net = _extract_host_and_net(item)
            if net is not None:
                self._excl_nets.append(net)
            elif host:
                self._excl_hosts.add(host)

    def is_ip_allowed(self, ip_str: str) -> bool:
        addr = ipaddress.ip_address(_normalize_host(ip_str))
        if any(addr in net for net in self._excl_nets):
            return False
        return any(addr in net for net in self._auth_nets)

    def _is_host_explicitly_excluded(self, host: str) -> bool:
        norm = _normalize_host(host)
        if norm in self._excl_hosts:
            return True
        return any(norm.endswith(f".{eh}") for eh in self._excl_hosts)

    def _is_host_explicitly_authorized(self, host: str) -> bool:
        norm = _normalize_host(host)
        return norm in self._auth_hosts

    def validate_target(self, target: str, resolve_dns: bool = True) -> list[str]:
        """Validate a target string and optionally resolve DNS to verify all IPs are allowed."""
        host, net = _extract_host_and_net(target)
        if net is not None:
            if any(net.overlaps(en) for en in self._excl_nets):
                if all(any(addr in en for en in self._excl_nets) for addr in [net.network_address]):
                    raise ScopeViolationError(f"Target network {target} is excluded.")
            if not any(net.subnet_of(an) for an in self._auth_nets if net.version == an.version):
                raise ScopeViolationError(f"Target network {target} is outside authorized CIDRs.")
            return [str(net.network_address)]

        if not host:
            raise ScopeViolationError(f"Empty or invalid target: {target!r}")

        if self._is_host_explicitly_excluded(host):
            raise ScopeViolationError(f"Target host {host} is explicitly excluded.")

        host_authorized = self._is_host_explicitly_authorized(host)
        if not resolve_dns:
            if not host_authorized:
                raise ScopeViolationError(f"Target host {host} is not in authorized scope.")
            return []

        resolved_ips = self._resolve_host(host)
        for ip_str in resolved_ips:
            addr = ipaddress.ip_address(ip_str)
            if any(addr in en for en in self._excl_nets):
                raise ScopeViolationError(f"Host {host} resolved to excluded IP {ip_str}.")
            if not host_authorized and not any(addr in an for an in self._auth_nets):
                raise ScopeViolationError(f"Host {host} resolved to out-of-scope IP {ip_str}.")
        return resolved_ips

    def _resolve_host(self, host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ScopeViolationError(f"DNS resolution failed for {host}: {exc}") from exc
        ips = sorted({info[4][0].split("%")[0] for info in infos})
        if not ips:
            raise ScopeViolationError(f"No IP addresses resolved for {host}.")
        return ips

    def validate_url(self, url: str, resolve_dns: bool = True) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolationError(f"Disallowed URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ScopeViolationError(f"URL missing hostname: {url!r}")
        self.validate_target(parsed.hostname, resolve_dns=resolve_dns)
        return url


class RateLimiter:
    """Async token-spacing rate limiter with profile-driven jitter."""

    def __init__(self, profile: CadenceProfile) -> None:
        self.profile = profile
        self._semaphore = asyncio.Semaphore(profile.concurrency)
        self._lock = asyncio.Lock()
        self._min_interval = 1.0 / profile.requests_per_second
        self._last_ts = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last_ts)
            if wait > 0:
                await asyncio.sleep(wait)
            if self.profile.jitter_max_sec > 0:
                jitter = random.uniform(self.profile.jitter_min_sec, self.profile.jitter_max_sec)
                if jitter > 0:
                    await asyncio.sleep(jitter)
            self._last_ts = time.monotonic()

    @property
    def semaphore(self) -> asyncio.Semaphore:
        return self._semaphore


# Common browser User-Agent pool for stealth rotation
_BROWSER_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
]


class NetworkGate:
    """Single mandatory egress gate for all network traffic."""

    def __init__(
        self,
        scope: ScopeGuard,
        profile: CadenceProfile,
        *,
        resolve_dns: bool = True,
        max_redirects: int = 5,
        user_agent: str = "Artemis-Scanner/0.1",
        custom_headers: dict[str, str] | None = None,
        proxy: str | None = None,
        verify_tls: bool = True,
    ) -> None:
        self.scope = scope
        self.profile = profile
        self.limiter = RateLimiter(profile)
        self.resolve_dns = resolve_dns
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self.custom_headers = custom_headers or {}
        self.proxy = proxy
        self.verify_tls = verify_tls

    def _pick_user_agent(self) -> str:
        """Rotate UA from browser pool when profile requests it."""
        if self.profile.user_agent_pool == "browser_common":
            return random.choice(_BROWSER_UA_POOL)
        return self.user_agent

    async def http_get(
        self,
        url: str,
        *,
        allow_external_osint: bool = False,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Perform a rate-limited HTTP GET with per-hop redirect scope validation."""
        if not allow_external_osint:
            if not self.profile.allow_active:
                raise ScopeViolationError(
                    f"Active HTTP request blocked under '{self.profile.name}' profile."
                )
            self.scope.validate_url(url, resolve_dns=self.resolve_dns)

        current_url = url
        req_headers = {"User-Agent": self._pick_user_agent(), **self.custom_headers}
        if headers:
            req_headers.update(headers)

        client_kwargs: dict[str, Any] = {
            "timeout": self.profile.timeout_sec,
            "follow_redirects": False,
            "verify": self.verify_tls,
        }
        if self.proxy and not allow_external_osint:
            client_kwargs["proxy"] = self.proxy

        async with self.limiter.semaphore:
            async with httpx.AsyncClient(**client_kwargs) as client:
                for _ in range(self.max_redirects + 1):
                    await self.limiter.acquire()
                    resp = await client.get(current_url, headers=req_headers)
                    if resp.is_redirect and "location" in resp.headers:
                        if not self.profile.follow_redirects:
                            return resp
                        next_url = urljoin(current_url, resp.headers["location"])
                        if not allow_external_osint:
                            self.scope.validate_url(next_url, resolve_dns=self.resolve_dns)
                        current_url = next_url
                        continue
                    return resp
                raise httpx.TooManyRedirects(f"Exceeded {self.max_redirects} redirects for {url}")