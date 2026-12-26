"""Native Pure-Python Port/Banner CVE Audit & Domain/RDAP/CT-Log OSINT.

Replaces external smap, nmap-vulners, and openosint downloads with pure-Python
asyncio TCP/TLS probing and HTTPS DoH/RDAP/crt.sh reconnaissance.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import socket
import ssl
from typing import Any

import httpx

from raa.errors import EngineUnavailableError, InvalidArgumentsError

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)
_COMMON_MOBILE_PORTS: tuple[int, ...] = (80, 443, 3000, 5000, 8080, 8443, 6379, 27017)

_BANNER_CVE_SIGNATURES: tuple[tuple[str, str, str, str], ...] = (
    (
        "Redis",
        "REDIS_UNAUTH_OR_OUTDATED",
        "HIGH",
        "CVE-2022-24735 / Unauthenticated Redis Exposure",
    ),
    ("MongoDB", "MONGODB_EXPOSURE", "HIGH", "CVE-2021-20329 / Exposed MongoDB Service"),
    ("nginx/1.1", "NGINX_LEGACY_1_1X", "MEDIUM", "CVE-2021-23017 / Outdated nginx 1.1x branch"),
    (
        "Apache/2.4.49",
        "APACHE_PATH_TRAVERSAL",
        "CRITICAL",
        "CVE-2021-41773 / Apache 2.4.49 Path Traversal",
    ),
    ("OpenSSH_7.", "OPENSSH_LEGACY_7", "MEDIUM", "CVE-2020-15778 / Legacy OpenSSH 7.x"),
)


def validate_public_hostname(host: str, *, resolve_dns: bool = True) -> str:
    """Validate hostname and block private, loopback, link-local, or reserved targets."""
    clean = host.strip().lower()
    if (
        not clean
        or clean in {"localhost", "127.0.0.1", "::1"}
        or clean.endswith((".local", ".internal"))
    ):
        raise InvalidArgumentsError(f"Blocked internal/local target host: {host}")

    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise InvalidArgumentsError(f"Blocked non-public IP address: {host}")
        return clean
    except ValueError:
        pass

    if not _HOST_RE.match(clean):
        raise InvalidArgumentsError(f"Invalid target hostname: {host}")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise EngineUnavailableError(f"DNS resolution failed for {clean}: {exc}") from exc
        for info in infos:
            addr_raw = str(info[4][0])
            ip = ipaddress.ip_address(addr_raw)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
            ):
                raise InvalidArgumentsError(
                    f"Blocked DNS resolution to non-public IP ({addr_raw}) for host {clean}."
                )
    return clean


def _map_banner_cves(banner: str) -> list[dict[str, str]]:
    cves: list[dict[str, str]] = []
    for sig, rule_id, sev, desc in _BANNER_CVE_SIGNATURES:
        if sig.lower() in banner.lower():
            cves.append({"rule_id": rule_id, "severity": sev, "advisory": desc})
    return cves


async def audit_port_services(
    *,
    host: str,
    ports: list[int] | None = None,
    timeout_seconds: float = 2.0,
    resolve_dns: bool = True,
) -> dict[str, Any]:
    """Probe TCP ports, inspect TLS certificates, and map banners to known CVEs."""
    clean_host = validate_public_hostname(host, resolve_dns=resolve_dns)
    target_ports = list(ports) if ports is not None else list(_COMMON_MOBILE_PORTS)
    if not target_ports or len(target_ports) > 32:
        raise InvalidArgumentsError("ports must contain between 1 and 32 entries.")
    for p in target_ports:
        if p < 1 or p > 65535:
            raise InvalidArgumentsError(f"Invalid TCP port: {p}")

    open_services: list[dict[str, Any]] = []
    cves_found: list[dict[str, Any]] = []

    async def _probe_port(port: int) -> None:
        use_tls = port in {443, 8443}
        ssl_ctx = ssl.create_default_context() if use_tls else None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(clean_host, port, ssl=ssl_ctx),
                timeout=timeout_seconds,
            )
        except (TimeoutError, OSError, ssl.SSLError):
            return

        banner = ""
        tls_info: dict[str, Any] | None = None
        try:
            if use_tls:
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is not None:
                    cert = ssl_obj.getpeercert() or {}
                    tls_info = {
                        "version": ssl_obj.version(),
                        "cipher": (ssl_obj.cipher() or ("unknown",))[0],
                        "not_after": cert.get("notAfter"),
                    }
            if port in {80, 443, 8080, 8443, 3000, 5000}:
                writer.write(
                    f"HEAD / HTTP/1.1\r\nHost: {clean_host}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                await writer.drain()
            raw = await asyncio.wait_for(reader.read(512), timeout=1.0)
            banner = raw.decode("utf-8", errors="ignore").strip()[:240]
        except (TimeoutError, OSError):
            # Banner read is optional; proceed with open-port result.
            banner = ""
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

        matched = _map_banner_cves(banner)
        for item in matched:
            cves_found.append({"port": port, **item})
        open_services.append(
            {
                "port": port,
                "state": "open",
                "tls": tls_info,
                "banner_preview": banner,
                "cve_matches": matched,
            }
        )

    await asyncio.gather(*(_probe_port(p) for p in target_ports))
    open_services.sort(key=lambda s: int(s["port"]))

    return {
        "host": clean_host,
        "ports_probed": len(target_ports),
        "open_count": len(open_services),
        "cve_match_count": len(cves_found),
        "open_services": open_services,
        "cves": cves_found,
    }


async def osint_domain_recon(
    *,
    domain: str,
    include_subdomains: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Perform native HTTPS DNS-over-HTTPS, RDAP, and CT-log subdomain recon."""
    clean_domain = validate_public_hostname(domain, resolve_dns=False)
    dns_records: list[dict[str, Any]] = []
    rdap_info: dict[str, Any] = {}
    subdomains: list[str] = []

    try:
        async with httpx.AsyncClient(
            timeout=10.0,
            transport=transport,
            follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "RAA-OSINT/4.0"},
        ) as client:
            dns_resp = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": clean_domain, "type": "A"},
                headers={"Accept": "application/dns-json"},
            )
            if dns_resp.status_code == 200:
                dns_json = dns_resp.json()
                for ans in (dns_json.get("Answer") or [])[:20]:
                    dns_records.append(
                        {
                            "name": ans.get("name"),
                            "type": ans.get("type"),
                            "data": ans.get("data"),
                            "ttl": ans.get("TTL"),
                        }
                    )

            rdap_resp = await client.get(f"https://rdap.org/domain/{clean_domain}")
            if rdap_resp.status_code == 200:
                rj = rdap_resp.json()
                rdap_info = {
                    "handle": rj.get("handle"),
                    "ldhName": rj.get("ldhName"),
                    "status": rj.get("status", []),
                }

            if include_subdomains:
                ct_resp = await client.get(
                    "https://crt.sh/",
                    params={"q": f"%.{clean_domain}", "output": "json"},
                )
                if ct_resp.status_code == 200:
                    ct_rows = ct_resp.json()
                    found: set[str] = set()
                    if isinstance(ct_rows, list):
                        for row in ct_rows[:150]:
                            name_val = str(row.get("name_value") or "")
                            for sub in name_val.splitlines():
                                sub_clean = sub.strip().lower().lstrip("*.")
                                if sub_clean.endswith(clean_domain):
                                    found.add(sub_clean)
                    subdomains = sorted(found)[:100]
    except httpx.HTTPError as exc:
        raise EngineUnavailableError(
            f"OSINT domain recon failed: {exc}",
            hint="Verify outbound HTTPS connectivity or retry later.",
        ) from exc

    return {
        "domain": clean_domain,
        "dns_a_records": dns_records,
        "rdap": rdap_info,
        "subdomain_count": len(subdomains),
        "subdomains": subdomains,
    }
