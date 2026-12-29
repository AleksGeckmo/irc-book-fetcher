"""Network interface binding & VPN leak-guard helper (qBittorrent-style).

Supports three modes:
1. `"Auto (VPN)"` (default): Automatically detects and binds to any active VPN
   interface (Mullvad, WireGuard, ProtonVPN, IVPN, NordLynx, OpenVPN, etc.),
   explicitly ignoring Tailscale, Ethernet, Wi-Fi, and virtual adapters.
2. Exact interface name (e.g. `"Mullvad"`, `"ProtonVPN"`, `"wg0"`): Strictly
   binds outbound IRC & DCC sockets to that adapter's IPv4. If the interface
   drops, outbound traffic is locked with zero fallback (qBittorrent kill-switch).
3. `"Any interface"`: Uses the OS default route without forcing `local_addr`.

When bound to a Mullvad interface, an optional live check against
`https://am.i.mullvad.net/json` catches Split Tunneling exclusions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import socket
import ssl
import subprocess
import time
from typing import Dict, List, Optional, Tuple

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - fallback when psutil is absent
    psutil = None

INTERFACE_ANY = "Any interface"
INTERFACE_AUTO_VPN = "Auto (VPN)"

_VPN_ADAPTER_TOKENS = (
    "mullvad",
    "wireguard",
    "proton",
    "protun",
    "ivpn",
    "nordlynx",
    "nordvpn",
    "openvpn",
    "ovpn",
    "surfshark",
    "windscribe",
    "airvpn",
    "wgpia",
    "wintun",
    "expressvpn",
    "lightway",
    "cyberghost",
    "hideme",
    "hide.me",
    "adguard",
    "mozilla",
    "cloudflarewarp",
    "azirevpn",
    "amnezia",
    "private internet access",
)
_VPN_SHORT_TOKEN_RE = re.compile(r"(?:^|[^a-z])(?:wg|tun|tap|utun|pia|vpn)(?:[^a-z]|$)")
_EXCLUDED_AUTO_TOKENS = (
    "tailscale",
    "zerotier",
    "ethernet",
    "wi-fi",
    "wifi",
    "wireless",
    "bluetooth",
    "loopback",
    "vethernet",
    "vmware",
    "virtualbox",
    "hyper-v",
    "wsl",
    "docker",
    "teredo",
    "isatap",
    "pseudo",
    "6to4",
)

_EXIT_IP_CACHE: Dict[str, Tuple[float, dict]] = {}
_EXIT_IP_CACHE_TTL = 30.0


class VpnGateError(RuntimeError):
    """Raised when the required bound/VPN network interface is not active."""


@dataclass
class VpnStatus:
    connected: bool
    adapter_name: Optional[str] = None
    ipv4: Optional[str] = None
    all_up_adapters: List[dict] = field(default_factory=list)
    error: Optional[str] = None
    mode: str = "vpn"  # "vpn" | "bound" | "any"

    def to_dict(self) -> dict:
        return {
            "connected": self.connected,
            "adapter_name": self.adapter_name,
            "ipv4": self.ipv4,
            "all_up_adapters": self.all_up_adapters,
            "error": self.error,
            "mode": self.mode,
        }


def _is_usable_ipv4(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
        return False
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return True
    except OSError:
        return False


def _collect_up_adapters_psutil() -> List[dict]:
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    result: List[dict] = []
    for name, if_addrs in addrs.items():
        st = stats.get(name)
        if not st or not st.isup:
            continue
        ipv4s = [
            a.address
            for a in if_addrs
            if a.family == socket.AF_INET and _is_usable_ipv4(a.address)
        ]
        if ipv4s:
            result.append({"name": name, "ipv4": ipv4s[0], "all_ipv4": ipv4s})
    return result


def _collect_up_adapters_powershell() -> List[dict]:
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        (
            "Get-NetIPAddress -AddressFamily IPv4 | "
            "Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } | "
            "ForEach-Object { $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex "
            "-ErrorAction SilentlyContinue; "
            "if ($ad -and $ad.Status -eq 'Up') { "
            "[PSCustomObject]@{ name=$_.InterfaceAlias; ipv4=$_.IPAddress } } } | "
            "ConvertTo-Json -Compress"
        ),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    raw = json.loads(proc.stdout)
    if isinstance(raw, dict):
        raw = [raw]
    result: List[dict] = []
    seen = set()
    for item in raw:
        name = str(item.get("name", ""))
        ip = str(item.get("ipv4", ""))
        if not name or not _is_usable_ipv4(ip) or name in seen:
            continue
        seen.add(name)
        result.append({"name": name, "ipv4": ip, "all_ipv4": [ip]})
    return result


def list_network_interfaces() -> List[dict]:
    """Return all currently up non-loopback IPv4 network adapters."""
    try:
        if psutil is not None:
            return _collect_up_adapters_psutil()
        return _collect_up_adapters_powershell()
    except Exception:
        return []


def _is_likely_vpn_name(name: str) -> bool:
    low = (name or "").lower()
    if any(ex in low for ex in _EXCLUDED_AUTO_TOKENS):
        return False
    if any(tok in low for tok in _VPN_ADAPTER_TOKENS):
        return True
    return bool(_VPN_SHORT_TOKEN_RE.search(low))


def match_network_interface(up_adapters: List[dict], interface_setting: str = INTERFACE_AUTO_VPN) -> VpnStatus:
    """Resolve qBittorrent-style interface setting against an adapter list."""
    raw = (interface_setting or INTERFACE_AUTO_VPN).strip()
    low = raw.lower()

    if low in (INTERFACE_ANY.lower(), "any", "none"):
        return VpnStatus(
            connected=True,
            adapter_name=INTERFACE_ANY,
            ipv4=None,
            all_up_adapters=up_adapters,
            error=None,
            mode="any",
        )

    if low in (INTERFACE_AUTO_VPN.lower(), "auto", "auto-vpn"):
        for entry in up_adapters:
            name = str(entry.get("name", ""))
            ip = str(entry.get("ipv4", ""))
            if _is_likely_vpn_name(name) and _is_usable_ipv4(ip):
                return VpnStatus(
                    connected=True,
                    adapter_name=name,
                    ipv4=ip,
                    all_up_adapters=up_adapters,
                    error=None,
                    mode="vpn",
                )
        return VpnStatus(
            connected=False,
            adapter_name=None,
            ipv4=None,
            all_up_adapters=up_adapters,
            error=(
                "No active VPN adapter detected. Connect your VPN, pick an exact adapter in "
                f"Settings, or select '{INTERFACE_ANY}' to allow direct connections."
            ),
            mode="vpn",
        )

    # Exact match first (qBittorrent-style interface lock), then substring fallback
    for entry in up_adapters:
        name = str(entry.get("name", ""))
        ip = str(entry.get("ipv4", ""))
        if name.lower() == low and _is_usable_ipv4(ip):
            return VpnStatus(
                connected=True,
                adapter_name=name,
                ipv4=ip,
                all_up_adapters=up_adapters,
                error=None,
                mode="bound",
            )
    for entry in up_adapters:
        name = str(entry.get("name", ""))
        ip = str(entry.get("ipv4", ""))
        if low in name.lower() and _is_usable_ipv4(ip):
            return VpnStatus(
                connected=True,
                adapter_name=name,
                ipv4=ip,
                all_up_adapters=up_adapters,
                error=None,
                mode="bound",
            )

    return VpnStatus(
        connected=False,
        adapter_name=None,
        ipv4=None,
        all_up_adapters=up_adapters,
        error=(
            f"Bound interface '{raw}' is not active. Reconnect it or change Network Interface "
            "in Settings — outbound traffic is locked while disconnected."
        ),
        mode="bound",
    )


def match_vpn_adapter(up_adapters: List[dict], adapter_match: str = "mullvad") -> VpnStatus:
    """Backward-compatible wrapper around match_network_interface."""
    return match_network_interface(up_adapters, interface_setting=adapter_match)


def resolve_network_interface(interface_setting: str = INTERFACE_AUTO_VPN) -> VpnStatus:
    """Inspect live OS adapters and resolve the configured interface setting."""
    try:
        if psutil is not None:
            up_adapters = _collect_up_adapters_psutil()
        else:
            up_adapters = _collect_up_adapters_powershell()
    except Exception as exc:
        return VpnStatus(
            connected=False,
            error=f"Failed to inspect network adapters: {exc}",
        )
    return match_network_interface(up_adapters, interface_setting=interface_setting)


def detect_mullvad(adapter_match: str = "mullvad") -> VpnStatus:
    """Backward-compatible helper matching a specific adapter or VPN mode."""
    return resolve_network_interface(interface_setting=adapter_match)


def assert_bind_ip(interface_setting: str = INTERFACE_AUTO_VPN) -> Optional[str]:
    """Return the bound IPv4 address, None for 'Any interface', or raise VpnGateError."""
    status = resolve_network_interface(interface_setting=interface_setting)
    if not status.connected:
        raise VpnGateError(status.error or "Required network interface is disconnected.")
    if status.mode == "any":
        return None
    if not status.ipv4:
        raise VpnGateError(status.error or "Bound network interface has no IPv4 address.")
    return status.ipv4


def assert_mullvad_ip(adapter_match: str = "mullvad") -> str:
    """Backward-compatible helper requiring a non-None IPv4 for a VPN adapter."""
    ip = assert_bind_ip(interface_setting=adapter_match)
    if not ip:
        raise VpnGateError("Mullvad VPN is disconnected.")
    return ip


def _fetch_mullvad_exit_json(bind_ip: str, timeout: float = 6.0) -> dict:
    """Fetch https://am.i.mullvad.net/json bound to bind_ip (HTTP/1.0, no chunking)."""
    sock = socket.create_connection(
        ("am.i.mullvad.net", 443),
        timeout=timeout,
        source_address=(bind_ip, 0),
    )
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(sock, server_hostname="am.i.mullvad.net") as ss:
            ss.settimeout(timeout)
            ss.sendall(
                b"GET /json HTTP/1.0\r\n"
                b"Host: am.i.mullvad.net\r\n"
                b"Connection: close\r\n\r\n"
            )
            chunks: List[bytes] = []
            total_bytes = 0
            while True:
                data = ss.recv(4096)
                if not data:
                    break
                total_bytes += len(data)
                if total_bytes > 65536:
                    raise VpnGateError("Response from am.i.mullvad.net exceeded safe size limit.")
                chunks.append(data)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    raw = b"".join(chunks)
    if b"\r\n\r\n" not in raw:
        raise VpnGateError("Invalid response from am.i.mullvad.net while verifying exit IP.")
    header_bytes, body_bytes = raw.split(b"\r\n\r\n", 1)
    status_line = header_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    if " 200 " not in f" {status_line} ":
        raise VpnGateError(f"Unexpected HTTP status from am.i.mullvad.net: {status_line}")
    body = body_bytes.decode("utf-8", errors="replace").strip()
    return json.loads(body)


def verify_mullvad_exit_ip(
    bind_ip: str,
    timeout: float = 6.0,
    *,
    force_refresh: bool = False,
) -> dict:
    """Confirm outbound traffic bound to bind_ip actually exits via Mullvad.

    Catches Windows Mullvad Split Tunneling exclusions (which override
    source_address socket binding for excluded apps or their child processes).
    """
    now = time.monotonic()
    if not force_refresh:
        cached = _EXIT_IP_CACHE.get(bind_ip)
        if cached and (now - cached[0]) < _EXIT_IP_CACHE_TTL:
            return cached[1]

    try:
        data = _fetch_mullvad_exit_json(bind_ip, timeout=timeout)
    except VpnGateError:
        raise
    except Exception as exc:
        raise VpnGateError(f"Could not verify Mullvad exit IP: {exc}") from exc

    info = {
        "mullvad_exit_ip": bool(data.get("mullvad_exit_ip")),
        "ip": str(data.get("ip", "")),
        "organization": str(data.get("organization", "")),
        "city": str(data.get("city", "")),
        "country": str(data.get("country", "")),
    }
    if not info["mullvad_exit_ip"]:
        raise VpnGateError(
            f"VPN leak detected: traffic is exiting via {info['ip']} ({info['organization']}) "
            "instead of Mullvad. Check Mullvad Split Tunneling settings and launch "
            "IRCBookFetcher.exe directly from Windows Explorer."
        )

    _EXIT_IP_CACHE[bind_ip] = (now, info)
    return info
