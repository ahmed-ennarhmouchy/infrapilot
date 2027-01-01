from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

from .security import clean_text

_ADAPTER_LABELS = ("name", "nom", "الاسم")
_DESCRIPTION_LABELS = ("description", "الوصف")
_STATE_LABELS = ("state", "état", "etat", "الحالة")
_SSID_LABELS = ("ssid",)
_BSSID_LABELS = ("bssid",)
_RADIO_LABELS = ("radio type", "type de radio", "نوع الراديو")
_CHANNEL_LABELS = ("channel", "canal", "القناة")
_SIGNAL_LABELS = ("signal", "الإشارة")
_RECEIVE_LABELS = (
    "receive rate (mbps)", "receive rate", "vitesse de réception (mbps)",
    "vitesse de réception", "vitesse de reception (mbps)",
    "vitesse de reception", "taux de réception (mbps)",
    "taux de réception", "débit de réception (mbps)",
    "débit en réception (mbps)",
)
_TRANSMIT_LABELS = (
    "transmit rate (mbps)", "transmit rate",
    "vitesse de transmission (mbps)", "vitesse de transmission",
    "vitesse d'émission (mbps)", "vitesse d'émission",
    "taux de transmission (mbps)", "taux de transmission",
    "débit de transmission (mbps)", "débit en transmission (mbps)",
)
_PERMISSION_MARKERS = (
    "access is denied", "access denied", "permission denied",
    "accès refusé", "acces refuse", "requires elevation",
    "elevation required", "élévation requise", "run as administrator",
    "en tant qu'administrateur", "administrator privileges",
    "privilèges administrateur", "insufficient privileges",
    "droits insuffisants", "opération nécessite",
    "operation requires", "not authorized", "non autorisé",
    "authentication required", "authentification requise",
    "polkit", "permission", "autorisation requise",
    "0x80070005", "unauthorizedaccess", "accessdenied",
    "permissiondenied", "privilège requis", "privilege requis",
)
_CANCEL_MARKERS = (
    "canceled", "cancelled", "annulé", "annulee", "annulée",
    "operation was canceled", "opération annulée",
    "l'opération a été annulée", "user canceled",
    "dismissed", "authentication was dismissed",
)
_ADAPTER_NAME_RE = re.compile(r"[\w][\w .\-()*]{0,63}")
_CONNECTION_NAME_RE = re.compile(r"[\w][\w .\-()+]{0,127}")


def _valid_adapter_name(value: object) -> bool:
    return isinstance(value, str) and bool(
        _ADAPTER_NAME_RE.fullmatch(value.strip())
    ) and value.strip() == value


def _valid_connection_name(value: object) -> bool:
    return isinstance(value, str) and bool(
        _CONNECTION_NAME_RE.fullmatch(value.strip())
    ) and value.strip() == value


def _clean_wifi(info: dict) -> dict:
    for key, limit in (
        ("ssid", 64), ("adapter", 64), ("description", 120),
        ("state", 40), ("radio", 40), ("bssid", 32),
    ):
        if key in info:
            info[key] = clean_text(info.get(key), limit)
    return info


def _powershell_exe() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or ""
    if not re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9 .\-_()]+", root):
        root = r"C:\Windows"
    return root + r"\System32\WindowsPowerShell\v1.0\powershell.exe"

def _decode_score(text: str) -> int:
    score = 0
    for char in text:
        if char in "éèêëàâùûüçîïôöÉÈÊËÀÂÙÛÜÇÎÏÔÖ":
            score += 3
        elif char in "ÃÂ�":
            score -= 8
        elif ord(char) < 32 and char not in "\r\n\t":
            score -= 10
        elif char in "├┤│─┬┴┼╠╣║═╬‚„†‡ˆ‰‹›":
            score -= 4
        elif ord(char) > 127 and char not in "’‘“”–—°":
            score -= 1
    return score


def _decode(raw: bytes) -> str:
    if not raw:
        return ""
    candidates = []
    for index, encoding in enumerate(("utf-8", "cp850", "cp1252")):
        try:
            text = raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        candidates.append((_decode_score(text) - index, -index, text))
    if not candidates:
        return raw.decode("utf-8", "ignore")
    return max(candidates)[2]


def _run(command: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        result = subprocess.run(
            command, capture_output=True, timeout=timeout, check=False
        )
        raw = (result.stdout or b"") + (result.stderr or b"")
        return result.returncode, _decode(raw)
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def _empty_wifi() -> dict:
    return {
        "connected": False,
        "ssid": "",
        "signal_percent": None,
        "channel": None,
        "radio": "",
        "receive_mbps": None,
        "transmit_mbps": None,
        "adapter": "",
        "state": "",
        "bssid": "",
        "description": "",
    }


def _label_value(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    key, value = line.split(":", 1)
    label = re.sub(r"\s+", " ", key.strip().lower())
    if not label:
        return None
    return label, value.strip()


def _field(fields: dict, labels: tuple[str, ...]) -> str:
    for label in labels:
        value = fields.get(label, "")
        if value:
            return value
    return ""


def _is_connected_state(state: str) -> bool:
    lowered = re.sub(r"\s+", " ", str(state or "").strip().lower())
    if not lowered:
        return False
    if any(marker in lowered for marker in (
        "disconnected", "déconnecté", "deconnecte", "non connecté",
        "non connecte", "غير متصل", "down",
    )):
        return False
    return lowered.startswith((
        "connected", "connecté", "connecte", "متصل", "up",
    ))


def _signal_percent(value: object) -> int | None:
    text = str(value or "").strip()
    match = re.search(r"-?[0-9]{1,6}(?:[.,][0-9]{1,6})?", text)
    if not match:
        return None
    number = float(match.group(0).replace(",", "."))
    if "dbm" in text.lower() or number < 0:
        number = 2 * (number + 100)
    return max(0, min(100, round(number)))


def _channel(value: object) -> int | None:
    match = re.search(r"[0-9]{1,6}", str(value or ""))
    return int(match.group(0)) if match else None


def _rate(value: object) -> float | None:
    match = re.search(r"[0-9]{1,9}(?:[.,][0-9]{1,6})?", str(value or ""))
    if not match:
        return None
    return float(match.group(0).replace(",", "."))


def _interface_blocks(output: str) -> list[dict]:
    blocks = []
    current: dict = {}
    for line in str(output or "").splitlines():
        parsed = _label_value(line)
        if parsed is None:
            continue
        label, value = parsed
        if label in _ADAPTER_LABELS and any(
            key in current for key in _ADAPTER_LABELS
        ):
            blocks.append(current)
            current = {}
        if label not in current:
            current[label] = value
    if current:
        blocks.append(current)
    return blocks


def parse_netsh_wlan(output: str) -> dict:
    blocks = _interface_blocks(output)
    fields = {}
    for block in blocks:
        if _is_connected_state(_field(block, _STATE_LABELS)):
            fields = block
            break
    if not fields:
        for block in blocks:
            if _field(block, _ADAPTER_LABELS) or _field(block, _STATE_LABELS):
                fields = block
                break
    if not fields and blocks:
        fields = blocks[0]
    state = _field(fields, _STATE_LABELS)
    return _clean_wifi({
        "connected": _is_connected_state(state),
        "ssid": _field(fields, _SSID_LABELS),
        "signal_percent": _signal_percent(_field(fields, _SIGNAL_LABELS)),
        "channel": _channel(_field(fields, _CHANNEL_LABELS)),
        "radio": _field(fields, _RADIO_LABELS),
        "receive_mbps": _rate(_field(fields, _RECEIVE_LABELS)),
        "transmit_mbps": _rate(_field(fields, _TRANSMIT_LABELS)),
        "adapter": _field(fields, _ADAPTER_LABELS),
        "state": state,
        "bssid": _field(fields, _BSSID_LABELS),
        "description": _field(fields, _DESCRIPTION_LABELS),
    })


def parse_netsh_networks(output: str, ssid: str) -> dict:
    result = {
        "ssid": clean_text(ssid, 64),
        "signal_percent": None,
        "channel": None,
        "radio": "",
        "bssid": "",
    }
    if not ssid:
        return _clean_wifi(result)
    groups = []
    group = None
    entry = None
    for line in str(output or "").splitlines():
        parsed = _label_value(line)
        if parsed is None:
            continue
        label, value = parsed
        base_label = re.sub(r"\s+[0-9]+$", "", label)
        if base_label == "ssid":
            entry = {}
            group = {"ssid": clean_text(value, 64), "entries": [entry]}
            groups.append(group)
            continue
        if group is None or entry is None:
            continue
        if base_label == "bssid":
            if "bssid" in entry or _field(entry, _SIGNAL_LABELS):
                entry = {}
                group["entries"].append(entry)
            entry["bssid"] = value
            continue
        if label not in entry:
            entry[label] = value
    matched = [item for item in groups if item["ssid"] == ssid]
    if not matched:
        matched = [
            item for item in groups
            if item["ssid"].casefold() == ssid.casefold()
        ]
    best = None
    for item in matched:
        for candidate in item["entries"]:
            parsed_candidate = {
                "ssid": item["ssid"],
                "signal_percent": _signal_percent(
                    _field(candidate, _SIGNAL_LABELS)
                ),
                "channel": _channel(_field(candidate, _CHANNEL_LABELS)),
                "radio": _field(candidate, _RADIO_LABELS),
                "bssid": candidate.get("bssid", ""),
            }
            if best is None or (
                (parsed_candidate["signal_percent"] or -1)
                > (best["signal_percent"] or -1)
            ):
                best = parsed_candidate
    return _clean_wifi(best or result)


def _ci_get(item: dict, *names: str) -> object:
    lowered = {str(key).lower(): value for key, value in item.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _ci_has(item: dict, *names: str) -> bool:
    lowered = {str(key).lower() for key in item}
    return any(name.lower() in lowered for name in names)


def _text(value: object) -> str:
    return "" if value is None else str(value).strip()


def _link_speed_mbps(value: object) -> float | None:
    text = _text(value)
    rate = _rate(text)
    if rate is None:
        return None
    lowered = text.lower()
    if "gbps" in lowered or "gbit" in lowered:
        return rate * 1000
    if "kbps" in lowered or "kbit" in lowered:
        return rate / 1000
    return rate


def _merge_wifi(base: dict, extra: dict) -> dict:
    for key, value in (extra or {}).items():
        if key == "connected":
            disconnected = any(
                marker in str(base.get("state") or "").lower()
                for marker in (
                    "disconnected", "déconnecté", "deconnecte",
                    "non connecté", "down",
                )
            )
            base[key] = bool(base.get(key) or (value and not disconnected))
        elif base.get(key) in (None, "") and value not in (None, ""):
            base[key] = value
    return base


def parse_powershell_wifi(json_text: str, adapter: str = "", _depth: int = 0) -> dict:
    if _depth > 8 or len(str(json_text)) > 262144:
        return {}
    try:
        data = json.loads(json_text)
    except (TypeError, ValueError, RecursionError):
        return {}
    if isinstance(data, dict):
        nested = [
            value for key, value in data.items()
            if str(key).lower() in (
                "adapter", "adapters", "profile", "profiles",
                "interface", "interfaces", "connection", "connections",
            ) and isinstance(value, (dict, list))
        ]
        if nested:
            merged = _empty_wifi()
            merged.pop("signal_percent")
            merged.pop("channel")
            merged.pop("radio")
            merged.pop("transmit_mbps")
            merged.pop("bssid")
            found = False
            for value in nested:
                parsed = parse_powershell_wifi(json.dumps(value), adapter, _depth + 1)
                if parsed:
                    found = True
                    _merge_wifi(merged, parsed)
            return _clean_wifi(merged) if found else {}
    items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    items = [item for item in items if isinstance(item, dict)]
    if not items:
        return {}
    adapter_items = [
        item for item in items
        if _ci_has(item, "InterfaceDescription", "Status", "LinkSpeed")
    ]
    profile_items = [
        item for item in items if _ci_has(item, "InterfaceAlias")
    ]

    def adapter_score(item: dict) -> tuple:
        name = _text(_ci_get(item, "InterfaceAlias")) or _text(
            _ci_get(item, "Name")
        )
        description = _text(_ci_get(item, "InterfaceDescription")).lower()
        return (
            bool(adapter and name.casefold() == adapter.casefold()),
            _is_connected_state(_text(_ci_get(item, "Status"))),
            any(marker in description for marker in (
                "wi-fi", "wifi", "wireless", "802.11", "wlan",
            )),
            bool(_text(_ci_get(item, "LinkSpeed"))),
        )

    chosen_adapter = max(adapter_items, key=adapter_score) if adapter_items else None
    adapter_name = adapter or ""
    state = ""
    description = ""
    link_speed = ""
    if chosen_adapter is not None:
        adapter_name = (
            _text(_ci_get(chosen_adapter, "InterfaceAlias"))
            or _text(_ci_get(chosen_adapter, "Name"))
            or adapter_name
        )
        state = _text(_ci_get(chosen_adapter, "Status"))
        description = _text(_ci_get(chosen_adapter, "InterfaceDescription"))
        link_speed = _text(_ci_get(chosen_adapter, "LinkSpeed"))
    chosen_profile = None
    if adapter_name:
        for item in profile_items:
            if _text(_ci_get(item, "InterfaceAlias")).casefold() == (
                adapter_name.casefold()
            ):
                chosen_profile = item
                break
    elif len(profile_items) == 1:
        chosen_profile = profile_items[0]
    ssid = ""
    if chosen_profile is not None:
        ssid = _text(_ci_get(chosen_profile, "Name"))
        if not adapter_name:
            adapter_name = _text(_ci_get(chosen_profile, "InterfaceAlias"))
    connected = _is_connected_state(state) or bool(chosen_profile and ssid)
    if state.lower() in ("down", "disconnected", "déconnecté"):
        connected = False
    return _clean_wifi({
        "connected": connected,
        "ssid": ssid,
        "adapter": adapter_name,
        "state": state,
        "description": description,
        "link_speed": link_speed,
        "receive_mbps": _link_speed_mbps(link_speed),
    })


def _registry_profile_name() -> str:
    if platform.system() != "Windows":
        return ""
    try:
        import winreg

        path = (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            r"\NetworkList\Profiles"
        )
        candidates = []
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as root:
            index = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, subkey_name) as profile:
                        name = _text(winreg.QueryValueEx(
                            profile, "ProfileName"
                        )[0])
                        try:
                            description = _text(winreg.QueryValueEx(
                                profile, "Description"
                            )[0])
                        except OSError:
                            description = ""
                except OSError:
                    continue
                if name and any(marker in description.lower() for marker in (
                    "wireless", "wi-fi", "wifi", "802.11", "wlan",
                )):
                    candidates.append(name)
        return clean_text(candidates[0], 64) if len(candidates) == 1 else ""
    except Exception:
        return ""


def _merge_networks(info: dict) -> dict:
    if info.get("ssid") and (
        info.get("signal_percent") is None
        or info.get("channel") is None
        or not info.get("radio")
    ):
        _, output = _run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"]
        )
        _merge_wifi(info, parse_netsh_networks(output, info["ssid"]))
    return info


def _split_terse(line: str) -> list[str]:
    parts = re.split(r"(?<!\\):", line)
    return [
        part.replace("\\:", ":").replace("\\\\", "\\").strip()
        for part in parts
    ]


def _linux_wifi_adapter() -> str:
    _, output = _run([
        "nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "dev", "status",
    ])
    for line in output.splitlines():
        parts = _split_terse(line)
        if len(parts) >= 3 and parts[1] == "wifi" and parts[2] == "connected":
            return clean_text(parts[0], 64)
    return ""


def wifi_info() -> dict:
    if platform.system() == "Windows":
        _, output = _run(["netsh", "wlan", "show", "interfaces"])
        info = _merge_wifi(_empty_wifi(), parse_netsh_wlan(output))
        _merge_networks(info)
        if not info.get("adapter") or not info.get("state") or not info.get("ssid"):
            _, adapter_output = _run([
                _powershell_exe(), "-NoProfile", "-Command",
                "Get-NetAdapter -Physical | Where-Object "
                "{$_.InterfaceDescription -match "
                "'Wi-Fi|Wireless|802.11|WLAN'} | Select-Object "
                "Name,InterfaceDescription,Status,LinkSpeed | "
                "ConvertTo-Json",
            ], timeout=20)
            _merge_wifi(
                info,
                parse_powershell_wifi(adapter_output, info.get("adapter", "")),
            )
            profile_output = ""
            if info.get("adapter"):
                _, profile_output = _run([
                    _powershell_exe(), "-NoProfile", "-Command",
                    "Get-NetConnectionProfile | Select-Object "
                    "Name,InterfaceAlias,NetworkCategory | ConvertTo-Json",
                ], timeout=20)
            _merge_wifi(
                info,
                parse_powershell_wifi(profile_output, info.get("adapter", "")),
            )
        if info.get("connected") and not info.get("ssid"):
            profile_name = _registry_profile_name()
            if profile_name:
                info["ssid"] = profile_name
        _merge_networks(info)
        return _clean_wifi(info)
    _, output = _run([
        "nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,CHAN,RATE,BSSID",
        "dev", "wifi",
    ])
    for line in output.splitlines():
        parts = _split_terse(line)
        if len(parts) >= 5 and parts[0] == "yes":
            info = _empty_wifi()
            info.update({
                "connected": True,
                "ssid": parts[1],
                "signal_percent": _signal_percent(parts[2]),
                "channel": _channel(parts[3]),
                "receive_mbps": _rate(parts[4]),
                "adapter": _linux_wifi_adapter(),
                "state": "connected",
                "bssid": parts[5] if len(parts) > 5 else "",
            })
            return _clean_wifi(info)
    info = _empty_wifi()
    info["state"] = "disconnected"
    return _clean_wifi(info)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def ping_stats(host: str, count: int = 5) -> dict:
    try:
        host = str(ipaddress.IPv4Address(str(host).strip()))
    except ValueError:
        if host != "1.1.1.1":
            return {"host": host, "sent": count, "received": 0,
                    "loss_percent": 100, "avg_ms": None, "min_ms": None,
                    "max_ms": None, "jitter_ms": None}
    if platform.system() == "Windows":
        command = ["ping", "-n", str(count), "-w", "1000", host]
    else:
        command = ["ping", "-c", str(count), "-W", "1", host]
    _, output = _run(command, timeout=count + 5)
    times = [float(value) for value in re.findall(r"(?:time|temps)[=<]([[0-9].]+)\s*ms", output, re.IGNORECASE)]
    received = min(len(times), count)
    return {
        "host": host,
        "sent": count,
        "received": received,
        "loss_percent": round((count - received) / count * 100) if count else 0,
        "avg_ms": round(sum(times) / len(times), 1) if times else None,
        "min_ms": min(times) if times else None,
        "max_ms": max(times) if times else None,
        "jitter_ms": round(max(times) - min(times), 1) if len(times) > 1 else None,
    }


def download_mbps(size_bytes: int = 10_000_000) -> float | None:
    url = f"https://speed.cloudflare.com/__down?bytes={size_bytes}"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "InfraPilot"})
        start = time.monotonic()
        total = 0
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=20) as response:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > size_bytes * 2:
                    break
        elapsed = time.monotonic() - start
        return round(total * 8 / elapsed / 1_000_000, 1) if elapsed > 0 else None
    except Exception:
        return None


def upload_mbps(size_bytes: int = 2_000_000) -> float | None:
    url = "https://speed.cloudflare.com/__up"
    try:
        request = urllib.request.Request(
            url, data=b"x" * size_bytes, method="POST",
            headers={"User-Agent": "InfraPilot", "Content-Type": "text/plain"},
        )
        start = time.monotonic()
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=20) as response:
            response.read(65536)
        elapsed = time.monotonic() - start
        return round(size_bytes * 8 / elapsed / 1_000_000, 1) if elapsed > 0 else None
    except Exception:
        return None


def diagnose(wifi: dict, gateway_ping: dict, internet_ping: dict,
             download: float | None, upload: float | None) -> list[dict]:
    problems = []
    signal = wifi.get("signal_percent")
    if wifi.get("connected") and signal is not None and signal < 50:
        problems.append({
            "level": "warning",
            "title": f"Signal Wi-Fi faible ({signal} %)",
            "solution": "Rapprocher l'appareil du routeur, éviter les murs, ou utiliser la bande 2,4 GHz plus loin.",
            "fix": None,
        })
    if gateway_ping.get("loss_percent", 0) > 0 or (gateway_ping.get("avg_ms") or 0) > 50:
        problems.append({
            "level": "warning",
            "title": "Lien local instable vers le routeur",
            "solution": "Redémarrer la carte Wi-Fi, puis rapprocher l'appareil si le problème continue.",
            "fix": "restart_adapter",
        })
    if internet_ping.get("loss_percent", 0) > 0:
        problems.append({
            "level": "critical",
            "title": "Perte de paquets vers Internet",
            "solution": "Vider le cache DNS et renouveler l'adresse IP; si cela continue, redémarrer le routeur.",
            "fix": "flush_dns",
        })
    if download is not None and download < 5:
        problems.append({
            "level": "warning",
            "title": f"Débit descendant faible ({download} Mbps)",
            "solution": "Tester près du routeur; si le débit reste faible, vérifier l'abonnement et redémarrer le routeur.",
            "fix": None,
        })
    if download is None:
        problems.append({
            "level": "critical",
            "title": "Test de débit impossible",
            "solution": "Vider le cache DNS puis renouveler l'adresse IP.",
            "fix": "flush_dns",
        })
    if not problems:
        problems.append({
            "level": "ok",
            "title": "Connexion saine",
            "solution": "Aucun problème détecté: signal, latence et débit sont corrects.",
            "fix": None,
        })
    return problems


def run_diagnostic() -> dict:
    from .collector import _gateway

    gateway = _gateway() or ""
    wifi = wifi_info()
    gateway_ping = ping_stats(gateway) if gateway else {"host": "", "loss_percent": 100, "avg_ms": None}
    internet_ping = ping_stats("1.1.1.1")
    download = download_mbps()
    upload = upload_mbps()
    return {
        "tested_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "wifi": wifi,
        "gateway": gateway,
        "gateway_ping": gateway_ping,
        "internet_ping": internet_ping,
        "download_mbps": download,
        "upload_mbps": upload,
        "problems": diagnose(wifi, gateway_ping, internet_ping, download, upload),
    }


def _fix_result(action: str, ok: bool, output: object, state: str) -> dict:
    text = clean_text(output, 500)
    if not text:
        text = "Opération effectuée." if ok else "Opération impossible."
    return {"ok": ok, "action": action, "output": text, "state": state}


def _permission_denied(output: object) -> bool:
    lowered = str(output or "").lower()
    return any(marker in lowered for marker in _PERMISSION_MARKERS)


def _elevation_cancelled(code: int, output: object) -> bool:
    lowered = str(output or "").lower()
    return code in (1223, 126, 127) or any(
        marker in lowered for marker in _CANCEL_MARKERS
    )


def _is_elevated() -> bool:
    if platform.system() == "Windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def _run_elevated_windows(inner: str) -> tuple[int, str]:
    escaped = inner.replace("'", "''")
    exe = _powershell_exe().replace("'", "''")
    script = (
        "try { $p = Start-Process '" + exe + "' -Verb RunAs -Wait "
        "-PassThru -ArgumentList '-NoProfile','-Command','"
        + escaped
        + "'; exit $p.ExitCode } catch { Write-Error $_; exit 1223 }"
    )
    return _run(
        [_powershell_exe(), "-NoProfile", "-Command", script], timeout=90
    )


def _windows_fix(action: str, command: list[str], inner: str,
                 timeout: int = 30) -> dict:
    code, output = _run(command, timeout=timeout)
    if code == 0:
        return _fix_result(action, True, output, "ok")
    if _is_elevated() or not _permission_denied(output):
        return _fix_result(action, False, output, "failed")
    elevated_code, elevated_output = _run_elevated_windows(inner)
    if elevated_code == 0:
        return _fix_result(
            action, True,
            elevated_output
            or "Opération effectuée après confirmation Windows (UAC).",
            "ok",
        )
    if _elevation_cancelled(elevated_code, elevated_output):
        return _fix_result(
            action, False, "Confirmation Windows requise (UAC)",
            "elevation_required",
        )
    return _fix_result(
        action, False, elevated_output or output, "failed"
    )


def _linux_pkexec(command: list[str]) -> tuple[int, str] | None:
    if not shutil.which("pkexec"):
        return None
    return _run(["pkexec", *command], timeout=90)


def _linux_elevation_result(action: str, result: tuple[int, str] | None,
                            fallback_output: str) -> dict:
    if result is None:
        return _fix_result(
            action, False,
            "Confirmation administrateur requise (pkexec introuvable)",
            "elevation_required",
        )
    code, output = result
    if code == 0:
        return _fix_result(action, True, output, "ok")
    if _elevation_cancelled(code, output):
        return _fix_result(
            action, False,
            "Confirmation administrateur requise (pkexec)",
            "elevation_required",
        )
    return _fix_result(action, False, output or fallback_output, "failed")


def _linux_renew_ip(action: str) -> dict:
    if not shutil.which("nmcli"):
        return _fix_result(
            action, False, "nmcli introuvable sur ce système", "failed"
        )
    _, output = _run([
        "nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active",
    ])
    connections = []
    for line in output.splitlines():
        parts = _split_terse(line)
        if len(parts) >= 2 and any(marker in parts[1].lower() for marker in (
            "wifi", "wireless", "802-11", "ethernet", "802-3",
        )):
            connections.append(parts)
    connections.sort(
        key=lambda parts: 0 if any(
            marker in parts[1].lower()
            for marker in ("wifi", "wireless", "802-11")
        ) else 1
    )
    if not connections:
        return _fix_result(
            action, False, "Aucune connexion active à renouveler", "failed"
        )
    command = ["nmcli", "connection", "up", "id", connections[0][0]]
    code, output = _run(command, timeout=30)
    if code == 0:
        return _fix_result(action, True, output, "ok")
    if _permission_denied(output):
        if not _valid_connection_name(connections[0][0]):
            return _fix_result(
                action, False,
                "Nom de connexion refusé pour l'élévation",
                "failed",
            )
        return _linux_elevation_result(
            action, _linux_pkexec(command), output
        )
    return _fix_result(action, False, output, "failed")


def _linux_radio(action: str, state: str) -> dict | None:
    code, output = _run(["nmcli", "radio", "wifi", state], timeout=15)
    if code == 0:
        return None
    if _permission_denied(output):
        result = _linux_elevation_result(
            action,
            _linux_pkexec(["nmcli", "radio", "wifi", state]),
            output,
        )
        return None if result["ok"] else result
    return _fix_result(action, False, output, "failed")


def _linux_restart_adapter(action: str) -> dict:
    if not shutil.which("nmcli"):
        return _fix_result(
            action, False, "nmcli introuvable sur ce système", "failed"
        )
    failure = _linux_radio(action, "off")
    if failure is not None:
        _run(["nmcli", "radio", "wifi", "on"], timeout=15)
        return failure
    time.sleep(2)
    failure = _linux_radio(action, "on")
    if failure is not None:
        return failure
    return _fix_result(action, True, "", "ok")

def apply_fix(action: str) -> dict:
    system = platform.system()
    if action == "flush_dns":
        if system == "Windows":
            code, output = _run(["ipconfig", "/flushdns"])
        else:
            code, output = _run(["resolvectl", "flush-caches"])
            if code != 0:
                code, output = _run(["systemd-resolve", "--flush-caches"])
        return _fix_result(
            action, code == 0, output, "ok" if code == 0 else "failed"
        )
    if action == "renew_ip":
        if system == "Windows":
            return _windows_fix(
                action, ["ipconfig", "/renew"], "ipconfig /renew"
            )
        return _linux_renew_ip(action)
    if action == "restart_adapter":
        if system == "Windows":
            adapter = wifi_info().get("adapter") or "Wi-Fi"
            if not _valid_adapter_name(adapter):
                return _fix_result(
                    action, False, "Nom de carte refusé", "failed"
                )
            escaped = adapter.replace("*", "`*")
            inner = f"Restart-NetAdapter -Name '{escaped}' -Confirm:$false"
            return _windows_fix(
                action,
                [_powershell_exe(), "-NoProfile", "-Command", inner],
                inner,
            )
        return _linux_restart_adapter(action)
    return _fix_result(action, False, "Action inconnue", "failed")
