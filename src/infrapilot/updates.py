from __future__ import annotations

import json
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def _run(command: list[str], timeout: float = 30.0) -> tuple[int, str]:
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        return result.returncode, result.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def parse_apt_upgradable(output: str) -> dict:
    lines = [line for line in output.splitlines() if "/" in line and "upgradable" in line]
    security = [line for line in lines if "-security" in line]
    return {"count": len(lines), "security_count": len(security)}


def parse_dnf_check_update(output: str) -> dict:
    lines = [
        line for line in output.splitlines()
        if line.strip() and not line.startswith(("Last metadata", "Obsoleting"))
        and len(line.split()) >= 3
    ]
    return {"count": len(lines), "security_count": None}


def _windows_updates() -> dict:
    script = (
        "$s = New-Object -ComObject Microsoft.Update.Session; "
        "$r = $s.CreateUpdateSearcher().Search('IsInstalled=0 and Type=''Software'''); "
        "$r.Updates.Count"
    )
    code, output = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=90
    )
    count = output.strip()
    if code == 0 and count.isdigit():
        return {"status": "ok", "count": int(count), "security_count": None}
    return {"status": "unknown", "count": None, "security_count": None}


def _windows_reboot_pending() -> bool | None:
    script = (
        "(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
        "Component Based Servicing\\RebootPending') -or "
        "(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
        "WindowsUpdate\\Auto Update\\RebootRequired')"
    )
    code, output = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=20
    )
    value = output.strip().lower()
    if code == 0 and value in ("true", "false"):
        return value == "true"
    return None


def _windows_defender() -> dict:
    script = (
        "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, "
        "AntivirusSignatureLastUpdated | ConvertTo-Json"
    )
    code, output = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=20
    )
    if code != 0:
        return {"real_time_protection": None, "signature_age_days": None}
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return {"real_time_protection": None, "signature_age_days": None}
    age = None
    updated = data.get("AntivirusSignatureLastUpdated")
    if updated:
        try:
            moment = datetime.fromisoformat(str(updated).replace("Z", "+00:00"))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            age = max((datetime.now(timezone.utc) - moment).days, 0)
        except ValueError:
            age = None
    return {
        "real_time_protection": data.get("RealTimeProtectionEnabled"),
        "signature_age_days": age,
    }


def _linux_updates() -> dict:
    if shutil.which("apt"):
        code, output = _run(["apt", "list", "--upgradable"], timeout=60)
        if code == 0:
            return {"status": "ok", **parse_apt_upgradable(output)}
    if shutil.which("dnf"):
        code, output = _run(["dnf", "check-update", "-q"], timeout=90)
        if code in (0, 100):
            return {"status": "ok", **parse_dnf_check_update(output)}
    return {"status": "unknown", "count": None, "security_count": None}


def check_updates() -> dict:
    system = platform.system()
    result = {
        "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "os_updates": {"status": "unknown", "count": None, "security_count": None},
        "reboot_pending": None,
        "defender": {"real_time_protection": None, "signature_age_days": None},
    }
    if system == "Windows":
        result["os_updates"] = _windows_updates()
        result["reboot_pending"] = _windows_reboot_pending()
        result["defender"] = _windows_defender()
    elif system == "Linux":
        result["os_updates"] = _linux_updates()
        result["reboot_pending"] = Path("/var/run/reboot-required").exists()
    return result
