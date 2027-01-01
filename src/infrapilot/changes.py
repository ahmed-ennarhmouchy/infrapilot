from __future__ import annotations


def _event(kind: str, detail: str) -> dict:
    return {"kind": kind, "detail": detail}


def _ports(snapshot: dict) -> set[tuple[str, int]]:
    return {
        (p["protocol"], p["port"])
        for p in snapshot.get("ports", [])
        if p["port"] < 49152
    }


def detect_changes(previous: dict, current: dict) -> list[dict]:
    events: list[dict] = []
    old_net = previous.get("network", {})
    new_net = current.get("network", {})

    if old_net.get("local_ips") != new_net.get("local_ips"):
        events.append(_event(
            "ip_locale",
            f"IP locale : {', '.join(old_net.get('local_ips') or []) or '—'}"
            f" → {', '.join(new_net.get('local_ips') or []) or '—'}",
        ))
    if old_net.get("gateway") != new_net.get("gateway"):
        events.append(_event(
            "passerelle",
            f"Passerelle : {old_net.get('gateway') or '—'} → {new_net.get('gateway') or '—'}",
        ))
    if old_net.get("dns_servers") != new_net.get("dns_servers"):
        events.append(_event(
            "dns",
            f"Serveurs DNS : {', '.join(old_net.get('dns_servers') or []) or '—'}"
            f" → {', '.join(new_net.get('dns_servers') or []) or '—'}",
        ))
    old_public = (old_net.get("public_ip") or {}).get("address")
    new_public = (new_net.get("public_ip") or {}).get("address")
    if old_public and new_public and old_public != new_public:
        events.append(_event("ip_publique", f"IP publique : {old_public} → {new_public}"))

    old_devices = {d.get("mac") for d in old_net.get("devices", []) if d.get("mac")}
    for device in new_net.get("devices", []):
        if device.get("mac") and device["mac"] not in old_devices:
            events.append(_event(
                "nouvel_appareil",
                f"Nouvel appareil sur le réseau : {device.get('ip', '—')} ({device['mac']})",
            ))

    for protocol, port in sorted(_ports(current) - _ports(previous)):
        events.append(_event("port_ouvert", f"Nouveau port en écoute : {port}/{protocol}"))
    for protocol, port in sorted(_ports(previous) - _ports(current)):
        events.append(_event("port_ferme", f"Port fermé : {port}/{protocol}"))

    old_firewall = previous.get("firewall", {}).get("status")
    new_firewall = current.get("firewall", {}).get("status")
    if old_firewall != new_firewall and "unknown" not in (old_firewall, new_firewall):
        events.append(_event(
            "pare_feu", f"Pare-feu : {old_firewall} → {new_firewall}"
        ))

    old_targets = {t.get("name"): t.get("ok") for t in previous.get("targets", [])}
    for target in current.get("targets", []):
        name = target.get("name")
        if name in old_targets and old_targets[name] != target.get("ok"):
            state = "en ligne" if target.get("ok") else "hors ligne"
            events.append(_event("service", f"{name} est passé {state}"))

    return events
