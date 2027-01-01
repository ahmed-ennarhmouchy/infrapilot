from __future__ import annotations

from datetime import datetime


RISKY_PORTS = {
    21: ("FTP", 12, "Remplacer FTP par SFTP/FTPS : les identifiants circulent en clair."),
    23: ("Telnet", 20, "Désactiver Telnet et utiliser SSH : tout circule en clair."),
    445: ("SMB", 10, "Limiter SMB au réseau local de confiance, jamais exposé à Internet."),
    1433: ("SQL Server", 12, "Limiter la base de données aux serveurs applicatifs autorisés."),
    3306: ("MySQL", 12, "Limiter MySQL aux serveurs applicatifs autorisés."),
    3389: ("RDP", 10, "Limiter RDP au réseau local, authentification forte, jamais exposé directement."),
    5432: ("PostgreSQL", 12, "Limiter PostgreSQL aux serveurs applicatifs autorisés."),
    6379: ("Redis", 12, "Redis ne doit pas écouter sur toutes les interfaces sans authentification."),
    27017: ("MongoDB", 12, "Limiter MongoDB aux serveurs applicatifs autorisés."),
}

EXPOSED_ADDRESSES = {"0.0.0.0", "::", "*", ""}


def _alert(severity: str, title: str, detail: str, recommendation: str, points: int) -> dict:
    return {
        "severity": severity,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "points": points,
    }


def _disk_days_left(history: list[dict] | None) -> float | None:
    points = []
    for item in history or []:
        if item.get("disk_max_percent") is None:
            continue
        try:
            moment = datetime.fromisoformat(item["created_at"])
        except (KeyError, ValueError):
            continue
        points.append((moment.timestamp(), item["disk_max_percent"]))
    if len(points) < 5:
        return None
    span_days = (points[-1][0] - points[0][0]) / 86400
    if span_days < 1:
        return None
    count = len(points)
    mean_x = sum(p[0] for p in points) / count
    mean_y = sum(p[1] for p in points) / count
    denominator = sum((p[0] - mean_x) ** 2 for p in points)
    if denominator == 0:
        return None
    slope_per_day = (
        sum((p[0] - mean_x) * (p[1] - mean_y) for p in points) / denominator * 86400
    )
    if slope_per_day <= 0.05:
        return None
    current = points[-1][1]
    if current >= 95:
        return 0.0
    return (95 - current) / slope_per_day


def audit(snapshot: dict, history: list[dict] | None = None) -> dict:
    alerts: list[dict] = []

    for disk in snapshot.get("disks", []):
        percent = disk["percent"]
        if percent >= 95:
            alerts.append(_alert(
                "critical", f"Disque {disk['mount']} presque plein",
                f"{percent:.0f} % utilisé : risque d'arrêt des services et des journaux.",
                "Libérer de l'espace ou étendre le volume, puis vérifier les sauvegardes.", 25))
        elif percent >= 85:
            alerts.append(_alert(
                "warning", f"Disque {disk['mount']} à surveiller",
                f"{percent:.0f} % utilisé.",
                "Planifier un nettoyage ou une extension avant saturation.", 12))

    memory_percent = snapshot.get("memory", {}).get("percent", 0)
    if memory_percent >= 95:
        alerts.append(_alert(
            "critical", "Mémoire saturée", f"RAM utilisée à {memory_percent:.0f} %.",
            "Identifier le processus gourmand et envisager plus de RAM ou un redémarrage planifié.", 20))
    elif memory_percent >= 90:
        alerts.append(_alert(
            "warning", "Mémoire élevée", f"RAM utilisée à {memory_percent:.0f} %.",
            "Surveiller les processus et la tendance dans l'historique.", 10))

    cpu_percent = snapshot.get("cpu", {}).get("percent")
    if cpu_percent is not None and cpu_percent >= 95:
        alerts.append(_alert(
            "warning", "CPU saturé", f"Processeur utilisé à {cpu_percent:.0f} %.",
            "Vérifier quel processus consomme le CPU et si c'est un pic ou une tendance.", 10))

    network = snapshot.get("network", {})
    if not network.get("dns", {}).get("ok", True):
        alerts.append(_alert(
            "critical", "Résolution DNS en échec",
            "Les noms de domaine ne se résolvent pas : les services par nom vont échouer.",
            "Vérifier le serveur DNS configuré et la passerelle par défaut.", 15))
    if not network.get("internet", {}).get("ok", True):
        alerts.append(_alert(
            "warning", "Accès Internet non confirmé",
            "La connexion TCP de test vers l'extérieur a échoué.",
            "Vérifier passerelle, pare-feu sortant et liaison du fournisseur.", 10))

    down_targets = [t for t in snapshot.get("targets", []) if not t.get("ok")]
    for target in down_targets[:5]:
        alerts.append(_alert(
            "critical", f"Service injoignable : {target['name']}",
            f"{target['host']}:{target['port']} ne répond pas.",
            "Vérifier que le service est démarré et que le pare-feu autorise le port.", 8))

    seen_risky: set[int] = set()
    for port in snapshot.get("ports", []):
        number = port["port"]
        if number in RISKY_PORTS and number not in seen_risky:
            if str(port.get("address", "")) in EXPOSED_ADDRESSES:
                seen_risky.add(number)
                name, points, recommendation = RISKY_PORTS[number]
                alerts.append(_alert(
                    "warning", f"Port sensible exposé : {name} ({number})",
                    "Le service écoute sur toutes les interfaces de la machine.",
                    recommendation, points))

    firewall = snapshot.get("firewall", {})
    if firewall.get("status") == "inactive":
        alerts.append(_alert(
            "critical", "Pare-feu inactif", firewall.get("detail", ""),
            "Activer le pare-feu local et n'autoriser que les ports nécessaires.", 15))
    elif firewall.get("status") == "unknown":
        alerts.append(_alert(
            "info", "Pare-feu non vérifié", firewall.get("detail", ""),
            "Relancer avec les droits nécessaires pour confirmer l'état du pare-feu.", 0))

    days_left = _disk_days_left(history)
    disk_max = max((d["percent"] for d in snapshot.get("disks", [])), default=0)
    if days_left is not None and days_left < 30 and disk_max < 85:
        alerts.append(_alert(
            "warning", "Disque bientôt plein (prévision)",
            f"Au rythme actuel, le disque atteindra 95 % dans environ {days_left:.0f} jours.",
            "Nettoyer ou étendre le volume avant saturation.", 8))

    updates = snapshot.get("updates") or {}
    os_updates = updates.get("os_updates") or {}
    if os_updates.get("security_count"):
        alerts.append(_alert(
            "warning", "Mises à jour de sécurité en attente",
            f"{os_updates['security_count']} mise(s) à jour de sécurité non installée(s).",
            "Installer les mises à jour de sécurité dès que possible.", 12))
    elif os_updates.get("count"):
        alerts.append(_alert(
            "info", "Mises à jour disponibles",
            f"{os_updates['count']} mise(s) à jour du système en attente.",
            "Planifier l'installation lors de la prochaine fenêtre de maintenance.", 0))
    if updates.get("reboot_pending"):
        alerts.append(_alert(
            "warning", "Redémarrage en attente",
            "Des mises à jour installées attendent un redémarrage pour être actives.",
            "Redémarrer la machine lors d'une fenêtre calme.", 5))
    defender = updates.get("defender") or {}
    if defender.get("real_time_protection") is False:
        alerts.append(_alert(
            "critical", "Protection en temps réel désactivée",
            "Microsoft Defender ne protège plus la machine en temps réel.",
            "Réactiver la protection en temps réel immédiatement.", 20))
    signature_age = defender.get("signature_age_days")
    if signature_age is not None and signature_age > 7:
        alerts.append(_alert(
            "warning", "Signatures antivirus anciennes",
            f"Dernière mise à jour des signatures il y a {signature_age} jours.",
            "Mettre à jour les signatures de l'antivirus.", 10))

    score = max(0, 100 - sum(alert["points"] for alert in alerts))
    if score >= 90:
        label = "Excellent"
    elif score >= 75:
        label = "Bon"
    elif score >= 50:
        label = "À surveiller"
    else:
        label = "Critique"

    order = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (order.get(a["severity"], 3), -a["points"]))
    recommendations = list(dict.fromkeys(a["recommendation"] for a in alerts if a["points"] > 0))
    if not recommendations:
        recommendations = ["Aucune action urgente : continuer la supervision et les sauvegardes régulières."]

    return {"score": score, "label": label, "alerts": alerts, "recommendations": recommendations}
