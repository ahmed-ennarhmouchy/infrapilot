from __future__ import annotations

import html

from .security import CONTROL_RE


def _gb(value: int | float | None) -> str:
    if not value:
        return "—"
    return f"{value / 1024**3:.1f} Go"


def _esc(value: object) -> str:
    return html.escape(CONTROL_RE.sub("", str(value)))


def render_report(snapshot: dict, audit_result: dict) -> str:
    alerts = audit_result["alerts"]
    alert_rows = "".join(
        f"<tr><td class='sev-{_esc(a['severity'])}'>{_esc(a['severity'])}</td>"
        f"<td><strong>{_esc(a['title'])}</strong><br>{_esc(a['detail'])}</td>"
        f"<td>{_esc(a['recommendation'])}</td></tr>"
        for a in alerts
    ) or "<tr><td colspan='3'>Aucune alerte.</td></tr>"
    disk_rows = "".join(
        f"<tr><td>{_esc(d['mount'])}</td><td>{_gb(d['used'])} / {_gb(d['total'])}</td>"
        f"<td>{d['percent']:.1f} %</td></tr>"
        for d in snapshot.get("disks", [])
    )
    unique_ports = {
        (p["protocol"], p["port"]): p
        for p in snapshot.get("ports", [])
        if p["port"] < 49152
    }
    port_list = ", ".join(
        f"{p['port']}/{p['protocol']}" + (f" ({p['service']})" if p.get("service") else "")
        for p in sorted(unique_ports.values(), key=lambda p: p["port"])
    ) or "aucun port en écoute détecté"
    recommendations = "".join(
        f"<li>{_esc(item)}</li>" for item in audit_result["recommendations"]
    )
    network = snapshot.get("network", {})
    memory = snapshot.get("memory", {})
    cpu = snapshot.get("cpu", {})
    cpu_text = f"{cpu['percent']:.0f} %" if cpu.get("percent") is not None else "non mesuré"

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Rapport InfraPilot — {_esc(snapshot['hostname'])}</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:40px;color:#14213d}}
h1{{margin-bottom:4px}} .muted{{color:#5b6b82}}
.score{{display:inline-block;background:#0b2545;color:#fff;border-radius:12px;
padding:14px 20px;font-size:28px;font-weight:700}}
table{{border-collapse:collapse;width:100%;margin:14px 0}}
th,td{{border:1px solid #d7dee8;padding:9px;text-align:left;vertical-align:top}}
th{{background:#eef3f9}} .sev-critical{{color:#b00020;font-weight:700}}
.sev-warning{{color:#b26a00;font-weight:700}} .sev-info{{color:#5b6b82}}
@media print{{body{{margin:18px}}}}
</style></head><body>
<h1>Rapport d'audit InfraPilot</h1>
<p class="muted">{_esc(snapshot['hostname'])} · {_esc(snapshot['os']['system'])}
{_esc(snapshot['os']['release'])} · {_esc(snapshot['generated_at'].replace('T', ' ')[:19])}</p>
<p><span class="score">{_esc(audit_result['score'])}/100</span>
<strong>{_esc(audit_result['label'])}</strong></p>
<h2>Résumé</h2>
<table>
<tr><th>CPU</th><td>{cpu_text} ({_esc(cpu.get('count', 0))} cœurs)</td></tr>
<tr><th>Mémoire</th><td>{_gb(memory.get('used'))} / {_gb(memory.get('total'))}
({memory.get('percent', 0):.0f} %)</td></tr>
<tr><th>IP locale</th><td>{_esc(', '.join(network.get('local_ips') or []) or '—')}</td></tr>
<tr><th>IP publique</th><td>{_esc((network.get('public_ip') or {}).get('address') or '—')}</td></tr>
<tr><th>Passerelle</th><td>{_esc(network.get('gateway') or 'non détectée')}</td></tr>
<tr><th>Serveurs DNS</th><td>{_esc(', '.join(network.get('dns_servers') or []) or '—')}</td></tr>
<tr><th>Appareils du réseau</th><td>{len(network.get('devices') or [])}</td></tr>
<tr><th>DNS</th><td>{'OK' if network.get('dns', {}).get('ok') else 'ÉCHEC'}</td></tr>
<tr><th>Internet</th><td>{'OK' if network.get('internet', {}).get('ok') else 'NON CONFIRMÉ'}</td></tr>
<tr><th>Pare-feu</th><td>{_esc(snapshot.get('firewall', {}).get('detail', '—'))}</td></tr>
<tr><th>Ports en écoute</th><td>{_esc(port_list)}</td></tr>
</table>
<h2>Disques</h2>
<table><tr><th>Volume</th><th>Utilisé</th><th>Occupation</th></tr>{disk_rows}</table>
<h2>Alertes</h2>
<table><tr><th>Niveau</th><th>Problème</th><th>Action recommandée</th></tr>{alert_rows}</table>
<h2>Recommandations</h2><ul>{recommendations}</ul>
</body></html>"""
