from __future__ import annotations

import ipaddress
import json
import time
import urllib.parse
import urllib.request

from .audit import audit
from .collector import collect
from .security import clean_text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_report(server: str, token: str, targets: list[dict],
                public_ip: bool = True, allow_http: bool = False) -> dict:
    if urllib.parse.urlparse(server).scheme not in ("http", "https"):
        raise ValueError("server: http/https requis")
    if _http_warning(server) and not allow_http:
        raise ValueError(
            "serveur agent en http non local refuse : utilisez https "
            "ou --allow-http en connaissance de cause")
    snapshot = collect(targets, public_ip=public_ip)
    result = audit(snapshot)
    body = json.dumps({"snapshot": snapshot, "audit": result}).encode()
    request = urllib.request.Request(
        server.rstrip("/") + "/api/agent/report",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=15) as response:
        return json.loads(response.read(65536).decode())


def _http_warning(server: str) -> str:
    parsed = urllib.parse.urlparse(str(server or ""))
    if parsed.scheme != "http":
        return ""
    host = (parsed.hostname or "").lower()
    if host in ("localhost",) or host.endswith(".localhost"):
        return ""
    try:
        if ipaddress.ip_address(host).is_loopback:
            return ""
    except ValueError:
        pass
    return (
        "Avertissement : serveur agent en http non local, "
        "le jeton circule en clair ; préférez https."
    )


def run_agent(server: str, token: str, targets: list[dict],
              interval: int = 60, public_ip: bool = True,
              allow_http: bool = False) -> None:
    warning = _http_warning(server)
    if warning and not allow_http:
        raise ValueError(
            "serveur agent en http non local refuse : utilisez https "
            "ou --allow-http en connaissance de cause")
    if warning:
        print(warning)
    print(f"Agent InfraPilot → {clean_text(server, 200)} "
          f"(toutes les {interval} s, Ctrl+C pour arrêter)")
    while True:
        try:
            reply = send_report(server, token, targets, public_ip=public_ip,
                                allow_http=allow_http)
            print(f"Rapport envoyé : {clean_text(reply.get('hostname'), 64)} "
                  f"score {clean_text(reply.get('score'), 10)}/100")
        except Exception as exc:
            print(f"Échec d'envoi : {clean_text(exc, 200)}")
        time.sleep(max(interval, 5))
