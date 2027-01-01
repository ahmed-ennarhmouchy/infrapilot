from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

from . import __version__
from .agent import run_agent
from .audit import audit
from .collector import collect
from .report import render_report
from .changes import detect_changes
from .identify import identify
from .scan import scan_changes, scan_network
from .server import serve
from .storage import Storage
from .security import clean_text
from .updates import check_updates


_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


def _valid_target_host(value: object) -> bool:
    if not isinstance(value, str):
        return False
    host = value.strip()
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", host):
        return False
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > 253:
        return False
    return all(
        _HOST_LABEL_RE.fullmatch(label) for label in name.split(".")
    )


def _agent_token(cli_token: str, environ=None) -> str:
    if cli_token:
        return cli_token
    source = os.environ if environ is None else environ
    return source.get("INFRAPILOT_AGENT_TOKEN", "") or ""


def load_config_full(config_path: str | None) -> tuple[list[dict], bool, str, dict]:
    if not config_path:
        default = Path("config.json")
        if not default.exists():
            return [], True, "", {}
        config_path = str(default)
    raw = Path(config_path).read_bytes()
    if len(raw) > 262144:
        raise ValueError(f"Configuration trop grande dans {config_path}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(
            f"Configuration illisible dans {config_path}"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(f"Configuration invalide dans {config_path}")
    targets = data.get("targets", [])
    if not isinstance(targets, list) or len(targets) > 64:
        raise ValueError(f"Cibles invalides dans {config_path}")
    cleaned = []
    for target in targets:
        if not isinstance(target, dict):
            raise ValueError(f"Cible invalide dans {config_path}")
        host, port = target.get("host"), target.get("port")
        name = target.get("name", "")
        if not _valid_target_host(host) \
                or isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535 or not isinstance(name, str):
            raise ValueError(f"Cible invalide dans {config_path}")
        cleaned.append({
            "name": clean_text(name, 80) or clean_text(host, 80),
            "host": host.strip(),
            "port": port,
        })
    public_ip = data.get("public_ip", True)
    token = data.get("agent_token") or ""
    if not isinstance(public_ip, bool) or not isinstance(token, str):
        raise ValueError(f"Configuration invalide dans {config_path}")
    binding = data.get("session_binding", "strict")
    if binding not in ("strict", "off"):
        raise ValueError(f"session_binding invalide dans {config_path}")
    allow_uv = data.get("allow_uv_preferred", False)
    if not isinstance(allow_uv, bool):
        raise ValueError(f"allow_uv_preferred invalide dans {config_path}")
    options = {"session_binding": binding,
               "allow_uv_preferred": allow_uv}
    if token:
        print(
            "Avertissement : agent_token présent dans le fichier de "
            "configuration ; protégez ce fichier (chmod 600).",
            file=sys.stderr,
        )
    if os.name != "nt":
        try:
            mode = Path(config_path).stat().st_mode
        except OSError:
            mode = 0
        if mode & 0o077:
            print(
                "Avertissement : fichier de configuration lisible par "
                "le groupe ou les autres ; chmod 600 recommandé.",
                file=sys.stderr,
            )
    return cleaned, public_ip, token, options


def load_config(config_path: str | None) -> tuple[list[dict], bool, str]:
    targets, public_ip, token, _ = load_config_full(config_path)
    return targets, public_ip, token


def _print_summary(snapshot: dict, result: dict) -> None:
    os_info = snapshot.get("os") or {}
    print(f"Machine : {clean_text(snapshot.get('hostname'), 64)} "
          f"({clean_text(os_info.get('system'), 40)} "
          f"{clean_text(os_info.get('release'), 40)})")
    print(f"Score   : {clean_text(result.get('score'), 10)}/100 — "
          f"{clean_text(result.get('label'), 80)}")
    cpu = (snapshot.get("cpu") or {}).get("percent")
    memory = (snapshot.get("memory") or {}).get("percent") or 0
    print(f"CPU     : {cpu if cpu is not None else '—'} %   "
          f"RAM : {memory:.0f} %")
    network = snapshot.get("network") or {}
    local_ips = ", ".join(
        clean_text(ip, 45) for ip in network.get("local_ips") or []
    )
    public = clean_text(
        (network.get("public_ip") or {}).get("address"), 45
    )
    print(f"IP      : {local_ips or '—'}   Publique : {public or '—'}")
    dns_servers = ", ".join(
        clean_text(ip, 45) for ip in network.get("dns_servers") or []
    )
    dns_ok = (network.get("dns") or {}).get("ok")
    print(f"DNS     : {dns_servers or '—'} "
          f"({'OK' if dns_ok else 'ÉCHEC'})   "
          f"Passerelle : {clean_text(network.get('gateway'), 45) or 'non détectée'}   "
          f"Appareils : {len(network.get('devices') or [])}")
    targets = snapshot.get("targets") or []
    if targets:
        print("Cibles  :")
        for target in targets:
            if not isinstance(target, dict):
                continue
            state = "OK" if target.get("ok") else "ÉCHEC"
            print(f"  {clean_text(target.get('name'), 80)} "
                  f"({clean_text(target.get('host'), 253)}:"
                  f"{clean_text(target.get('port'), 10)}) {state}")
    alerts = result.get("alerts") or []
    if alerts:
        print("\nAlertes :")
        for alert in alerts:
            print(f"  [{clean_text(alert.get('severity'), 16).upper()}] "
                  f"{clean_text(alert.get('title'), 160)} — "
                  f"{clean_text(alert.get('detail'), 240)}")
            print(f"      → {clean_text(alert.get('recommendation'), 240)}")
    else:
        recommendations = result.get("recommendations") or [""]
        print("\nAucune alerte. " + clean_text(recommendations[0], 240))


def _print_scan(payload: dict) -> None:
    devices = payload.get("devices") or []
    print(f"Réseau : {clean_text(payload.get('network'), 64)} — "
          f"{len(devices)} appareil(s)")
    for device in devices:
        ports = ", ".join(
            clean_text(p.get("port"), 10)
            for p in device.get("ports") or [] if isinstance(p, dict)
        ) or "—"
        print(f"  {clean_text(device.get('ip'), 45):<15} "
              f"{clean_text(device.get('type'), 40) or '—':<26} "
              f"{clean_text(device.get('vendor'), 60) or '—':<14} "
              f"{clean_text(device.get('hostname'), 80) or '—'}"
              f"  ports: {ports}")

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="infrapilot",
    )
    parser.add_argument("--version", action="version", version=f"InfraPilot {__version__}")
    parser.add_argument("--config")
    parser.add_argument("--db", default="data/infrapilot.db")
    parser.add_argument("--key-file", default="")
    sub = parser.add_subparsers(dest="command")

    serve_parser = sub.add_parser("serve")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument("--tls-cert", default="")
    serve_parser.add_argument("--tls-key", default="")
    serve_parser.add_argument("--allow-http-lan", action="store_true")

    check_parser = sub.add_parser("check")
    check_parser.add_argument("--json", action="store_true")

    report_parser = sub.add_parser("report")
    report_parser.add_argument("--output", default="rapport-infrapilot.html")

    sub.add_parser("weekly")
    sub.add_parser("scan")

    identify_parser = sub.add_parser("identify")
    identify_parser.add_argument("ip")
    identify_parser.add_argument("--user", default="")
    identify_parser.add_argument("--confirm-credentials",
                                 action="store_true")

    agent_parser = sub.add_parser("agent")
    agent_parser.add_argument("--server", required=True)
    agent_parser.add_argument("--token", default="")
    agent_parser.add_argument("--interval", type=int, default=60)
    agent_parser.add_argument("--allow-http", action="store_true")

    args = parser.parse_args(argv)
    targets, public_ip, agent_token, options = load_config_full(args.config)
    command = args.command or "serve"

    if command == "serve":
        host = getattr(args, "host", "127.0.0.1")
        port = getattr(args, "port", 8765)
        serve(host, port, targets, args.db, public_ip=public_ip,
              agent_token=agent_token,
              tls_cert=getattr(args, 'tls_cert', ''),
              tls_key=getattr(args, 'tls_key', ''),
              allow_http_lan=getattr(args, 'allow_http_lan', False),
              key_file=args.key_file or None,
              session_binding=options.get("session_binding", "strict"),
              allow_uv_preferred=options.get(
                  "allow_uv_preferred", False))
        return 0

    if command == "agent":
        token = _agent_token(args.token)
        if not token:
            parser.error(
                "agent : --token ou INFRAPILOT_AGENT_TOKEN requis"
            )
        run_agent(args.server, token, targets,
                  interval=args.interval, public_ip=public_ip,
                  allow_http=args.allow_http)
        return 0

    storage = Storage(args.db, key_file=args.key_file or None)
    try:
        if command == "identify":
            if args.user and not args.confirm_credentials:
                print("Identification avec identifiants : les "
                      "identifiants sont envoyes a l'appareil qui "
                      "repond a cette IP (risque de relais NTLM). "
                      "Relancez avec --confirm-credentials si la "
                      "machine est de confiance.", file=sys.stderr)
                return 2
            result = identify(args.ip, username=args.user)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if not result.get("error") else 1
        if command == "scan":
            payload = scan_network()
            events = scan_changes(storage.last_scan(), payload)
            if events:
                storage.save_events(payload["scanned_at"], events)
            storage.save_scan(payload)
            if not payload.get("error"):
                storage.update_presence(payload.get("devices", []),
                                        payload["scanned_at"])
            _print_scan(payload)
            return 0
        if command == "weekly":
            payload = check_updates()
            storage.save_weekly(payload)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        snapshot = collect(targets, public_ip=public_ip)
        weekly = storage.last_weekly()
        if weekly:
            snapshot["updates"] = weekly
        result = audit(snapshot, history=storage.history())
        previous = storage.previous_snapshot()
        if previous:
            events = detect_changes(previous, snapshot)
            if events:
                storage.save_events(snapshot["generated_at"], events)
        storage.save(snapshot, result)
    finally:
        storage.close()

    if command == "check":
        if args.json:
            print(json.dumps({"snapshot": snapshot, "audit": result},
                             ensure_ascii=False, indent=2))
        else:
            _print_summary(snapshot, result)
    elif command == "report":
        output = Path(args.output)
        if output.is_symlink():
            raise ValueError("sortie symlink refusee")
        output.write_text(render_report(snapshot, result), encoding="utf-8")
        print(f"Rapport écrit : {output.resolve()}")
        _print_summary(snapshot, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
