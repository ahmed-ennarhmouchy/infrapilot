<div align="center">

# InfraPilot

### La supervision d'infrastructure locale, sans la lourdeur d'une plateforme d'entreprise.

**Un seul outil Python — zéro dépendance obligatoire — qui voit votre machine, votre réseau
et votre parc, vous alerte avant la panne, et garde vos données chez vous.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Licence MIT](https://img.shields.io/badge/Licence-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-192%20passants-brightgreen.svg)](#tests-et-intégration-continue)
[![Zéro dépendance](https://img.shields.io/badge/dépendances-aucune-blue.svg)](#pourquoi-infrapilot)
[![Windows et Linux](https://img.shields.io/badge/Windows%20%7C%20Linux-supportés-555555.svg)](#démarrage-rapide)
[![CI](https://github.com/um7186447-hub/infrapilot/actions/workflows/tests.yml/badge.svg)](https://github.com/um7186447-hub/infrapilot/actions/workflows/tests.yml)

</div>

---

## Le problème

Dans une PME, un cabinet, un atelier ou un petit service informatique, l'infrastructure
est partout — postes, serveur de fichiers, imprimantes, caméras, téléphonie, Wi-Fi —
mais **personne ne la voit d'un coup d'œil**. Les outils de supervision classiques
(Zabbix, PRTG, GLPI…) sont puissants, mais ils demandent un serveur dédié, une base de
données, des agents à déployer et des jours de configuration. Résultat : on découvre le
disque plein, la mise à jour de sécurité manquante ou l'appareil inconnu sur le réseau
**après** l'incident.

## La réponse InfraPilot

InfraPilot tient dans un dossier. Il se lance en une commande, puis s'ouvre dans le navigateur,
et répond immédiatement aux questions qui comptent :

- **Ma machine va-t-elle bien ?** Score de santé sur 100, CPU, RAM, disques, ports
  exposés, pare-feu, services — avec des alertes classées et des recommandations.
- **Qu'y a-t-il sur mon réseau ?** Scan complet du réseau local, appareils classés
  (routeur, imprimante, caméra IP, VoIP, Active Directory, NAS, mobile…), présence
  en ligne / hors ligne avec dernier vu.
- **Mon parc est-il à jour et sûr ?** Audit hebdomadaire des mises à jour et de la
  protection, prédiction de saturation disque, indicateurs de compromission.
- **Qui peut voir quoi ?** Comptes administrateur / utilisateur, double authentification
  obligatoire possible, passkeys, journal d'audit — comme dans une vraie entreprise.

Les données restent **locales** : base SQLite sur la machine, aucun compte externe,
aucune télémétrie. Seules exceptions, désactivables : la recherche de l'IP publique
(`public_ip: false`) et le test de débit Wi-Fi, qui contactent des services externes.
La bibliothèque standard Python suffit ; `psutil` est optionnel.

## Pourquoi InfraPilot

| | InfraPilot | Supervision classique |
|---|---|---|
| Installation | Un dossier, une commande | Serveur + base + agents |
| Dépendances | **Aucune** (Python 3.10+ seul) | Pile complète à maintenir |
| Données | Locales, SQLite, chez vous | Souvent externalisées |
| Premier résultat | Immédiat, au premier lancement | Après configuration |
| Sécurité d'accès | 2FA TOTP + QR, passkeys, rôles, audit | Variable selon l'outil |
| Périmètre | Machine + réseau + parc + Wi-Fi | Souvent un seul de ces angles |

InfraPilot ne remplace pas un Zabbix pour un datacenter. Il couvre le terrain que ces
plateformes laissent vide : **la visibilité immédiate d'une infrastructure de proximité**,
par l'administrateur qui la gère au quotidien.

## Fonctionnalités

### Supervision

| Capacité | Détail |
|---|---|
| Score de santé | Note sur 100, alertes critique / avertissement / information, recommandations |
| Système | CPU, RAM, disques, uptime, système et version Python |
| Réseau de base | Passerelle, DNS (serveurs et résolution), accès Internet, IP locale et publique |
| Exposition | Ports en écoute avec noms de services, ports sensibles signalés (SMB, RDP, Telnet…), état du pare-feu |
| Services | Cibles TCP configurables vérifiées à chaque collecte |
| Historique | Points SQLite, courbe d'évolution, changements récents du réseau |
| Rapport | Export HTML autonome, prêt à partager ou archiver |

### Réseau

| Capacité | Détail |
|---|---|
| Scan complet | Réseau privé local (maximum /24), automatique toutes les 15 minutes |
| Classification | Routeur, imprimante, caméra IP, VoIP, Active Directory, NAS, base de données, switch, mobile, répéteur Wi-Fi… |
| Noms d'appareils | DNS inverse, NetBIOS, mDNS, SNMPv2c, SSDP/UPnP, titre HTTP |
| Présence | En ligne / hors ligne, dernier vu, vu depuis, nouvel appareil détecté |
| Identification | Un appareil par IP privée : nom, MAC, fabricant, OS probable, ports, bannière SSH |
| Connexions de la machine | Destinations Internet actives du poste de supervision |
| Diagnostic Wi-Fi | Débit descendant/montant, signal, canal, latence et perte, diagnostic automatique |
| Corrections en un clic | Vider le cache DNS, renouveler l'IP, redémarrer l'adaptateur Wi-Fi (confirmation, élévation UAC/pkexec) |

### Sécurité

| Capacité | Détail |
|---|---|
| Comptes et rôles | Administrateur / utilisateur vérifiés côté serveur, aucun mot de passe par défaut |
| Mots de passe | PBKDF2-HMAC-SHA256, 600 000 itérations, sel aléatoire |
| Double authentification | TOTP avec QR code d'enrôlement, codes de récupération à usage unique, anti-rejeu |
| Passkeys | WebAuthn (Windows Hello) : clé privée sur l'appareil, jamais sur le serveur |
| Politique entreprise | 2FA obligatoire imposée par l'admin, mot de passe temporaire à changer, enrôlement par employé (QR personnel, jamais partagé) |
| Sessions | HttpOnly, SameSite, rotation après authentification, révocation, liste visible |
| Journal d'audit | Connexions, comptes, 2FA, révocations — sans aucun secret |
| Protection web | CSRF, CSP avec nonce, limitation des tentatives, en-têtes de sécurité |
| Indicateurs de compromission | Processus suspects, ports backdoor, autoruns, fichier hosts — lecture seule, pas un antivirus |

### Entreprise

| Capacité | Détail |
|---|---|
| Parc multi-machines | Agent léger sur chaque poste/serveur, console centrale : score, CPU, RAM, alertes, en ligne/hors ligne |
| Audit hebdomadaire | Mises à jour système et sécurité, redémarrage en attente, Defender, signatures |
| Avertissement précoce | Saturation disque prédite, signatures anciennes, protection désactivée |
| Gestion des comptes | Création, désactivation, réinitialisation mot de passe et 2FA, dernier accès |
| Domaine local + HTTPS | `infrapilot.local`, certificat local, scripts Windows et Linux |
| Démarrage automatique | Tâche planifiée Windows / service systemd utilisateur |

## Démarrage rapide

Prérequis : **Python 3.10 ou plus**. Rien d'autre.

### Windows — 3 étapes

1. Télécharger et extraire l'archive du projet.
2. Double-cliquer **`run.bat`** et laisser la fenêtre ouverte.
3. Ouvrir **http://127.0.0.1:8765** et créer le compte administrateur.

> Si Windows Smart App Control bloque `run.bat` téléchargé : clic droit sur `run.bat`
> → Propriétés → cocher **Débloquer** → OK. Ne pas désactiver Smart App Control.

### Linux — 3 étapes

```bash
git clone https://github.com/um7186447-hub/infrapilot.git
cd infrapilot
./run.sh
```

Puis ouvrir **http://127.0.0.1:8765**.

### Ligne de commande

Depuis un clone, installer d'abord le paquet (`pip install .`) ou préfixer par
`PYTHONPATH=src` (Linux/macOS) / `$env:PYTHONPATH = "src"` (PowerShell) :

| Commande | Effet |
|---|---|
| `python -m infrapilot serve` | Tableau de bord web (défaut `127.0.0.1:8765`) |
| `python -m infrapilot check` | État et score dans le terminal (`--json` pour le JSON) |
| `python -m infrapilot report --output rapport.html` | Rapport HTML autonome |
| `python -m infrapilot weekly` | Audit des mises à jour immédiat |
| `python -m infrapilot scan` | Scan du réseau local |
| `python -m infrapilot identify 192.168.1.10` | Identifier un appareil |
| `python -m infrapilot agent --server https://192.168.1.5:8765 --token SECRET` | Agent de parc (HTTPS requis hors local) |

## Parc multi-machines

Sur la console centrale, définir un jeton long et aléatoire dans `config.json`
(voir Configuration), démarrer en HTTPS sur le réseau local (`run-https.bat` /
`./run-https.sh`, voir Domaine local et HTTPS), puis sur chaque poste :

```bash
python -m infrapilot agent --server https://192.168.1.5:8765 --token VOTRE_JETON_LONG
```

Le serveur **refuse** de démarrer en HTTP sur une adresse non locale, et l'agent
refuse un serveur HTTP non local : les mots de passe, sessions et jetons ne doivent
pas circuler en clair. Les contournements explicites `--allow-http-lan` (serveur)
et `--allow-http` (agent) existent pour un réseau interne de confiance, en
connaissance de cause.

Chaque machine rapporte son état toutes les 60 secondes ; la console affiche le parc
complet avec score, CPU, RAM, alertes et état en ligne / hors ligne. Le jeton est
comparé en temps constant et les tentatives invalides sont limitées.

## Configuration

Copier `config.example.json` en `config.json` :

```json
{
  "public_ip": true,
  "agent_token": "",
  "targets": [
    {"name": "Routeur / passerelle", "host": "192.168.1.1", "port": 80},
    {"name": "Serveur Linux (SSH)", "host": "192.168.1.30", "port": 22}
  ]
}
```

| Clé | Rôle |
|---|---|
| `targets` | Services TCP à surveiller (`name`, `host`, `port`) |
| `public_ip` | `false` pour désactiver la recherche de l'IP publique |
| `agent_token` | Jeton du parc — vide = agents refusés ; 16 caractères minimum, à générer soi-même |
| `session_binding` | `strict` (défaut) : session liée au sous-réseau et au navigateur ; `off` pour désactiver |
| `allow_uv_preferred` | `false` (défaut) : vérification utilisateur passkey **requise** ; `true` seulement si l'authentificateur ne la supporte pas |

`config.json`, le dossier `data/` et les certificats ne doivent **jamais** être publiés
(ils sont déjà dans `.gitignore`).

## Domaine local et HTTPS

| Besoin | Windows | Linux |
|---|---|---|
| Nom `infrapilot.local` | `install-domain.bat` | `./install-domain.sh` |
| Retirer le nom | `remove-domain.bat` | `./remove-domain.sh` |
| Certificat local | `make-cert.bat` | `./make-cert.sh` |
| Démarrer en HTTPS | `run-https.bat` | `./run-https.sh` |
| Démarrage automatique | `install-autostart.bat` | `./install-autostart.sh` |

Le certificat est auto-signé : le navigateur affichera un avertissement, c'est normal
en local. Les passkeys exigent `localhost` ou HTTPS ; elles ne fonctionnent pas sur
une adresse IP du réseau local en HTTP.

## Modèle de sécurité

InfraPilot a été audité par attaques réelles contre son propre serveur, pas seulement relu :

- **Authentification** : PBKDF2 600 000 itérations, vérification factice pour les
  utilisateurs inconnus (pas d'énumération par timing), limitation combinée
  par IP + par utilisateur + globale (un NAT partagé ne bloque pas tout le monde,
  un compte attaqué reste protégé).
- **2FA** : TOTP RFC 6238 (secret 160 bits) avec anti-rejeu (un code ne sert
  qu'une fois), 8 codes de récupération de 16 caractères hachés avec sel à usage
  unique, passkeys WebAuthn avec vérification utilisateur requise, challenge à
  usage unique, origine et compteur de signature vérifiés.
- **Sessions** : jeton aléatoire 256 bits, seul son hash SHA-256 est stocké, cookie
  HttpOnly + SameSite=Lax (+ Secure et `__Host-` en HTTPS, HSTS), rotation après
  le second facteur, liaison au sous-réseau et au navigateur (une session volée
  réutilisée ailleurs est révoquée et journalisée), révocation immédiate.
- **Transport** : refus de démarrer en HTTP non local sans `--allow-http-lan`
  explicite ; l'agent refuse de même sans `--allow-http` ; l'identification avec
  identifiants exige une confirmation explicite (risque de relais NTLM) et est
  refusée en HTTP non local.
- **Web** : CSRF par en-tête personnalisé sur toutes les écritures, CSP `script-src`
  par nonce sans `unsafe-inline`, corps de requête plafonnés, Slowloris borné,
  aucune empreinte serveur.
- **Injection** : valeurs SQL paramétrées, données réseau échappées avant
  affichage, sous-processus en listes d'arguments (aucune entrée utilisateur dans un
  shell), SSRF bloqué (adresses RFC1918 strictes, redirections jamais suivies).
- **Agent** : jeton bearer comparé en temps constant, brute force limité, payload
  assaini champ par champ avant stockage et affichage.

## Limites honnêtes

- Le tableau de bord est prévu pour un usage **local ou réseau interne de confiance**.
  Le démarrage en HTTP non local est refusé par défaut ; si vous forcez
  `--allow-http-lan`, le cookie de session peut être intercepté sur ce réseau.
  Ne pas l'exposer directement sur Internet : aucun code ne peut rendre sûre une
  exposition publique d'un outil d'administration local.
- Les destinations Internet des **autres** appareils ne sont pas observables depuis le
  poste de supervision sans contrôle du routeur ou du DNS ; InfraPilot l'indique
  honnêtement au lieu d'inventer des données.
- L'utilisateur connecté sur une autre machine n'est récupéré qu'avec les identifiants
  administrateur de cette machine, utilisés une seule fois et jamais stockés.
- Le secret TOTP est chiffré dans la base SQLite avec une clé séparée
  (`.infrapilot-key`). Par défaut elle est dans `data/` ; pour séparer les
  risques, placez-la ailleurs avec `--key-file CHEMIN` ou la variable
  `INFRAPILOT_KEY_FILE` (permissions 600 exigées sous POSIX). **Perdre la clé =
  perdre la 2FA TOTP** (les codes de récupération restent le secours) :
  sauvegardez base et clé, séparément, et ne les publiez jamais.
- Les indicateurs de compromission sont des **indicateurs**, pas un antivirus.
- L'identification d'un appareil lit son titre HTTP/HTTPS sans vérifier le certificat
  (équipements locaux auto-signés, aucun identifiant envoyé), et le scan essaie la
  communauté SNMP par défaut `public` (personnalisable par
  `INFRAPILOT_SNMP_COMMUNITY`, envoyée seulement à la passerelle et à cette machine).
- `run-https.bat` / `run-https.sh` écoutent sur tout le réseau local (`0.0.0.0`) :
  à n'utiliser que sur un réseau interne de confiance.
- Le scan et l'identification sont limités aux adresses privées RFC1918, /24 maximum.

## Architecture

```mermaid
flowchart LR
    subgraph Postes["Parc (optionnel)"]
        A1["Agent InfraPilot"]
        A2["Agent InfraPilot"]
    end
    subgraph Console["Console centrale — un seul processus Python"]
        S["server.py<br/>HTTP + API + rôles"]
        C["collector.py<br/>collecte locale"]
        SC["scan.py · presence.py<br/>réseau et présence"]
        AU["audit.py · updates.py<br/>score et audit hebdo"]
        SE["auth.py · webauthn.py<br/>comptes, 2FA, passkeys"]
        DB[("SQLite locale<br/>historique · comptes · audit")]
        UI["dashboard.html<br/>Command Center"]
    end
    A1 -->|"rapport authentifié par jeton"| S
    A2 -->|"rapport authentifié par jeton"| S
    C --> S
    SC --> S
    AU --> S
    SE --> S
    S --> DB
    S --> UI
```

Bibliothèque standard uniquement, un module par responsabilité :

| Module | Rôle |
|---|---|
| `collector.py` | Collecte locale en lecture seule |
| `audit.py` | Score, alertes, recommandations, avertissements précoces |
| `scan.py`, `discovery.py`, `snmp.py`, `identify.py` | Scan réseau, UPnP, SNMPv2c, identification |
| `presence.py`, `changes.py` | Présence des appareils, changements réseau |
| `agent.py` | Agent multi-machines |
| `updates.py` | Audit hebdomadaire des mises à jour |
| `netdiag.py` | Diagnostic Wi-Fi et corrections |
| `security.py` | Indicateurs de compromission, assainissement |
| `auth.py`, `webauthn.py`, `qrcode.py` | Comptes, TOTP, passkeys, QR code |
| `storage.py` | SQLite : historique, comptes, sessions, parc, journal |
| `server.py`, `dashboard.html` | Serveur web local et interface Command Center |
| `report.py`, `cli.py` | Rapport HTML et ligne de commande |

## Tests et intégration continue

```bash
python3 -m unittest discover -s tests -v
```

**192 tests** couvrent la collecte, l'audit, l'authentification, la 2FA et son anti-rejeu,
les passkeys, le scan, la présence, l'agent et les attaques (SQLi, XSS, SSRF, CSRF,
escalade de rôle, brute force). L'intégration continue GitHub Actions exécute la suite
sous **Ubuntu et Windows, Python 3.10 et 3.12**, à chaque push.

## Feuille de route

- Alertes Telegram / e-mail sur événement critique
- Supervision des sauvegardes et des certificats (expiration)
- Inventaire logiciels et licences du parc
- Virtualisation et conteneurs (inventaire, état)
- Rapport PDF et export tableur

## Auteur

**En-narhmouchy Ahmed** — projet construit autour des modules d'Infrastructure Digitale /
Systèmes et Réseaux : réseaux, systèmes Windows et Linux, virtualisation, automatisation
d'administration et sécurité des systèmes d'information.

## Licence

[MIT](LICENSE) — libre d'utilisation, de modification et de distribution, avec mention
de l'auteur.
