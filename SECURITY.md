# Sécurité

InfraPilot est prévu pour un usage local ou un réseau interne de confiance. Ne pas
exposer le tableau de bord directement sur Internet. Le serveur refuse de démarrer
en HTTP sur une adresse non locale sans l'option explicite `--allow-http-lan`, et
l'agent refuse un serveur HTTP non local sans `--allow-http` : en HTTP, mots de
passe, sessions et jetons circulent en clair. Le chemin normal sur le réseau local
est HTTPS (`make-cert` puis `run-https`).

Pour signaler une vulnérabilité, utiliser le signalement privé GitHub du dépôt
(Security → Report a vulnerability) si activé, sinon ouvrir une issue GitHub sans
inclure de secret, de mot de passe, de code 2FA ni de donnée personnelle.

La base SQLite et le fichier de clé (`.infrapilot-key` par défaut dans `data/`,
ou l'emplacement donné par `--key-file` / `INFRAPILOT_KEY_FILE`) sont équivalents
à des identifiants : les protéger (600 sous POSIX, refus si trop permissif),
les sauvegarder séparément, ne jamais les publier. Les secrets TOTP sont chiffrés
dans la base avec cette clé. Perdre la clé signifie perdre la 2FA TOTP ; les codes
de récupération sont le secours, à conserver en lieu sûr.

L'identification d'un appareil avec identifiants envoie ces identifiants à
l'appareil qui répond à l'IP visée (risque de relais NTLM) : confirmation
explicite requise, machines de confiance uniquement, refusée en HTTP non local.

Aucun audit ne garantit « zéro faille » : InfraPilot a passé plusieurs rounds
d'attaques réelles, de fuzzing et d'analyse statique avec tests de régression,
mais il n'a ni certification externe ni validation sur tous les postes Windows
réels (UAC, Windows Hello, icacls restent à vérifier sur la machine cible).
