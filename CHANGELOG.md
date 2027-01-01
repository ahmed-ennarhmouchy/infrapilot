# Changelog

## 2.9.2

- Correctif CI Ubuntu : les délais de refroidissement manuel (check/
  weekly) ne démarrent plus à zéro sur l'horloge monotone, qui peut
  valoir moins de 60 s sur une machine fraîchement démarrée et bloquait
  le premier appel weekly en 429.
- Fermeture des réponses HTTP d'erreur dans les tests (ResourceWarning).

## 2.9.1

- Correctifs CI Windows : fermeture de la base si le contrôle des secrets
  chiffrés échoue au démarrage, nettoyage des tests compatible Windows
  (fichiers ouverts, modes POSIX, liens symboliques, openssl absent).
- Tests renforcés contre les aléas d'environnement (réseau public, délais).

## 2.9.0

- Refus HTTP non local par défaut (serveur `--allow-http-lan`, agent
  `--allow-http`), identification avec identifiants confirmée et refusée en
  HTTP non local (relais NTLM).
- Clé TOTP déplaçable (`--key-file` / `INFRAPILOT_KEY_FILE`), permissions
  600 exigées sous POSIX.
- Passkey : vérification utilisateur requise par défaut
  (`allow_uv_preferred` pour les authentificateurs limités).
- Sessions liées au sous-réseau et au navigateur (`session_binding`),
  limitation combinée IP + utilisateur + globale.
- Secret TOTP 160 bits, codes de récupération 16 caractères hachés avec sel
  (anciens codes toujours acceptés).
- Actions GitHub épinglées par SHA, 192 tests.

## 2.8.3

- Troisième audit (abus LAN, matrice d'authentification, élévation de privilèges, scripts, données) : nettoyage des chaînes réseau contre l'injection terminal et le spoofing bidi, handshake TLS et Slowloris bornés, sessions en attente isolées des sessions complètes, ré-authentification pour ajouter/retirer un facteur, secrets TOTP chiffrés au repos (clé séparée de la base), délai d'inactivité de session, élévations Windows/Linux durcies, scripts corrigés.

## 2.8.2

- Second audit (analyse statique, fuzzing 578 397 cas, concurrence, crypto, HTTP, filesystem, supply chain) : rate-limit atomique, rotation de session transactionnelle, enrôlement TOTP conditionnel avec expiration, gardes dernier admin / dernier facteur en SQL, validation Host et framing HTTP, refus des symlinks base/rapport, agent sans redirection, parsers bornés, workflow CI en lecture seule.

## 2.8.1
- README professionnel pour la publication GitHub.
- Audit sécurité avant publication : anti-rejeu TOTP, CSRF sur connexion et création du compte, rotation de session après authentification, révocation des autres sessions au changement de mot de passe, jeton agent d'exemple neutralisé.

## 2.8.0
- Retrait complet du mode démo entreprise (code, interface, commandes, tests).

## 2.7.0
- Politique 2FA obligatoire, mot de passe temporaire à changer, gestion des comptes (désactivation, réinitialisation 2FA), journal d'audit, gestion des sessions, QR compact, domaine local et HTTPS local.

## 2.6.0
- QR code pour l'enrôlement TOTP et passkeys WebAuthn (Windows Hello).

## 2.5.0
- Parser Wi-Fi renforcé, élévation UAC/pkexec pour les corrections réseau, 2FA TOTP et codes de récupération, réinitialisation de mot de passe par l'administrateur.

## 2.4.0
- Durcissement sécurité : énumération d'utilisateur par timing, brute force du jeton agent, SSRF, Slowloris, PBKDF2 600 000 itérations, CSP avec nonce.

## 2.3.0
- Requêtes SQL paramétrées, échappement XSS des données réseau, en-têtes de sécurité, validation stricte des entrées, indicateurs de compromission.

## 2.2.0
- Présence des appareils en ligne / hors ligne et connexions Internet de la machine locale.

## 2.1.0
- Interface Command Center.

## 2.0.0
- Nettoyage du code et correction de bugs.

## 1.2.0
- Limitation des tentatives de connexion, protection CSRF, HTTPS optionnel, démarrage automatique, intégration continue.

## 1.0.0
- Diagnostic Wi-Fi et débit, corrections en un clic.

## 0.6.0
- Agent multi-machines, parc centralisé, classification entreprise des appareils, SNMPv2c.

## 0.4.0
- Sessions administrateur / utilisateur et scan complet du réseau local.

## 0.3.0
- Windows et Linux, adresses IP et DNS, changements réseau, audit hebdomadaire des mises à jour.

## 0.1.0
- Supervision locale, score, alertes, historique SQLite, rapport HTML, tableau de bord web.
