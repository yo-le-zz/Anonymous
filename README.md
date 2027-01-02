# Anonymous

> **Développement en pause**, projet non abandonné : voir `STATUS.md`.

Chat de groupe **chiffré de bout en bout**, **post-quantique**, sans compte ni
serveur central. Chacun héberge son serveur ; il relaie des messages qu'il ne
peut pas lire (salons avec mot de passe robuste ou clé échangée).

> ⚠ Pas d'anonymat réseau garanti : fournisseur d'accès, proxy et hébergeur
> voient les métadonnées de connexion. Voir `docs/privacy.md`.

## Fonctionnalités

- Groupes **MLS** (confidentialité persistante), ML-KEM-768 + X25519,
  Ed25519 + ML-DSA-65, AES-256-GCM (`docs/crypto.md`).
- Clés protégées en mémoire par un noyau Rust.
- Numéro éphémère par connexion, pseudos locaux, réactions, réponses, saisie en direct.
- Salons publics ou protégés, fichiers chiffrés côté client, messages éphémères.
- Administration par mot de passe, anti-spam, page de statut, Docker, `.deb`.

**v2.0.0 est incompatible avec la v1** (voir `docs/server.md` §14).

## Installation

Binaires et paquets : page Releases.

```bash
sudo apt install ./anonymous_4.1.3_amd64.deb            # client
sudo apt install ./anonymous-server_4.1.3_amd64.deb     # serveur
sudo systemctl enable --now anonymous-server
# Fedora
sudo dnf install ./anonymous-4.1.3-1.x86_64.rpm
# ou
docker compose up -d
```

Depuis les sources (Python ≥ 3.11, [uv](https://docs.astral.sh/uv/), Rust 1.91,
compilateur C) :

```bash
uv sync
uv run anonymous-server      # un terminal
uv run anonymous             # un autre
```

## Utilisation

```
/connect https://chat.exemple.org
/join equipe une longue phrase secrète
bonjour à tous
```

| Commande | Effet |
|---|---|
| `/connect <url> [mot_de_passe]`, `/disconnect`, `/server` | connexion |
| `/join <salon> [mot_de_passe]`, `/room list\|use\|leave\|password` | salons |
| `/room invite [salon]`, `/room import <invitation> [nom]` | invitation par QR code |
| `/room exchange start\|respond\|finish` | clé aléatoire post-quantique |
| `/upload <chemin>`, `/upload resume\|abandon`, `/download [#n]` | fichiers |
| `/notify on\|off` | bip et bulle de bureau, sans contenu |
| `/search <texte>` | recherche dans les messages chargés |
| Page préc. / Page suiv. / Fin | défilement |
| `/verify [#n]` | empreinte de la clé d'un auteur |
| `/join <salon> [mdp] ttl=12h`, `/room ttl` | messages à durée limitée |
| `/react`, `/reply`, `/nick` | messages |
| `/admin claim\|reload\|room-password` | administration |
| `/help`, `/quit` | |

## Tor

Lancez Tor (`sudo systemctl start tor`), puis `/connect <adresse>.onion` : le
trafic passe par `127.0.0.1:9050`. Pour tout faire passer par Tor, mettez
`use_tor = true` sous `[network]` dans `client.toml`. Serveur : `docs/tor.md`.

## Versions

`Incompatible.Majeure.Mineure/correctif`.

Toutes les plateformes : `docs/platforms.md`.

## Microcontrôleur

Un relais allégé tourne sur ESP32-S3 (8 Mo de PSRAM octale), avec rapport de
bug par Wi-Fi ou câble : `docs/microcontroller.md`.

## Chiffrer les clés sur le disque

```bash
anonymous --set-passphrase      # --remove-passphrase pour annuler
```

La phrase est demandée à chaque lancement. **Oubliée, elle ne peut pas être
retrouvée** : les salons enregistrés sont perdus.

## Configuration

Serveur : `packaging/server.toml`, détaillé dans `docs/server.md`
(`anonymous-server config` ouvre un assistant ; notifications permanentes :
`enabled = true` sous `[notifications]` dans `client.toml`). Client : préférences réseau dans
`~/.local/share/anonymous/client.toml`. HTTPS : `docs/https.md`.

## Développement

```bash
uv sync --group dev                                   # compile aussi le Rust
uv run pytest
uv run ruff check --select F src tests
cargo clippy --manifest-path rust/Cargo.toml -- -D warnings
uv sync --group dev --reinstall-package anonymous     # après modification du Rust
./scripts/build.sh                                    # binaires + .deb (patchelf, dpkg-dev)
./scripts/build-windows.ps1                           # sur Windows
```

Exemples : `examples/`. Structure : `docs/architecture.md`. Sécurité :
`docs/security.md`.

## Dépannage

- `lock file version 4` ou erreur `cargo` : Rust trop ancien, installez 1.91.
- « Serveur incompatible » : le serveur est encore en v1.
- « administration désactivée » : définissez `[admin] password_hash`.

## Vérifier un téléchargement

Chaque version fournit `SHA256SUMS`, des inventaires `sbom-*.cdx.json` et une
attestation signée :

```bash
gh attestation verify anonymous-linux-amd64.tar.gz --repo yo-le-zz/Anonymous
```

## Publier une version

Synchronisez la version (`pyproject.toml`, `rust/Cargo.toml`,
`src/anonymous/__init__.py` ; un test le vérifie), complétez `CHANGELOG.md`,
puis poussez le tag `vX.Y.Z`.

## Contribuer

Toute modification qui réintroduirait une identité persistante ou un lien entre
utilisateur et messages sera refusée.

Auteur : yolezz.
