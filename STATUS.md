# État du projet

**Version stable : 4.1.3** — état au 2 janvier 2027.

Ce projet n'est ni abandonné ni arrêté. Il reste disponible et utilisable dans son
état actuel, mais le développement actif est en pause : aucune nouvelle version
ni fonctionnalité n'est prévue pour le moment. De petites corrections restent
possibles, et le développement peut reprendre à tout moment.

## Ce qui est vérifié
| Élément | Niveau |
|---|---|
| Linux x86_64 : serveur, client, groupe MLS, fichiers | testé |
| Relais microcontrôleur simulé sur PC | testé |
| Noyau Rust armv7 et riscv64 | compilé en croisé, jamais exécuté |
| ESP32-S3 (PSRAM octale), ESP32 WROVER | compilés en 4.x, jamais lancés sur carte |
| Windows, macOS, Docker, FreeBSD, paquets | à vérifier dans la CI |

## Points connus, non résolus
- **Aucun audit externe** (`docs/audit.md`).
- Firmware : ESP-IDF apporte `heapless` et `chrono`, signalés fragiles ou non
  maintenus par `cargo audit` (avertissements, pas des vulnérabilités déclarées).
  Les corriger demande de changer de version d'`esp-idf-svc`.
- `aws-lc-rs` est figé en 1.19.0 par `mls-rs-crypto-awslc`, et `bindgen` en
  0.73.1 : à réexaminer à la reprise.
- Changer de salon ou se reconnecter fait perdre l'historique lisible (MLS).

## Reprendre le développement
```bash
uv sync --group dev
cargo build --release --manifest-path firmware/Cargo.toml
uv run pytest
```
Puis lire `docs/architecture.md`, `docs/crypto.md` et `CHANGELOG.md`. Avant toute
reprise : `cargo audit` sur les trois `Cargo.lock` et `pip-audit`.
