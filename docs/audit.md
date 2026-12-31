# Dossier pour un audit externe

**Aucun audit n'a été réalisé.** Ce dossier sert à en préparer un.

## Périmètre proposé (par priorité)
1. `rust/src/` : mémoire (`secret.rs`, blocs `unsafe`), `pq.rs`, `symmetric.rs`, `mls.rs`.
2. `client/group.py` : entrée dans le groupe, ordre des commits, rattrapage.
3. `client/incoming.py`, `session.py`, `media.py`, `storage.py`.
4. `server/routes/`, `access.py` ; `firmware/core/`.

## Modèle de menace
| Adversaire | Attendu |
|---|---|
| Serveur curieux ou compromis | ne lit ni ne forge les messages d'un salon à mot de passe robuste |
| Observateur qui enregistre, puis futur ordinateur quantique | ne lit pas (ML-KEM-768 + X25519) |
| Vol du mot de passe après coup | ne lit pas les messages MLS passés |
| Membre malveillant | lit le salon (normal) ; ne signe pas à la place d'un autre |
| Poste compromis, root | hors périmètre |

## Invariants à vérifier
- Aucun message n'est accepté hors MLS quand un salon est actif.
- Une époque n'a qu'un commit ; un membre en retard rejoint à nouveau.
- Sans la clé du salon, impossible d'obtenir le `GroupInfo` ou de publier un commit lisible.
- Aucune clé privée ni état de groupe n'est écrit sur disque.

## Questions ouvertes, à soumettre aux auditeurs
- Le serveur peut **bloquer, retarder ou oublier** un groupe, ou le scinder en
  présentant des historiques différents. Seule l'empreinte de `/verify` le révèle.
- Les signatures internes de MLS sont Ed25519 (classiques) ; les messages portent
  en plus notre signature ML-DSA-65, pas les commits.
- Quiconque connaît le mot de passe peut entrer : pas d'exclusion d'un membre.
  Les feuilles des membres partis restent jusqu'à ce que le groupe se vide.
- La suite `ML_KEM_768_X25519` de `mls-rs` n'est pas un standard finalisé.

## Reproduire les contrôles
```bash
uv sync --group dev && cargo build --release --manifest-path firmware/Cargo.toml
uv run pytest
HYPOTHESIS_PROFILE=long uv run pytest tests/test_fuzz.py
cargo audit --file rust/Cargo.lock
```
