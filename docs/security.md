# Audit de sécurité — v2.0.0

Tous les points ci-dessous sont corrigés et, sauf mention, couverts par les tests.

## CRITIQUE
| Problème (v1) | Correction |
|---|---|
| Le nom de fichier choisi par un pair pouvait désigner un chemin arbitraire au téléchargement | `text.safe_filename` |

## ÉLEVÉ
| Problème (v1) | Correction |
|---|---|
| `GET /messages/{id}` ignorait le mot de passe du salon | accès vérifié |
| Première session venue = administrateur, sans mot de passe | administration désactivée sans hash |
| Mot de passe de salon dans l'URL (journaux des proxys) | en-tête HTTP |
| Mot de passe de salon connu du serveur et stocké en clair chez le client | jeton Argon2id dérivé |
| Clé de salon dérivée par HKDF rapide | Argon2id |
| Longueur de bloc non bornée (mémoire du client) | plafond par bloc et par fichier |
| Essais illimités sur les mots de passe de salon | limiteur d'échecs, Argon2 borné |

## MOYEN
| Problème (v1) | Correction |
|---|---|
| Séquences de contrôle des pairs affichées dans le terminal | filtrées à l'affichage |
| Messages et actions admin rejouables, salon non signé | nonces, horodatage, salon signé |
| Corps de requête, sessions, cache de clés et historique non bornés | plafonds |
| Lecture d'un salon inconnu = création | création à l'envoi seulement |
| Quota contournable par envois simultanés | octets en cours comptés |
| Fichier partiel laissé après un échec | écriture atomique |

## Risques résiduels
- MLS apporte la confidentialité persistante (`crypto.md` §10, réserves dans `audit.md`). Les auteurs ne sont authentifiés que pour la durée d'une session.
- La durée de vie est appliquée par le serveur et l'affichage : un membre peut avoir copié le message. Les fichiers suivent la rétention globale.
- Une réservation d'envoi inactive occupe le quota jusqu'à une heure.
- `rooms.json` n'est chiffré au repos que si vous définissez une phrase secrète ; les envois en attente (nom du fichier) ne le sont pas.
- Un salon sans mot de passe n'est pas confidentiel vis-à-vis du serveur.
- `/files` ne dépend que de l'accès au serveur : un abus peut remplir le quota
  (limite de débit seulement). Activez `[auth]` sur un serveur exposé.
- Le serveur et les proxys voient les métadonnées réseau.
- Noyau cryptographique non audité par un tiers ; comportement Windows de
  `VirtualLock` vérifié seulement par la CI, à exécuter.

## Dépendances
`pip-audit` et `cargo audit` : aucune vulnérabilité connue le 29/12/2026.
Les deux tournent en CI.
- Firmware : HTTP sans TLS, état en mémoire, jamais testé sur matériel ; bibliothèques ML-DSA (`fips204`) et Ed25519 différentes du serveur, non auditées ici.
- `cargo audit` (29/12/2026) : aucune vulnérabilité ; le firmware hérite via ESP-IDF de dépendances signalées non maintenues ou fragiles (`heapless`, `chrono`).
