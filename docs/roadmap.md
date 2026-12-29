# Feuille de route

Format : `Incompatible.Majeure.Mineure/correctif`.

| Version | Contenu | Pourquoi ce numéro |
|---|---|---|
| 2.1.0 | RPM Fedora, invitations QR, Tor | livrée |
| 3.0.0 | signatures vérifiées entre membres, durée de vie par salon, reprise d'envoi | livrée |
| 3.1.0 | barre de progression, recherche locale, défilement | compatible |
| 3.2.0 | notifications, fuzzing, chiffrement de `rooms.json` | compatible (migration locale) |
| 4.0.0 | cliquet / MLS, binaires signés + SBOM, préparation d'un audit | nouveau protocole |
| 4.1.0 | serveur en firmware pour microcontrôleurs, plus d'architectures et d'OS | compatible |

L'audit externe doit être réalisé par un tiers : le projet ne peut qu'en
préparer le dossier.

## 4.1.0 — serveur sur microcontrôleur

Aucun firmware n'existe encore et aucune carte n'a été testée. Le serveur Python
ne tourne pas sur ces puces : il faudra une réécriture en Rust, réduite (vérification
des signatures, relais, petit historique).

| Carte candidate | Atout | Réserve |
|---|---|---|
| ESP32-S3 avec 8 Mo de PSRAM | Wi-Fi, peu chère, bon support Rust | TLS + ML-DSA à mesurer |
| ESP32-P4 | rapide, jusqu'à 32 Mo de PSRAM | pas de Wi-Fi intégré |
| Teensy 4.1 (+ PSRAM) | rapide, microSD | Ethernet à câbler, support Rust limité |
| STM32H7 avec Ethernet | robuste, accélérations matérielles | prix, mémoire externe conseillée |
| Raspberry Pi Pico 2 W (RP2350) | Wi-Fi, très peu chère | 520 Ko de RAM : très peu de clients |

## 4.1.0 — architectures et OS du serveur

Visés : Linux arm64 (Raspberry Pi 5), armv7, riscv64 ; macOS ; FreeBSD.

