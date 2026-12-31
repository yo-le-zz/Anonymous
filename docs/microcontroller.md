# Serveur sur microcontrôleur

## Cartes

| Carte | État |
|---|---|
| ESP32-S3 avec 8 Mo de PSRAM **octale** (WROOM-1 N8R8, N16R8), 8 Mo de flash au moins | compile, image produite ; **pas encore testé sur une carte réelle** |
| ESP32-S3 sans PSRAM ou à PSRAM quadruple | non pris en charge |
| ESP32-C3, Raspberry Pi Pico 2 W | non : la vérification ML-DSA demande plus de 128 Kio de pile |
| ESP32-P4, Teensy 4.1, STM32H7 | à étudier |

## Installer

Depuis les Releases : `espflash write-bin 0x0 anonymous-esp32s3.bin`, puis
`espflash monitor`. La carte affiche le réseau Wi-Fi qu'elle crée, son mot de
passe, son adresse et le jeton de diagnostic. Connectez-vous à ce réseau puis,
dans le client, `/connect http://<adresse>:8000`.

Pour rejoindre votre Wi-Fi, compilez vous-même :

```bash
WIFI_SSID=maison WIFI_PASSWORD='...' ./scripts/build-firmware.sh
```

Ne partagez pas une telle image : elle contient vos mots de passe.

## Différences avec le serveur complet
- Tout est en mémoire : un redémarrage efface messages et salons.
- 64 messages, 8 salons, 16 sessions, 8 connexions, chiffré de 8000 caractères.
- Pas de fichiers, d'administration ni d'indicateur de frappe.
- Groupes MLS d'environ 15 membres au plus par salon ; au-delà, les entrées échouent.
- **HTTP sans TLS** : le contenu reste chiffré de bout en bout, mais jetons et
  métadonnées sont visibles sur le réseau. Réseau local de confiance seulement,
  jamais exposé à Internet.

## Rapport de bug

```bash
uv sync --extra report
uv run anonymous-report wifi http://192.168.71.1:8000 --token JETON
uv run anonymous-report cable /dev/ttyACM0        # COM3 sous Windows
```

Par Wi-Fi : journal, compteurs, mémoire libre, cause du dernier redémarrage.
Par câble : redémarre la carte et capture la console, y compris les plantages
(utile quand le Wi-Fi ne répond plus). Mots de passe et jetons sont masqués ;
relisez le fichier avant de le partager.

## Développer sans carte

```bash
cargo run --manifest-path firmware/Cargo.toml   # même code, sur PC
```
