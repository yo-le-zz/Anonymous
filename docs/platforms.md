# Plateformes

| Plateforme | Forme | État |
|---|---|---|
| Linux amd64 | binaires, .deb, .rpm, Docker | testé |
| Linux arm64, macOS arm64 | binaires (et Docker arm64) | construit en CI, non testé |
| Linux armv7, riscv64 | image Docker `...-armv7`, `...-riscv64` | noyau compilé en croisé ; image expérimentale |
| FreeBSD | roue Python : `pip install anonymous-*.whl` | expérimental, jamais construit |
| ESP32-S3 PSRAM octale | `anonymous-s3-octal.bin` | compilé, non testé sur carte |
| ESP32-S3 PSRAM quadruple | `anonymous-s3-quad.bin` | pas encore compilé ni testé |
| ESP32 WROVER | `anonymous-esp32.bin` | non testé sur carte |

Les cartes sans PSRAM ne sont pas prises en charge.
