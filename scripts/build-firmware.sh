#!/usr/bin/env bash
# Compile le firmware ESP32-S3 et produit une image à flasher à l'adresse 0.
# Prérequis (une fois) : cargo install espup ldproxy espflash ; espup install
# Facultatif : WIFI_SSID, WIFI_PASSWORD, ANONYMOUS_PASSWORD (inclus dans l'image !)
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f "$HOME/export-esp.sh" ] && . "$HOME/export-esp.sh"
(cd firmware/esp32s3 && cargo build --release)

mkdir -p dist
espflash save-image --chip esp32s3 --merge --flash-size 8mb \
    firmware/esp32s3/target/xtensa-esp32s3-espidf/release/anonymous-esp32s3 \
    dist/anonymous-esp32s3.bin
echo "Image : dist/anonymous-esp32s3.bin"
echo "Flasher : espflash write-bin 0x0 dist/anonymous-esp32s3.bin"
