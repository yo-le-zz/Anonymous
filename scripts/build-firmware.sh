#!/usr/bin/env bash
# Compile le firmware et produit une image à flasher à l'adresse 0.
# Usage : build-firmware.sh [s3-octal|s3-quad|esp32]
# Prérequis (une fois) : cargo install espup ldproxy espflash ; espup install
# Facultatif : WIFI_SSID, WIFI_PASSWORD, ANONYMOUS_PASSWORD (inclus dans l'image !)
set -euo pipefail
cd "$(dirname "$0")/.."

variant="${1:-s3-octal}"
case "$variant" in
    s3-octal) chip=esp32s3; flash=8mb ;;
    s3-quad)  chip=esp32s3; flash=4mb ;;
    esp32)    chip=esp32;   flash=4mb ;;
    *) echo "Carte inconnue : $variant (s3-octal, s3-quad, esp32)" >&2; exit 2 ;;
esac

[ -f "$HOME/export-esp.sh" ] && . "$HOME/export-esp.sh"
export MCU="$chip"
export ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.$variant"
target="xtensa-$chip-espidf"
(cd firmware/esp32s3 && CARGO_TARGET_DIR="target/$variant" cargo build --release --target "$target")

mkdir -p dist
image="dist/anonymous-$variant.bin"
espflash save-image --chip "$chip" --merge --flash-size "$flash" \
    "firmware/esp32s3/target/$variant/$target/release/anonymous-esp32s3" "$image"
echo "Image : $image"
echo "Flasher : espflash write-bin 0x0 $image"
