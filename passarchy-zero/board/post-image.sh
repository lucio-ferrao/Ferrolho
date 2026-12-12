#!/bin/bash
# A imagem do cartão: arranque (FAT), sistema (ext4, só de leitura) e dados (ext4).
# Os ficheiros da pasta PASSARCHY_DADOS, se houver, vão para a partição de dados.
set -euo pipefail
umask 077
AQUI=$(dirname "$0")
CFG="$BINARIES_DIR/genimage.cfg"

FICHEIROS=()
for f in "$BINARIES_DIR"/*.dtb "$BINARIES_DIR"/rpi-firmware/*; do
	[ -e "$f" ] || continue
	FICHEIROS+=("${f#"$BINARIES_DIR"/}")
done
FICHEIROS+=("$(sed -n 's/^kernel=//p' "$BINARIES_DIR/rpi-firmware/config.txt")")
LISTA=$(printf '\\t\\t\\t"%s",\\n' "${FICHEIROS[@]}")
sed "s|#BOOT_FILES#|$LISTA|" "$AQUI/genimage.cfg.in" > "$CFG"

DADOS="$BUILD_DIR/passarchy-dados"
rm -rf "$DADOS"
mkdir -p "$DADOS"
if [ -n "${PASSARCHY_DADOS:-}" ]; then
	cp -a "$PASSARCHY_DADOS"/. "$DADOS"/
fi
rm -f "$BINARIES_DIR/dados.ext4"
"$HOST_DIR/sbin/mke2fs" -q -t ext4 -L dados -d "$DADOS" "$BINARIES_DIR/dados.ext4" 64M
rm -rf "$DADOS"

TMP="$BUILD_DIR/genimage.tmp"
RAIZ="$BUILD_DIR/genimage.raiz"
rm -rf "$TMP" "$RAIZ"
mkdir -p "$RAIZ"
genimage --rootpath "$RAIZ" --tmppath "$TMP" --inputpath "$BINARIES_DIR" \
	--outputpath "$BINARIES_DIR" --config "$CFG"
rm -rf "$RAIZ"
