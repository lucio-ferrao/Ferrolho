#!/bin/sh
# Põe o serviço no sistema, monta a partição de dados e deixa o serviço a cargo do init.
set -eu
AQUI=$(dirname "$0")
BINARIO=${PASSARCHY_BINARIO:-$AQUI/../../target/aarch64-unknown-linux-gnu/release/passarchy-servico}
install -D -m 0755 "$BINARIO" "$TARGET_DIR/usr/bin/passarchy-servico"
mkdir -p "$TARGET_DIR/dados"
grep -q ' /dados ' "$TARGET_DIR/etc/fstab" ||
	printf '/dev/mmcblk0p3\t/dados\text4\trw,noatime,nosuid,nodev,noexec\t0\t0\n' >> "$TARGET_DIR/etc/fstab"
grep -q passarchy "$TARGET_DIR/etc/inittab" ||
	echo '::respawn:/usr/libexec/passarchy/servir' >> "$TARGET_DIR/etc/inittab"
# SSH para as atualizações do serviço: só a chave pública de PASSARCHY_CHAVE_SSH, no root.
# O construir.sh passa o caminho: dentro do Buildroot o $HOME não é o do utilizador.
CHAVE_SSH=${PASSARCHY_CHAVE_SSH:?falta PASSARCHY_CHAVE_SSH}
[ -s "$CHAVE_SSH" ] || { echo "a chave SSH $CHAVE_SSH está vazia ou não existe" >&2; exit 1; }
install -d -m 0700 "$TARGET_DIR/root/.ssh"
install -m 0600 "$CHAVE_SSH" "$TARGET_DIR/root/.ssh/authorized_keys"
