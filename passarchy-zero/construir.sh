#!/bin/sh
# Compila a imagem do cartão do Pi Zero 2 W: o serviço (Rust, aarch64) e o sistema (Buildroot).
#
#   passarchy-zero/construir.sh [pasta de dados]
#
# Os ficheiros da pasta de dados (passarchy.json, wpa_supplicant.conf, firebase.json) vão para a
# partição de dados; sem ela, a partição fica vazia. A imagem fica em saida/images/sdcard.img.
set -eu
AQUI=$(cd "$(dirname "$0")" && pwd)
RAIZ=$(dirname "$AQUI")
# Os caminhos de cada PC (o Buildroot, o Rust, o zig…) vêm do ambiente ou do local.env na raiz do
# repositório, que fica fora do git.
[ -f "$RAIZ/local.env" ] && { set -a; . "$RAIZ/local.env"; set +a; }
BR=${BUILDROOT:?indica a pasta do Buildroot em BUILDROOT}
SAIDA=${SAIDA:-$AQUI/saida}
# O kernel precisa do bc; BC_BIN é a pasta dele, se não estiver no PATH. O Buildroot recusa um
# PATH com a pasta atual (entradas vazias ou «.»).
PATH=$(printf '%s' "${BC_BIN:+$BC_BIN:}$PATH" | tr ':' '\n' | grep -v -e '^$' -e '^\.$' | paste -sd:)
export PATH
# A única chave que entra por SSH no Zero (no root), para as atualizações do serviço.
export PASSARCHY_CHAVE_SSH=${PASSARCHY_CHAVE_SSH:?indica a chave pública SSH em PASSARCHY_CHAVE_SSH}

mkdir -p "$SAIDA"
chmod 700 "$SAIDA"
# Sempre: assim cada mudança ao defconfig entra na compilação seguinte.
make -C "$BR" O="$SAIDA" BR2_EXTERNAL="$AQUI" passarchy_zero2w_defconfig
make -C "$BR" O="$SAIDA" toolchain

# O compilador da Bootlin que o Buildroot acabou de instalar (glibc, aarch64).
CC="$SAIDA/host/bin/aarch64-linux-gcc"
AR="$SAIDA/host/bin/aarch64-linux-ar"
(
	cd "$RAIZ"
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$CC" CC_aarch64_unknown_linux_gnu="$CC" \
		AR_aarch64_unknown_linux_gnu="$AR" \
		"${CARGO:-cargo}" build --release -p passarchy-servico --target aarch64-unknown-linux-gnu
)

# O pacote do firmware só copia o config.txt e o cmdline.txt quando se instala: reinstalá-lo sempre.
make -C "$BR" O="$SAIDA" rpi-firmware-reinstall
PASSARCHY_DADOS=${1:-} make -C "$BR" O="$SAIDA"
echo "Imagem: $SAIDA/images/sdcard.img"
