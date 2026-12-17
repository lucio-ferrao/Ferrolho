#!/bin/sh
# Compila o gestor, o comando ferrolho e o middleware do ssh (passarchy_ssh.dll) para o Windows
# ARM64 (alvo gnullvm, com o zig como compilador e ligador) e monta a pasta do pacote em
# target/ferrolho-windows/Ferrolho, com o zip ao lado. No Windows, com o modo de programador ligado:
#   Add-AppxPackage -Register <pasta>\AppxManifest.xml
set -eu
cd "$(dirname "$0")/.."
RAIZ=$(pwd)
# Os caminhos de cada PC (o Buildroot, o Rust, o zig…) vêm do ambiente ou do local.env na raiz do
# repositório, que fica fora do git.
[ -f "$RAIZ/local.env" ] && { set -a; . "$RAIZ/local.env"; set +a; }
# O zig (ZIG, por omissão o do PATH) faz de compilador e de ligador, pelo zig-cc daqui.
export ZIG=${ZIG:-zig}
export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER="$RAIZ/ferrolho-windows/zig-cc"
export CC_aarch64_pc_windows_gnullvm="$RAIZ/ferrolho-windows/zig-cc"
export AR_aarch64_pc_windows_gnullvm="$ZIG ar"
alvo=aarch64-pc-windows-gnullvm
"${CARGO:-cargo}" build --release --target $alvo -p ferrolho-windows -p ferrolho-pc -p ferrolho-ssh
saida=target/ferrolho-windows
rm -rf target/ferrolho-windows/Ferrolho target/ferrolho-windows/ferrolho-windows.zip
mkdir -p "$saida/Ferrolho/Assets"
cp ferrolho-windows/pacote/AppxManifest.xml "$saida/Ferrolho/"
cp ferrolho-windows/pacote/Assets/*.png "$saida/Ferrolho/Assets/"
cp target/$alvo/release/ferrolho-gestor.exe target/$alvo/release/ferrolho.exe "$saida/Ferrolho/"
# O ssh com as chaves no Ferrolho: SecurityKeyProvider <pasta>\passarchy_ssh.dll.
cp target/$alvo/release/passarchy_ssh.dll "$saida/Ferrolho/"
# As palavras-passe no Chrome e no Edge: a extensão (carregada descompactada) e o registo do programa nativo.
cp -r ferrolho-extensao/extensao "$saida/Ferrolho/extensao"
cp ferrolho-windows/instalar-extensao.ps1 "$saida/Ferrolho/"
(cd "$saida" && zip -qr ferrolho-windows.zip Ferrolho)
ls -la "$saida/Ferrolho" "$saida/ferrolho-windows.zip"
