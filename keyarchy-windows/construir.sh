#!/bin/sh
# Compila o gestor, o comando keyarchy e o middleware do ssh (passarchy_ssh.dll) para o Windows
# ARM64 (alvo gnullvm, com o zig como compilador e ligador) e monta a pasta do pacote em
# target/keyarchy-windows/Keyarchy, com o zip ao lado. No Windows, com o modo de programador ligado:
#   Add-AppxPackage -Register <pasta>\AppxManifest.xml
set -eu
cd "$(dirname "$0")/.."
RAIZ=$(pwd)
# Os caminhos de cada PC (o Buildroot, o Rust, o zig…) vêm do ambiente ou do local.env na raiz do
# repositório, que fica fora do git.
[ -f "$RAIZ/local.env" ] && { set -a; . "$RAIZ/local.env"; set +a; }
# O zig (ZIG, por omissão o do PATH) faz de compilador e de ligador, pelo zig-cc daqui.
export ZIG=${ZIG:-zig}
export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER="$RAIZ/keyarchy-windows/zig-cc"
export CC_aarch64_pc_windows_gnullvm="$RAIZ/keyarchy-windows/zig-cc"
export AR_aarch64_pc_windows_gnullvm="$ZIG ar"
alvo=aarch64-pc-windows-gnullvm
"${CARGO:-cargo}" build --release --target $alvo -p keyarchy-windows -p keyarchy-pc -p keyarchy-ssh
saida=target/keyarchy-windows
rm -rf target/keyarchy-windows/Keyarchy target/keyarchy-windows/keyarchy-windows.zip
mkdir -p "$saida/Keyarchy/Assets"
cp keyarchy-windows/pacote/AppxManifest.xml "$saida/Keyarchy/"
cp keyarchy-windows/pacote/Assets/*.png "$saida/Keyarchy/Assets/"
cp target/$alvo/release/keyarchy-gestor.exe target/$alvo/release/keyarchy.exe "$saida/Keyarchy/"
# O ssh com as chaves no Keyarchy: SecurityKeyProvider <pasta>\passarchy_ssh.dll.
cp target/$alvo/release/passarchy_ssh.dll "$saida/Keyarchy/"
# As palavras-passe no Chrome e no Edge: a extensão (carregada descompactada) e o registo do programa nativo.
cp -r keyarchy-extensao/extensao "$saida/Keyarchy/extensao"
cp keyarchy-windows/instalar-extensao.ps1 "$saida/Keyarchy/"
(cd "$saida" && zip -qr keyarchy-windows.zip Keyarchy)
ls -la "$saida/Keyarchy" "$saida/keyarchy-windows.zip"
