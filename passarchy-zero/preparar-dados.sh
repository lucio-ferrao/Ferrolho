#!/bin/bash
# Prepara a pasta de dados real do Zero: a configuração do Wi-Fi e o estado do serviço, com o código
# de recuperação, que só aparece aqui, uma vez, e o papel de recuperação em PDF para imprimir.
# Corre no teu terminal: o código não deve passar por mais lado nenhum.
#
#   passarchy-zero/preparar-dados.sh [pasta]      (por omissão ~/.local/share/passarchy/dados)
#   ENDERECO=anfitrião:porta, o endereço do serviço visto de fora (obrigatório)
#   IMPRESSORA=ipp://… para imprimir o papel por IPP (sem ela, o PDF fica para imprimires à mão)
#
# O papel em PDF fica só na memória ($XDG_RUNTIME_DIR) e vai direto para a impressora por IPP, sem
# CUPS; depois apaga-se. Se a impressora não responder, fica lá para o imprimires à mão.
set -euo pipefail
RAIZ=$(cd "$(dirname "$0")/.." && pwd)
# Os caminhos de cada PC (o Buildroot, o Rust, o zig…) vêm do ambiente ou do local.env na raiz do
# repositório, que fica fora do git.
[ -f "$RAIZ/local.env" ] && { set -a; . "$RAIZ/local.env"; set +a; }
DADOS=${1:-$HOME/.local/share/passarchy/dados}
SERVICO=${SERVICO:-$RAIZ/target/debug/passarchy-servico}
ENDERECO=${ENDERECO:?indica o endereço do serviço em ENDERECO}
IMPRESSORA=${IMPRESSORA:-}
# A pasta do keyarchy (ou a antiga, passarchy, se só essa existir).
CONFIG=$HOME/.config/keyarchy
[ ! -d "$CONFIG" ] && [ -d "$HOME/.config/passarchy" ] && CONFIG=$HOME/.config/passarchy
PAPEL=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/passarchy-recuperacao.pdf

# Manda o PDF à impressora: tal e qual, se ela aceitar PDF; senão, convertido em PWG raster (o
# formato do IPP Everywhere) pelo Ghostscript, a 600 ppp e em cinzento.
imprimir() {
	local pdf=$1 formatos raster
	if [ -z "$IMPRESSORA" ]; then
		echo "O papel ficou em $pdf, só na memória até reiniciares: imprime-o e apaga-o."
		return
	fi
	formatos=$(ipptool -tv "$IMPRESSORA" get-printer-attributes.test 2>/dev/null | grep 'document-format-supported' || true)
	if [ -z "$formatos" ]; then
		echo "A impressora ($IMPRESSORA) não respondeu. O papel ficou em $pdf, só na memória até"
		echo "reiniciares: imprime-o e apaga-o."
		return
	fi
	if grep -q 'application/pdf' <<<"$formatos"; then
		ipptool -q -f "$pdf" -d filetype=application/pdf "$IMPRESSORA" print-job.test
	else
		raster=${pdf%.pdf}.pwg
		gs -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pwgraster -r600 -dcupsColorSpace=18 \
			-dcupsBitsPerColor=8 -sOutputFile="$raster" "$pdf"
		ipptool -q -f "$raster" -d filetype=image/pwg-raster "$IMPRESSORA" print-job.test
		rm -f "$raster"
	fi
	rm -f "$pdf"
	echo "Papel de recuperação enviado para a impressora."
}
umask 077
mkdir -p "$DADOS"

if [ ! -f "$DADOS/wpa_supplicant.conf" ]; then
	read -rp "Rede Wi-Fi: " rede
	read -rsp "Palavra-passe: " senha
	echo
	# O wpa_passphrase escreve a palavra-passe também em claro, num comentário: fica de fora.
	# Portugal: sem o país, o Wi-Fi não usa os canais 12 e 13.
	{
		echo "country=PT"
		printf '%s\n' "$senha" | wpa_passphrase "$rede" | grep -v '^[[:space:]]*#psk='
	} > "$DADOS/wpa_supplicant.conf"
	unset senha
	echo "Wi-Fi guardado."
fi

if [ ! -f "$DADOS/passarchy.json" ]; then
	"$SERVICO" iniciar --dados "$DADOS" --pc "$CONFIG/pc/certificado.pem" \
		--endereco "$ENDERECO" --pdf "$PAPEL"
	imprimir "$PAPEL"
fi
