#!/bin/sh
# Instala o programa nativo da extensão: o keyarchy (compilado em target/release) em
# ~/.local/lib/passarchy e o manifesto org.ferrao.passarchy nas pastas do Chromium, do Chrome e do Firefox,
# só para a extensão do Passarchy (nahfggffbjamplchlhdfndcncpfcnoch, fixo pela chave pública do manifest.json).
# Argumentos opcionais: outras pastas de dados do Chromium (--user-data-dir), como a do browser
# que o Claude controla. A extensão carrega-se à parte, descompactada, a partir de extensao/.
set -eu
cd "$(dirname "$0")/.."
binario="$HOME/.local/lib/passarchy/keyarchy"
install -D -m 755 target/release/keyarchy "$binario"
manifesto='{
  "name": "org.ferrao.passarchy",
  "description": "Keyarchy: palavras-passe aprovadas no telemóvel",
  "path": "'"$binario"'",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://nahfggffbjamplchlhdfndcncpfcnoch/"]
}'
for pasta in "$HOME/.config/chromium" "$HOME/.config/google-chrome" "$@"; do
  [ -d "$pasta" ] || continue
  install -d "$pasta/NativeMessagingHosts"
  printf '%s\n' "$manifesto" > "$pasta/NativeMessagingHosts/org.ferrao.passarchy.json"
  echo "programa nativo registado em $pasta"
done
# O Firefox: uma só pasta para todos os perfis, e a extensão pelo id (browser_specific_settings).
install -d "$HOME/.mozilla/native-messaging-hosts"
printf '%s\n' '{
  "name": "org.ferrao.passarchy",
  "description": "Keyarchy: palavras-passe aprovadas no telemóvel",
  "path": "'"$binario"'",
  "type": "stdio",
  "allowed_extensions": ["keyarchy@ferrao.org"]
}' > "$HOME/.mozilla/native-messaging-hosts/org.ferrao.passarchy.json"
echo "programa nativo registado no Firefox"
