#!/bin/bash
# Espera pela compilação da app (workflow android.yml) do commit no GitHub e descarrega o APK
# assinado (artefacto keyarchy-release) para keyarchy-android/build/ci/<commit>/, que escreve no
# fim. O gh precisa do token, que o Keyarchy dá a este script e só a ele:
#   keyarchy correr --site https://api.github.com --variavel GH_TOKEN -- keyarchy-android/apk-da-ci.sh <commit>
# No telemóvel aparece só `apk-da-ci.sh <commit>`.
set -euo pipefail

raiz=$(cd "$(dirname "$0")/.." && pwd)
commit=$(git -C "$raiz" rev-parse --verify "${1:?diz o commit}^{commit}")
destino="$raiz/keyarchy-android/build/ci/${commit:0:7}"
repo=lucio-ferrao/Keyarchy
gh=/usr/bin/gh

if [ -f "$destino/app-release.apk" ]; then
	echo "$destino/app-release.apk"
	exit 0
fi
# A compilação aparece no GitHub uns segundos depois do push.
id=""
for _ in $(seq 30); do
	id=$("$gh" run list -R "$repo" -w android.yml -c "$commit" -L 1 --json databaseId -q '.[0].databaseId')
	[ -n "$id" ] && break
	sleep 10
done
[ -n "$id" ] || { echo "sem compilação do ${commit:0:7} no GitHub" >&2; exit 1; }
"$gh" run watch "$id" -R "$repo" --exit-status --interval 20 >/dev/null
"$gh" run download "$id" -R "$repo" -n keyarchy-release -D "$destino"
echo "$destino/app-release.apk"
