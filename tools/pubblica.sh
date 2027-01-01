#!/bin/bash
# Completa una release creata a mano: prende i file provati da Build, li firma e li aggiunge.
# Variabili: TAG, UPDATE_KEY, GH_TOKEN, GITHUB_REPOSITORY, RUNNER_TEMP.
set -euo pipefail
errore() { echo "::error::$1"; exit 1; }
[ -n "$UPDATE_KEY" ] || errore "Manca il segreto UPDATE_KEY."
export GH_REPO=$GITHUB_REPOSITORY
commit=$(gh api "repos/$GH_REPO/commits/$TAG" --jq .sha)
version=$(gh api "repos/$GH_REPO/contents/Cargo.toml?ref=$commit" -H "Accept: application/vnd.github.raw" | sed -n 's/^version = "\(.*\)"/\1/p' | sed -n 1p)
[ "$TAG" = "v$version" ] || errore "Il tag è $TAG, ma questo codice è la versione $version: il tag giusto è v$version."

# La build di questo commit su main; se è ancora in corso, si aspetta.
for _ in $(seq 120); do
  read -r run stato esito < <(gh run list --workflow build.yml --commit "$commit" --branch main --event push --limit 1 \
    --json databaseId,status,conclusion --jq '.[] | "\(.databaseId) \(.status) \(.conclusion)"') || errore "Nessuna build per questo commit: crea il tag su main."
  [ "$stato" = completed ] && break
  echo "Build $run: $stato"; sleep 30
done
[ "$stato $esito" = "completed success" ] || errore "La build $run non è verde ($stato $esito)."
out=$RUNNER_TEMP/out; rel=$RUNNER_TEMP/rel; mkdir "$rel"
gh run download "$run" --name certo-windows --dir "$out"
gh run download "$run" --name certo-linux --dir "$out"

cp "$out/target/release/certo.exe" "$rel/Certo-Windows-Portable.exe"
cp "$out/target/release/Certo-Windows-Installer.exe" "$out"/{Certo-Debian-Ubuntu-Portable,Certo-Debian-Ubuntu-Installer.deb,THIRD-PARTY-LICENSES.txt} "$rel/"
cd "$rel"
voce() { printf '"%s":{"file":"%s","sha256":"%s","size":%s}' "$1" "$2" "$(sha256sum "$2" | cut -d' ' -f1)" "$(stat -c %s "$2")"; }
printf '{"version":"%s","files":{%s,%s,%s}}' "$version" "$(voce windows Certo-Windows-Portable.exe)" \
  "$(voce linux-package Certo-Debian-Ubuntu-Installer.deb)" "$(voce linux-portable Certo-Debian-Ubuntu-Portable)" > "$RUNNER_TEMP/json"
(
  umask 077
  trap 'rm -f "$RUNNER_TEMP/k.pem"' EXIT
  printf '%s\n' "$UPDATE_KEY" > "$RUNNER_TEMP/k.pem"
  openssl pkeyutl -sign -inkey "$RUNNER_TEMP/k.pem" -rawin -in "$RUNNER_TEMP/json" -out "$RUNNER_TEMP/firma"
)
# Per ultimo il file che annuncia l'aggiornamento: quando compare, gli altri ci sono già.
gh release upload "$TAG" --clobber ./*
{ cat "$RUNNER_TEMP/json"; echo; base64 -w0 "$RUNNER_TEMP/firma"; echo; } > update.txt
gh release upload "$TAG" --clobber update.txt

# Titolo e testo scelti a mano restano; se mancano, si usano quelli pronti.
cd "$OLDPWD"
opzioni=()
[ -n "$(gh release view "$TAG" --json name --jq '.name // ""')" ] || opzioni+=(--title "Certo $version")
[ -n "$(gh release view "$TAG" --json body --jq '.body // ""')" ] || opzioni+=(--notes-file .github/release-notes.md)
[ ${#opzioni[@]} = 0 ] || gh release edit "$TAG" "${opzioni[@]}"
