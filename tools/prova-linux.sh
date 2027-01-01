#!/bin/bash
# Installa il pacchetto e prova l'app come farebbe una persona: avvio, Ctrl+V di un
# testo e di un file copiato. Poi lo disinstalla e ripete la prova con il portable.
# Da eseguire come root in un sistema usa e getta:
#   prova-linux.sh CARTELLA_CON_I_PACCHETTI [cartella per la foto]
set -euo pipefail
deb=$(realpath "$1/Certo-Debian-Ubuntu-Installer.deb"); portable=$(realpath "$1/Certo-Debian-Ubuntu-Portable"); foto=$(realpath "${2:-.}")/schermata-linux.png
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Prima solo Certo: se manca una dipendenza nel pacchetto, l'avvio deve fallire.
apt-get install -y -qq --no-install-recommends "$deb" >/dev/null
apt-get install -y -qq --no-install-recommends xvfb xauth xdotool xclip imagemagick tesseract-ocr tesseract-ocr-ita openssl desktop-file-utils >/dev/null
desktop-file-validate /usr/share/applications/certo.desktop
id prova >/dev/null 2>&1 || useradd -m prova
d=$(mktemp -d); chmod 755 "$d"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=www.esempio.it -addext subjectAltName=DNS:www.esempio.it \
  -keyout "$d/prova.key" -out "$d/prova.crt" 2>/dev/null
chown -R prova "$d"; touch "$foto"; chmod 666 "$foto"
cat > "$d/sessione" <<'S'
set -euo pipefail
d=$1 foto=$2 programma=$3
"$programma" 2>"$d/log" & app=$!
trap 'kill $app 2>/dev/null || true' EXIT
vedo() {
  for _ in $(seq 20); do
    kill -0 $app || { echo "Certo si è chiuso:"; cat "$d/log"; exit 1; }
    import -window root "$foto"
    testo=$(OMP_THREAD_LIMIT=1 tesseract "$foto" - -l ita --psm 11 2>/dev/null || true)
    if grep -qF "$1" <<<"$testo"; then echo "ok: '$1'"; return; fi
    sleep 1
  done
  echo "Non trovo '$1'. Nella finestra c'è:"; grep . <<<"$testo" || true; cat "$d/log"; exit 1
}
incolla() {
  w=$(xdotool search --onlyvisible --name '^Certo$' | tail -1)
  xdotool windowfocus --sync "$w"; sleep 0.5; xdotool key ctrl+v
}
vedo 'Trascina qui certificati'
xclip -selection clipboard -i "$d/prova.crt"; incolla
vedo 'www.esempio.it'
printf 'file://%s/prova.key\n' "$d" | xclip -selection clipboard -t text/uri-list; incolla
vedo 'è quella giusta'
S
prova() {
  su prova -c "LANG=it_IT.UTF-8 WINIT_X11_SCALE_FACTOR=2 xvfb-run -a -s '-screen 0 2200x1500x24' bash $d/sessione $d $foto $1"
}
prova certo
apt-get remove -y -qq certo >/dev/null
[ ! -e /usr/bin/certo ] && echo "ok: disinstallato"
install -o prova -m 755 "$portable" "$d/Certo-Debian-Ubuntu-Portable"
prova "$d/Certo-Debian-Ubuntu-Portable"
echo "ok: portable"
