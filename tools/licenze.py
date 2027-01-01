"""Raccoglie i testi di licenza delle librerie incluse: licenze.py FILE [piattaforma]."""
import json, pathlib, subprocess, sys

meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", sys.argv[2] if len(sys.argv) > 2 else "x86_64-pc-windows-msvc"]))
used = {n["id"] for n in meta["resolve"]["nodes"]}
out = ["Certo include le librerie seguenti, ognuna con la propria licenza.\n"]
for p in sorted(meta["packages"], key=lambda p: p["name"]):
    if p["id"] not in used or p["source"] is None:
        continue
    out.append(f"{'=' * 78}\n{p['name']} {p['version']} - {p['license'] or 'vedi testo'}\n{p['repository'] or ''}\n")
    root = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in root.iterdir() if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))]
    if p["name"] == "openssl-src":
        files.append(root / "openssl" / "LICENSE.txt")
    for f in sorted(files):
        if f.exists():
            out.append(f.read_text("utf-8", "replace").strip() + "\n")
pathlib.Path(sys.argv[1]).write_text("\n".join(out), "utf-8")
print(f"{len(out)} sezioni")
