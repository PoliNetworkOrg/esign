#!/usr/bin/env bash
# Draws the PoliNetwork eSign icon (esign-icon.py) with VectorCraft and writes it for every target:
#   packaging/macos/AppIcon.png, AppIcon-small.png    macOS, on Apple's grid (build-macos.sh makes the .icns: the small
#                                                     one for 16 and 32 pixels)
#   packaging/windows/icon.ico                        the Windows executable and installer: 16 to 32 pixels small,
#                                                     48 to 256 flat
#   internal/server/web/assets/logo.png               the pages' bar, the app's window and the Linux packages (256)
#   internal/server/web/assets/favicon.png            the pages' tab (small, 64)
#   packaging/branding/esign-icon.svg, .vectorcraft   the flat icon, to edit or reuse
#   packaging/macos/dmg/esign-icon.svg                small, beside the name in the .dmg window's background
#                                                     (render it again: packaging/macos/dmg/render.swift)
# Run on a Mac from the repository root, after changing esign-icon.py, and commit the files. Needs VectorCraft
# (ArtCraft) and ImageMagick.
set -euo pipefail
cd "$(dirname "$0")/../.."
vc="${VECTORCRAFT_CLI:-/Applications/VectorCraft.app/Contents/MacOS/vectorcraft-cli}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for variant in mac mac-small flat small; do
	python3 packaging/branding/esign-icon.py "$variant" "$work/$variant.json"
done
render() { # variant, pixels, output
	"$vc" run --commands "$work/$1.json" --export "$3" --width "$2" --background transparent >/dev/null
}

render mac 1024 packaging/macos/AppIcon.png
render mac-small 1024 packaging/macos/AppIcon-small.png
render flat 256 internal/server/web/assets/logo.png
render small 64 internal/server/web/assets/favicon.png
"$vc" run --commands "$work/flat.json" --export packaging/branding/esign-icon.svg \
	--export packaging/branding/esign-icon.vectorcraft >/dev/null
"$vc" run --commands "$work/small.json" --export packaging/macos/dmg/esign-icon.svg >/dev/null

ico=()
for size in 16 24 32 48 64 128; do
	variant=$([ "$size" -le 32 ] && echo small || echo flat)
	render "$variant" "$size" "$work/ico-$size.png"
	ico+=("$work/ico-$size.png")
done
magick "${ico[@]}" "$work/small.ico"
render flat 256 "$work/ico-256.png"
# The 256-pixel image goes in as a PNG, as Windows icons usually hold it, the smaller ones as bitmaps.
python3 - "$work/small.ico" "$work/ico-256.png" packaging/windows/icon.ico <<'PY'
import struct, sys
ico, png, out = sys.argv[1:]
data, big = open(ico, "rb").read(), open(png, "rb").read()
count = struct.unpack_from("<H", data, 4)[0]
entries = [struct.unpack_from("<BBBBHHII", data, 6 + 16 * i) for i in range(count)]
images = [data[e[7]:e[7] + e[6]] for e in entries]
entries.append((0, 0, 0, 0, 1, 32, len(big), 0))
images.append(big)
offset = 6 + 16 * len(entries)
head = struct.pack("<HHH", 0, 1, len(entries))
for e, image in zip(entries, images):
    head += struct.pack("<BBBBHHII", *e[:6], len(image), offset)
    offset += len(image)
open(out, "wb").write(head + b"".join(images))
PY
