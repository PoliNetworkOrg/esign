#!/usr/bin/env bash
# Builds the Windows release on Windows (Git Bash): ./scripts/build-windows.sh [version]
# Needs Go with a MinGW-w64 gcc (cgo), Rust with the MSVC toolchain and NSIS (makensis).
#
# Writes:
#   dist/PoliNetwork-eSign-Setup.exe         the installer: per user, no administrator rights; the updater runs it too
#   dist/PoliNetwork-eSign-windows-amd64.zip the same files to run without installing (they install themselves once)
# esign.exe is the signing service, a GUI-subsystem program (no console window) that attaches to the console of the
# terminal it is started from; "PoliNetwork eSign.exe" is the window. The names carry no version, so that
# releases/latest/download/<name> always downloads the latest release: the dashboard and the updater link them so.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
work="dist/windows-amd64"
rm -rf "$work"
mkdir -p "$work"

GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC="${CC:-gcc}" \
	go build -trimpath -ldflags "-H=windowsgui -s -w -X main.version=$version" -o "$work/esign.exe" ./cmd/esign

target="${CARGO_BUILD_TARGET:-x86_64-pc-windows-msvc}"
(cd gui && ESIGN_VERSION="$version" cargo build --release --locked --target "$target")
cp "gui/target/$target/release/esign-gui.exe" "$work/PoliNetwork eSign.exe"
cp README.md LICENSE packaging/windows/icon.ico "$work/"

makensis="${MAKENSIS:-$(command -v makensis || echo "/c/Program Files (x86)/NSIS/makensis.exe")}"
setup="dist/PoliNetwork-eSign-Setup.exe"
rm -f "$setup"
# makensis resolves paths from the script's folder; Windows paths for the native program.
abs() { if command -v cygpath >/dev/null; then cygpath -w "$(realpath "$1")"; else realpath "$1"; fi; }
"$makensis" -V2 -DVERSION="$version" -DSRC="$(abs "$work")" -DOUT="$(abs dist)\\PoliNetwork-eSign-Setup.exe" \
	packaging/windows/installer.nsi
echo "$setup"

zip="dist/PoliNetwork-eSign-windows-amd64.zip"
rm -f "$zip"
if command -v zip >/dev/null; then
	(cd "$work" && zip -q -9 "../$(basename "$zip")" esign.exe "PoliNetwork eSign.exe" README.md LICENSE)
else
	powershell -NoProfile -Command "Compress-Archive -Path '$(abs "$work")\\esign.exe','$(abs "$work")\\PoliNetwork eSign.exe','$(abs "$work")\\README.md','$(abs "$work")\\LICENSE' -DestinationPath '$(abs dist)\\$(basename "$zip")'"
fi
echo "$zip"
