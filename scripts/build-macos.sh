#!/usr/bin/env bash
# Builds the macOS app on a Mac: ./scripts/build-macos.sh [version]
#
# dist/PoliNetwork eSign.app holds two universal binaries (arm64 + x86_64): the window, "PoliNetwork eSign" (Rust,
# gui/), the bundle's main executable; and the signing service, esign, which runs natively and whose x86_64 half runs
# the Intel-only official CIE middleware through Rosetta. Also writes dist/PoliNetwork-eSign-macos.zip, which the
# updater installs, and, when hdiutil works, dist/PoliNetwork-eSign-macos.dmg, to drag the app to Applications. Their
# names carry no version, so that releases/latest/download/<name> always downloads the latest release: the dashboard
# links the .dmg that way. Needs Go, Rust with both macOS targets, and Xcode's command-line tools; the .dmg's window
# (packaging/macos/dmg) also needs Python 3, and without it is a plain one.
#
# Signing: with MACOS_SIGN_IDENTITY set (a "Developer ID Application: …" identity in the keychain) the app is signed
# with the hardened runtime; with APPLE_API_KEY_PATH, APPLE_API_KEY_ID and APPLE_API_ISSUER_ID also set, the zip and
# the dmg are notarized and stapled. Without them the app is signed ad hoc, which macOS only runs after a warning.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
ldflags="-s -w -X main.version=$version"
app="dist/PoliNetwork eSign.app"
work="dist/macos-build"
rm -rf "$work" "$app"
mkdir -p "$work"

for arch in arm64 amd64; do
	clang_arch=$([ "$arch" = amd64 ] && echo x86_64 || echo arm64)
	GOOS=darwin GOARCH=$arch CC="clang -arch $clang_arch" go build -trimpath -ldflags "$ldflags" -o "$work/esign-$arch" ./cmd/esign
done
lipo -create -output "$work/esign" "$work/esign-arm64" "$work/esign-amd64"
lipo -info "$work/esign"

guis=()
for target in aarch64-apple-darwin x86_64-apple-darwin; do
	(cd gui && ESIGN_VERSION="$version" cargo build --release --locked --target "$target")
	guis+=("gui/target/$target/release/esign-gui")
done
lipo -create -output "$work/gui" "${guis[@]}"
lipo -info "$work/gui"

# The bundle layout and Info.plist come from the service itself (internal/install).
"$work/esign" bundle --gui "$work/gui" --out "$app"

iconset="$work/AppIcon.iconset"
mkdir -p "$iconset"
# Up to 32 pixels, the icon without the graph (packaging/branding/build-icons.sh).
icon_for() { if [ "$1" -le 32 ]; then echo packaging/macos/AppIcon-small.png; else echo packaging/macos/AppIcon.png; fi; }
for size in 16 32 128 256 512; do
	sips -z "$size" "$size" "$(icon_for "$size")" --out "$iconset/icon_${size}x${size}.png" >/dev/null
	double=$((size * 2))
	sips -z "$double" "$double" "$(icon_for "$double")" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"
# The .dmg window's background, in the app so that the disk shows nothing else: packaging/macos/dmg/build.py.
tiffutil -cathidpicheck packaging/macos/dmg/background.png packaging/macos/dmg/background@2x.png \
	-out "$app/Contents/Resources/DMGBackground.tiff" >/dev/null

identity="${MACOS_SIGN_IDENTITY:-}"
notarize=false
if [ -n "$identity" ] && [ -n "${APPLE_API_KEY_PATH:-}" ] && [ -n "${APPLE_API_KEY_ID:-}" ] && [ -n "${APPLE_API_ISSUER_ID:-}" ]; then
	notarize=true
fi

notarize_file() {
	xcrun notarytool submit "$1" --key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" \
		--issuer "$APPLE_API_ISSUER_ID" --wait --timeout 30m
}

if [ -n "$identity" ]; then
	# Developer ID with the hardened runtime, inside out. The entitlement lets the service load the CIE middleware,
	# which another team (IPZS) signs; the window loads nothing else.
	codesign --force --options runtime --timestamp --entitlements packaging/macos/entitlements.plist \
		--sign "$identity" "$app/Contents/MacOS/esign"
	codesign --force --options runtime --timestamp --sign "$identity" "$app/Contents/MacOS/PoliNetwork eSign"
	codesign --force --options runtime --timestamp --entitlements packaging/macos/entitlements.plist \
		--sign "$identity" "$app"
else
	codesign --force --deep --sign - --timestamp=none "$app"
fi
codesign --verify --strict --verbose=2 "$app"

zip="dist/PoliNetwork-eSign-macos.zip"
rm -f "$zip"
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
if $notarize; then
	notarize_file "$zip"
	xcrun stapler staple "$app"
	# Zip again so the downloaded app carries its ticket for offline Gatekeeper checks.
	rm -f "$zip"
	ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
	spctl --assess --type execute --verbose=2 "$app"
fi
echo "$zip"

dmg="dist/PoliNetwork-eSign-macos.dmg"
rm -f "$dmg"
# The window says to drag the app onto Applications, over packaging/macos/dmg/background.png: build.py lays it out.
# Without Python, a plain window with the same two icons.
make_dmg() {
	if python3 -m venv "$work/venv" &&
		"$work/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes \
			-r packaging/macos/dmg/requirements.txt &&
		"$work/venv/bin/python" packaging/macos/dmg/build.py "$app" "$dmg"; then
		return
	fi
	rm -f "$dmg"
	echo "packaging/macos/dmg/build.py failed: a .dmg with a plain window" >&2
	local staging="$work/dmg"
	mkdir -p "$staging"
	ditto "$app" "$staging/PoliNetwork eSign.app"
	ln -s /Applications "$staging/Applications"
	hdiutil create -quiet -volname "PoliNetwork eSign" -srcfolder "$staging" -ov -format UDZO "$dmg"
}
if make_dmg; then
	if [ -n "$identity" ]; then codesign --force --timestamp --sign "$identity" "$dmg"; fi
	if $notarize; then
		notarize_file "$dmg"
		xcrun stapler staple "$dmg"
	fi
	echo "$dmg"
else
	echo "hdiutil failed: no .dmg" >&2
fi
rm -rf "$work"
