# PoliNetwork eSign — technical documentation

[Italiano](../README.md) · [English](../README.en.md) · **Technical documentation**

How PoliNetwork eSign works, how to install it by hand, configure it, troubleshoot it and develop it. For a short user
guide, see the [README](../README.md).

PoliNetwork eSign is a small program that lets the [PoliNetwork admin dashboard](https://github.com/PoliNetworkOrg/admin)
sign PDFs with the Italian electronic identity card (CIE) on Windows, macOS and Linux.

It has two parts:

- the **signing service** (`esign`, Go, `cmd/esign`), which starts at login and listens on `127.0.0.1:47321`. The
  dashboard opens its page (`http://127.0.0.1:47321/sign`) in a popup. You type your CIE PIN there, the service reads
  the card through an NFC reader and signs; the PIN never leaves your computer. The PDF itself is prepared and
  finalized by the PoliNetwork backend (PAdES), the service only signs a digest with the card. It also checks for and
  installs updates.
- the **app** (`gui/`, Rust with [GPUI](https://www.gpui.rs/)), the window you open from Applications or the Start
  menu: it shows the reader and the card, the signing method, CIE ID's middleware, the version and updates, and
  changes the settings, through the service's loopback API (`GET /api/app`, `POST /api/settings`,
  `POST /api/update`). It draws natively on the GPU, with no browser engine: about 50 MB of memory while open, nothing
  once closed. The service runs without it.

In this document "the service" is the `esign` program.

> Work in progress: see the tracker in the admin repository, `docs/esign/TRACKER.md`.

## Contents

- [Requirements and CIE providers](#what-you-need)
- [Remembering the PIN](#remembering-the-pin)
- [Install](#install): [macOS](#macos-apple-silicon-and-intel), [Windows](#windows), [Linux](#linux)
- [Using it](#using-it)
- [Troubleshooting](#troubleshooting)
- [Configuration](#configuration)
- [Commands](#commands)
- [Development](#development), [How signing works](#how-signing-works)
- [Code signing](#code-signing)

## What you need

- A CIE (Carta d'Identità Elettronica 3.0) and its 8-digit PIN.
- A contactless (NFC) smart-card reader, for example a bit4id miniLector AIR NFC. Most readers work without drivers on
  Windows and macOS; on Linux they need `pcscd` (see below).
- Nothing else by default. The service signs with one of these providers, in the order the **strategy** sets:
  - `builtin` (the default): `cie`, then `cie-mw`, then `opencie`. No other software, no pairing, no permission.
  - `middleware`: `cie-mw`, then `opencie`, then `cie`, for those who prefer the official middleware.

  Choose it in the app (**Advanced → Default signing method**) or with `strategy` in the
  [configuration](#configuration). CIE ID can stay installed either way: the built-in provider opens the reader in
  shared mode and holds it only for the length of a PC/SC transaction, so CIE ID and PoliNetwork eSign use the same
  reader one after the other. The providers:
  - `cie-mw`, the middleware that comes with CIE ID
    ([cartaidentita.interno.gov.it](https://www.cartaidentita.interno.gov.it/pa-e-imprese/documentazione-middleware-cie/);
    on the Mac App Store it is listed as "Software CIE"). It works only with cards "paired" on this computer, a one-time
    step with the full PIN. If the card is not paired yet, the service pairs it through the middleware the first time
    you sign; on macOS, pair it in CIE ID when you install it (see below).
  - `opencie`, [OpenCIE](https://github.com/M0Rf30/opencie-pkcs11): put its PKCS#11 module
    (`libopencie-pkcs11.so`, `.dylib` or `.dll`) next to the service or in the service's configuration folder. It also
    keeps a pairing cache, which the service creates the same way.
  - `cie`, built into the service: it talks to the card directly over PC/SC with the CIE's IAS protocol (secure
    channel, chip authentication, PIN, signature), with no other software and no pairing. Before sending the PIN it
    checks that the card is a genuine CIE: the card's document security object must be signed by a Document Signer
    of the Italian Country Signing CA, whose certificates (CSCA00–05 from
    [csca-ita.interno.gov.it](https://csca-ita.interno.gov.it/), SHA-256 fingerprints in
    [`internal/token/cie/ias/csca/SHA256SUMS`](../internal/token/cie/ias/csca/SHA256SUMS)) are built into the service, and it must cover the chip's authentication
    key and DH parameters. It is new and has not been tested on physical cards yet.

  The PIN reaches at most one of them: once a provider has sent it to the card, a failure is reported, never retried
  elsewhere. Once a provider is ready to sign, the ones after it are not asked for their status: with the built-in
  provider first and a card on the reader, CIE ID's middleware is never loaded, and macOS never asks about its files.

### Remembering the PIN

When you sign, you can tick **Remember the PIN on this computer for 30 minutes**. For the next 30 minutes, signing
needs only a click on **Sign**: you don't type the PIN again. The service keeps the PIN in memory only, never on disk,
and forgets it:

- 30 minutes after you typed it, however often it was used;
- as soon as the CIE leaves the reader, so the PIN is never sent to a card placed later;
- when the card on the reader is not the one the PIN was typed for, or the card reports any error;
- when you choose **Use a different PIN**, type the PIN without ticking the box, or the service stops.

Only the browser where you typed the PIN can use it, through a random key in a cookie that the page's scripts cannot
read. The dashboard never sees the PIN.

## Install

Download the file for your system from the [latest release](https://github.com/PoliNetworkOrg/esign/releases/latest).
The service starts when you log in, and the dashboard can start it with a `polinetwork-esign://open` link when it is
not running.

### Updates

On macOS and Windows the service checks the latest GitHub release a minute after it starts and every 6 hours, or when
you press **Check now** in the app. With **Install updates automatically** on (the default; `autoUpdate` in the
configuration), it downloads the new version, checks it and installs it when no signature is running, then restarts;
an open window offers to reopen on the new version. Otherwise the app offers **Install**. The checks:

- the download's SHA-256 must match the release's `SHA256SUMS.txt`;
- macOS: the new app must be signed by the same Developer ID team as the running one (`codesign --verify --strict
  --deep` with a requirement naming the bundle identifier and the team). The service replaces the app in place, so its
  folder must be writable by the user (an administrator's `/Applications` is);
- Windows: when the running `esign.exe` is Authenticode-signed, the installer must be too. The service runs
  `PoliNetwork-eSign-Setup.exe /S /UPDATE`.

A copy that cannot update itself (unsigned, not in its app bundle or installed by hand from the `.zip`) only reports
new versions, with a link to the download. On Linux, updates come from the package manager.

Until v0.1.x the service was called PoliNetwork Sign Agent. Installing PoliNetwork eSign removes it (app, login item,
link handler, Debian package) and keeps its configuration and card pairings.

### macOS (Apple Silicon and Intel)

1. Download [`PoliNetwork-eSign-macos.dmg`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg)
   and open it.
2. Drag **PoliNetwork eSign** onto **Applications**, then open it from there.
3. The app runs `esign setup`: the service starts at login (it appears in **System Settings > General > Login
   Items**), handles `polinetwork-esign://` links and starts now. The window shows the reader, the card and the
   signing method. Opened from the disk image, the app asks to be moved to Applications first.

The bundle holds the window (`Contents/MacOS/PoliNetwork eSign`, the main executable) and the service
(`Contents/MacOS/esign`), both universal. Versions up to 0.4 copied themselves to `~/Applications`: the first launch of
the new app removes that copy and its login item.

With the `middleware` strategy, signatures go through CIE ID's middleware, which is built for Intel Macs only: on Apple
Silicon the service runs it in a helper process under Rosetta (`softwareupdate --install-rosetta`). Pair the card in
CIE ID first. The middleware reads the pairing from CIE ID's own folder, which macOS lets other apps read only with
**Full Disk Access**: the app says so, and **Open Privacy Settings** opens **System Settings > Privacy & Security > Full
Disk Access**, where PoliNetwork eSign has listed itself; turn it on. The default `builtin` strategy needs none of this.

### Windows

1. Download
   [`PoliNetwork-eSign-Setup.exe`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-Setup.exe)
   and run it. It installs for your user only, without administrator rights.
2. The program is not code-signed yet: if SmartScreen warns, choose **More info > Run anyway**.
3. It installs to `%LOCALAPPDATA%\Programs\PoliNetwork eSign` (the window, `PoliNetwork eSign.exe`, and the service,
   `esign.exe`), adds a Start menu entry and an entry in **Settings > Apps > Installed apps**, and runs `esign.exe
   setup`: the service starts at login and now, and handles `polinetwork-esign://` links.

The installer is built with NSIS (`packaging/windows/installer.nsi`). Versions up to 0.4 copied `esign.exe` to
`%LOCALAPPDATA%\PoliNetwork\eSign`: setup removes that copy. `PoliNetwork-eSign-windows-amd64.zip` still holds both
programs, for those who cannot run installers; opened from it, `esign.exe` installs itself as before, without the
window, and does not update itself.

### Linux

Packages for x86_64 (amd64) and arm64 (aarch64) install `pcscd` and the reader drivers, start the service right away and
at every login, and register the `polinetwork-esign://` link handler. On Debian, Ubuntu and Fedora, updates come with
the rest of the system.

**Arch Linux, Omarchy, Manjaro, EndeavourOS** and other Arch-based systems: download
`polinetwork-esign-<version>-1-x86_64.pkg.tar.zst` (or `-aarch64`) from the
[latest release](https://github.com/PoliNetworkOrg/esign/releases/latest) and run
`sudo pacman -U ./polinetwork-esign-<version>-1-x86_64.pkg.tar.zst`, or paste this, which does the same for the latest
version:

```sh
v=$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/PoliNetworkOrg/esign/releases/latest); v=${v##*/v}
pkg="polinetwork-esign-$v-1-$(uname -m).pkg.tar.zst"
curl -fLO "https://github.com/PoliNetworkOrg/esign/releases/download/v$v/$pkg" && sudo pacman -U "./$pkg"
```

Run the same commands again to update. An AUR package (`yay -S polinetwork-esign-bin`), which would update with the
system, is coming.

**Debian, Ubuntu, Linux Mint, Pop!_OS** and derivatives: download `polinetwork-esign_<version>_amd64.deb` (or
`_arm64.deb`) from the [latest release](https://github.com/PoliNetworkOrg/esign/releases/latest), then

```sh
sudo apt install ./polinetwork-esign_<version>_amd64.deb
```

The package adds the PoliNetwork APT repository, so `sudo apt upgrade` (or Software Updater) keeps it up to date.

**Fedora**:

```sh
sudo dnf config-manager addrepo --from-repofile=https://polinetworkorg.github.io/esign/polinetwork-esign.repo
sudo dnf install polinetwork-esign
```

or download `polinetwork-esign-<version>-1.x86_64.rpm` (or `.aarch64.rpm`) from the release and run
`sudo dnf install ./polinetwork-esign-<version>-1.x86_64.rpm`, which adds the same repository. `sudo dnf upgrade`
(or GNOME Software) keeps it up to date.

**Other distributions**, from the `.tar.gz`:

```sh
tar xzf polinetwork-esign-<version>-linux-amd64.tar.gz
./polinetwork-esign-<version>-linux-amd64/polinetwork-esign install
```

`install` copies the service to `~/.local/bin/polinetwork-esign`, starts it with a systemd user service (or an XDG
autostart entry without systemd) and registers the `polinetwork-esign://` link handler. Cards are read through `pcscd`,
which must be installed and running, with the CCID reader driver (`ccid`, `libccid` or `pcsc-ccid`):

```sh
sudo systemctl enable --now pcscd.socket
```

The official CIE ID middleware for Linux is published for x86_64 only (`.deb`, `.rpm`, `.tar.gz`); on arm64 use OpenCIE.

## Using it

In the dashboard, open a document and choose **Sign with CIE**. A small window from the service opens: place the CIE on
the reader first, and the PIN field opens as soon as the service sees the card. If you take the card away, the field
and **Sign** wait for it again, keeping what you typed. Keep the card on the reader until the window says the document
is signed. If the dashboard says PoliNetwork eSign is not running,
use its **Start PoliNetwork eSign** button (or open the app again).

You type the PIN once even when there is more to sign: a document where you sign in several places (each place is a
separate signature), or up to 10 documents that the dashboard sends together. The window lists them, signs them one
after the other, and shows which were signed. If the dashboard refuses one document (for example because it changed),
the others are still signed; if the card stops answering, the rest are left unsigned and you can try again.

When the dashboard no longer accepts your version of PoliNetwork eSign, the window says so before it asks for the
PIN, with the download for your system: on macOS and Windows, open the downloaded file and it replaces the old version;
on Linux, update the package.

A wrong PIN uses one of the card's three attempts; the service never retries a PIN by itself. After three wrong PINs the
card is blocked: unblock it with the PUK in CIE ID. The service counts the wrong PINs typed in a row for each signer, even
when the window is closed and opened again, and uses the attempts left that the card reports when it reports them (CIE
ID's middleware does not). Before the last attempt the window warns above the PIN field and does not offer to remember
the PIN. The count clears once a PIN opens a card that the dashboard accepts for the signer, even if the signature then
fails; it is kept in memory only, until the service stops. The eye
at the end of the PIN field shows the digits, to check them before signing.

## Troubleshooting

`esign doctor` prints what support needs: version and architecture, installation, configuration and allowed
dashboards, whether the service is running, each CIE provider's module path and architecture, how it is loaded, the
readers it sees and whether a card is on them. It never asks for the PIN. Run it and send the output:

| System  | Command                                                                                              |
| ------- | ---------------------------------------------------------------------------------------------------- |
| macOS   | `/Applications/PoliNetwork\ eSign.app/Contents/MacOS/esign doctor`                                                |
| Windows | `& "$env:LOCALAPPDATA\Programs\PoliNetwork eSign\esign.exe" doctor > "$HOME\Desktop\doctor.txt"` (PowerShell) |
| Linux   | `polinetwork-esign doctor` (or `~/.local/bin/polinetwork-esign doctor`)                              |

On Windows the service is a windowless program: in a terminal its output can appear after the prompt, so writing it to a
file as above is easier.

Common reports:

- **module: not found** under `cie-mw (CIE ID)` — CIE ID is not installed, or is installed somewhere unusual: set its
  path in the configuration file (`pkcs11Module`; `openCieModule` for OpenCIE).
- **loading: impossible … x86_64 only** — an Apple Silicon Mac running a build without Intel code; install the release
  app, which contains both.
- **readers: none** — the reader is not connected, or (Linux) `pcscd` is not running.
- **card: false** — put the CIE flat on the reader and keep it still.
- **paired cards: none** (macOS) — open CIE ID and pair the card with its 8-digit PIN.
- "This CIE is not paired with this computer yet" when signing — CIE ID's middleware does not export its pairing
  function: pair the card in CIE ID.
- **service: NOT running; another program uses port 47321** — close that program, or change `port` in the configuration
  (the dashboard expects 47321).
- The dashboard says that PoliNetwork eSign isn't running while it runs, and the log has `refused dashboard origin` —
  the service does not sign for that dashboard (a staging copy, a new domain): add its origin to `allowedOrigins` in the
  configuration (`doctor` lists the allowed ones).

Logs: macOS `~/Library/Logs/PoliNetwork eSign.log`; Windows `%APPDATA%\PoliNetwork eSign\esign.log`;
Linux `journalctl --user -u polinetwork-esign`.

## Configuration

Optional, in `config.json` in the configuration folder (`doctor` prints it): `~/Library/Application Support/PoliNetwork
eSign` on macOS, `%APPDATA%\PoliNetwork eSign` on Windows, `~/.config/PoliNetwork eSign` on Linux.

```json
{
  "port": 47321,
  "allowedOrigins": ["https://admin.polinetwork.org"],
  "strategy": "builtin",
  "autoUpdate": true,
  "pkcs11Module": "/path/to/libcie-pkcs11.so",
  "openCieModule": "/path/to/libopencie-pkcs11.so",
  "worker": "auto"
}
```

`strategy` is `builtin` (the default) or `middleware`, and `autoUpdate` turns automatic updates on or off; the app
writes both. `providers` (for example `["cie-mw", "cie"]`) lists the providers in order instead of the strategy, which
the app then cannot change.

`worker` says when a PKCS#11 module runs in a separate helper process: `auto` when needed (another CPU architecture,
or CIE ID's environment on macOS), `always` (a crashing middleware cannot stop the service), or `never`.

## Commands

| Command           | What it does                                                                 |
| ----------------- | ---------------------------------------------------------------------------- |
| `esign setup`     | Set up this copy where it is: start at login and now, register links; the app and the installer run it |
| `esign install`   | Copy to a per-user location, then set up (the `.zip` and Linux tarball)      |
| `esign uninstall` | Undo `setup` and `install`, and stop the service                             |
| `esign doctor`    | Print the diagnostic report                                                  |
| `esign status`    | Print readers, cards and providers                                           |
| `esign [serve]`   | Run the service in the foreground                                              |
| `esign version`   | Print the version                                                            |

Opening the app sets it up when needed, starts the service and shows the window. The only link the service acts on is
`polinetwork-esign://open`, and it only starts the service (on macOS the app receives the link and passes it on,
without opening its window).

## Development

```sh
go test ./...
./scripts/test-softhsm.sh     # PKCS#11 tests on Linux with SoftHSM2, in Docker
go run ./cmd/esign --dev --soft   # development key, PIN 12345678

# The window, against a service on another port (PN_ESIGN_PORT overrides the configured port):
go run ./cmd/esign serve --port 47399 --config /tmp/esign-dev.json --soft &
(cd gui && PN_ESIGN_PORT=47399 cargo run)
```

The window needs Rust (stable). GPUI builds its Metal shaders at run time (`runtime_shaders`), so no Metal toolchain is
needed on macOS; on Linux it needs Vulkan and `libxkbcommon-x11-dev libwayland-dev libvulkan-dev libfontconfig-dev
libx11-xcb-dev`. The build scripts (`scripts/build-*.sh`) build both parts and package them.

cgo is required (PKCS#11, PC/SC). On a Mac whose Command Line Tools are older than the running macOS, point cgo at
an installed SDK, for example `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk go test ./...`.

### CIE interop harness

No physical CIE is needed to test the CIE code: `internal/token/cie/cardsim` is a card simulator (files, DH
parameters, DAPP keys, citizen key and CIE-shaped certificate, PIN and PUK counters, secure messaging checked on
every protected command), and `cmd/cie-vcard` serves it as a virtual card to vsmartcard's `vpcd` reader driver.

```sh
./scripts/interop/run.sh
```

builds a Docker image (linux/amd64; cached after the first, slow build) with the official middleware's PKCS#11 module
compiled from source (`scripts/interop/build-official.sh`), OpenCIE's released module, vpcd built from source and
pcsc-lite, then checks, each on a fresh card:

1. the official module alone, from a small C program (`scripts/interop/p11check.c`): unpaired `C_OpenSession`
   failure, `AbilitaCIE` pairing with a wrong and then the right PIN, `C_Login` with the last four digits and
   `C_Sign(CKM_RSA_PKCS)` over a SHA-256 DigestInfo, verified with OpenSSL;
2. the service's `cie` provider through pcsc-lite: refusal of the card with the production CSCAs (its SOD is signed
   under the simulator's test CSCA, which `cie-vcard -csca-out` writes for the test to trust), status, wrong PIN with
   the remaining attempts, signature, card pulled out mid-session;
3. the service's `cie-mw` provider on the official module, in process and in a worker: automatic pairing (wrong PIN
   first), signatures, wrong PIN once paired;
4. the same for `opencie` on OpenCIE;
5. `esign status`.

The official sources are built unmodified, without optimization like the project's Eclipse "Debug" build (an
optimizing compiler turns their undefined behaviour into crashes). The simulator verifies the terminal CV
certificate that the reference builds against an RSA modulus generated for the reference's fixed root private
exponent, since the real root modulus exists only on cards; and its document security object is signed by a test Document Signer under a test CSCA:
the official code accepts it because it checks the SOD signature but not the signer's chain, while the service's `cie`
provider accepts it only when a test hands it that CSCA.

### How signing works

The dashboard opens `/sign?origin=<dashboard>&ticket=<t1>&ticket=<t2>…`, one single-use ticket per document (1 to 10;
repeats are dropped). The page talks only to the service:

- `GET /api/status` describes the providers, readers and card. Its `card` is `present` when a provider sees the card,
  `absent` when no provider could be tried, so a signature would fail before the PIN is sent (no reader, no card, no
  CIE software), and `unknown` when a provider that cannot tell would be tried. The page takes the PIN only when it
  is not `absent`, and waits for two answers in a row without the card before it holds the PIN back again; after one,
  it asks again before it sends a PIN. Three failed answers in a row count as `unknown`;
- `POST /api/job` `{tickets, origin}` returns `{jobs: [{ticket, job} | {ticket, error}], attempts}`. `attempts` is
  `{left, card}` when one of the jobs' signers typed a wrong PIN since their card last opened: the attempts left before
  the card blocks the PIN, as the card reported them (`card: true`) or as the service counted them, which misses wrong
  PINs typed in other apps; `null` otherwise;
- `POST /api/sign` `{tickets, origin, pin}` opens one card session and, for each job in order, repeats
  `prepare` (with `protocol: 2`), card signature and `complete` until the backend answers `completed`. It returns
  `{results: [{ticket, status: completed | failed | skipped, error?}], signer, attempts}`, with `attempts` as they are
  after this PIN. If the session does not open (wrong PIN, no card) it returns that error and reports it on every job;
  a wrong PIN's error has `attempts` too;
- `POST /api/cancel` `{tickets, origin}` reports the jobs as cancelled.

The service calls the dashboard's `/api/esign/agent/jobs/{ticket}[/prepare|/complete|/fail]` with each ticket. A backend
older than protocol 2 sends no steps, and its jobs are signed once.

The page tells the dashboard what happens with `postMessage({type: "pn-esign", status, detail, …})`, only to the
`origin` of its address and only when the service signs for it: the service checks the origin when it serves the page, so
the page knows where it may post before making any request. A dashboard that the service does not sign for gets no
message at all, not even `ready`, so it takes the service for one that is not running: other sites must not learn that
the service runs on this computer.

- `ready`, first thing when the page runs, with the service's version in `detail` (`0.4.0`, or `dev`). A dashboard that
  gets no `ready` can tell that the service is not running.
- `error`, with the error code in `detail`. When the window cannot go on (the link is not valid, the jobs could not be
  loaded or expired, the card cannot be used, …) the message also has `message`, the text the window shows, and
  `fatal: true`. When the backend answers `agent_outdated`, on the job or on `prepare`, the window shows "Update
  PoliNetwork eSign" with the download for its system instead of the PIN form.
- `completed` when every document was signed, `cancelled` when the signer cancelled.

Builds:

```sh
./scripts/build-macos.sh v1.2.3    # on a Mac: universal .app, .zip, .dmg
./scripts/build-docker.sh v1.2.3   # anywhere with Docker: Linux amd64/arm64 (.tar.gz, .deb, .rpm, Arch), Windows (.zip)
```

The `.dmg` opens on a window that says to drag the app onto Applications: its background is drawn in
`packaging/macos/dmg/background.html`, rendered to `background.png` and `background@2x.png` by
`swift packaging/macos/dmg/render.swift` (run it again after changing the page, and commit the images), and
`packaging/macos/dmg/build.py` writes the layout, with the icons where the page draws their cards. The background is
`DMGBackground.tiff` in the app's Resources rather than a hidden file at the top of the disk, and the disk has no icon of
its own, so that the window shows nothing else, nor scrolls, even to whoever shows hidden files.

The icon is drawn by `packaging/branding/esign-icon.py` with VectorCraft (ArtCraft): `packaging/branding/build-icons.sh`
writes it for macOS (`packaging/macos/AppIcon.png`, on Apple's grid), Windows (`packaging/windows/icon.ico`), the pages,
the window and the Linux packages (`internal/server/web/assets/logo.png`, `favicon.png`) and the `.dmg` background.
Up to 32 pixels it leaves out the PoliNetwork graph, which would only blur there. Run it after changing the drawing, and
commit what it writes.

Releases: push a `v*` tag; `.github/workflows/release.yml` builds everything, adds `SHA256SUMS.txt` and publishes the
GitHub release (a pre-release for tags such as `v1.2.3-rc.1`). Releases that are not pre-releases also update the APT
and DNF repositories and the AUR package: see [`linux-packages.md`](linux-packages.md).

The macOS and Windows files have the same names in every release (`PoliNetwork-eSign-macos.dmg`,
`PoliNetwork-eSign-macos.zip`, `PoliNetwork-eSign-windows-amd64.zip`), so
`https://github.com/PoliNetworkOrg/esign/releases/latest/download/<name>` always downloads the newest release that is
not a pre-release. The dashboard and the service's "Update PoliNetwork eSign" screen link the `.dmg` and the Windows
`.zip` that way, and the release fails if either is missing.

### Maintainer TODO before a public release

- **macOS notarization.** The app is only signed ad hoc, so Gatekeeper blocks it until the user allows it. Sign with a
  Developer ID Application certificate, with the hardened runtime and the
  `com.apple.security.cs.disable-library-validation` entitlement (the service loads the CIE middleware, which another team
  signed), notarize with `xcrun notarytool submit --wait` and staple (`xcrun stapler staple`) both the app and the
  `.dmg`. A stable signature also keeps macOS from asking again, after each update, for access to CIE ID's data.
- **Windows code signing** (Authenticode) of `esign.exe`, to avoid SmartScreen warnings; an icon and version
  resource would help too.
- **Test on real hardware**: Windows 10/11 x64 (and Windows on ARM, which runs the x64 build emulated), Intel and Apple
  Silicon Macs with CIE ID, and the Linux distributions to support, each with a paired card.

## Code signing

Releases are not signed yet: macOS builds are signed ad hoc, so Gatekeeper asks each user to allow the app once, and
Windows builds are unsigned, so SmartScreen warns (see the maintainer TODO above). Once set up, Windows builds get free
code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org), and macOS builds are signed and notarized with PoliNetwork APS's Developer
ID. See [`code-signing.md`](code-signing.md) for the policy and setup.
