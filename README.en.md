<div align="center">

# PoliNetwork eSign

**Sign PoliNetwork documents with your Italian electronic identity card (CIE).**

[![Latest release](https://img.shields.io/github/v/release/PoliNetworkOrg/esign?label=latest&style=flat-square&color=1f6feb)](https://github.com/PoliNetworkOrg/esign/releases/latest)
![Platforms](https://img.shields.io/badge/macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-555?style=flat-square)
[![MIT License](https://img.shields.io/github/license/PoliNetworkOrg/esign?style=flat-square)](LICENSE)

[Italiano](README.md) · **English** · [Technical documentation](docs/TECHNICAL.md)

<br>

### Download the latest version

[![Download for macOS](https://img.shields.io/badge/macOS-Download%20.dmg-111111?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg)
&nbsp;
[![Download for Windows](https://img.shields.io/badge/Windows-Download%20the%20installer-0067b8?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-Setup.exe)
&nbsp;
[![Download for Linux](https://img.shields.io/badge/Linux-.deb%20%C2%B7%20.rpm%20%C2%B7%20Arch-e95420?style=for-the-badge)](#linux)

<sub>macOS Apple Silicon and Intel · Windows 10/11 64-bit · Linux x86_64 and arm64</sub>

</div>

---

## What it's for

PoliNetwork eSign is a small program that lets you **sign documents in the PoliNetwork dashboard with your CIE**. You
install it once and it works quietly in the background: when you choose **Sign with CIE** in the dashboard, a small
window opens, you place the card on the reader, type your PIN and the document is signed.

Your PIN stays on your computer: neither the dashboard nor PoliNetwork ever sees it.

The **PoliNetwork eSign** app shows whether the reader and the card are ready, which signing method is in use, the
installed version and updates. It updates itself: no more downloading a new file for every version.

## What you need

- **Your CIE** (Carta d'Identità Elettronica 3.0) and its **full 8-digit PIN**.
- **An NFC smart-card reader**, for example the bit4id miniLector AIR NFC.

Nothing else: PoliNetwork eSign talks to the card directly, with no CIE ID, no pairing and no special permissions. If
you already have **CIE ID** you can keep it: the two programs coexist and share the reader. If you prefer, signatures
can go through CIE ID's middleware instead (in the app: **Advanced → CIE middleware first**).

## Install

No administrator rights are needed on macOS and Windows. Once installed, the program starts by itself every time you
log in.

### macOS

1. [Download the `.dmg`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg)
   and open it.
2. Drag **PoliNetwork eSign** onto the **Applications** folder.
3. Open PoliNetwork eSign from Applications (or Launchpad): it sets itself up, and its window shows the reader and the
   card.

### Windows

1. [Download the installer](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-Setup.exe)
   and run it.
2. If Windows shows a blue warning (SmartScreen), choose **More info → Run anyway**.
3. When it finishes, open **PoliNetwork eSign** (it is also in the Start menu).

To uninstall: **Settings → Apps → Installed apps → PoliNetwork eSign**.

### Linux

Download the package for your distribution from the
[latest release page](https://github.com/PoliNetworkOrg/esign/releases/latest). The package also installs everything
needed to read the card.

| Distribution                      | How to install                                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| **Debian, Ubuntu, Mint, Pop!_OS** | download the `.deb` and run `sudo apt install ./polinetwork-esign_*.deb`                                          |
| **Fedora**                        | `sudo dnf config-manager addrepo --from-repofile=https://polinetworkorg.github.io/esign/polinetwork-esign.repo`<br>`sudo dnf install polinetwork-esign` |
| **Arch, Manjaro, EndeavourOS**    | download the `.pkg.tar.zst` and run `sudo pacman -U ./polinetwork-esign-*.pkg.tar.zst`                            |
| **Others**                        | see the [technical documentation](docs/TECHNICAL.md#linux)                                                        |

On Debian, Ubuntu and Fedora, updates come with the rest of the system. The app is in the applications menu as
**PoliNetwork eSign**.

## Getting started

There is nothing to turn on by hand: open the **PoliNetwork eSign** app and place the CIE on the reader. When the window
says **Reader connected** and **CIE ready**, you're all set. The signing service keeps running when you close the
window, and starts by itself every time you log in.

To sign:

1. In the dashboard, open the document and choose **Sign with CIE**.
2. Place the CIE on the reader and **keep it still** until the end.
3. Type your PIN and press **Sign**.

If the dashboard says PoliNetwork eSign is not running, press **Start PoliNetwork eSign** or open the program again.
You can sign up to 10 documents at once with a single PIN.

**Updates:** on macOS and Windows PoliNetwork eSign checks for new versions by itself, downloads them, verifies their
signature and installs them when you are not signing. In the app, under **Version and updates**, you can check now,
install by hand or turn automatic updates off. On Linux, updates come through the package manager.

## Security

- **Your PIN never leaves your computer.** You type it in the PoliNetwork eSign window, not in the dashboard, and it
  goes straight to the card.
- **What is sent:** only your certificate and the document's signature. Nothing else goes to PoliNetwork or third
  parties.
- **It runs locally only** and signs only for the official PoliNetwork dashboard: other websites cannot use it, nor
  even tell that it is installed.
- **Mind wrong PINs.** After 3 wrong PINs the card is blocked and must be unblocked with the PUK in the CIE ID app. The
  program never retries on its own and warns you before the last attempt.
- **"Remember the PIN for 30 minutes"** saves you from retyping it for half an hour. The PIN is kept in memory only
  (never saved to disk) and is forgotten as soon as you remove the card. **Don't use it on shared computers.**
- **Download the program only from this page.** Every release has a `SHA256SUMS.txt` file to verify the downloads;
  automatic updates check it by themselves, along with PoliNetwork's digital signature.

## Problems?

Write to [it@polinetwork.org](mailto:it@polinetwork.org) and attach the output of this command (it neither asks for nor
shows your PIN):

| System  | Command (in Terminal / PowerShell)                                                      |
| ------- | --------------------------------------------------------------------------------------- |
| macOS   | `/Applications/PoliNetwork\ eSign.app/Contents/MacOS/esign doctor`                                  |
| Windows | `& "$env:LOCALAPPDATA\Programs\PoliNetwork eSign\esign.exe" doctor > "$HOME\Desktop\doctor.txt"`   |
| Linux   | `polinetwork-esign doctor`                                                              |

Fixes for the most common problems are in the [technical documentation](docs/TECHNICAL.md#troubleshooting).

---

<div align="center">
<sub>Made by <a href="https://polinetwork.org">PoliNetwork APS</a> · <a href="LICENSE">MIT License</a></sub>
</div>
