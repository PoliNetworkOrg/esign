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
[![Download for Windows](https://img.shields.io/badge/Windows-Download%20.zip-0067b8?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-windows-amd64.zip)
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

## What you need

- **Your CIE** (Carta d'Identità Elettronica 3.0) and its **full 8-digit PIN**.
- **An NFC smart-card reader**, for example the bit4id miniLector AIR NFC.
- **The CIE ID app**, the official one from the Italian Ministry of the Interior
  ([official site](https://www.cartaidentita.interno.gov.it/pa-e-imprese/documentazione-middleware-cie/); on the Mac
  App Store it is called "Software CIE"). Required on macOS, recommended on Windows and Linux.

## Install

No administrator rights are needed on macOS and Windows. Once installed, the program starts by itself every time you
log in.

### macOS

1. Install **CIE ID** from the Mac App Store and open it. If your Mac offers to install Rosetta, accept.
2. In CIE ID, **pair your card** by typing the 8-digit PIN. If pairing fails, write to
   [it@polinetwork.org](mailto:it@polinetwork.org).
3. [Download the `.dmg`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg),
   open it and launch **PoliNetwork eSign**. Confirm if macOS asks whether to open an app downloaded from the internet.
4. The first time you sign, macOS asks whether PoliNetwork eSign may access data from other apps: choose **Allow**. If
   it never asks, the program's page takes you to the right setting.

### Windows

1. Install **CIE ID** (recommended).
2. [Download the `.zip`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-windows-amd64.zip),
   extract it and double-click `esign.exe`.
3. If Windows shows a blue warning (SmartScreen), choose **More info → Run anyway**.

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

On Debian, Ubuntu and Fedora, updates come with the rest of the system.

## Getting started

There is nothing to turn on by hand: when installation finishes, your browser opens the program's page
(<http://127.0.0.1:47321/>). Place the CIE on the reader: when the page says **Ready to sign**, you're all set.

To sign:

1. In the dashboard, open the document and choose **Sign with CIE**.
2. Place the CIE on the reader and **keep it still** until the end.
3. Type your PIN and press **Sign**.

If the dashboard says PoliNetwork eSign is not running, press **Start PoliNetwork eSign** or open the program again.
You can sign up to 10 documents at once with a single PIN.

**Updating:** when a new version is required, the signing window tells you and gives you the link. On macOS and
Windows, just download it and open it: it replaces the old one.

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
- **Download the program only from this page.** Every release has a `SHA256SUMS.txt` file to verify the downloads.

## Problems?

Write to [it@polinetwork.org](mailto:it@polinetwork.org) and attach the output of this command (it neither asks for nor
shows your PIN):

| System  | Command (in Terminal / PowerShell)                                                      |
| ------- | --------------------------------------------------------------------------------------- |
| macOS   | `~/Applications/PoliNetwork\ eSign.app/Contents/MacOS/esign doctor`                     |
| Windows | `& "$env:LOCALAPPDATA\PoliNetwork\eSign\esign.exe" doctor > "$HOME\Desktop\doctor.txt"` |
| Linux   | `polinetwork-esign doctor`                                                              |

Fixes for the most common problems are in the [technical documentation](docs/TECHNICAL.md#troubleshooting).

---

<div align="center">
<sub>Made by <a href="https://polinetwork.org">PoliNetwork APS</a> · <a href="LICENSE">MIT License</a></sub>
</div>
