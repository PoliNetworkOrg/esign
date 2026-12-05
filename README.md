<div align="center">

# PoliNetwork eSign

**Firma i documenti di PoliNetwork con la tua Carta d'Identità Elettronica.**

[![Ultima versione](https://img.shields.io/github/v/release/PoliNetworkOrg/esign?label=ultima%20versione&style=flat-square&color=1f6feb)](https://github.com/PoliNetworkOrg/esign/releases/latest)
![Sistemi](https://img.shields.io/badge/macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-555?style=flat-square)
[![Licenza MIT](https://img.shields.io/github/license/PoliNetworkOrg/esign?style=flat-square&label=licenza)](LICENSE)

**Italiano** · [English](README.en.md) · [Documentazione tecnica](docs/TECHNICAL.md)

<br>

### Scarica l'ultima versione

[![Scarica per macOS](https://img.shields.io/badge/macOS-Scarica%20.dmg-111111?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg)
&nbsp;
[![Scarica per Windows](https://img.shields.io/badge/Windows-Scarica%20.zip-0067b8?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-windows-amd64.zip)
&nbsp;
[![Scarica per Linux](https://img.shields.io/badge/Linux-.deb%20%C2%B7%20.rpm%20%C2%B7%20Arch-e95420?style=for-the-badge)](#linux)

<sub>macOS Apple Silicon e Intel · Windows 10/11 64 bit · Linux x86_64 e arm64</sub>

</div>

---

## A cosa serve

PoliNetwork eSign è un piccolo programma che permette di **firmare con la CIE i documenti della dashboard di
PoliNetwork**. Lo installi una volta e poi lavora in silenzio: quando scegli **Sign with CIE** nella dashboard si apre
una finestrella, appoggi la carta sul lettore, scrivi il PIN e il documento è firmato.

Il PIN resta sul tuo computer: né la dashboard né PoliNetwork lo vedono mai.

## Cosa ti serve

- **La tua CIE** (Carta d'Identità Elettronica 3.0) e il suo **PIN completo da 8 cifre**.
- **Un lettore NFC** per smart card, per esempio il bit4id miniLector AIR NFC.
- **L'app CIE ID**, quella ufficiale del Ministero
  ([sito ufficiale](https://www.cartaidentita.interno.gov.it/pa-e-imprese/documentazione-middleware-cie/); sul Mac App
  Store si chiama "Software CIE"). Su macOS è indispensabile, su Windows e Linux è consigliata.

## Installazione

Non servono permessi di amministratore su macOS e Windows. Dopo l'installazione il programma si avvia da solo a ogni
accesso al computer.

### macOS

1. Installa **CIE ID** dal Mac App Store e aprila. Se il Mac lo propone, accetta di installare Rosetta.
2. In CIE ID **abbina la tua carta** inserendo il PIN da 8 cifre. Se l'abbinamento non riesce, scrivi a
   [it@polinetwork.org](mailto:it@polinetwork.org).
3. [Scarica il file `.dmg`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg),
   aprilo e avvia **PoliNetwork eSign**. Conferma se macOS chiede di aprire un'app scaricata da internet.
4. La prima volta che firmi, macOS chiede se PoliNetwork eSign può accedere ai dati di altre app: rispondi
   **Consenti**. Se non te lo chiede, la pagina del programma ti porta all'impostazione giusta.

### Windows

1. Installa **CIE ID** (consigliato).
2. [Scarica il file `.zip`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-windows-amd64.zip),
   estrailo e fai doppio clic su `esign.exe`.
3. Se Windows mostra un avviso blu (SmartScreen), scegli **Ulteriori informazioni → Esegui comunque**.

### Linux

Scarica il pacchetto per la tua distribuzione dalla
[pagina dell'ultima versione](https://github.com/PoliNetworkOrg/esign/releases/latest). Il pacchetto installa anche
tutto ciò che serve per leggere la carta.

| Distribuzione                    | Come si installa                                                                                                 |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| **Debian, Ubuntu, Mint, Pop!_OS** | scarica il `.deb` e lancia `sudo apt install ./polinetwork-esign_*.deb`                                          |
| **Fedora**                       | `sudo dnf config-manager addrepo --from-repofile=https://polinetworkorg.github.io/esign/polinetwork-esign.repo`<br>`sudo dnf install polinetwork-esign` |
| **Arch, Manjaro, EndeavourOS**   | scarica il `.pkg.tar.zst` e lancia `sudo pacman -U ./polinetwork-esign-*.pkg.tar.zst`                             |
| **Altre**                        | vedi la [documentazione tecnica](docs/TECHNICAL.md#linux)                                                         |

Su Debian, Ubuntu e Fedora gli aggiornamenti arrivano insieme a quelli del sistema.

## Come si attiva

Non c'è niente da attivare a mano: alla fine dell'installazione il browser apre la pagina del programma
(<http://127.0.0.1:47321/>). Appoggia la CIE sul lettore: quando la pagina dice **Ready to sign**, sei pronto.

Per firmare:

1. Nella dashboard apri il documento e scegli **Sign with CIE**.
2. Appoggia la CIE sul lettore e **tienila ferma** fino alla fine.
3. Scrivi il PIN e premi **Sign**.

Se la dashboard dice che PoliNetwork eSign non è in esecuzione, premi **Start PoliNetwork eSign** oppure riapri il
programma. Puoi firmare fino a 10 documenti insieme inserendo il PIN una sola volta.

**Aggiornare:** quando serve una versione nuova, la finestra di firma te lo dice e ti dà il link. Su macOS e Windows
basta scaricarla e aprirla: sostituisce quella vecchia.

## Sicurezza

- **Il PIN non lascia mai il tuo computer.** Lo scrivi nella finestra di PoliNetwork eSign, non nella dashboard, e va
  direttamente alla carta.
- **Cosa viene inviato:** solo il tuo certificato e la firma del documento. Nient'altro va a PoliNetwork o a terzi.
- **Funziona solo in locale** e firma solo per la dashboard ufficiale di PoliNetwork: altri siti non possono usarlo, e
  nemmeno capire che è installato.
- **Attenzione ai PIN sbagliati.** Dopo 3 PIN errati la carta si blocca e va sbloccata con il PUK nell'app CIE ID. Il
  programma non riprova mai da solo e ti avvisa prima dell'ultimo tentativo.
- **"Remember the PIN for 30 minutes"** evita di riscriverlo per mezz'ora. Il PIN resta solo in memoria (mai salvato
  su disco) e viene dimenticato appena togli la carta. **Non usarlo su computer condivisi.**
- **Scarica il programma solo da questa pagina.** Ogni versione ha un file `SHA256SUMS.txt` per verificare i download.

## Problemi?

Scrivi a [it@polinetwork.org](mailto:it@polinetwork.org) allegando il risultato di questo comando (non chiede né
mostra il PIN):

| Sistema | Comando (nel Terminale / PowerShell)                                                                  |
| ------- | ------------------------------------------------------------------------------------------------------ |
| macOS   | `~/Applications/PoliNetwork\ eSign.app/Contents/MacOS/esign doctor`                                    |
| Windows | `& "$env:LOCALAPPDATA\PoliNetwork\eSign\esign.exe" doctor > "$HOME\Desktop\doctor.txt"`               |
| Linux   | `polinetwork-esign doctor`                                                                             |

Le soluzioni ai problemi più comuni sono nella [documentazione tecnica](docs/TECHNICAL.md#troubleshooting).

---

<div align="center">
<sub>Fatto da <a href="https://polinetwork.org">PoliNetwork APS</a> · <a href="LICENSE">Licenza MIT</a></sub>
</div>
