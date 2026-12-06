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
[![Scarica per Windows](https://img.shields.io/badge/Windows-Scarica%20l'installer-0067b8?style=for-the-badge)](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-Setup.exe)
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

L'app **PoliNetwork eSign** mostra se il lettore e la carta sono pronti, quale metodo di firma è in uso, la versione
installata e gli aggiornamenti. Si aggiorna da sola: non devi più scaricare un file a ogni versione.

## Cosa ti serve

- **La tua CIE** (Carta d'Identità Elettronica 3.0) e il suo **PIN completo da 8 cifre**.
- **Un lettore NFC** per smart card, per esempio il bit4id miniLector AIR NFC.

Non serve nient'altro: PoliNetwork eSign parla direttamente con la carta, senza CIE ID, senza abbinamenti e senza
permessi speciali. Se hai già **CIE ID** puoi tenerla: i due programmi convivono e usano lo stesso lettore. Chi lo
preferisce può far firmare tramite il middleware di CIE ID (nell'app: **Advanced → CIE middleware first**).

## Installazione

Non servono permessi di amministratore su macOS e Windows. Dopo l'installazione il programma si avvia da solo a ogni
accesso al computer.

### macOS

1. [Scarica il file `.dmg`](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-macos.dmg)
   e aprilo.
2. Trascina **PoliNetwork eSign** sulla cartella **Applicazioni**.
3. Apri PoliNetwork eSign da Applicazioni (o da Launchpad): si configura da solo e la sua finestra mostra lo stato del
   lettore e della carta.

### Windows

1. [Scarica l'installer](https://github.com/PoliNetworkOrg/esign/releases/latest/download/PoliNetwork-eSign-Setup.exe)
   e avvialo.
2. Se Windows mostra un avviso blu (SmartScreen), scegli **Ulteriori informazioni → Esegui comunque**.
3. Alla fine dell'installazione apri **PoliNetwork eSign** (lo trovi anche nel menu Start).

Per disinstallarlo: **Impostazioni → App → App installate → PoliNetwork eSign**.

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

Su Debian, Ubuntu e Fedora gli aggiornamenti arrivano insieme a quelli del sistema. L'app si trova nel menu delle
applicazioni come **PoliNetwork eSign**.

## Come si attiva

Non c'è niente da attivare a mano: apri l'app **PoliNetwork eSign** e appoggia la CIE sul lettore. Quando la finestra
dice **Reader connected** e **CIE ready**, sei pronto. Il servizio di firma resta attivo anche quando chiudi la
finestra, e parte da solo a ogni accesso al computer.

Per firmare:

1. Nella dashboard apri il documento e scegli **Sign with CIE**.
2. Appoggia la CIE sul lettore e **tienila ferma** fino alla fine.
3. Scrivi il PIN e premi **Sign**.

Se la dashboard dice che PoliNetwork eSign non è in esecuzione, premi **Start PoliNetwork eSign** oppure riapri il
programma. Puoi firmare fino a 10 documenti insieme inserendo il PIN una sola volta.

**Aggiornamenti:** su macOS e Windows PoliNetwork eSign controlla da solo se c'è una versione nuova, la scarica, ne
verifica la firma e la installa quando non stai firmando. Nell'app, sotto **Version and updates**, puoi controllare
subito, installare a mano o disattivare gli aggiornamenti automatici. Su Linux gli aggiornamenti arrivano con il
gestore di pacchetti.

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
- **Scarica il programma solo da questa pagina.** Ogni versione ha un file `SHA256SUMS.txt` per verificare i download;
  gli aggiornamenti automatici lo controllano da soli, insieme alla firma digitale di PoliNetwork.

## Problemi?

Scrivi a [it@polinetwork.org](mailto:it@polinetwork.org) allegando il risultato di questo comando (non chiede né
mostra il PIN):

| Sistema | Comando (nel Terminale / PowerShell)                                                                  |
| ------- | ------------------------------------------------------------------------------------------------------ |
| macOS   | `/Applications/PoliNetwork\ eSign.app/Contents/MacOS/esign doctor`                                     |
| Windows | `& "$env:LOCALAPPDATA\Programs\PoliNetwork eSign\esign.exe" doctor > "$HOME\Desktop\doctor.txt"`      |
| Linux   | `polinetwork-esign doctor`                                                                             |

Le soluzioni ai problemi più comuni sono nella [documentazione tecnica](docs/TECHNICAL.md#troubleshooting).

---

<div align="center">
<sub>Fatto da <a href="https://polinetwork.org">PoliNetwork APS</a> · <a href="LICENSE">Licenza MIT</a></sub>
</div>
