<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
  <img alt="Certo" src="docs/logo-light.svg" height="110">
</picture>

### Certificates, sorted.

Request, check, merge, split and convert X.509 certificates on Windows and Linux, without the OpenSSL command line.<br>
Portable or installed, as you prefer. Post-quantum ready.

[**Download**](https://github.com/nicolafilippetto/certo/releases/latest) · [What it does](#what-it-does) · [Privacy](#privacy) · [**Italiano**](#italiano)

[![Build](https://github.com/nicolafilippetto/certo/actions/workflows/build.yml/badge.svg)](https://github.com/nicolafilippetto/certo/actions/workflows/build.yml)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/result-dark.png">
  <img alt="Certo reports that the private key does not match and an intermediate certificate is missing" src="docs/result-light.png" width="860">
</picture>

</div>

## What it does

Drop in your files, all together or as a whole folder. Certo works out what they are, what belongs together and what is missing.

- **Is this the right key?** Matches private keys, certificates and requests (CSR).
- **Is the chain complete?** Rebuilds it in the right order, whatever order the files are in, and names the missing certificate.
- **Will it work?** Flags expired certificates, weak signatures, short keys, missing names and revoked certificates, in plain language.
- **Does it cover my site?** Type a host name and get a yes or no.
- **What do I do now?** Every problem comes with the next step to fix it.

Then export it for wherever it needs to go:

| Destination | What you get |
|---|---|
| Windows, IIS, Azure, Java | PFX protected with AES-256 |
| Older Windows and appliances | PFX with 3DES encryption |
| Nginx, Apache | `fullchain.pem` and `privkey.pem` |
| HAProxy | A single PEM |
| Firewalls, NAS, control panels | Certificate, chain and key in separate files |
| Anything else | P7B, PEM, DER, or the private or public key alone |

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/export-dark.png">
  <img alt="Export screen with ready-made choices for common servers" src="docs/export-light.png" width="860">
</picture>
</div>

**It reads** PEM, CRT, CER, DER, PFX/P12, P7B, KEY, CSR and CRL files, or text and files pasted with Ctrl+V.

**Post-quantum:** ML-DSA, SLH-DSA and ML-KEM are supported through the bundled OpenSSL 4.1. Composite certificates (classic + post-quantum), still an IETF draft, are recognized but their signature cannot be verified yet.

## Create a certificate

Enter the site name and choose what you need:

- **A request (CSR)** for your CA, with a new private key (RSA, ECC or post-quantum) or one you already have.
- **A self-signed certificate** for tests and internal use, ready to export for your server.

To renew, open the old certificate: names and company details are already filled in.

- What you create joins the list on the left and nothing is written until you save it. Certo warns you before closing if something is unsaved.
- Set a password to encrypt the private key. If you leave it empty, Certo warns you and asks you to confirm. It never keeps the password.
- If you want, Certo remembers the request. When the certificate arrives, it recognizes it and tells you where the key is.

## Check online

One button, only when you press it:

- checks revocation through OCSP, or CRL when the CA no longer offers OCSP
- downloads missing intermediates and tells you if the CA has published a newer one
- checks that the root is still in Mozilla's current list

## Privacy

Certo handles private keys, so it works locally and tells you exactly when it goes online:

1. **Updates:** it looks for a new version here on GitHub at startup. You can turn this off in Options.
2. **Check online:** it contacts the addresses written in your certificates and downloads Mozilla's root list from curl.se.

**Private keys never leave your PC.** There is no account and no telemetry. The only file Certo writes on its own is a `.json` file with its settings, next to the program, or in `~/.config/certo` if you installed the Linux package. It holds your options and, if you turn them on, request reminders: name, date and key location, never keys or passwords.

**Updates are signed.** Certo only installs a new version if its Ed25519 signature and SHA-256 hash are valid.

## Getting started

Pick a file from the [latest release](https://github.com/nicolafilippetto/certo/releases/latest):

| | Windows 10 or later | Debian 12, Ubuntu 24.04 or later |
|---|---|---|
| **Portable:** open it, nothing to install | `Certo-Windows-Portable.exe` | `Certo-Debian-Ubuntu-Portable` |
| **Installed:** menu icon, clean uninstall | `Certo-Windows-Installer.exe` | `Certo-Debian-Ubuntu-Installer.deb` |

They all run on 64-bit Intel/AMD PCs, do the same things and update from inside the app. With the `.deb` package, the system asks for the administrator password before updating.

**Windows:** the installer does not need administrator rights. Windows may show a SmartScreen notice the first time, because the program does not have a commercial code-signing certificate.

**Linux:** install the package from the folder where you saved it:

```
sudo apt install ./Certo-Debian-Ubuntu-Installer.deb
```

Or make the portable file executable and run it:

```
chmod +x Certo-Debian-Ubuntu-Portable
./Certo-Debian-Ubuntu-Portable
```

**Not supported yet:** Java keystores in the old JKS format.

## Build from source

You need Rust, a C compiler and Perl. OpenSSL is compiled along with the app.

```
cargo build --release
cargo test
```

## Security and license

Dependencies and code are scanned automatically for known vulnerabilities. Found a problem? See [SECURITY.md](SECURITY.md).

Certo is released under the [MIT license](LICENSE).

---

<div align="center">

<h2 id="italiano">Italiano</h2>

### Certificati, a posto.

Richiedi, verifica, unisci, separa e converti certificati X.509 su Windows e Linux, senza OpenSSL da riga di comando.<br>
Portable o installato, come preferisci. Pronto per il post-quantum.

[**Scarica**](https://github.com/nicolafilippetto/certo/releases/latest)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/esito-dark.png">
  <img alt="Certo segnala che la chiave privata non corrisponde e che manca un certificato intermedio" src="docs/esito-light.png" width="860">
</picture>

</div>

## Cosa fa

Trascina i file, anche tutti insieme o una cartella intera. Certo capisce cosa sono, cosa va con cosa e cosa manca.

- **La chiave è quella giusta?** Abbina chiavi private, certificati e richieste (CSR).
- **La catena è completa?** La ricostruisce nell'ordine corretto, comunque siano messi i file, e dice quale certificato manca.
- **Funzionerà?** Segnala certificati scaduti o revocati, firme deboli, chiavi corte e nomi mancanti, con parole semplici.
- **Va bene per il mio sito?** Scrivi il nome e hai la risposta.
- **E adesso cosa faccio?** Ogni problema è accompagnato dal passo per risolverlo.

Poi lo esporti per dove ti serve:

| Destinazione | Cosa ottieni |
|---|---|
| Windows, IIS, Azure, Java | PFX protetto con AES-256 |
| Vecchi Windows e apparati | PFX con cifratura 3DES |
| Nginx, Apache | `fullchain.pem` e `privkey.pem` |
| HAProxy | Un unico PEM |
| Firewall, NAS, pannelli web | Certificato, catena e chiave in file separati |
| Tutto il resto | P7B, PEM, DER, oppure solo la chiave privata o pubblica |

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/esporta-dark.png">
  <img alt="Schermata di esportazione con le scelte pronte per i server più comuni" src="docs/esporta-light.png" width="860">
</picture>
</div>

**Legge** file PEM, CRT, CER, DER, PFX/P12, P7B, KEY, CSR e CRL, oppure testo e file incollati con Ctrl+V.

**Post-quantum:** ML-DSA, SLH-DSA e ML-KEM sono gestiti da OpenSSL 4.1, incluso nell'app. I certificati compositi (classico + post-quantum), ancora in bozza IETF, vengono riconosciuti ma la loro firma non è ancora verificabile.

## Crea un certificato

Scrivi il nome del sito e scegli cosa ti serve:

- **Una richiesta (CSR)** per la tua CA, con una nuova chiave privata (RSA, ECC o post-quantum) o con una che hai già.
- **Un certificato autofirmato** per prove e uso interno, pronto da esportare per il tuo server.

Per rinnovare, apri il vecchio certificato: nomi e dati dell'azienda sono già compilati.

- Ciò che crei compare nell'elenco a sinistra e non viene scritto nulla finché non lo salvi. Se chiudi prima, Certo ti avvisa.
- Metti una password per cifrare la chiave privata. Se la lasci vuota, Certo ti avvisa e chiede conferma. Non conserva mai la password.
- Se vuoi, Certo ricorda la richiesta. Quando arriva il certificato lo riconosce e ti dice dov'è la chiave.

## Controlla online

Un pulsante, solo quando lo premi:

- verifica la revoca tramite OCSP, o CRL se la CA non offre più OCSP
- scarica gli intermedi mancanti e avvisa se la CA ne ha pubblicato uno più recente
- controlla che la root sia ancora nell'elenco attuale di Mozilla

## Riservatezza

Certo tratta chiavi private, quindi lavora in locale e dice con precisione quando si collega:

1. **Aggiornamenti:** all'avvio cerca una nuova versione qui su GitHub. Si disattiva da Opzioni.
2. **Controlla online:** contatta gli indirizzi scritti nei tuoi certificati e scarica l'elenco delle root di Mozilla da curl.se.

**Le chiavi private non lasciano mai il PC.** Nessun account e nessuna telemetria. L'unico file che Certo scrive da solo è un `.json` con le impostazioni, accanto al programma, o in `~/.config/certo` se hai installato il pacchetto Linux. Contiene le opzioni e, se li attivi, i promemoria delle richieste: nome, data e posizione della chiave, mai chiavi o password.

**Gli aggiornamenti sono firmati.** Certo installa una nuova versione solo se la firma Ed25519 e l'impronta SHA-256 sono valide.

## Per iniziare

Scegli un file dall'[ultima versione](https://github.com/nicolafilippetto/certo/releases/latest):

| | Windows 10 o successivo | Debian 12, Ubuntu 24.04 o successivi |
|---|---|---|
| **Portable:** lo apri, niente da installare | `Certo-Windows-Portable.exe` | `Certo-Debian-Ubuntu-Portable` |
| **Installato:** icona nel menu, disinstallazione pulita | `Certo-Windows-Installer.exe` | `Certo-Debian-Ubuntu-Installer.deb` |

Sono tutti per PC Intel/AMD a 64 bit, fanno le stesse cose e si aggiornano dall'app. Con il pacchetto `.deb`, prima di aggiornare il sistema chiede la password di amministratore.

**Windows:** l'installer non richiede diritti di amministratore. Al primo avvio Windows può mostrare un avviso di SmartScreen, perché il programma non ha un certificato commerciale per la firma del codice.

**Linux:** installa il pacchetto dalla cartella in cui l'hai salvato:

```
sudo apt install ./Certo-Debian-Ubuntu-Installer.deb
```

Oppure rendi eseguibile il file portable e avvialo:

```
chmod +x Certo-Debian-Ubuntu-Portable
./Certo-Debian-Ubuntu-Portable
```

**Non ancora supportati:** i keystore Java nel vecchio formato JKS.

## Sicurezza e licenza

Le dipendenze e il codice vengono controllati in automatico alla ricerca di vulnerabilità note. Hai trovato un problema? Leggi [SECURITY.md](SECURITY.md).

Certo è distribuito con [licenza MIT](LICENSE).
