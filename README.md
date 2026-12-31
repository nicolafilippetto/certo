# Certo

App portable per Windows che verifica, unisce, separa e converte certificati, senza `openssl` da riga di comando. Un solo `.exe`, niente da installare.

*Portable Windows app to check, merge, split and convert X.509 certificates, post-quantum included. The interface is in Italian and English.*

![Certo](docs/schermata.png)

## Cosa fa

Trascini dentro i file, anche tutti insieme o una cartella intera, e Certo dice:

- se la **chiave privata** è quella giusta
- se la **catena** è completa e attendibile, e quale certificato manca
- cosa c'è che non va: scadenze, firme deboli, nomi mancanti, revoche
- se il certificato vale per un certo sito

Poi **esporta** nel formato che serve: PFX (moderno o per vecchi Windows), Nginx/Apache, PEM unico per HAProxy, tre file separati, P7B, PEM, DER, solo chiave.

Legge PEM, CRT, CER, DER, PFX/P12, P7B, KEY, CSR e CRL, anche incollati come testo. I keystore Java nel vecchio formato JKS non sono ancora supportati.

**Post-quantum:** ML-DSA, SLH-DSA e ML-KEM sono gestiti da OpenSSL 4.1, incluso nell'exe. I certificati compositi (classico + post-quantum), ancora in bozza IETF, vengono riconosciuti ma la loro firma non è verificabile.

## Uso di Internet

Certo lavora in locale. Si collega solo per:

1. **cercare aggiornamenti** su questa repository all'avvio (si disattiva da Opzioni)
2. **«Controlla online»**, quando lo premi: revoca via OCSP o CRL, intermedi mancanti o rinnovati, elenco aggiornato delle root di Mozilla (da curl.se). Contatta gli indirizzi scritti nei certificati

Le chiavi private non lasciano mai il PC. L'unico file che Certo scrive da solo è `certo.json`, accanto all'exe, quando cambi un'opzione.

## Aggiornamenti firmati

Ogni release contiene `latest.json`, con versione e SHA-256 dell'exe, e la sua firma Ed25519. La chiave pubblica è dentro l'app: se la firma o l'impronta non corrispondono, l'aggiornamento viene rifiutato.

### Configurazione (una volta sola)

1. Crea la chiave sul tuo PC: `openssl genpkey -algorithm ed25519 -out certo-update.key`
2. Su GitHub: *Settings → Secrets and variables → Actions → New repository secret*, nome `UPDATE_KEY`, valore: tutto il contenuto del file
3. Conserva il file al sicuro. Se lo perdi, le copie già distribuite non accetteranno più aggiornamenti

### Pubblicare una versione

Aggiorna `version` in `Cargo.toml` (e `Cargo.lock`, con `cargo check`), poi:

```
git tag v0.1.0
git push origin v0.1.0
```

GitHub compila, prova, firma e pubblica.

Questa firma protegge gli aggiornamenti. È diversa dalla firma Authenticode, che serve a evitare l'avviso di SmartScreen e richiede un certificato per la firma del codice.

## Compilare

Servono Rust e Perl (OpenSSL viene compilato insieme all'app):

```
cargo build --release
cargo test
cargo test --test online -- --ignored   # richiede Internet e openssl nel PATH
```
