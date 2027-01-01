//! Unico punto di accesso a Internet dell'applicazione.

use std::io::Read;
use std::time::Duration;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

pub struct Http {
    agent: Agent,
}

impl Default for Http {
    fn default() -> Self {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = Agent::config_builder()
            .tls_config(tls)
            .timeout_connect(Some(Duration::from_secs(8)))
            .timeout_global(Some(Duration::from_secs(120)))
            .timeout_recv_response(Some(Duration::from_secs(15)))
            .user_agent("certo")
            .max_redirects(5)
            .build()
            .into();
        Self { agent }
    }
}

fn check_url(url: &str) -> Result<(), String> {
    let l = url.to_lowercase();
    if l.starts_with("http://") || l.starts_with("https://") {
        Ok(())
    } else {
        Err(t!("indirizzo non raggiungibile via web ({url})", "address not reachable over the web ({url})"))
    }
}

fn short(e: ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(c) => t!("il server ha risposto con errore {c}", "the server replied with error {c}"),
        ureq::Error::Timeout(_) => t!("il server non risponde", "the server is not responding"),
        ureq::Error::HostNotFound => t!("server non trovato (sei collegato a Internet?)", "server not found (are you online?)"),
        e => e.to_string(),
    }
}

impl Http {
    pub fn get(&self, url: &str, max: u64) -> Result<Vec<u8>, String> {
        self.get_with(url, max, &mut |_| {})
    }

    /// Come `get`, ma `None` se il server risponde che il file non esiste.
    pub fn find(&self, url: &str, max: u64) -> Result<Option<Vec<u8>>, String> {
        check_url(url)?;
        match self.agent.get(url).call() {
            Ok(mut r) => read_limited(r.body_mut().as_reader(), max, &mut |_| {}).map(Some),
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => Err(short(e)),
        }
    }

    pub fn get_with(&self, url: &str, max: u64, progress: &mut dyn FnMut(u64)) -> Result<Vec<u8>, String> {
        check_url(url)?;
        let mut r = self.agent.get(url).call().map_err(short)?;
        read_limited(r.body_mut().as_reader(), max, progress)
    }

    pub fn post(&self, url: &str, content_type: &str, body: &[u8], max: u64) -> Result<Vec<u8>, String> {
        check_url(url)?;
        let mut r = self.agent.post(url).header("Content-Type", content_type).send(body).map_err(short)?;
        read_limited(r.body_mut().as_reader(), max, &mut |_| {})
    }
}

fn read_limited(mut r: impl Read, max: u64, progress: &mut dyn FnMut(u64)) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > max {
            return Err(t!("risposta troppo grande", "response too large"));
        }
        progress(out.len() as u64);
    }
}
