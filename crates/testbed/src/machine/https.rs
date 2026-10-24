//! A small HTTPS client for the Proxmox API: HTTP/1.1, one request per
//! connection, over rustls. The server is identified by the SHA-256 of its
//! public key (curl's `--pinnedpubkey sha256//...`), not by a certificate
//! authority: the host's certificate is self-signed by its cluster, and the
//! pin is what the setup recorded.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

/// The SHA-256 of a server's SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin(pub [u8; 32]);

impl Pin {
    /// Parses curl's form, `sha256//` and the hash in base64.
    pub fn parse(text: &str) -> Result<Pin> {
        let b64 = text
            .trim()
            .strip_prefix("sha256//")
            .context("a public key pin is `sha256//` followed by the base64 SHA-256 of the key")?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .context("the public key pin is not base64")?;
        Ok(Pin(raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("the public key pin is not 32 bytes"))?))
    }

    /// The pin of a certificate's public key.
    pub fn of_certificate(der: &CertificateDer<'_>) -> Result<Pin> {
        let cert = webpki::EndEntityCert::try_from(der).map_err(|e| anyhow::anyhow!("parsing the certificate: {e}"))?;
        let digest = ring::digest::digest(&ring::digest::SHA256, cert.subject_public_key_info().as_ref());
        Ok(Pin(digest.as_ref().try_into()?))
    }
}

impl std::fmt::Display for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sha256//{}",
            base64::engine::general_purpose::STANDARD.encode(self.0)
        )
    }
}

/// Accepts exactly the server whose public key has the pin; the handshake's
/// signatures are still verified with that key.
#[derive(Debug)]
struct Pinned {
    pin: Pin,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match Pin::of_certificate(end_entity) {
            Ok(pin) if pin == self.pin => Ok(ServerCertVerified::assertion()),
            Ok(_) => Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            )),
            Err(_) => Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding)),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A response: status code and body.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub body: Vec<u8>,
}

/// One server, `https://HOST:PORT`.
pub struct Client {
    host: String,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl Client {
    /// A client of `url` (`https://HOST[:PORT]`, no path) trusting only the
    /// key with `pin`; `timeout` bounds connecting and each read or write.
    pub fn new(url: &str, pin: Pin, timeout: Duration) -> Result<Client> {
        let rest = url
            .strip_prefix("https://")
            .with_context(|| format!("{url}: an https:// URL"))?;
        ensure!(!rest.contains('/'), "{url}: the URL names the server only, no path");
        // `HOST:PORT`, `[V6]:PORT`, or the host alone.
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                (h, p.parse().with_context(|| format!("{url}: port"))?)
            }
            _ => (rest, 443),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
        let provider = rustls::crypto::ring::default_provider();
        let verifier = Pinned {
            pin,
            algorithms: provider.signature_verification_algorithms,
        };
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Client {
            host,
            port,
            tls: Arc::new(tls),
            timeout,
        })
    }

    /// Sends one request (`target` is the path and query) with the given
    /// headers and a form body, and reads the whole response.
    pub fn request(
        &self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        form: Option<&str>,
    ) -> Result<Response> {
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()?
            .next()
            .with_context(|| format!("resolving {}", self.host))?;
        let tcp = TcpStream::connect_timeout(&addr, self.timeout).with_context(|| format!("connecting to {addr}"))?;
        tcp.set_read_timeout(Some(self.timeout))?;
        tcp.set_write_timeout(Some(self.timeout))?;
        let name = ServerName::try_from(self.host.clone())?;
        let conn = rustls::ClientConnection::new(self.tls.clone(), name)?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.host, self.port
        );
        for (k, v) in headers {
            ensure!(!v.contains(['\r', '\n']), "header {k}: a line break");
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        let body = form.unwrap_or("");
        if form.is_some() {
            head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
        if form.is_some() || method != "GET" {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes())?;
        s.write_all(body.as_bytes())?;
        s.flush()?;
        read_response(&mut s).with_context(|| format!("{method} {target}"))
    }
}

/// Reads a response: the body by its length, chunked, or up to the end of
/// the connection.
fn read_response(s: &mut impl Read) -> Result<Response> {
    let mut buf = Vec::new();
    let end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        ensure!(buf.len() < 64 * 1024, "response headers over 64 KiB");
        ensure!(
            read_some(s, &mut buf)? > 0,
            "connection closed before the response headers"
        );
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut rest = buf.split_off(end + 4);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    ensure!(
        parts.next().is_some_and(|v| v.starts_with("HTTP/1.")),
        "not an HTTP/1 response: {status_line:?}"
    );
    let status: u16 = parts.next().unwrap_or_default().parse().context("status code")?;
    let reason = parts.next().unwrap_or_default().to_owned();
    let mut length = None;
    let mut chunked = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            length = Some(v.parse::<usize>().context("Content-Length")?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
    }
    let body = if chunked {
        dechunk(s, rest)?
    } else if let Some(n) = length {
        while rest.len() < n {
            ensure!(
                read_some(s, &mut rest)? > 0,
                "connection closed {} bytes into a {n}-byte body",
                rest.len()
            );
        }
        rest.truncate(n);
        rest
    } else {
        while read_some(s, &mut rest)? > 0 {}
        rest
    };
    Ok(Response { status, reason, body })
}

/// Decodes a chunked body, `rest` being what was read after the headers.
fn dechunk(s: &mut impl Read, mut rest: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(i) = find(&rest, b"\r\n") {
                break i;
            }
            ensure!(read_some(s, &mut rest)? > 0, "connection closed inside a chunked body");
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or_default().trim(), 16)
            .with_context(|| format!("chunk size {size_text:?}"))?;
        rest.drain(..line_end + 2);
        if size == 0 {
            return Ok(body);
        }
        while rest.len() < size + 2 {
            ensure!(read_some(s, &mut rest)? > 0, "connection closed inside a chunk");
        }
        body.extend_from_slice(&rest[..size]);
        rest.drain(..size + 2);
    }
}

/// Appends what one read returns; the end of the connection without TLS's
/// closing alert counts as the end (servers that close after the body).
fn read_some(s: &mut impl Read, buf: &mut Vec<u8>) -> Result<usize> {
    let mut chunk = [0u8; 16 * 1024];
    match s.read(&mut chunk) {
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(n)
        }
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(0),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => bail!("no answer in time"),
        Err(e) => Err(e.into()),
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `application/x-www-form-urlencoded` (also a query string): every byte
/// but the unreserved ones (RFC 3986 §2.3) percent-encoded.
pub fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes everything but the unreserved characters.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// One request as a test server saw it.
    #[derive(Clone, Debug)]
    pub(crate) struct Seen {
        pub method: String,
        pub target: String,
        pub headers: String,
        pub body: String,
    }

    type Handler = dyn Fn(&Seen) -> (u16, String) + Send + Sync;

    /// A TLS server on a loopback port answering with `handler`; its key's
    /// pin and the requests it saw.
    pub(crate) struct Server {
        pub url: String,
        pub pin: Pin,
        pub seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl Server {
        pub(crate) fn start(handler: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static) -> Server {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let der = cert.der().clone();
            let pin = Pin::of_certificate(&der).unwrap();
            let private = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            let config = Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![der], private)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("https://{}", listener.local_addr().unwrap());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            let handler: Arc<Handler> = Arc::new(handler);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { break };
                    let (config, log, handler) = (config.clone(), log.clone(), handler.clone());
                    std::thread::spawn(move || {
                        let _ = serve_one(stream, config, &log, &*handler);
                    });
                }
            });
            Server { url, pin, seen }
        }

        pub(crate) fn client(&self) -> Client {
            Client::new(&self.url, self.pin, Duration::from_secs(5)).unwrap()
        }
    }

    fn serve_one(
        stream: TcpStream,
        config: Arc<rustls::ServerConfig>,
        log: &Mutex<Vec<Seen>>,
        handler: &Handler,
    ) -> Result<()> {
        let mut s = rustls::StreamOwned::new(rustls::ServerConnection::new(config)?, stream);
        let mut buf = Vec::new();
        let end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i;
            }
            ensure!(read_some(&mut s, &mut buf)? > 0);
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut rest = buf.split_off(end + 4);
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |n| n.trim().parse().unwrap());
        while rest.len() < length {
            ensure!(read_some(&mut s, &mut rest)? > 0);
        }
        let first = head.lines().next().unwrap_or_default().to_owned();
        let mut p = first.split(' ');
        let seen = Seen {
            method: p.next().unwrap_or_default().into(),
            target: p.next().unwrap_or_default().into(),
            headers: head.clone(),
            body: String::from_utf8_lossy(&rest).into_owned(),
        };
        log.lock().unwrap().push(seen.clone());
        let (status, body) = handler(&seen);
        write!(
            s,
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        s.flush()?;
        s.conn.send_close_notify();
        let _ = s.flush();
        Ok(())
    }

    #[test]
    fn pin_round_trips_curl_form() {
        let text = "sha256//niQLwxO/RaTCDWea+bDGk9xNTSSCQss9Op1GMRxp/oU=";
        assert_eq!(Pin::parse(text).unwrap().to_string(), text);
        assert!(Pin::parse("niQLwxO/RaTCDWea+bDGk9xNTSSCQss9Op1GMRxp/oU=").is_err());
        assert!(Pin::parse("sha256//AAAA").is_err());
    }

    #[test]
    fn form_encodes_all_but_unreserved() {
        assert_eq!(
            form(&[
                ("net9", "virtio=BC:24:11:F8:0F:01,bridge=vmbr980,tag=15"),
                ("a b", "x&y")
            ]),
            "net9=virtio%3DBC%3A24%3A11%3AF8%3A0F%3A01%2Cbridge%3Dvmbr980%2Ctag%3D15&a%20b=x%26y"
        );
    }

    #[test]
    fn request_reaches_the_pinned_server_only() {
        let server = Server::start(|s| (200, format!("{{\"data\":\"{} {}\"}}", s.method, s.body)));
        let r = server
            .client()
            .request(
                "POST",
                "/api2/json/x",
                &[("Authorization", "PVEAPIToken=a=b")],
                Some("k=v"),
            )
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(String::from_utf8(r.body).unwrap(), "{\"data\":\"POST k=v\"}");
        let seen = server.seen.lock().unwrap()[0].clone();
        assert!(
            seen.headers.contains("Authorization: PVEAPIToken=a=b"),
            "{}",
            seen.headers
        );

        let other = Pin([7; 32]);
        let err = Client::new(&server.url, other, Duration::from_secs(5))
            .unwrap()
            .request("GET", "/", &[], None)
            .unwrap_err();
        assert!(format!("{err:#}").contains("certificate"), "{err:#}");
    }

    #[test]
    fn chunked_and_unbounded_bodies() {
        let mut chunked: &[u8] =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6;x=y\r\npedia \r\n0\r\n\r\n";
        assert_eq!(read_response(&mut chunked).unwrap().body, b"Wikipedia ");
        let mut eof: &[u8] = b"HTTP/1.1 500 Internal\r\n\r\nall of it";
        let r = read_response(&mut eof).unwrap();
        assert_eq!(
            (r.status, r.reason.as_str(), r.body.as_slice()),
            (500, "Internal", &b"all of it"[..])
        );
        let mut short: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        assert!(read_response(&mut short).is_err());
    }
}
