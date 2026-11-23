//! The CLI's client of the API sockets (§9): one request per connection,
//! bounded response bodies, a deadline.

use std::path::Path;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

/// Responses larger than this are refused (an events response holds at
/// most 4 MiB, FR-API-2).
const MAX_RESPONSE: usize = 8 << 20;

/// A reset's dry run lists up to [`crate::flows::LISTED`] candidates for
/// each of the 63 uplink ids (PK10-R3).
const RESET_RESPONSE: usize =
    crate::model::UplinkId::MAX as usize * crate::flows::LISTED * CANDIDATE_BYTES + MAX_RESPONSE;

/// The largest candidate in JSON, with its separator (two IPv6 addresses).
const CANDIDATE_BYTES: usize = 160;

/// The failure of a request: the socket could not be reached (no daemon,
/// or no permission), or the exchange failed.
#[derive(Debug)]
pub enum Error {
    Connect(std::io::Error),
    Exchange(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(e) => write!(f, "cannot connect: {e}"),
            Error::Exchange(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

/// Sends one request and returns the status and the body.
pub async fn request(
    socket: &Path,
    method: Method,
    path: &str,
    body: Option<String>,
    timeout: Duration,
) -> Result<(StatusCode, Bytes), Error> {
    let exchange = async {
        let mut sender = connect(socket).await?;
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, "polywan");
        if body.is_some() {
            req = req.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| Error::Exchange(e.to_string()))?;
        let limit = if path == "/v1/udp-flows/reset" {
            RESET_RESPONSE
        } else {
            MAX_RESPONSE
        };
        send(&mut sender, req, limit).await
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| Error::Exchange(format!("no response within {} s", timeout.as_secs())))?
}

/// Connects to the Unix socket `socket` for one request per connection:
/// an HTTP/1 connection, driven by a task of its own (also tailscaled's
/// local interface, [`crate::tailscale`]).
pub(crate) async fn connect<B>(socket: &Path) -> Result<SendRequest<B>, Error>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = tokio::net::UnixStream::connect(socket).await.map_err(Error::Connect)?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| Error::Exchange(format!("handshake: {e}")))?;
    tokio::spawn(conn);
    Ok(sender)
}

/// Sends `req` on a connection of [`connect`]: the response's status and
/// its body, refused beyond `limit` bytes.
pub(crate) async fn send<B>(
    sender: &mut SendRequest<B>,
    req: Request<B>,
    limit: usize,
) -> Result<(StatusCode, Bytes), Error>
where
    B: Body + 'static,
{
    let res = head(sender, req).await?;
    let status = res.status();
    Ok((status, body(res, limit).await?))
}

/// Sends `req` on a connection of [`connect`]: the response before its
/// body, so that a caller can judge the status first (the Tailscale local
/// API's reader, Codex SF-1).
pub(crate) async fn head<B>(sender: &mut SendRequest<B>, req: Request<B>) -> Result<Response<Incoming>, Error>
where
    B: Body + 'static,
{
    sender
        .send_request(req)
        .await
        .map_err(|e| Error::Exchange(format!("request: {e}")))
}

/// A response's body, refused beyond `limit` bytes.
pub(crate) async fn body(res: Response<Incoming>, limit: usize) -> Result<Bytes, Error> {
    Ok(Limited::new(res.into_body(), limit)
        .collect()
        .await
        .map_err(|e| Error::Exchange(format!("response: {e}")))?
        .to_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_largest_candidate_fits_its_bound() {
        let a: std::net::IpAddr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        let flow = crate::doc::answer::UdpFlow {
            source: a,
            source_port: u16::MAX,
            destination: a,
            destination_port: u16::MAX,
        };
        assert!(serde_json::to_string(&flow).unwrap().len() < super::CANDIDATE_BYTES);
    }
}
