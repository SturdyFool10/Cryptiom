//! Blocking, pinned HTTPS. One TLS 1.3 connection trusting only the server's installation root, with the
//! TLS exporter available so the installation binding can be checked (RFC 0001 section 6.3).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use cryptiom_pinned_tls::installation_exporter;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::{ClientError, Result};

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// What the protocol layer needs from a connection.
pub trait Transport {
    /// Makes sure a connection exists and returns its number; it changes whenever a new connection is made,
    /// which is when the installation binding must be checked again.
    fn connect(&mut self) -> Result<u64>;
    /// The binding value of the current connection.
    fn exporter(&self) -> Option<[u8; 32]>;
    fn call(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response>;
    /// A request for a file too big to hold in memory: the body is read from `upload` (its length first), and a 200 answer's body is written
    /// to `sink` (at most `max` bytes) instead of being returned, so `Response::body` is then empty. Any other answer comes back as usual.
    fn transfer(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn Read)>, sink: Option<(&mut dyn Write, u64)>) -> Result<Response>;
}

pub struct PinnedTls {
    addr: SocketAddr,
    name: ServerName<'static>,
    cfg: Arc<ClientConfig>,
    timeout: Duration,
    conn: Option<StreamOwned<ClientConnection, TcpStream>>,
    epoch: u64,
}

fn net(e: impl std::fmt::Display) -> ClientError {
    ClientError::Network(e.to_string())
}

impl PinnedTls {
    /// `root` is the installation root certificate the server was enrolled with (from the invite or QR).
    pub fn new(addr: SocketAddr, name: ServerName<'static>, root: &CertificateDer<'static>, timeout: Duration) -> Result<Self> {
        let base = cryptiom_pinned_tls::client_config(root).map_err(net)?;
        Self::with_config(addr, name, base, timeout)
    }

    /// Connects using system trust roots for a public-certificate enrollment. Installation binding is still mandatory.
    pub fn new_public(addr: SocketAddr, name: ServerName<'static>, timeout: Duration) -> Result<Self> {
        let base = cryptiom_pinned_tls::public_client_config().map_err(net)?;
        Self::with_config(addr, name, base, timeout)
    }

    /// Connects to a server known only by its installation key, with no certificate to check (a short invite link). The caller must verify the
    /// installation binding before it sends or trusts anything: see [`cryptiom_pinned_tls::unrooted_client_config`].
    pub fn new_unrooted(addr: SocketAddr, name: ServerName<'static>, timeout: Duration) -> Result<Self> {
        let base = cryptiom_pinned_tls::unrooted_client_config().map_err(net)?;
        Self::with_config(addr, name, base, timeout)
    }

    fn with_config(addr: SocketAddr, name: ServerName<'static>, base: Arc<ClientConfig>, timeout: Duration) -> Result<Self> {
        let mut cfg = (*base).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self { addr, name, cfg: Arc::new(cfg), timeout, conn: None, epoch: 0 })
    }

    /// Opens a connection and hands over the raw stream (for the gateway's WebSocket, which is not request and answer), with this connection's binding value. The caller
    /// checks the installation proof against it before sending or believing anything.
    pub fn into_stream(mut self, read_timeout: Duration) -> Result<(StreamOwned<ClientConnection, TcpStream>, [u8; 32])> {
        self.open()?;
        let stream = self.conn.take().ok_or_else(|| net("not connected"))?;
        let exporter = installation_exporter(&stream.conn).map_err(net)?;
        stream.sock.set_read_timeout(Some(read_timeout)).map_err(net)?;
        Ok((stream, exporter))
    }

    fn open(&mut self) -> Result<()> {
        let tcp = TcpStream::connect_timeout(&self.addr, self.timeout).map_err(net)?;
        tcp.set_read_timeout(Some(self.timeout)).map_err(net)?;
        tcp.set_write_timeout(Some(self.timeout)).map_err(net)?;
        tcp.set_nodelay(true).ok();
        let conn = ClientConnection::new(self.cfg.clone(), self.name.clone()).map_err(net)?;
        let mut stream = StreamOwned::new(conn, tcp);
        // Finish the handshake now so a pin mismatch fails here, not on the first request.
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).map_err(net)?;
        }
        self.conn = Some(stream);
        self.epoch += 1;
        Ok(())
    }

    fn request_once(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response> {
        let mut upload = body;
        self.request_streamed(method, path, bearer, Some((body.len() as u64, &mut upload)), None)
    }

    fn request_streamed(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn Read)>, sink: Option<(&mut dyn Write, u64)>) -> Result<Response> {
        let s = self.conn.as_mut().ok_or_else(|| net("not connected"))?;
        let len = upload.as_ref().map_or(0, |(n, _)| *n);
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: cryptiom\r\nAccept: application/cbor\r\nContent-Type: application/cbor\r\nContent-Length: {len}\r\nConnection: keep-alive\r\n");
        if let Some(t) = bearer {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes()).map_err(net)?;
        if let Some((n, reader)) = upload {
            // Exactly the length that was declared, a piece at a time.
            let copied = std::io::copy(&mut reader.take(n), s).map_err(net)?;
            if copied != n {
                return Err(net("the file ended before the length it was declared to be"));
            }
        }
        s.flush().map_err(net)?;
        // Only a download that goes to a `sink` may be large; every other answer is small, and a server that sends more is refused.
        read_response(s, MAX_RESPONSE, sink)
    }
}

use cryptiom_constants::frontend::client::transport::MAX_RESPONSE;

impl Transport for PinnedTls {
    fn transfer(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn Read)>, sink: Option<(&mut dyn Write, u64)>) -> Result<Response> {
        self.transfer_once(method, path, bearer, upload, sink)
    }

    fn connect(&mut self) -> Result<u64> {
        if self.conn.is_none() {
            self.open()?;
        }
        Ok(self.epoch)
    }

    fn exporter(&self) -> Option<[u8; 32]> {
        installation_exporter(&self.conn.as_ref()?.conn).ok()
    }

    fn call(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response> {
        self.connect()?;
        match self.request_once(method, path, bearer, body) {
            Ok(r) => Ok(r),
            Err(e) => {
                // A broken connection is dropped, never silently reused or re-made mid-call: a new
                // connection needs its binding checked again, which the caller does on its next call.
                self.conn = None;
                Err(e)
            }
        }
    }
}

impl PinnedTls {
    fn transfer_once(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn Read)>, sink: Option<(&mut dyn Write, u64)>) -> Result<Response> {
        self.connect()?;
        match self.request_streamed(method, path, bearer, upload, sink) {
            Ok(r) => Ok(r),
            Err(e) => {
                self.conn = None;
                Err(e)
            }
        }
    }
}

/// Reads one HTTP/1.1 response (Content-Length or chunked). A 200 with a `sink` is copied there as it arrives instead of being kept.
fn read_response(r: &mut impl Read, max: usize, sink: Option<(&mut dyn Write, u64)>) -> Result<Response> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    // Headers end at the first blank line.
    while !buf.ends_with(b"\r\n\r\n") {
        if r.read(&mut byte).map_err(net)? == 0 {
            return Err(net("the server closed the connection"));
        }
        buf.push(byte[0]);
        if buf.len() > 16 * 1024 {
            return Err(net("response headers too large"));
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).ok_or_else(|| net("bad status line"))?;
    let mut len: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().ok(),
            "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }
    let limit = max;
    if let (200, Some((out, most)), false) = (status, sink, chunked) {
        let n = len.unwrap_or(0) as u64;
        if n > most {
            return Err(net(format!("the server's file ({n} bytes) is larger than the {most} byte limit")));
        }
        let copied = std::io::copy(&mut r.take(n), out).map_err(net)?;
        if copied != n {
            return Err(net("the connection closed before the whole file arrived"));
        }
        return Ok(Response { status, body: Vec::new() });
    }
    let body = if chunked {
        let mut body = Vec::new();
        loop {
            let size_line = read_line(r)?;
            let n = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| net("bad chunk size"))?;
            if n == 0 {
                read_line(r)?;
                break;
            }
            // `n` comes from the server and can be any number up to usize::MAX, so compare without adding.
            if n > limit.saturating_sub(body.len()) {
                return Err(net(format!("the server's response is larger than the {limit} byte limit")));
            }
            let start = body.len();
            body.resize(start + n, 0);
            r.read_exact(body.get_mut(start..).ok_or_else(|| net("internal error: response buffer shorter than the chunk"))?).map_err(net)?;
            read_line(r)?;
        }
        body
    } else {
        let n = len.unwrap_or(0);
        if n > limit {
            return Err(net(format!("the server's response ({n} bytes) is larger than the {limit} byte limit")));
        }
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).map_err(net)?;
        body
    };
    Ok(Response { status, body })
}

fn read_line(r: &mut impl Read) -> Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b).map_err(net)? == 0 {
            return Err(net("connection closed"));
        }
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() > 1024 {
            return Err(net("line too long"));
        }
    }
}

#[cfg(test)]
mod tests {
    fn read_response_small(r: &mut impl Read) -> Result<Response> {
        read_response(r, MAX_RESPONSE, None)
    }

    use super::*;

    #[test]
    fn parses_content_length_and_chunked_bodies() {
        let r = read_response_small(&mut &b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\nX: y\r\n\r\nabc"[..]).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (201, &b"abc"[..]));
        let r = read_response_small(&mut &b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..]).unwrap();
        assert_eq!(r.body, b"abcde");
        assert_eq!(read_response_small(&mut &b"HTTP/1.1 204 No Content\r\n\r\n"[..]).unwrap().body, b"");
        // A chunk size that would overflow when added to what is already read, and a huge content length, are refused
        // rather than allocated.
        let huge = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\nffffffffffffffff\r\n";
        assert!(read_response_small(&mut &huge[..]).unwrap_err().to_string().contains("limit"));
        assert!(read_response_small(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999\r\n\r\n"[..]).is_err());
    }

    #[test]
    fn rejects_malformed_and_oversized_responses() {
        assert!(read_response_small(&mut &b"garbage"[..]).is_err());
        assert!(read_response_small(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n"[..]).is_err());
        assert!(read_response_small(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"[..]).is_err(), "truncated body");
        assert!(read_response_small(&mut &b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n"[..]).is_err());
    }
}
