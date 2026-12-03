//! Enrollment: everything a client needs to trust one server it has never contacted.
//!
//! A server prints this at startup (and an admin console can show it as a QR code); a person pastes or
//! scans it into the app. It carries the address, the installation public key and the installation's root
//! certificate, so the first connection is already pinned (RFC 0001 section 6.2).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptiom_wire::{Obj, Reader, Value, cbor};
use rustls::pki_types::{CertificateDer, ServerName};

use cryptiom_constants::shared::pinned_tls::enroll::PREFIX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    /// `host:port`, or several separated by commas in order of preference (for a server reachable on the local network
    /// and from outside: the client uses the first that answers). The certificate must name every host.
    pub address: String,
    /// The Installation Key's public half.
    pub installation_key: [u8; 32],
    /// The installation root certificate (DER). Empty only for an explicitly public-TLS link,
    /// which uses operating-system trust roots and still verifies the installation-key proof.
    pub root_der: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnrollError {
    #[error("this is not a Cryptiom server link")]
    NotALink,
    #[error("the link is damaged: {0}")]
    Damaged(&'static str),
}

impl Enrollment {
    pub fn to_link(&self) -> String {
        let body = Obj::new().put(0, self.address.as_str()).put(1, self.installation_key).put(2, self.root_der.as_slice()).build();
        format!("{PREFIX}{}", B64.encode(cbor::to_bytes(&body)))
    }

    pub fn parse(link: &str) -> Result<Self, EnrollError> {
        let rest = link.trim().strip_prefix(PREFIX).ok_or(EnrollError::NotALink)?;
        let bytes = B64.decode(rest).map_err(|_| EnrollError::Damaged("the text after cryptiom:// is not valid base64 (was it cut short when copied?)"))?;
        let v = cbor::decode(&bytes, cbor::Limits::new(8 * 1024)).map_err(|_| EnrollError::Damaged("its contents do not decode"))?;
        let r = Reader::new(&v, &[0, 1, 2]).map_err(|_| EnrollError::Damaged("it is not a link made by this program"))?;
        let address = r.text(0).map_err(|_| EnrollError::Damaged("the first field is not text"))?.to_owned();
        if address.split(',').any(|a| !a.trim().contains(':') || a.trim().starts_with(':')) {
            return Err(EnrollError::Damaged("an address is not host:port"));
        }
        Ok(Self { address, installation_key: r.bytes_n(1).map_err(|_| EnrollError::Damaged("the server key is missing or the wrong size"))?, root_der: r.bytes(2).map_err(|_| EnrollError::Damaged("the server certificate is missing"))?.to_vec() })
    }

    pub fn root(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.root_der.clone())
    }

    /// Every address, in order of preference.
    pub fn addresses(&self) -> Vec<&str> {
        self.address.split(',').map(str::trim).filter(|a| !a.is_empty()).collect()
    }

    /// The name to check the server certificate against for the first address: its host part.
    pub fn server_name(&self) -> Result<ServerName<'static>, EnrollError> {
        Self::server_name_for(self.addresses().first().ok_or(EnrollError::Damaged("it names no address"))?)
    }

    /// The name to check the certificate against when connecting to `address` (`host:port`).
    pub fn server_name_for(address: &str) -> Result<ServerName<'static>, EnrollError> {
        let host = address.rsplit_once(':').map(|(h, _)| h).ok_or(EnrollError::Damaged("an address is missing its :port"))?.trim_matches(['[', ']']);
        ServerName::try_from(host.to_owned()).map_err(|_| EnrollError::Damaged("an address does not start with a valid host name or IP address"))
    }
}

/// A share link: a guild invite plus the enrollment of the server it is for and, optionally, the inviter's home
/// Identity Server. A newcomer with no account pastes one link and gets an account there and a place in the
/// community; someone who already has an account only uses the guild part.
pub fn share_link(invite_link: &str, server: &Enrollment, home: Option<&Enrollment>) -> String {
    let body = Obj::new().put(0, invite_link).put(1, Value::Bytes(server.to_link().into_bytes())).put_opt(2, home.map(|h| Value::Bytes(h.to_link().into_bytes()))).build();
    format!("cryptiom://share/{}", B64.encode(cbor::to_bytes(&body)))
}

/// A parsed share link: the invite, the guild server, and the inviter's home Identity Server if it was included.
pub type ShareLink = (String, Enrollment, Option<Enrollment>);

/// Splits a share link into its parts.
pub fn parse_share_link(link: &str) -> Result<ShareLink, EnrollError> {
    let rest = link.trim().strip_prefix("cryptiom://share/").ok_or(EnrollError::NotALink)?;
    let bytes = B64.decode(rest).map_err(|_| EnrollError::Damaged("the text after cryptiom:// is not valid base64 (was it cut short when copied?)"))?;
    let v = cbor::decode(&bytes, cbor::Limits::new(16 * 1024)).map_err(|_| EnrollError::Damaged("its contents do not decode"))?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(|_| EnrollError::Damaged("it is not a link made by this program"))?;
    let invite = r.text(0).map_err(|_| EnrollError::Damaged("the first field is not text"))?.to_owned();
    let server = std::str::from_utf8(r.bytes(1).map_err(|_| EnrollError::Damaged("the server link inside is missing"))?).map_err(|_| EnrollError::Damaged("the server link inside is not text"))?;
    let home = match r.opt_bytes(2).map_err(|_| EnrollError::Damaged("the home realm link is malformed"))? {
        Some(b) => Some(Enrollment::parse(std::str::from_utf8(b).map_err(|_| EnrollError::Damaged("the home realm link is not text"))?)?),
        None => None,
    };
    Ok((invite, Enrollment::parse(server)?, home))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Enrollment {
        Enrollment { address: "chat.example.org:7443".into(), installation_key: [7; 32], root_der: vec![0x30, 0x82, 1, 2, 3] }
    }

    #[test]
    fn round_trips_and_rejects_damage() {
        let e = sample();
        assert_eq!(Enrollment::parse(&e.to_link()).unwrap(), e);
        assert_eq!(Enrollment::parse(&format!("  {}\n", e.to_link())).unwrap(), e, "surrounding whitespace is fine");
        for bad in ["", "https://chat.example.org", "cryptiom://server/", "cryptiom://server/!!!", "cryptiom://server/AAAA"] {
            assert!(Enrollment::parse(bad).is_err(), "{bad}");
        }
        let mut cut = e.to_link();
        cut.truncate(cut.len() - 6);
        assert!(Enrollment::parse(&cut).is_err());
    }

    #[test]
    fn a_public_tls_link_uses_an_empty_root_marker() {
        let e = Enrollment { root_der: vec![], ..sample() };
        assert_eq!(Enrollment::parse(&e.to_link()).unwrap(), e);
    }

    #[test]
    fn a_link_can_carry_several_addresses() {
        let e = Enrollment { address: "192.168.1.10:7443,chat.example.org:7443".into(), ..sample() };
        let back = Enrollment::parse(&e.to_link()).unwrap();
        assert_eq!(back.addresses(), ["192.168.1.10:7443", "chat.example.org:7443"]);
        assert!(matches!(Enrollment::server_name_for(back.addresses()[0]).unwrap(), ServerName::IpAddress(_)));
        assert!(matches!(Enrollment::server_name_for(back.addresses()[1]).unwrap(), ServerName::DnsName(_)));
        assert!(Enrollment::parse(&Enrollment { address: "a:1,b".into(), ..sample() }.to_link()).is_err(), "every address needs a port");
    }

    #[test]
    fn server_names_come_from_the_address() {
        assert!(matches!(sample().server_name().unwrap(), ServerName::DnsName(_)));
        let ip = Enrollment { address: "127.0.0.1:7443".into(), ..sample() };
        assert!(matches!(ip.server_name().unwrap(), ServerName::IpAddress(_)));
        let v6 = Enrollment { address: "[::1]:7443".into(), ..sample() };
        assert!(matches!(v6.server_name().unwrap(), ServerName::IpAddress(_)));
    }

    #[test]
    fn share_links_carry_both_halves() {
        let e = sample();
        let link = share_link("cryptiom://join/x/y/z/w#s", &e, None);
        let (invite, server, home) = parse_share_link(&link).unwrap();
        assert_eq!((invite.as_str(), server, home), ("cryptiom://join/x/y/z/w#s", e.clone(), None));
        let home = Enrollment { address: "id.example.org:7442".into(), ..e.clone() };
        let (_, _, got) = parse_share_link(&share_link("i", &e, Some(&home))).unwrap();
        assert_eq!(got, Some(home), "the inviter's home server travels with the link");
        assert!(parse_share_link("cryptiom://server/abc").is_err());
    }
}
