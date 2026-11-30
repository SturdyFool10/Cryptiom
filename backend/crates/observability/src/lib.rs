//! Structured logging, aggregate metrics, and the logging prohibitions.
//!
//! RFC 0001 sections 14.3 and 19.6. Logs MUST NOT contain message plaintext, keys, tokens, recovery
//! codes, invite or webhook secrets, or IP addresses. Metrics are aggregate counters with no
//! per-user labels. IP addresses live in memory for a connection's lifetime only; where a prefix is
//! needed for abuse control it is kept as a keyed HMAC, never as the address.

use std::fmt;
use std::net::IpAddr;

use cryptiom_crypto_suite::kdf::hmac_sha256;
use tracing_subscriber::EnvFilter;

/// Wraps a value so it can never appear in a log line, even through `{:?}` or `{}`.
pub struct Secret<T>(pub T);

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// The /24 (IPv4) or /56 (IPv6) network of an address, with the host bits zeroed.
pub fn ip_prefix(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![4, o[0], o[1], o[2]]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut out = vec![6];
            out.extend_from_slice(&o[..7]);
            out
        }
    }
}

/// Keyed HMAC of the IP prefix, for rate limiting and registration caps (RFC 0001 section 8.5). Held
/// for 24 hours at most; the address itself is never stored. `secret` is a per-boot random key, so
/// the values cannot be correlated across restarts or reversed by enumeration.
pub fn ip_prefix_key(secret: &[u8; 32], ip: IpAddr) -> [u8; 16] {
    cryptiom_core::prefix(&hmac_sha256(secret, &ip_prefix(ip)))
}

/// Installs the global subscriber. Safe to call once at startup.
pub fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_target(true).try_init();
    install_panic_report();
}

/// Nothing in this repository panics on purpose (the lints forbid it), so a panic is a bug in us or in a dependency.
/// This makes sure one is never silent: the message, the place, and what to do about it go to the log and to stderr
/// before the thread stops, so an operator has something to report or act on.
pub fn install_panic_report() {
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(|| "an unknown place".to_owned(), |l| format!("{}:{}", l.file(), l.line()));
        let what = info.payload().downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_else(|| "no message".to_owned());
        tracing::error!(place = %place, message = %what, "internal error: a thread stopped unexpectedly. This is a bug; please report it with this line and what you were doing");
        eprintln!("internal error at {place}: {what}\nThis is a bug in Cryptiom or a library it uses. Please report it with this message and what you were doing.");
    }));
}

/// Aggregate counters only. There is no way to attach a user, account, guild, or channel label.
pub mod counters {
    pub fn message_accepted() {
        metrics::counter!("cryptiom_messages_accepted_total").increment(1);
    }
    pub fn message_rejected(reason: &'static str) {
        metrics::counter!("cryptiom_messages_rejected_total", "reason" => reason).increment(1);
    }
    pub fn login(ok: bool) {
        metrics::counter!("cryptiom_logins_total", "result" => if ok { "ok" } else { "failed" }).increment(1);
    }
    pub fn delivery(result: &'static str) {
        metrics::counter!("cryptiom_deliveries_total", "result" => result).increment(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_print() {
        let s = Secret("hunter2 recovery code");
        assert_eq!(format!("{s}{s:?}"), "[redacted][redacted]");
        assert!(!format!("{:?}", Some(Secret(vec![1u8, 2, 3]))).contains('1'));
    }

    #[test]
    fn prefixes_are_24_and_56_bits() {
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.200".parse().unwrap();
        let c: IpAddr = "203.0.114.7".parse().unwrap();
        assert_eq!(ip_prefix(a), ip_prefix(b));
        assert_ne!(ip_prefix(a), ip_prefix(c));
        let v6a: IpAddr = "2001:db8:1:2ff::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8:1:2ee:ffff::9".parse().unwrap();
        let v6c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_prefix(v6a), ip_prefix(v6b), "same /56");
        assert_ne!(ip_prefix(v6a), ip_prefix(v6c));
    }

    #[test]
    fn the_keyed_prefix_hash_hides_the_address_and_changes_with_the_key() {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let same_net: IpAddr = "203.0.113.99".parse().unwrap();
        assert_eq!(ip_prefix_key(&k1, ip), ip_prefix_key(&k1, same_net));
        assert_ne!(ip_prefix_key(&k1, ip), ip_prefix_key(&k2, ip), "a per-boot key prevents cross-restart correlation");
        let h = ip_prefix_key(&k1, ip);
        assert!(!h.windows(3).any(|w| w == [203, 0, 113]), "the prefix bytes do not appear in the output");
    }

    #[test]
    fn counters_are_callable_without_a_recorder() {
        counters::message_accepted();
        counters::message_rejected("rate_limited");
        counters::login(true);
        counters::delivery("dead_lettered");
    }
}
