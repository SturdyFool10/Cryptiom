//! The Cryptiom End User License Agreement: one text, shared by the client and every server.
//!
//! Servers publish it (`GET /v1/eula`) and refuse to create an account unless the registration names the version being accepted;
//! the client shows it before an account is made and keeps which version the person accepted. Changing the text means raising
//! [`VERSION`], so nobody is held to words they did not see.

/// The version of [`TEXT`]. Raise it whenever the text changes.
pub const VERSION: u32 = 1;

/// The agreement, in Markdown.
pub const TEXT: &str = include_str!("../eula.md");

/// SHA-256 of [`TEXT`], so a person (or another server) can tell they are holding the same words.
pub fn digest() -> [u8; 32] {
    cryptiom_crypto_suite::hash::sha256(TEXT.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_says_what_the_owner_required() {
        for must in ["GPL-3.0", "SturdyFool10", "United States", "Self-Host", "warrant", "CSAM", "blacklist", "copyleft", "skin color", "First Amendment", "ID verification"] {
            assert!(TEXT.to_lowercase().contains(&must.to_lowercase()), "the agreement should mention {must}");
        }
        assert_eq!(digest(), digest());
    }
}
