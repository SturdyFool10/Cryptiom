//! Signature domain separation (RFC 0001 section 5.4).
//!
//! Every signature is computed over
//! `"RFC0001" || 0x00 || u16_be(protocol_version) || label || 0x00 || body`
//! so a signature for one object type can never be replayed as another.
//!
//! `body` is `dCBOR(object without its signature field)` for most objects. A few objects sign a
//! composite instead (the inner signature of an encrypted message covers
//! `dCBOR(Header) || SHA-256(dCBOR(Inner without key 5))`, section 11.2); the caller builds that
//! byte string and passes it as `body`.

pub use cryptiom_constants::shared::wire::domain::PROTOCOL_VERSION;

use cryptiom_constants::shared::wire::domain::PREFIX;

macro_rules! labels {
    ($($variant:ident => $text:literal),+ $(,)?) => {
        /// The fixed set of signature labels.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Label { $($variant),+ }

        impl Label {
            pub const ALL: &'static [Label] = &[$(Label::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Label::$variant => $text),+ }
            }
        }
    };
}

labels! {
    DeviceCert => "device-cert",
    AccountLogEvent => "account-log-event",
    AccountBinding => "account-binding",
    GuildEvent => "guild-event",
    Invite => "invite",
    Admission => "admission",
    MsgEncrypted => "msg-encrypted",
    MsgSignOnly => "msg-sign-only",
    Receipt => "receipt",
    HistoryShare => "history-share",
    Report => "report",
    InstallationCert => "installation-cert",
    InstallationProof => "installation-proof",
    ChannelEpoch => "channel-epoch",
    VaultEntry => "vault-entry",
    CallJoin => "call-join",
    CallKey => "call-key",
    ProfileCard => "profile-card",
    MediaTicket => "media-ticket",
    MediaRevoke => "media-revoke",
    NativeLogin => "native-login",
    SessionRefresh => "session-refresh",
    AccessAssertion => "access-assertion",
    GuildLogin => "guild-login",
    RealmRotation => "realm-rotation",
    ModAction => "mod-action",
    DmEnvelope => "dm-envelope",
    DmRelay => "dm-relay",
}

/// Builds the exact byte string that is signed or verified.
pub fn signing_preimage(protocol_version: u16, label: Label, body: &[u8]) -> Vec<u8> {
    let label = label.as_str().as_bytes();
    let mut out = Vec::with_capacity(PREFIX.len() + 1 + 2 + label.len() + 1 + body.len());
    out.extend_from_slice(PREFIX);
    out.push(0);
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preimage_layout_is_exact() {
        let p = signing_preimage(1, Label::Receipt, &[0xAA, 0xBB]);
        let mut want = b"RFC0001\x00".to_vec();
        want.extend([0x00, 0x01]);
        want.extend(b"receipt\x00");
        want.extend([0xAA, 0xBB]);
        assert_eq!(p, want);
    }

    #[test]
    fn every_label_is_unique_ascii() {
        assert_eq!(Label::ALL.len(), 28);
        let mut names: Vec<_> = Label::ALL.iter().map(|l| l.as_str()).collect();
        assert!(names.iter().all(|n| n.is_ascii() && !n.contains('\0')));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 28);
    }

    #[test]
    fn different_labels_or_versions_never_collide() {
        let body = b"same body";
        for (i, a) in Label::ALL.iter().enumerate() {
            for b in &Label::ALL[i + 1..] {
                assert_ne!(signing_preimage(1, *a, body), signing_preimage(1, *b, body));
            }
            assert_ne!(signing_preimage(1, *a, body), signing_preimage(2, *a, body));
        }
    }

    #[test]
    fn label_is_nul_terminated_so_it_cannot_run_into_the_body() {
        // "invite" + "-x" must not alias a label "invite-x" with an empty body.
        let p = signing_preimage(1, Label::Invite, b"-x");
        assert_eq!(&p[10..], b"invite\x00-x");
    }
}
