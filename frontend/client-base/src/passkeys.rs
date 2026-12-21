//! The seam between the client and whatever makes passkeys (a security key, Windows Hello, a phone by QR code).
//!
//! The client library does not know about USB, Bluetooth or screens. The app supplies a [`PasskeyProvider`]; the client
//! asks it to make a passkey when someone adds one, and to sign the realm's challenge when a sign-in needs the passkey
//! as its second step. Prompts to the person (touch the key, scan this QR code) are the provider's business.

/// What a provider needs to make a passkey.
#[derive(Clone, Debug)]
pub struct PasskeyCreate<'a> {
    /// The realm's relying party id (its passkey scope), and the origins it accepts.
    pub rp_id: &'a str,
    pub origins: &'a [String],
    /// The realm's one-use challenge; the passkey signs it.
    pub challenge: [u8; 32],
    /// An opaque id for the account and a name to show in the authenticator.
    pub user_handle: &'a [u8],
    pub user_name: &'a str,
}

/// What a provider needs to use a passkey.
#[derive(Clone, Debug)]
pub struct PasskeySign<'a> {
    pub rp_id: &'a str,
    pub origins: &'a [String],
    pub challenge: [u8; 32],
    /// The account's passkeys, so the authenticator can pick the right one.
    /// Empty when signing in with a passkey alone: the authenticator then offers the passkeys it holds for this realm.
    pub credential_ids: &'a [Vec<u8>],
    /// The sign-in needs the PIN or fingerprint (a passkey used alone has to be two factors by itself).
    pub require_user_verification: bool,
}

#[derive(Clone, Debug)]
pub struct MadePasskey {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SignedPasskey {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Makes and uses passkeys. Calls block until the person has finished (or given up); errors are sentences for the person.
pub trait PasskeyProvider: Send {
    fn create(&mut self, req: &PasskeyCreate<'_>) -> Result<MadePasskey, String>;
    fn sign(&mut self, req: &PasskeySign<'_>) -> Result<SignedPasskey, String>;
}
