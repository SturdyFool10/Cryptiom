//! Connects an [`Authenticator`] (a security key, a phone by QR code) to the client library's [`PasskeyProvider`].

use std::sync::mpsc::Sender;

use cryptiom_client::{MadePasskey, PasskeyCreate, PasskeyProvider, PasskeySign, SignedPasskey};

use crate::{Authenticator, Ceremony, CreateRequest, GetRequest, PasskeyError, Prompt, RelyingParty};

/// Makes and uses passkeys with one kind of authenticator, telling the person what to do through `prompts`.
pub struct AuthenticatorProvider<A> {
    authenticator: A,
    prompts: Sender<Prompt>,
    /// Use the realm's app origin when it lists one (a security key on this computer); otherwise its web origin, which
    /// is what a phone needs.
    prefer_native_origin: bool,
}

impl<A: Authenticator + Send> AuthenticatorProvider<A> {
    pub fn new(authenticator: A, prompts: Sender<Prompt>, prefer_native_origin: bool) -> Self {
        Self { authenticator, prompts, prefer_native_origin }
    }

    fn relying_party(&self, rp_id: &str, origins: &[String]) -> Result<(RelyingParty, String), String> {
        let rp = RelyingParty { id: rp_id.to_owned(), origins: origins.to_vec() };
        let origin = rp.origin(self.prefer_native_origin).ok_or_else(|| "this server lists no origin for passkeys; its operator must add one to the passkey settings".to_owned())?.to_owned();
        Ok((rp, origin))
    }
}

fn say(e: PasskeyError) -> String {
    tracing::debug!(error = %e, "passkey ceremony failed");
    format!("{} ({e})", e.user_message())
}

impl<A: Authenticator + Send> PasskeyProvider for AuthenticatorProvider<A> {
    fn create(&mut self, req: &PasskeyCreate<'_>) -> Result<MadePasskey, String> {
        let (rp, origin) = self.relying_party(req.rp_id, req.origins)?;
        let made = self.authenticator.create(&CreateRequest { ceremony: Ceremony { rp: &rp, origin: &origin, challenge: req.challenge }, user_handle: req.user_handle, user_name: req.user_name, exclude: &[] }, &self.prompts).map_err(say)?;
        Ok(MadePasskey { client_data_json: made.client_data_json, attestation_object: made.attestation_object })
    }

    fn sign(&mut self, req: &PasskeySign<'_>) -> Result<SignedPasskey, String> {
        let (rp, origin) = self.relying_party(req.rp_id, req.origins)?;
        let signed = self.authenticator.get(&GetRequest { ceremony: Ceremony { rp: &rp, origin: &origin, challenge: req.challenge }, allow: req.credential_ids, require_uv: req.require_user_verification }, &self.prompts).map_err(say)?;
        Ok(SignedPasskey { credential_id: signed.credential_id, client_data_json: signed.client_data_json, authenticator_data: signed.authenticator_data, signature: signed.signature })
    }
}
