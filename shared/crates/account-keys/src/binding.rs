//! Account binding: a realm's attestation that an account owns a genesis event (RFC 0001 section 7.4).

use cryptiom_core::AccountRef;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, account_from_value, account_to_value, cbor};

use crate::AccountKeyError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBinding {
    pub account: AccountRef,
    pub genesis_hash: [u8; 32],
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl AccountBinding {
    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    fn unsigned(&self) -> Obj {
        Obj::new().put(0, 1u64).put(1, account_to_value(&self.account)).put(2, self.genesis_hash).ext(&self.ext)
    }

    pub fn issue(realm_key: &SigningKey, account: AccountRef, genesis_hash: [u8; 32]) -> Self {
        let mut b = Self { account, genesis_hash, sig: [0; 64], ext: vec![] };
        b.sig = realm_key.sign(V, Label::AccountBinding, &b.signing_body()).to_bytes();
        b
    }

    pub fn verify(&self, realm_key: &VerifyingKey) -> Result<(), AccountKeyError> {
        realm_key.verify(V, Label::AccountBinding, &self.signing_body(), &Signature::from_bytes(self.sig))?;
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(3, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AccountKeyError> {
        let v = cbor::decode(bytes, cbor::Limits::new(256)).map_err(cryptiom_wire::WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3])?;
        if r.u64(0)? != 1 {
            return Err(AccountKeyError::BadCert("unsupported account binding version"));
        }
        Ok(Self { account: account_from_value(r.req(1)?, 1)?, genesis_hash: r.bytes_n(2)?, sig: r.bytes_n(3)?, ext: r.ext(&[0, 1, 2, 3]) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    #[test]
    fn binding_is_bound_to_account_and_genesis_and_realm() {
        let realm = SigningKey::generate().unwrap();
        let acct = AccountRef::new(IssuerId::random(), SubjectId::random());
        let b = AccountBinding::issue(&realm, acct, [3; 32]);
        let b = AccountBinding::decode(&b.encode()).unwrap();
        assert!(b.verify(&realm.verifying_key()).is_ok());
        assert!(AccountBinding { genesis_hash: [4; 32], ..b.clone() }.verify(&realm.verifying_key()).is_err());
        assert!(AccountBinding { account: AccountRef::new(acct.issuer, SubjectId::random()), ..b.clone() }.verify(&realm.verifying_key()).is_err());
        assert!(b.verify(&SigningKey::generate().unwrap().verifying_key()).is_err());
    }
}
