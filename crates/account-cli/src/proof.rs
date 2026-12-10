use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde::Serialize;
use thiserror::Error;

const DOMAIN: &[u8] = b"cortexkit-account/link-client-proof/v1\0";
const MAX_FIELD_BYTES: usize = 512;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum ProofAction {
    SecondaryStart = 1,
    SecondaryConfirm = 2,
    MergeCommit = 3,
}

#[derive(Debug, Serialize)]
pub struct ClientProof {
    pub client_nonce: String,
    pub client_signature: String,
}

pub struct ProofKey(SigningKey);

impl ProofKey {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    pub fn public_key_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.verifying_key().as_bytes())
    }

    pub fn sign(
        &self,
        action: ProofAction,
        token_jti: &str,
        link_handle: &str,
        method: &str,
    ) -> Result<ClientProof, ProofError> {
        let mut nonce = [0_u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        let transcript = transcript(action, token_jti, link_handle, method, &nonce)?;
        let signature = self.0.sign(&transcript);
        Ok(ClientProof {
            client_nonce: URL_SAFE_NO_PAD.encode(nonce),
            client_signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }
}

pub fn transcript(
    action: ProofAction,
    token_jti: &str,
    link_handle: &str,
    method: &str,
    nonce: &[u8; 32],
) -> Result<Vec<u8>, ProofError> {
    let fields = [token_jti, link_handle, method]
        .map(|field| checked_field(field))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let capacity = DOMAIN.len() + 1 + fields.iter().map(|f| 4 + f.len()).sum::<usize>() + 32;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(DOMAIN);
    out.push(action as u8);
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out.extend_from_slice(nonce);
    Ok(out)
}

fn checked_field(field: &str) -> Result<&[u8], ProofError> {
    let bytes = field.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_FIELD_BYTES
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
    {
        return Err(ProofError::InvalidField);
    }
    Ok(bytes)
}

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("client proof field is empty, non-ASCII, or too long")]
    InvalidField,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_is_action_and_length_delimited() {
        let nonce = [7_u8; 32];
        let a = transcript(
            ProofAction::SecondaryStart,
            "jti",
            "handle",
            "google",
            &nonce,
        )
        .unwrap();
        let b = transcript(
            ProofAction::SecondaryConfirm,
            "jti",
            "handle",
            "google",
            &nonce,
        )
        .unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(DOMAIN));
    }

    #[test]
    fn shared_typescript_vector_verifies_byte_exactly() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct Vector {
            action: u8,
            token_jti: String,
            link_handle: String,
            method: String,
            client_pubkey: String,
            client_nonce: String,
            client_signature: String,
            transcript: String,
        }
        // A recorded account service vector pins the exact bytes for this proof.
        let vector: Vector =
            serde_json::from_str(include_str!("../tests/fixtures/link-client-proof-v1.json"))
                .unwrap();
        assert_eq!(vector.action, ProofAction::SecondaryStart as u8);
        let public: [u8; 32] = URL_SAFE_NO_PAD
            .decode(vector.client_pubkey)
            .unwrap()
            .try_into()
            .unwrap();
        let nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(vector.client_nonce)
            .unwrap()
            .try_into()
            .unwrap();
        let signature =
            Signature::from_slice(&URL_SAFE_NO_PAD.decode(vector.client_signature).unwrap())
                .unwrap();
        let message = transcript(
            ProofAction::SecondaryStart,
            &vector.token_jti,
            &vector.link_handle,
            &vector.method,
            &nonce,
        )
        .unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(&message), vector.transcript);
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify(&message, &signature)
            .unwrap();
    }

    #[test]
    fn newline_fields_are_rejected() {
        assert!(matches!(
            transcript(
                ProofAction::MergeCommit,
                "bad\njti",
                "handle",
                "google",
                &[0; 32]
            ),
            Err(ProofError::InvalidField)
        ));
    }
}
