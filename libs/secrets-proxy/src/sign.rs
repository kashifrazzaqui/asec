use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};

use crate::ProxyError;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SignAlgorithm {
    HmacSha256,
    HmacSha512,
    JwtHs256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SignatureEncoding {
    #[default]
    Hex,
    Base64,
    Base64Url,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SignOutput {
    pub algorithm: SignAlgorithm,
    pub encoding: SignatureEncoding,
    pub signature: String,
}

/// Computes a blind cryptographic signature without ever returning the raw signing secret.
pub fn compute_signature(
    secret: &SecretString,
    algorithm: SignAlgorithm,
    encoding: SignatureEncoding,
    payload: &[u8],
) -> Result<SignOutput, ProxyError> {
    let key_bytes = secret.expose_secret().as_bytes();
    match algorithm {
        SignAlgorithm::HmacSha256 => {
            let mut mac = HmacSha256::new_from_slice(key_bytes)
                .map_err(|e| ProxyError::InvalidRequest(format!("HMAC key error: {e}")))?;
            mac.update(payload);
            let bytes = mac.finalize().into_bytes();
            Ok(SignOutput {
                algorithm,
                encoding,
                signature: encode_sig(&bytes, encoding),
            })
        }
        SignAlgorithm::HmacSha512 => {
            let mut mac = HmacSha512::new_from_slice(key_bytes)
                .map_err(|e| ProxyError::InvalidRequest(format!("HMAC key error: {e}")))?;
            mac.update(payload);
            let bytes = mac.finalize().into_bytes();
            Ok(SignOutput {
                algorithm,
                encoding,
                signature: encode_sig(&bytes, encoding),
            })
        }
        SignAlgorithm::JwtHs256 => {
            // Validates that payload is valid JSON claims, builds compact JWS `header.claims.sig`.
            let _: serde_json::Value = serde_json::from_slice(payload).map_err(|e| {
                ProxyError::InvalidRequest(format!("jwt-hs256 payload must be valid JSON: {e}"))
            })?;
            let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
            let claims_b64 = URL_SAFE_NO_PAD.encode(payload);
            let signing_input = format!("{header_b64}.{claims_b64}");

            let mut mac = HmacSha256::new_from_slice(key_bytes)
                .map_err(|e| ProxyError::InvalidRequest(format!("HMAC key error: {e}")))?;
            mac.update(signing_input.as_bytes());
            let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
            Ok(SignOutput {
                algorithm,
                encoding: SignatureEncoding::Base64Url,
                signature: format!("{signing_input}.{sig_b64}"),
            })
        }
    }
}

fn encode_sig(bytes: &[u8], enc: SignatureEncoding) -> String {
    match enc {
        SignatureEncoding::Hex => hex::encode(bytes),
        SignatureEncoding::Base64 => base64::engine::general_purpose::STANDARD.encode(bytes),
        SignatureEncoding::Base64Url => URL_SAFE_NO_PAD.encode(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_compute_deterministic_hmac_sha256_and_jwt_hs256_without_exposing_secret() {
        let secret = SecretString::from("webhook-signing-secret-123");
        let res = compute_signature(
            &secret,
            SignAlgorithm::HmacSha256,
            SignatureEncoding::Hex,
            b"hello world",
        )
        .unwrap();
        assert_eq!(res.signature.len(), 64);
        assert!(!res.signature.contains("webhook-signing-secret-123"));

        let jwt = compute_signature(
            &secret,
            SignAlgorithm::JwtHs256,
            SignatureEncoding::Base64Url,
            br#"{"sub":"agent-1","exp":1900000000}"#,
        )
        .unwrap();
        assert_eq!(jwt.signature.split('.').count(), 3);
        assert!(!jwt.signature.contains("webhook-signing-secret-123"));
    }
}
