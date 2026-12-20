//! Isolated download URL HMAC-SHA256 signer and constant-time verifier.
//!
//! Always configure with an independent `DOWNLOAD_SIGNING_SECRET` (never reuse API key pepper).

use api_types::ContentDisposition;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt::Write;
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const DOMAIN_TAG: &[u8] = b"file-api-dl-v1\0";

/// Errors produced by [`DownloadUrlSigner`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SigningError {
    #[error("download signing secret must not be empty")]
    InvalidSecret,

    #[error("invalid download URL signature")]
    InvalidSignature,

    #[error("download URL has expired")]
    Expired,

    #[error("invalid download URL parameters: {0}")]
    InvalidParams(String),
}

/// Complete set of fields bound into the download URL HMAC signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDownloadParams {
    pub file_id: Uuid,
    pub version_id: Option<String>,
    /// Expiration timestamp in Unix seconds (inclusive).
    pub exp: i64,
    pub disposition: ContentDisposition,
    pub filename: String,
}

/// HMAC-SHA256 signer and constant-time verifier for `/c/{file_id}` isolated download URLs.
#[derive(Clone)]
pub struct DownloadUrlSigner {
    secret: Vec<u8>,
}

impl std::fmt::Debug for DownloadUrlSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadUrlSigner")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl DownloadUrlSigner {
    /// Creates a new signer using the isolated `DOWNLOAD_SIGNING_SECRET`.
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, SigningError> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(SigningError::InvalidSecret);
        }
        Ok(Self { secret })
    }

    /// Computes the lowercase hexadecimal HMAC-SHA256 signature for `params`.
    pub fn sign(&self, params: &SignedDownloadParams) -> Result<String, SigningError> {
        let mac = self.compute_mac(params)?;
        Ok(hex::encode(mac))
    }

    /// Verifies `sig_hex` in constant time and checks that `params.exp >= now_unix_secs`.
    ///
    /// MAC verification runs before expiration checking to avoid unauthenticated expiry oracles.
    pub fn verify(
        &self,
        params: &SignedDownloadParams,
        sig_hex: &str,
        now_unix_secs: i64,
    ) -> Result<(), SigningError> {
        let mut provided = [0u8; 32];
        hex::decode_to_slice(sig_hex.trim(), &mut provided)
            .map_err(|_| SigningError::InvalidSignature)?;

        let expected = self.compute_mac(params)?;
        if !bool::from(expected.ct_eq(&provided)) {
            return Err(SigningError::InvalidSignature);
        }
        if params.exp < now_unix_secs {
            return Err(SigningError::Expired);
        }
        Ok(())
    }

    /// Signs `params` and formats `{base_url}/c/{file_id}?...&sig=...`.
    pub fn build_url(
        &self,
        base_url: &str,
        params: &SignedDownloadParams,
    ) -> Result<String, SigningError> {
        let sig = self.sign(params)?;
        let base = base_url.trim_end_matches('/');
        let mut query = Vec::with_capacity(5);
        if let Some(vid) = &params.version_id {
            query.push(format!("v={}", encode_query_component(vid)));
        }
        query.push(format!("exp={}", params.exp));
        query.push(format!("disp={}", params.disposition.as_str()));
        query.push(format!(
            "filename={}",
            encode_query_component(&params.filename)
        ));
        query.push(format!("sig={sig}"));
        Ok(format!("{base}/c/{}?{}", params.file_id, query.join("&")))
    }

    fn compute_mac(&self, params: &SignedDownloadParams) -> Result<[u8; 32], SigningError> {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).map_err(|_| SigningError::InvalidSecret)?;
        mac.update(DOMAIN_TAG);
        mac.update(params.file_id.as_bytes());
        match &params.version_id {
            None => mac.update(&[0u8]),
            Some(vid) => {
                mac.update(&[1u8]);
                update_len_prefixed(&mut mac, vid.as_bytes())?;
            }
        }
        mac.update(&params.exp.to_be_bytes());
        update_len_prefixed(&mut mac, params.disposition.as_str().as_bytes())?;
        update_len_prefixed(&mut mac, params.filename.as_bytes())?;
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

fn update_len_prefixed(mac: &mut HmacSha256, bytes: &[u8]) -> Result<(), SigningError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| SigningError::InvalidParams("field exceeds u32::MAX bytes".to_owned()))?;
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
    Ok(())
}

fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params() -> SignedDownloadParams {
        SignedDownloadParams {
            file_id: Uuid::new_v4(),
            version_id: Some("ver-001".to_owned()),
            exp: 2_000_000_000,
            disposition: ContentDisposition::Attachment,
            filename: "report final.pdf".to_owned(),
        }
    }

    #[test]
    fn signer_rejects_empty_secret_and_redacts_debug() {
        assert_eq!(
            DownloadUrlSigner::new("").unwrap_err(),
            SigningError::InvalidSecret
        );
        let signer = DownloadUrlSigner::new("super-secret-value").unwrap();
        let dbg = format!("{signer:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn sign_verify_and_tamper_rejection() {
        let signer = DownloadUrlSigner::new(b"isolated-download-secret-32-bytes".to_vec()).unwrap();
        let params = sample_params();
        let sig = signer.sign(&params).unwrap();

        signer.verify(&params, &sig, 1_999_999_999).unwrap();
        signer.verify(&params, &sig, 2_000_000_000).unwrap();
        assert_eq!(
            signer.verify(&params, &sig, 2_000_000_001).unwrap_err(),
            SigningError::Expired
        );

        // Tampering disposition to inline must fail.
        let mut tampered = params.clone();
        tampered.disposition = ContentDisposition::Inline;
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );

        // Tampering filename must fail.
        let mut tampered = params.clone();
        tampered.filename = "evil.html".to_owned();
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );

        // Tampering exp must fail.
        let mut tampered = params.clone();
        tampered.exp += 60;
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );

        // Tampering version_id or file_id must fail.
        let mut tampered = params.clone();
        tampered.version_id = Some("ver-002".to_owned());
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );
        let mut tampered = params.clone();
        tampered.version_id = None;
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );
        let mut tampered = params.clone();
        tampered.file_id = Uuid::new_v4();
        assert_eq!(
            signer.verify(&tampered, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );

        // Wrong secret or malformed hex fails.
        let other = DownloadUrlSigner::new("different-secret").unwrap();
        assert_eq!(
            other.verify(&params, &sig, 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );
        assert_eq!(
            signer.verify(&params, "not-hex", 1_999_999_999).unwrap_err(),
            SigningError::InvalidSignature
        );

        let url = signer
            .build_url("https://dl.example-usercontent.com/", &params)
            .unwrap();
        assert!(url.starts_with(&format!(
            "https://dl.example-usercontent.com/c/{}?",
            params.file_id
        )));
        assert!(url.contains("v=ver-001"));
        assert!(url.contains("exp=2000000000"));
        assert!(url.contains("disp=attachment"));
        assert!(url.contains("filename=report%20final.pdf"));
        assert!(url.contains(&format!("sig={sig}")));
    }
}
