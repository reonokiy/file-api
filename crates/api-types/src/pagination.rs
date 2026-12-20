use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Error returned when decoding an opaque pagination cursor fails.
#[derive(Debug, Error)]
pub enum CursorError {
    #[error("cursor is not valid base64url: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("cursor payload is invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Default keyset cursor payload ordered by UUIDv7 ID descending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdCursor {
    pub id: Uuid,
}

impl IdCursor {
    #[must_use]
    pub const fn new(id: Uuid) -> Self {
        Self { id }
    }

    pub fn encode(&self) -> Result<String, CursorError> {
        encode_cursor(self)
    }

    pub fn decode(token: &str) -> Result<Self, CursorError> {
        decode_cursor(token)
    }
}

/// Encodes any serializable cursor payload into an opaque URL-safe base64 token without padding.
pub fn encode_cursor<T: Serialize>(cursor: &T) -> Result<String, CursorError> {
    let raw = serde_json::to_vec(cursor)?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

/// Decodes an opaque URL-safe base64 cursor token back into its typed payload.
pub fn decode_cursor<T: DeserializeOwned>(token: &str) -> Result<T, CursorError> {
    let raw = URL_SAFE_NO_PAD.decode(token)?;
    let value = serde_json::from_slice(&raw)?;
    Ok(value)
}

/// Cursor pagination metadata returned on list endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PageMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub limit: u32,
}

/// Generic cursor-paginated response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PageResponse<T> {
    pub data: Vec<T>,
    pub page: PageMeta,
}

impl<T> PageResponse<T> {
    #[must_use]
    pub fn new(data: Vec<T>, limit: u32, next_cursor: Option<String>) -> Self {
        let has_more = next_cursor.is_some();
        Self {
            data,
            page: PageMeta {
                next_cursor,
                has_more,
                limit,
            },
        }
    }
}
