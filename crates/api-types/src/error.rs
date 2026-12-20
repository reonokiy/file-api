use http::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;

/// Field-level validation error entry attached to RFC 9457 `ProblemDetails`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FieldError {
    pub field: String,
    pub code: String,
    pub message: String,
}

impl FieldError {
    #[must_use]
    pub fn new(
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            code: code.into(),
            message: message.into(),
        }
    }
}

/// RFC 9457 Problem Details payload returned for all API errors (`application/problem+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    pub code: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
}

/// Application-level error carrying stable machine codes, HTTP status mapping, and retryability.
#[derive(Debug, Clone, Error)]
pub enum AppError {
    #[error("{message}")]
    BadRequest {
        code: &'static str,
        message: String,
    },

    #[error("{message}")]
    ValidationFailed {
        message: String,
        errors: Vec<FieldError>,
    },

    #[error("{message}")]
    Unauthorized { message: String },

    #[error("{message}")]
    Forbidden {
        code: &'static str,
        message: String,
    },

    #[error("{message}")]
    QuotaExceeded { message: String },

    #[error("{message}")]
    NotFound { message: String },

    #[error("{message}")]
    Conflict {
        code: &'static str,
        message: String,
    },

    #[error("{message}")]
    PreconditionFailed { message: String },

    #[error("{message}")]
    PayloadTooLarge { message: String },

    #[error("{message}")]
    UnsupportedMediaType { message: String },

    #[error("{message}")]
    UnprocessableEntity {
        code: &'static str,
        message: String,
    },

    #[error("{message}")]
    TooManyPendingUploads {
        message: String,
        retry_after_seconds: u64,
    },

    #[error("{message}")]
    RateLimitExceeded {
        message: String,
        retry_after_seconds: u64,
    },

    #[error("{message}")]
    NotImplemented { message: String },

    #[error("{message}")]
    ServiceUnavailable {
        message: String,
        retry_after_seconds: Option<u64>,
    },

    #[error("{message}")]
    UpstreamError { message: String, retryable: bool },

    #[error("{message}")]
    Internal { message: String },
}

impl AppError {
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest {
            code: "bad_request",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn validation(message: impl Into<String>, errors: Vec<FieldError>) -> Self {
        Self::ValidationFailed {
            message: message.into(),
            errors,
        }
    }

    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden {
            code: "forbidden",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::QuotaExceeded {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            code: "conflict",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn precondition_failed(message: impl Into<String>) -> Self {
        Self::PreconditionFailed {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::PayloadTooLarge {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self::UnsupportedMediaType {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::UnprocessableEntity {
            code: "unprocessable_entity",
            message: message.into(),
        }
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }

    /// HTTP status code corresponding to this error.
    #[must_use]
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::BadRequest { .. } | Self::ValidationFailed { .. } => StatusCode::BAD_REQUEST,
            Self::Unauthorized { .. } => StatusCode::UNAUTHORIZED,
            Self::Forbidden { .. } | Self::QuotaExceeded { .. } => StatusCode::FORBIDDEN,
            Self::NotFound { .. } => StatusCode::NOT_FOUND,
            Self::Conflict { .. } => StatusCode::CONFLICT,
            Self::PreconditionFailed { .. } => StatusCode::PRECONDITION_FAILED,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType { .. } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::UnprocessableEntity { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::TooManyPendingUploads { .. } | Self::RateLimitExceeded { .. } => {
                StatusCode::TOO_MANY_REQUESTS
            }
            Self::NotImplemented { .. } => StatusCode::NOT_IMPLEMENTED,
            Self::ServiceUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::UpstreamError { .. } => StatusCode::BAD_GATEWAY,
            Self::Internal { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Stable snake_case machine-readable error code.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::BadRequest { code, .. } => code,
            Self::ValidationFailed { .. } => "validation_failed",
            Self::Unauthorized { .. } => "unauthorized",
            Self::Forbidden { code, .. } => code,
            Self::QuotaExceeded { .. } => "quota_exceeded",
            Self::NotFound { .. } => "not_found",
            Self::Conflict { code, .. } => code,
            Self::PreconditionFailed { .. } => "precondition_failed",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::UnsupportedMediaType { .. } => "unsupported_media_type",
            Self::UnprocessableEntity { code, .. } => code,
            Self::TooManyPendingUploads { .. } => "too_many_pending_uploads",
            Self::RateLimitExceeded { .. } => "rate_limit_exceeded",
            Self::NotImplemented { .. } => "not_implemented",
            Self::ServiceUnavailable { .. } => "service_unavailable",
            Self::UpstreamError { .. } => "upstream_error",
            Self::Internal { .. } => "internal_error",
        }
    }

    /// Short human-readable title suitable for RFC 9457 `title`.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        match self {
            Self::BadRequest { .. } => "Bad Request",
            Self::ValidationFailed { .. } => "Validation Failed",
            Self::Unauthorized { .. } => "Unauthorized",
            Self::Forbidden { .. } => "Forbidden",
            Self::QuotaExceeded { .. } => "Quota Exceeded",
            Self::NotFound { .. } => "Not Found",
            Self::Conflict { .. } => "Conflict",
            Self::PreconditionFailed { .. } => "Precondition Failed",
            Self::PayloadTooLarge { .. } => "Payload Too Large",
            Self::UnsupportedMediaType { .. } => "Unsupported Media Type",
            Self::UnprocessableEntity { .. } => "Unprocessable Entity",
            Self::TooManyPendingUploads { .. } => "Too Many Pending Uploads",
            Self::RateLimitExceeded { .. } => "Rate Limit Exceeded",
            Self::NotImplemented { .. } => "Not Implemented",
            Self::ServiceUnavailable { .. } => "Service Unavailable",
            Self::UpstreamError { .. } => "Upstream Storage Error",
            Self::Internal { .. } => "Internal Server Error",
        }
    }

    /// Whether the caller may safely retry the same request.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        match self {
            Self::TooManyPendingUploads { .. }
            | Self::RateLimitExceeded { .. }
            | Self::ServiceUnavailable { .. } => true,
            Self::UpstreamError { retryable, .. } => *retryable,
            Self::BadRequest { .. }
            | Self::ValidationFailed { .. }
            | Self::Unauthorized { .. }
            | Self::Forbidden { .. }
            | Self::QuotaExceeded { .. }
            | Self::NotFound { .. }
            | Self::Conflict { .. }
            | Self::PreconditionFailed { .. }
            | Self::PayloadTooLarge { .. }
            | Self::UnsupportedMediaType { .. }
            | Self::UnprocessableEntity { .. }
            | Self::NotImplemented { .. }
            | Self::Internal { .. } => false,
        }
    }

    /// Optional `Retry-After` header value in seconds.
    #[must_use]
    pub const fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::TooManyPendingUploads {
                retry_after_seconds,
                ..
            }
            | Self::RateLimitExceeded {
                retry_after_seconds,
                ..
            } => Some(*retry_after_seconds),
            Self::ServiceUnavailable {
                retry_after_seconds,
                ..
            } => *retry_after_seconds,
            _ => None,
        }
    }

    /// Converts this error into an RFC 9457 `ProblemDetails` document.
    #[must_use]
    pub fn to_problem_details(
        &self,
        request_id: Option<String>,
        instance: Option<String>,
    ) -> ProblemDetails {
        let code = self.error_code();
        let errors = match self {
            Self::ValidationFailed { errors, .. } => errors.clone(),
            _ => Vec::new(),
        };
        let detail = match self {
            Self::Internal { .. } => Some("an unexpected internal error occurred".to_owned()),
            _ => Some(self.to_string()),
        };

        ProblemDetails {
            type_uri: format!("https://errors.file-api.dev/{code}"),
            title: self.title().to_owned(),
            status: self.http_status().as_u16(),
            detail,
            instance,
            code: code.to_owned(),
            retryable: self.retryable(),
            request_id,
            errors,
        }
    }
}
