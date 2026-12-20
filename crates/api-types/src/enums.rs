use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use utoipa::ToSchema;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid enum value '{value}' for {type_name}")]
pub struct ParseEnumError {
    pub type_name: &'static str,
    pub value: String,
}

macro_rules! define_string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($variant:ident => $str_val:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $str_val),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ParseEnumError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($str_val => Ok(Self::$variant),)+
                    _ => Err(ParseEnumError {
                        type_name: stringify!($name),
                        value: s.to_owned(),
                    }),
                }
            }
        }
    };
}

define_string_enum!(
    /// Lifecycle status of a logical file record.
    pub enum FileStatus {
        Pending => "pending",
        Ready => "ready",
        Deleting => "deleting",
        Deleted => "deleted",
    }
);

define_string_enum!(
    /// Unified reason why a file left active storage or never reached `ready`.
    pub enum DeletionReason {
        UserDeleted => "user_deleted",
        Expired => "expired",
        UploadAborted => "upload_aborted",
        UploadExpired => "upload_expired",
        PolicyViolation => "policy_violation",
        QuotaMismatch => "quota_mismatch",
    }
);

define_string_enum!(
    /// Provenance of a file's SHA-256 checksum value.
    pub enum ChecksumSource {
        ClientDeclared => "client_declared",
        VerifiedAsync => "verified_async",
        VerifiedProxy => "verified_proxy",
    }
);

define_string_enum!(
    /// Access visibility mode for a logical bucket.
    pub enum Visibility {
        Private => "private",
        Public => "public",
    }
);

define_string_enum!(
    /// Upload ingestion strategy for an upload session.
    pub enum UploadMode {
        Single => "single",
        Multipart => "multipart",
        Proxy => "proxy",
    }
);

define_string_enum!(
    /// State machine status for an upload session.
    pub enum UploadStatus {
        Pending => "pending",
        Completing => "completing",
        Completed => "completed",
        Aborted => "aborted",
        Expired => "expired",
    }
);

define_string_enum!(
    /// Whether a download is served through the foyer cache listener or directly from object storage.
    pub enum DeliveryMode {
        Cache => "cache",
        Direct => "direct",
    }
);

define_string_enum!(
    /// Project membership RBAC role.
    pub enum Role {
        Owner => "owner",
        Admin => "admin",
        Developer => "developer",
        Viewer => "viewer",
    }
);

impl Role {
    /// Returns true if this role satisfies at least `required` privilege level.
    #[must_use]
    pub const fn at_least(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Developer => 2,
            Self::Admin => 3,
            Self::Owner => 4,
        }
    }
}

define_string_enum!(
    /// Principal category recorded in audit logs and resource ownership fields.
    pub enum ActorType {
        User => "user",
        ApiKey => "api_key",
        ClientToken => "client_token",
        System => "system",
    }
);

define_string_enum!(
    /// API key environment prefix (`fapi_live_...` vs `fapi_test_...`).
    pub enum ApiKeyEnvironment {
        Live => "live",
        Test => "test",
    }
);

define_string_enum!(
    /// Background queue job status.
    pub enum JobStatus {
        Pending => "pending",
        Running => "running",
        Done => "done",
        Dead => "dead",
    }
);

define_string_enum!(
    /// Requested content disposition for downloads.
    pub enum ContentDisposition {
        Inline => "inline",
        Attachment => "attachment",
    }
);
