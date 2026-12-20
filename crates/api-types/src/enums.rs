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
    /// System-wide user role.
    pub enum Role {
        Admin => "admin",
        Member => "member",
    }
);

impl Role {
    #[must_use]
    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    #[must_use]
    pub const fn at_least(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Member => 1,
            Self::Admin => 2,
        }
    }
}

define_string_enum!(
    /// Directory-level permission evaluated for VFS paths and API keys.
    pub enum Permission {
        None => "none",
        Read => "read",
        Write => "write",
    }
);

impl Permission {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Read => 1,
            Self::Write => 2,
        }
    }

    /// Returns true if this permission grants at least `required`.
    #[must_use]
    pub const fn allows(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    /// Returns the stricter (minimum) of two permissions.
    #[must_use]
    pub const fn min(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }

    #[must_use]
    pub const fn can_read(self) -> bool {
        self.allows(Self::Read)
    }

    #[must_use]
    pub const fn can_write(self) -> bool {
        self.allows(Self::Write)
    }
}

define_string_enum!(
    /// Subject target kind for a directory ACL rule.
    pub enum AclSubjectType {
        Role => "role",
        User => "user",
    }
);

define_string_enum!(
    /// Virtual filesystem node kind.
    pub enum NodeKind {
        Dir => "dir",
        File => "file",
    }
);

define_string_enum!(
    /// Lifecycle status of a virtual filesystem node.
    pub enum NodeStatus {
        Active => "active",
        Deleting => "deleting",
        Deleted => "deleted",
    }
);

define_string_enum!(
    /// Reason a VFS node left active storage.
    pub enum DeletionReason {
        UserDeleted => "user_deleted",
        Overwritten => "overwritten",
        Expired => "expired",
        PolicyViolation => "policy_violation",
        QuotaMismatch => "quota_mismatch",
    }
);

define_string_enum!(
    /// Provenance of a file node's SHA-256 checksum value.
    pub enum ChecksumSource {
        ClientDeclared => "client_declared",
        VerifiedAsync => "verified_async",
        VerifiedProxy => "verified_proxy",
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
    /// Principal category recorded in audit logs.
    pub enum ActorType {
        User => "user",
        ApiKey => "api_key",
        System => "system",
    }
);

define_string_enum!(
    /// Outcome recorded in audit logs.
    pub enum AuditOutcome {
        Success => "success",
        Denied => "denied",
        Error => "error",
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

define_string_enum!(
    /// Network listener zone on which a request was received.
    pub enum NetworkZone {
        External => "external",
        Internal => "internal",
    }
);
