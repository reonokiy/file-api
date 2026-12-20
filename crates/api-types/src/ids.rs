use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Error returned when parsing a prefixed UUID identifier fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseIdError {
    #[error("missing expected prefix '{expected}' in id '{value}'")]
    InvalidPrefix {
        expected: &'static str,
        value: String,
    },
    #[error("invalid UUID segment in id '{value}': {source}")]
    InvalidUuid {
        value: String,
        #[source]
        source: uuid::Error,
    },
}

macro_rules! define_prefixed_id {
    ($name:ident, $prefix:literal, $example:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ToSchema)]
        #[schema(value_type = String, example = $example)]
        pub struct $name(Uuid);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            /// Generates a new time-ordered UUIDv7 identifier.
            #[must_use]
            pub fn new_v7() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wraps an existing UUID without checking its prefix.
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the inner UUID.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Consumes the typed ID and returns the inner UUID.
            #[must_use]
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }

            /// Returns the static identifier prefix including the trailing underscore.
            #[must_use]
            pub const fn prefix() -> &'static str {
                Self::PREFIX
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", Self::PREFIX, self.0.hyphenated())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}{})", stringify!($name), Self::PREFIX, self.0.hyphenated())
            }
        }

        impl FromStr for $name {
            type Err = ParseIdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let rest = s.strip_prefix(Self::PREFIX).ok_or_else(|| {
                    ParseIdError::InvalidPrefix {
                        expected: Self::PREFIX,
                        value: s.to_owned(),
                    }
                })?;
                let uuid = Uuid::parse_str(rest).map_err(|source| ParseIdError::InvalidUuid {
                    value: s.to_owned(),
                    source,
                })?;
                Ok(Self(uuid))
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let s = String::deserialize(deserializer)?;
                Self::from_str(&s).map_err(de::Error::custom)
            }
        }
    };
}

define_prefixed_id!(
    ProjectId,
    "proj_",
    "proj_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed project identifier (`proj_<uuidv7>`)."
);
define_prefixed_id!(
    UserId,
    "usr_",
    "usr_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed user identifier (`usr_<uuidv7>`)."
);
define_prefixed_id!(
    ApiKeyId,
    "key_",
    "key_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed API key identifier (`key_<uuidv7>`)."
);
define_prefixed_id!(
    BucketId,
    "bkt_",
    "bkt_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed logical bucket identifier (`bkt_<uuidv7>`)."
);
define_prefixed_id!(
    FileId,
    "file_",
    "file_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed file identifier (`file_<uuidv7>`)."
);
define_prefixed_id!(
    UploadId,
    "upl_",
    "upl_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed upload session identifier (`upl_<uuidv7>`)."
);
define_prefixed_id!(
    RequestId,
    "req_",
    "req_01950f4c-8d2a-7c3b-9e1f-2a3b4c5d6e7f",
    "Prefixed HTTP request correlation identifier (`req_<uuidv7>`)."
);
