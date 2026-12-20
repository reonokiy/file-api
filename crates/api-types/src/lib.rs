//! Shared API contracts, prefixed identifiers, pagination cursors, and RFC 9457 errors.

pub mod dto;
pub mod enums;
pub mod error;
pub mod ids;
pub mod pagination;

pub use dto::*;
pub use enums::*;
pub use error::*;
pub use ids::*;
pub use pagination::*;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use http::StatusCode;
    use std::collections::BTreeMap;
    use std::str::FromStr;

    #[test]
    fn prefixed_ids_round_trip() {
        let cases = [
            (UserId::new_v7().to_string(), "usr_"),
            (ApiKeyId::new_v7().to_string(), "key_"),
            (NodeId::new_v7().to_string(), "node_"),
            (UploadId::new_v7().to_string(), "upl_"),
            (AclId::new_v7().to_string(), "acl_"),
            (RequestId::new_v7().to_string(), "req_"),
        ];

        for (rendered, prefix) in cases {
            assert!(
                rendered.starts_with(prefix),
                "expected '{rendered}' to start with '{prefix}'"
            );
        }

        let id = NodeId::new_v7();
        let s = id.to_string();
        assert_eq!(NodeId::from_str(&s).unwrap(), id);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{s}\""));
        let decoded: NodeId = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, id);
    }

    #[test]
    fn prefixed_id_rejects_wrong_prefix_and_bad_uuid() {
        let acl_id = AclId::new_v7().to_string();
        let err = NodeId::from_str(&acl_id).unwrap_err();
        assert!(matches!(
            err,
            ParseIdError::InvalidPrefix {
                expected: "node_",
                ..
            }
        ));

        let err = NodeId::from_str("node_not-a-uuid").unwrap_err();
        assert!(matches!(err, ParseIdError::InvalidUuid { .. }));
    }

    #[test]
    fn cursor_round_trips_and_rejects_garbage() {
        let cursor = IdCursor::new(uuid::Uuid::now_v7());
        let encoded = cursor.encode().unwrap();
        assert!(!encoded.contains('='));
        let decoded = IdCursor::decode(&encoded).unwrap();
        assert_eq!(decoded, cursor);

        assert!(IdCursor::decode("%%%invalid%%%").is_err());
    }

    #[test]
    fn app_error_maps_to_problem_details() {
        let quota_err = AppError::quota_exceeded("user storage quota exceeded");
        assert_eq!(quota_err.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(quota_err.error_code(), "quota_exceeded");
        assert!(!quota_err.retryable());

        let problem = quota_err.to_problem_details(
            Some(RequestId::new_v7().to_string()),
            Some("/v1/fs/uploads".to_owned()),
        );
        let value = serde_json::to_value(&problem).unwrap();
        assert_eq!(value["type"], "https://errors.file-api.dev/quota_exceeded");
        assert_eq!(value["status"], 403);
        assert_eq!(value["code"], "quota_exceeded");
        assert_eq!(value["retryable"], false);
        assert!(value.get("errors").is_none());

        let pending_err = AppError::TooManyPendingUploads {
            message: "max concurrent pending uploads reached".to_owned(),
            retry_after_seconds: 5,
        };
        assert_eq!(pending_err.http_status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(pending_err.error_code(), "too_many_pending_uploads");
        assert!(pending_err.retryable());
        assert_eq!(pending_err.retry_after_seconds(), Some(5));

        let val_err = AppError::validation(
            "invalid upload request",
            vec![FieldError::new("size_bytes", "min", "must be >= 0")],
        );
        let val_problem = val_err.to_problem_details(None, None);
        assert_eq!(val_problem.status, 400);
        assert_eq!(val_problem.errors.len(), 1);
        assert_eq!(val_problem.errors[0].field, "size_bytes");
    }

    #[test]
    fn upload_instruction_serializes_and_defaults_overwrite_true() {
        let single = UploadInstruction::Single {
            method: "PUT".to_owned(),
            url: "https://example.invalid/staging/x".to_owned(),
            headers: BTreeMap::from([("Content-Type".to_owned(), "image/png".to_owned())]),
            expires_at: Utc::now(),
        };
        let v = serde_json::to_value(&single).unwrap();
        assert_eq!(v["mode"], "single");
        assert_eq!(v["method"], "PUT");

        let req: UploadInitRequest =
            serde_json::from_str(r#"{"path":"/me/a.png","size_bytes":123}"#).unwrap();
        assert!(req.overwrite);
        assert!(req.content_type.is_none());
    }

    #[test]
    fn role_and_permission_ordering_works() {
        assert!(Role::Admin.at_least(Role::Member));
        assert!(!Role::Member.at_least(Role::Admin));
        assert!(Permission::Write.allows(Permission::Read));
        assert!(Permission::Read.allows(Permission::None));
        assert!(!Permission::Read.allows(Permission::Write));
        assert_eq!(Permission::Write.min(Permission::Read), Permission::Read);
        assert_eq!(Permission::None.min(Permission::Write), Permission::None);
    }
}
