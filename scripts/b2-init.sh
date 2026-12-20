#!/usr/bin/env bash
# Idempotent Backblaze B2 (S3-compatible) bucket initializer for ops-admin credentials.
# Do NOT run with runtime data-rw application keys; runtime never mutates bucket policy.
#
# Required env vars:
#   B2_REGION           e.g. us-west-004
#   B2_BUCKET           e.g. fapi-prod-us-west-004-priv
#   AWS_ACCESS_KEY_ID   ops-admin keyID
#   AWS_SECRET_ACCESS_KEY ops-admin applicationKey
# Optional env vars:
#   CORS_ORIGINS_JSON   JSON array of allowed origins (default: '["https://admin.example.com"]')

set -euo pipefail

: "${B2_REGION:?B2_REGION is required (e.g. us-west-004)}"
: "${B2_BUCKET:?B2_BUCKET is required}"
: "${AWS_ACCESS_KEY_ID:?AWS_ACCESS_KEY_ID is required}"
: "${AWS_SECRET_ACCESS_KEY:?AWS_SECRET_ACCESS_KEY is required}"

export AWS_DEFAULT_REGION="${B2_REGION}"
export AWS_EC2_METADATA_DISABLED="true"

ENDPOINT="https://s3.${B2_REGION}.backblazeb2.com"
CORS_ORIGINS_JSON="${CORS_ORIGINS_JSON:-[\"https://admin.example.com\"]}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "==> Ensuring versioning is enabled on s3://${B2_BUCKET} (${ENDPOINT})"
aws --endpoint-url "${ENDPOINT}" s3api put-bucket-versioning \
  --bucket "${B2_BUCKET}" \
  --versioning-configuration Status=Enabled

# Never include x-amz-checksum-* or Content-Length in AllowedHeaders.
# Never include DELETE in AllowedMethods.
# ExposeHeaders MUST include ETag.
cat > "${tmpdir}/cors.json" <<EOF
{
  "CORSRules": [
    {
      "AllowedOrigins": ${CORS_ORIGINS_JSON},
      "AllowedMethods": ["GET", "HEAD", "PUT"],
      "AllowedHeaders": [
        "Content-Type",
        "Cache-Control",
        "Content-Disposition",
        "If-Match",
        "If-None-Match",
        "Range"
      ],
      "ExposeHeaders": ["ETag"],
      "MaxAgeSeconds": 3600
    }
  ]
}
EOF

echo "==> Applying CORS policy"
aws --endpoint-url "${ENDPOINT}" s3api put-bucket-cors \
  --bucket "${B2_BUCKET}" \
  --cors-configuration "file://${tmpdir}/cors.json"

# B2 strictly requires Expiration.Days and Expiration.ExpiredObjectDeleteMarker
# in separate <Rule> elements (combining them returns HTTP 400).
cat > "${tmpdir}/lifecycle.json" <<'EOF'
{
  "Rules": [
    {
      "ID": "staging-expire-objects",
      "Status": "Enabled",
      "Filter": { "Prefix": "staging/" },
      "Expiration": { "Days": 1 }
    },
    {
      "ID": "staging-expire-delete-markers",
      "Status": "Enabled",
      "Filter": { "Prefix": "staging/" },
      "Expiration": { "ExpiredObjectDeleteMarker": true }
    },
    {
      "ID": "cleanup-noncurrent-and-mpu",
      "Status": "Enabled",
      "Filter": { "Prefix": "" },
      "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 2 },
      "NoncurrentVersionExpiration": { "NoncurrentDays": 1 }
    }
  ]
}
EOF

echo "==> Applying B2-compatible Lifecycle policy"
aws --endpoint-url "${ENDPOINT}" s3api put-bucket-lifecycle-configuration \
  --bucket "${B2_BUCKET}" \
  --lifecycle-configuration "file://${tmpdir}/lifecycle.json"

echo "==> Done: ${B2_BUCKET} configured."
