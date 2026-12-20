//! HTTP range parsing, filename sanitization, MIME-aware `Content-Disposition`, and security headers.

use api_types::ContentDisposition;
use std::fmt::Write;

/// Mandatory security headers for cached responses served by the isolated download listener.
pub const HEADER_X_CONTENT_TYPE_OPTIONS: (&str, &str) = ("x-content-type-options", "nosniff");
pub const HEADER_CSP_SANDBOX: (&str, &str) =
    ("content-security-policy", "default-src 'none'; sandbox");
pub const HEADER_REFERRER_POLICY: (&str, &str) = ("referrer-policy", "no-referrer");

const MAX_FILENAME_BYTES: usize = 255;

/// Parsed outcome of a single-range HTTP `Range` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeResult {
    /// Inclusive byte range `[start, end]` guaranteed to satisfy `start <= end < total_len`.
    Satisfiable { start: usize, end: usize },
    /// Syntactically valid range that cannot be satisfied (`416 Range Not Satisfiable`).
    Unsatisfiable,
    /// Multi-range or malformed header — ignore and fall back to `200 OK` full response.
    Ignore,
}

/// Parses a single HTTP `Range: bytes=...` header against an object of `total_len` bytes.
///
/// Supports `bytes=start-end`, `bytes=start-`, and `bytes=-suffix`. Multi-range and malformed
/// values return [`RangeResult::Ignore`] so callers fall back to `200 OK`.
#[must_use]
pub fn parse_range_header(header: &str, total_len: usize) -> RangeResult {
    let trimmed = header.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return RangeResult::Ignore;
    }

    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        return RangeResult::Ignore;
    }

    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeResult::Ignore;
    };
    if end_str.contains('-') {
        return RangeResult::Ignore;
    }

    let start_str = start_str.trim();
    let end_str = end_str.trim();

    match (start_str.is_empty(), end_str.is_empty()) {
        (true, true) => RangeResult::Ignore,
        (true, false) => {
            // Suffix form: `bytes=-N`
            let Some(suffix) = parse_ascii_usize(end_str) else {
                return RangeResult::Ignore;
            };
            if suffix == 0 || total_len == 0 {
                return RangeResult::Unsatisfiable;
            }
            let start = total_len.saturating_sub(suffix);
            RangeResult::Satisfiable {
                start,
                end: total_len - 1,
            }
        }
        (false, true) => {
            // Open-ended form: `bytes=start-`
            let Some(start) = parse_ascii_usize(start_str) else {
                return RangeResult::Ignore;
            };
            if total_len == 0 || start >= total_len {
                return RangeResult::Unsatisfiable;
            }
            RangeResult::Satisfiable {
                start,
                end: total_len - 1,
            }
        }
        (false, false) => {
            // Explicit bounds form: `bytes=start-end`
            let (Some(start), Some(end)) = (parse_ascii_usize(start_str), parse_ascii_usize(end_str))
            else {
                return RangeResult::Ignore;
            };
            if start > end {
                return RangeResult::Ignore;
            }
            if total_len == 0 || start >= total_len {
                return RangeResult::Unsatisfiable;
            }
            RangeResult::Satisfiable {
                start,
                end: end.min(total_len - 1),
            }
        }
    }
}

fn parse_ascii_usize(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<usize>().ok()
}

/// Sanitizes an untrusted filename for safe inclusion in HTTP `Content-Disposition` headers.
///
/// Strips `\r`, `\n`, `"`, `\`, `/`, and control characters, trims whitespace, caps length to
/// 255 UTF-8 bytes without splitting characters, and falls back to `"download"` when empty.
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let mut cleaned = String::with_capacity(name.len().min(MAX_FILENAME_BYTES));
    for ch in name.chars() {
        if ch.is_control() || matches!(ch, '\r' | '\n' | '"' | '\\' | '/') {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > MAX_FILENAME_BYTES {
            break;
        }
        cleaned.push(ch);
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "download".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Returns `true` only for passive MIME types safe to render `inline` on the isolated download domain.
///
/// Active/scriptable types (`text/html`, `application/xhtml+xml`, `image/svg+xml`, JavaScript,
/// XML, Flash, CSS, WASM) and unknown MIME types return `false` and must be forced to `attachment`.
#[must_use]
pub fn is_safe_inline_mime(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if matches!(
        essence.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
            | "application/xml"
            | "text/xml"
            | "application/x-shockwave-flash"
            | "application/wasm"
            | "text/css"
    ) {
        return false;
    }

    if matches!(
        essence.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "image/avif"
            | "application/pdf"
            | "text/plain"
    ) {
        return true;
    }

    if let Some(subtype) = essence
        .strip_prefix("audio/")
        .or_else(|| essence.strip_prefix("video/"))
    {
        return !subtype.is_empty()
            && !subtype.ends_with("+xml")
            && !subtype.contains("html")
            && subtype
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'));
    }

    false
}

/// Computes the enforced [`ContentDisposition`] and RFC 6266 + RFC 5987 header value.
///
/// Any active or non-allowlisted MIME type forces `attachment` even when `inline` was requested.
#[must_use]
pub fn build_content_disposition(
    requested: ContentDisposition,
    content_type: &str,
    filename: &str,
) -> (ContentDisposition, String) {
    let effective = match requested {
        ContentDisposition::Inline if is_safe_inline_mime(content_type) => {
            ContentDisposition::Inline
        }
        _ => ContentDisposition::Attachment,
    };

    let sanitized = sanitize_filename(filename);
    let ascii_fallback: String = sanitized
        .chars()
        .map(|ch| {
            if matches!(ch, ' '..='~') && !matches!(ch, '"' | '\\' | ';') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let encoded = rfc5987_encode(&sanitized);
    let header_value = format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        effective.as_str(),
        ascii_fallback,
        encoded
    );

    (effective, header_value)
}

/// Encodes a UTF-8 string using RFC 5987 `attr-char` percent encoding.
fn rfc5987_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_attr_char = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'&'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        if is_attr_char {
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

    #[test]
    fn range_parser_handles_all_standard_and_edge_cases() {
        assert_eq!(
            parse_range_header("bytes=0-4", 10),
            RangeResult::Satisfiable { start: 0, end: 4 }
        );
        // End beyond EOF clamps to EOF.
        assert_eq!(
            parse_range_header("bytes=5-999", 10),
            RangeResult::Satisfiable { start: 5, end: 9 }
        );
        // Open-ended.
        assert_eq!(
            parse_range_header("bytes=7-", 10),
            RangeResult::Satisfiable { start: 7, end: 9 }
        );
        // Suffix.
        assert_eq!(
            parse_range_header("bytes=-4", 10),
            RangeResult::Satisfiable { start: 6, end: 9 }
        );
        // Suffix larger than object returns full object.
        assert_eq!(
            parse_range_header("bytes=-50", 10),
            RangeResult::Satisfiable { start: 0, end: 9 }
        );
        // Case-insensitive unit with spaces.
        assert_eq!(
            parse_range_header("  BYTES=2-3  ", 10),
            RangeResult::Satisfiable { start: 2, end: 3 }
        );

        // Unsatisfiable (416).
        assert_eq!(parse_range_header("bytes=10-12", 10), RangeResult::Unsatisfiable);
        assert_eq!(parse_range_header("bytes=10-", 10), RangeResult::Unsatisfiable);
        assert_eq!(parse_range_header("bytes=-0", 10), RangeResult::Unsatisfiable);
        assert_eq!(parse_range_header("bytes=0-0", 0), RangeResult::Unsatisfiable);
        assert_eq!(parse_range_header("bytes=-1", 0), RangeResult::Unsatisfiable);

        // Ignore -> fallback 200.
        assert_eq!(parse_range_header("bytes=0-1, 3-4", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("items=0-4", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("bytes=5-2", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("bytes=-", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("bytes=abc-def", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("bytes=+1-3", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("bytes=1-2-3", 10), RangeResult::Ignore);
        assert_eq!(parse_range_header("", 10), RangeResult::Ignore);
    }

    #[test]
    fn sanitize_filename_strips_dangerous_chars_and_caps_bytes() {
        assert_eq!(
            sanitize_filename("../../evil\r\n\"name\\\0.png"),
            "....evilname.png"
        );
        assert_eq!(sanitize_filename("\r\n/\\\""), "download");
        assert_eq!(sanitize_filename("   \t  "), "download");

        // Multi-byte UTF-8 truncation must land on a valid char boundary <= 255 bytes.
        let long_unicode = "文件".repeat(100);
        let sanitized = sanitize_filename(&long_unicode);
        assert!(sanitized.len() <= 255);
        assert!(sanitized.is_char_boundary(sanitized.len()));
    }

    #[test]
    fn content_disposition_forces_attachment_for_active_mimes_and_formats_rfc5987() {
        for dangerous in [
            "text/html",
            "text/html; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/javascript",
            "application/javascript",
            "application/xml",
            "text/xml",
            "application/x-shockwave-flash",
            "application/octet-stream",
            "application/zip",
        ] {
            let (disp, header) =
                build_content_disposition(ContentDisposition::Inline, dangerous, "x.html");
            assert_eq!(disp, ContentDisposition::Attachment, "MIME {dangerous}");
            assert!(header.starts_with("attachment; "), "header: {header}");
        }

        for safe in [
            "image/png",
            "image/jpeg",
            "image/webp",
            "image/gif",
            "image/avif",
            "application/pdf",
            "audio/mpeg",
            "video/mp4",
            "text/plain; charset=utf-8",
        ] {
            let (disp, header) =
                build_content_disposition(ContentDisposition::Inline, safe, "报告 (1).pdf");
            assert_eq!(disp, ContentDisposition::Inline, "MIME {safe}");
            assert!(header.starts_with("inline; filename=\"__ (1).pdf\"; filename*=UTF-8''"));
            assert!(header.contains("%E6%8A%A5%E5%91%8A"));
            // Parentheses are not RFC 5987 attr-chars and must be percent-encoded.
            assert!(header.contains("%281%29.pdf"));
        }

        // Explicit attachment stays attachment even for safe MIME.
        let (disp, header) =
            build_content_disposition(ContentDisposition::Attachment, "image/png", "a.png");
        assert_eq!(disp, ContentDisposition::Attachment);
        assert!(header.starts_with("attachment; filename=\"a.png\"; filename*=UTF-8''a.png"));
    }
}
