//! Attachment filename privacy (`src/attachment_privacy_app.rs`).
//!
//! A picked file's name often leaks more than its metadata:
//! `IMG_20261219_143022.jpg` carries capture time,
//! `passport-scan.pdf` / `bank-statement-december.pdf` carry
//! the subject, `Screenshot_2026-12-19-…-com.bank.app.png`
//! carries the app it came from. Metadata stripping does not
//! touch the name, and the name travels in the sealed header
//! to the recipient (and onward on forward/share/export).
//!
//! When the setting is on (default, like metadata
//! stripping), outgoing attachments are renamed to a generic
//! stem by kind plus a short random token —
//! `photo-<token>.jpg`, `document-<token>.pdf` — keeping
//! only a sanitised final extension so the recipient's
//! device still knows how to open it. The token is random
//! (UUID v4), never derived from the time, the original
//! name or the content hash, so two sends of the same file
//! do not share a name and the name reveals nothing about
//! when or what it was. Stickers are exempt: their file
//! name is the pack's own asset name, not user data.
//!
//! Honest limits: the extension itself still reveals the
//! file type (that is the point — it must open), file size
//! and send time are visible to the recipient as with any
//! messenger, and turning the setting off sends the
//! original name exactly as picked.

/// Generic stem for an attachment kind / extension pair.
/// Document extensions get `document` even under the
/// catch-all `file` kind, so a renamed PDF does not claim
/// to be a generic blob.
fn stem_for(kind: &str, extension: &str) -> &'static str {
    match kind {
        "image" | "photo" => "photo",
        "video" | "video-note" | "video_note" => "video",
        "voice" | "audio" => "audio",
        "gif" => "animation",
        _ => match extension {
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp"
            | "rtf" | "txt" | "md" | "csv" => "document",
            "png" | "jpg" | "jpeg" | "webp" | "heic" | "heif" | "avif" | "bmp" => "photo",
            "mp4" | "mov" | "webm" | "mkv" | "avi" => "video",
            "opus" | "ogg" | "wav" | "mp3" | "flac" | "m4a" | "aac" => "audio",
            "gif" => "animation",
            _ => "file",
        },
    }
}

/// Sanitised final extension of `file_name`: the part after
/// the last dot of the basename, lowercased, kept only when
/// it is 1–10 ASCII alphanumeric characters. A double
/// extension (`report.pdf.exe`) keeps only the real final
/// one; a dotfile (`.hidden`) and a trailing dot have no
/// extension; path components never survive.
fn safe_extension(file_name: &str) -> Option<String> {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let (stem, extension) = base.rsplit_once('.')?;
    if stem.is_empty()
        || extension.is_empty()
        || extension.len() > 10
        || !extension.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(extension.to_ascii_lowercase())
}

/// The privacy name for an outgoing attachment: generic
/// stem by kind, the caller's random `token` (sanitised to
/// ASCII alphanumerics, at most 12 chars; empty falls back
/// to `attachment`), and the sanitised final extension of
/// the original name when it has a safe one. Nothing of the
/// original stem survives.
#[must_use]
pub(crate) fn privacy_file_name(original: &str, kind: &str, token: &str) -> String {
    let extension = safe_extension(original);
    let stem = stem_for(kind, extension.as_deref().unwrap_or_default());
    let token: String = token
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(12)
        .collect();
    let token = if token.is_empty() {
        "attachment"
    } else {
        token.as_str()
    };
    match extension {
        Some(extension) => format!("{stem}-{token}.{extension}"),
        None => format!("{stem}-{token}"),
    }
}

/// True for kinds whose file name is not user data and is
/// never renamed: stickers carry their pack's asset name.
#[must_use]
pub(crate) fn rename_exempt_kind(kind: &str) -> bool {
    kind == "sticker"
}

#[cfg(test)]
mod tests {
    use super::{privacy_file_name, rename_exempt_kind};

    #[test]
    fn original_stem_never_survives() {
        assert_eq!(
            privacy_file_name("IMG_20261219_143022.jpg", "image", "a1b2c3d4e5f6"),
            "photo-a1b2c3d4e5f6.jpg"
        );
        assert_eq!(
            privacy_file_name("passport-scan.PDF", "file", "0123456789ab"),
            "document-0123456789ab.pdf"
        );
        assert_eq!(
            privacy_file_name(
                "Screenshot_2026-12-19-com.bank.app.png",
                "image",
                "fedcba987654"
            ),
            "photo-fedcba987654.png"
        );
        assert_eq!(
            privacy_file_name("family-dinner.mp4", "video", "aaaa1111bbbb"),
            "video-aaaa1111bbbb.mp4"
        );
        assert_eq!(
            privacy_file_name("voice-memo-to-lawyer.m4a", "voice", "cccc2222dddd"),
            "audio-cccc2222dddd.m4a"
        );
        assert_eq!(
            privacy_file_name("secret-plan.zip", "file", "eeee3333ffff"),
            "file-eeee3333ffff.zip"
        );
    }

    #[test]
    fn extension_rules_are_safe() {
        // Double extension: only the real final one survives.
        assert_eq!(
            privacy_file_name("report.pdf.exe", "file", "tok123"),
            "file-tok123.exe"
        );
        // Dotfile / trailing dot / no extension: none kept.
        assert_eq!(
            privacy_file_name(".hidden", "file", "tok123"),
            "file-tok123"
        );
        assert_eq!(privacy_file_name("notes.", "file", "tok123"), "file-tok123");
        assert_eq!(privacy_file_name("README", "file", "tok123"), "file-tok123");
        // Path components and hostile extensions never survive.
        assert_eq!(
            privacy_file_name("../../etc/passwd", "file", "tok123"),
            "file-tok123"
        );
        assert_eq!(
            privacy_file_name("x.verylongextension", "file", "tok123"),
            "file-tok123"
        );
        assert_eq!(privacy_file_name("x.p df", "file", "tok123"), "file-tok123");
        // Bengali / unicode stem is dropped like any other.
        assert_eq!(
            privacy_file_name("আমার-পাসপোর্ট.pdf", "file", "tok123"),
            "document-tok123.pdf"
        );
    }

    #[test]
    fn token_is_sanitised_and_bounded() {
        assert_eq!(
            privacy_file_name("a.jpg", "image", "../../evil-token!"),
            "photo-eviltoken.jpg"
        );
        assert_eq!(
            privacy_file_name("a.jpg", "image", ""),
            "photo-attachment.jpg"
        );
        assert_eq!(
            privacy_file_name("a.jpg", "image", "0123456789abcdef0123"),
            "photo-0123456789ab.jpg"
        );
    }

    #[test]
    fn only_stickers_are_exempt() {
        assert!(rename_exempt_kind("sticker"));
        for kind in ["image", "video", "voice", "video_note", "gif", "file"] {
            assert!(!rename_exempt_kind(kind), "{kind}");
        }
    }
}
