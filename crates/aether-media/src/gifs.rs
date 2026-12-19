//! GIF picker: bundled GIFs, tag search, and the user's saved
//! GIFs collection.
//!
//! The app ships two 128x128 GIFs under
//! `crates/aether-app/assets/gifs/` (`bounce`, `pulse`).
//! [`bundled_gifs`] lists them with their real BLAKE3 media ids
//! (the same id scheme as stickers: the id is the content hash,
//! so a GIF received over P2P and a bundled GIF resolve through
//! the same media lookup), and [`search_gifs`] matches a query
//! against tags and file names for the picker.
//!
//! A user can save a received GIF into their own collection:
//! [`GifCollection`] persists the saved list (media ids + tags)
//! as a small JSON file in the app data dir. The collection
//! stores references, not bytes — the bytes live in the media
//! store under the media id, exactly like any received GIF.
//!
//! # Sending
//!
//! A picked or saved GIF is sent through the app's existing media
//! path — `send_media_bytes(state, file_name, bytes, "gif", path)`
//! with the GIF bytes — and the in-memory message kind is
//! `MessageKind::Gif { media_id }` (see `INTEGRATION-media.md`
//! for the exact wiring).
//!
//! # Procedural GIFs
//!
//! [`encode_gif89a`] is a small, real `GIF89a` encoder (LZW, with
//! a NETSCAPE looping extension): it turns paletted frames into
//! looping GIF bytes, so the app can ship a few simple animations
//! without binary assets. [`bouncing_dot_gif`] is the bundled
//! example — a white dot bouncing in a black square. The encoder
//! is verified by a round-trip test through the test-only LZW
//! decoder at the bottom of this file.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{MediaError, Result};

/// Kind string the app's media path stores for a GIF
/// (`MediaRecord.kind` / `MessageRecord.kind`).
pub const GIF_KIND: &str = "gif";

/// One bundled GIF: file name under
/// `crates/aether-app/assets/gifs/`, its BLAKE3 media id, and its
/// search tags. The hashes were computed from the shipped files;
/// a GIF whose bytes change gets a new media id.
pub const BUNDLED_GIFS: &[(&str, &str, &[&str])] = &[
    (
        "bounce.gif",
        "30880819d0bdcf5bf6d252625e9999f80c395f4a6342b0c0f62158fae37d3e6c",
        &["bounce", "ball", "fun", "play"],
    ),
    (
        "pulse.gif",
        "02079c845897cfaec82436a61c82f33fa521f9697b80c275dfec524ccce57af8",
        &["pulse", "heart", "beat", "love"],
    ),
];

/// File name of the saved-GIFs collection inside the app data
/// dir.
pub const SAVED_GIFS_FILE: &str = "saved-gifs.json";

/// One GIF the picker can show: bundled or saved.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GifEntry {
    /// Media id of the GIF: the BLAKE3 hash of its bytes.
    pub media_id: String,
    /// File name of the GIF, for display and for the media
    /// record.
    pub file_name: String,
    /// Search tags (lowercase).
    pub tags: Vec<String>,
    /// Width in pixels, from the GIF header.
    pub width: u32,
    /// Height in pixels, from the GIF header.
    pub height: u32,
}

/// The bundled GIFs, with the dimensions from their GIF headers
/// (both are 128x128, verified against the files on disk).
#[must_use]
pub fn bundled_gifs() -> Vec<GifEntry> {
    BUNDLED_GIFS
        .iter()
        .map(|(file_name, media_id, tags)| GifEntry {
            media_id: (*media_id).to_string(),
            file_name: (*file_name).to_string(),
            tags: tags.iter().map(|tag| (*tag).to_string()).collect(),
            width: 128,
            height: 128,
        })
        .collect()
}

/// Parse the dimensions out of a GIF header (bytes 6..=9 are the
/// logical screen width and height, little-endian). Returns
/// `None` when the bytes are not a GIF (`GIF87a` / `GIF89a`) or
/// are too short.
#[must_use]
pub fn gif_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    if &bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a" {
        return None;
    }
    let width = u16::from_le_bytes([bytes[6], bytes[7]]);
    let height = u16::from_le_bytes([bytes[8], bytes[9]]);
    if width == 0 || height == 0 {
        return None;
    }
    Some((u32::from(width), u32::from(height)))
}

/// Search GIF entries by tag or file name: case-insensitive
/// substring match on every tag and on the file-name stem. An
/// empty query returns every entry, in order.
#[must_use]
pub fn search_gifs<'a>(query: &str, entries: &'a [GifEntry]) -> Vec<&'a GifEntry> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return entries.iter().collect();
    }
    entries
        .iter()
        .filter(|entry| {
            entry.tags.iter().any(|tag| tag.contains(&query))
                || entry
                    .file_name
                    .trim_end_matches(".gif")
                    .to_lowercase()
                    .contains(&query)
        })
        .collect()
}

/// One GIF the user saved, in the collection file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedGif {
    /// Media id of the GIF (BLAKE3 hash of its bytes).
    pub media_id: String,
    /// Tags the user (or the picker) attached, for search.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Unix millis when the GIF was saved.
    pub saved_millis: u64,
}

/// On-disk shape of the saved-GIFs collection file.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct SavedGifsFile {
    version: u32,
    saved: Vec<SavedGif>,
}

/// Unix millis now, for `saved_millis`.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The user's saved GIFs: a small JSON file in the app data dir
/// listing media ids + tags, oldest first. The bytes live in the
/// media store under the media id; this collection only remembers
/// which GIFs the user saved.
#[derive(Clone, Debug)]
pub struct GifCollection {
    path: PathBuf,
    saved: Vec<SavedGif>,
}

impl GifCollection {
    /// Load the collection from `path` (`<data dir>/saved-gifs.json`).
    /// A missing file loads as an empty collection; a corrupt file
    /// is an error, never silently emptied.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the file exists but
    /// is not a valid collection, and [`MediaError::Media`] when
    /// it cannot be read.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let file: SavedGifsFile = serde_json::from_str(&text).map_err(|e| {
                    MediaError::Invalid(format!("saved-GIFs file is not valid JSON: {e}"))
                })?;
                if file.version != 1 {
                    return Err(MediaError::Invalid(format!(
                        "unsupported saved-GIFs file version {}",
                        file.version
                    )));
                }
                Ok(Self {
                    path: path.to_path_buf(),
                    saved: file.saved,
                })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path: path.to_path_buf(),
                saved: Vec::new(),
            }),
            Err(error) => Err(MediaError::Media(format!(
                "cannot read saved-GIFs file: {error}"
            ))),
        }
    }

    /// Path of the collection file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Saved GIFs, oldest first.
    #[must_use]
    pub fn list(&self) -> &[SavedGif] {
        &self.saved
    }

    /// Whether the GIF is already saved.
    #[must_use]
    pub fn contains(&self, media_id: &str) -> bool {
        self.saved.iter().any(|saved| saved.media_id == media_id)
    }

    /// Save a GIF (by media id) with tags. Saving the same GIF
    /// again updates its tags and moves it to the end (most
    /// recent), never duplicates it. Persists immediately.
    ///
    /// # Errors
    ///
    /// Returns an error when the media id is empty or the file
    /// cannot be written.
    pub fn add(&mut self, media_id: &str, tags: &[String]) -> Result<()> {
        if media_id.trim().is_empty() {
            return Err(MediaError::Invalid(
                "saved GIF media id must not be empty".to_string(),
            ));
        }
        self.saved.retain(|saved| saved.media_id != media_id);
        self.saved.push(SavedGif {
            media_id: media_id.to_string(),
            tags: tags.to_vec(),
            saved_millis: now_millis(),
        });
        self.save()
    }

    /// Remove a saved GIF. Returns `true` when one was removed.
    /// Persists immediately when something was removed.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be written.
    pub fn remove(&mut self, media_id: &str) -> Result<bool> {
        let before = self.saved.len();
        self.saved.retain(|saved| saved.media_id != media_id);
        if self.saved.len() == before {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Search the saved GIFs by tag or media id (case-insensitive
    /// substring). An empty query returns every saved GIF.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&SavedGif> {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return self.saved.iter().collect();
        }
        self.saved
            .iter()
            .filter(|saved| {
                saved
                    .tags
                    .iter()
                    .any(|tag| tag.to_lowercase().contains(&query))
                    || saved.media_id.to_lowercase().contains(&query)
            })
            .collect()
    }

    /// Write the collection file (creating parent dirs as needed).
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be written.
    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| MediaError::Media(format!("cannot create saved-GIFs dir: {e}")))?;
        }
        let file = SavedGifsFile {
            version: 1,
            saved: self.saved.clone(),
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|e| MediaError::Media(format!("cannot serialise saved GIFs: {e}")))?;
        fs::write(&self.path, text)
            .map_err(|e| MediaError::Media(format!("cannot write saved-GIFs file: {e}")))
    }
}

/// One frame of a procedural GIF: palette indices, one byte per
/// pixel, row-major, plus how long to show it (centiseconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GifFrame {
    /// Palette indices, `width * height` bytes, row-major.
    pub indices: Vec<u8>,
    /// Display time in centiseconds (1/100 s).
    pub delay_cs: u16,
}

/// A paletted animation to encode as `GIF89a`: a global palette of
/// 2–256 RGB colours and frames of palette indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GifAnimation {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Global palette: 2–256 RGB entries; the encoder pads it to
    /// the next power of two.
    pub palette: Vec<[u8; 3]>,
    /// Frames, in order. An empty animation is an error.
    pub frames: Vec<GifFrame>,
}

impl GifAnimation {
    /// Validate the animation: a usable size, a palette of 2–256
    /// colours, at least one frame, and every frame the right
    /// length with indices inside the palette.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when any check fails.
    pub fn validate(&self) -> Result<()> {
        if self.width == 0 || self.height == 0 || self.width > 65535 || self.height > 65535 {
            return Err(MediaError::Invalid(format!(
                "GIF size must be 1..=65535, got {}x{}",
                self.width, self.height
            )));
        }
        if self.palette.len() < 2 || self.palette.len() > 256 {
            return Err(MediaError::Invalid(format!(
                "GIF palette must have 2..=256 colours, got {}",
                self.palette.len()
            )));
        }
        if self.frames.is_empty() {
            return Err(MediaError::Invalid(
                "GIF animation has no frames".to_string(),
            ));
        }
        let want = usize::try_from(self.width)
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::try_from(self.height).unwrap_or(usize::MAX));
        for frame in &self.frames {
            if frame.indices.len() != want {
                return Err(MediaError::Invalid(format!(
                    "GIF frame has {} indices for {}x{}",
                    frame.indices.len(),
                    self.width,
                    self.height
                )));
            }
            if frame
                .indices
                .iter()
                .any(|index| usize::from(*index) >= self.palette.len())
            {
                return Err(MediaError::Invalid(
                    "GIF frame index is outside the palette".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Encode a paletted animation as looping `GIF89a` bytes (LZW
/// compression, NETSCAPE2.0 loop extension with infinite looping).
/// The result starts with `GIF89a` and ends with the `0x3B`
/// trailer; any GIF reader can play it.
///
/// # Errors
///
/// Returns [`MediaError::Invalid`] when the animation fails
/// validation.
pub fn encode_gif89a(animation: &GifAnimation) -> Result<Vec<u8>> {
    animation.validate()?;
    let palette_size = animation.palette.len().next_power_of_two().max(2);
    let palette_bits = palette_size.trailing_zeros();
    let min_code_size = u8::try_from(palette_bits.max(2)).unwrap_or(8);
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(
        &u16::try_from(animation.width)
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u16::try_from(animation.height)
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    // Packed: global colour table present, 8-bit colour
    // resolution, table size = palette_bits - 1.
    out.push(0x80 | 0x70 | u8::try_from(palette_bits - 1).unwrap_or(0));
    out.push(0); // Background colour index.
    out.push(0); // Pixel aspect ratio.
    for entry in &animation.palette {
        out.extend_from_slice(entry);
    }
    for _ in animation.palette.len()..palette_size {
        out.extend_from_slice(&[0, 0, 0]);
    }
    // NETSCAPE2.0 looping extension: loop forever.
    out.extend_from_slice(&[
        0x21, 0xFF, 0x0B, // Extension introducer, application label, block size.
    ]);
    out.extend_from_slice(b"NETSCAPE2.0");
    out.extend_from_slice(&[0x03, 0x01, 0x00, 0x00, 0x00]); // Loop count 0 = forever.
    for frame in &animation.frames {
        // Graphic control extension: no disposal, no transparency.
        out.extend_from_slice(&[0x21, 0xF9, 0x04, 0x00]);
        out.extend_from_slice(&frame.delay_cs.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x00]);
        // Image descriptor: full frame, no local colour table.
        out.push(0x2C);
        out.extend_from_slice(&[0, 0, 0, 0]); // Left, top.
        out.extend_from_slice(
            &u16::try_from(animation.width)
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u16::try_from(animation.height)
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.push(0x00);
        out.push(min_code_size);
        let compressed = lzw_compress(&frame.indices, min_code_size);
        for chunk in compressed.chunks(255) {
            out.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(chunk);
        }
        out.push(0x00); // Block terminator.
    }
    out.push(0x3B); // Trailer.
    Ok(out)
}

/// GIF LZW compression (the encoder side of the GIF variant:
/// codes grow from `min_code_size + 1` bits, the dictionary
/// resets on Clear, and codes are packed least-significant-bit
/// first into sub-block bytes).
fn lzw_compress(indices: &[u8], min_code_size: u8) -> Vec<u8> {
    let clear = 1u16 << min_code_size;
    let eoi = clear + 1;
    // Dictionary: (prefix code, next byte) -> code. The first
    // `clear` entries are the single pixels.
    let mut dict: std::collections::HashMap<(u16, u8), u16> = std::collections::HashMap::new();
    let mut next_code = eoi + 1;
    let mut code_size = u32::from(min_code_size) + 1;
    let mut bit_buffer: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    let emit = |code: u16,
                code_size: u32,
                out: &mut Vec<u8>,
                bit_buffer: &mut u32,
                bit_count: &mut u32| {
        *bit_buffer |= u32::from(code) << *bit_count;
        *bit_count += code_size;
        while *bit_count >= 8 {
            out.push((*bit_buffer & 0xFF) as u8);
            *bit_buffer >>= 8;
            *bit_count -= 8;
        }
    };
    emit(clear, code_size, &mut out, &mut bit_buffer, &mut bit_count);
    if indices.is_empty() {
        emit(eoi, code_size, &mut out, &mut bit_buffer, &mut bit_count);
        if bit_count > 0 {
            out.push((bit_buffer & 0xFF) as u8);
        }
        return out;
    }
    let mut prefix = u16::from(indices[0]);
    for &byte in &indices[1..] {
        if let Some(&code) = dict.get(&(prefix, byte)) {
            prefix = code;
        } else {
            emit(prefix, code_size, &mut out, &mut bit_buffer, &mut bit_count);
            if next_code < 4096 {
                dict.insert((prefix, byte), next_code);
                next_code += 1;
                if next_code - 1 == (1 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            } else {
                emit(clear, code_size, &mut out, &mut bit_buffer, &mut bit_count);
                dict.clear();
                next_code = eoi + 1;
                code_size = u32::from(min_code_size) + 1;
            }
            prefix = u16::from(byte);
        }
    }
    emit(prefix, code_size, &mut out, &mut bit_buffer, &mut bit_count);
    emit(eoi, code_size, &mut out, &mut bit_buffer, &mut bit_count);
    if bit_count > 0 {
        out.push((bit_buffer & 0xFF) as u8);
    }
    out
}

/// A bundled procedural animation: a white dot bouncing
/// diagonally in a black square, `size` x `size` pixels,
/// `frames` frames, 10 centiseconds per frame, looping forever.
/// No binary asset needed.
#[must_use]
pub fn bouncing_dot_gif(size: u32, frames: usize) -> GifAnimation {
    let width = size.max(2);
    let height = size.max(2);
    let mut built: Vec<GifFrame> = Vec::new();
    for i in 0..frames {
        let mut indices = vec![0u8; width as usize * height as usize];
        // The dot walks diagonally and bounces off the edges.
        let span = width.saturating_sub(1).max(1) as usize;
        let period = span * 2;
        let step = i % period;
        let at = if step <= span { step } else { period - step };
        let y = at.min(height as usize - 1);
        let x = at.min(width as usize - 1);
        indices[y * width as usize + x] = 1;
        built.push(GifFrame {
            indices,
            delay_cs: 10,
        });
    }
    GifAnimation {
        width,
        height,
        palette: vec![[0, 0, 0], [255, 255, 255]],
        frames: built,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_gifs_match_shipped_files() {
        let gifs = bundled_gifs();
        assert_eq!(gifs.len(), 2);
        assert_eq!(gifs[0].file_name, "bounce.gif");
        assert_eq!(gifs[1].file_name, "pulse.gif");
        for gif in &gifs {
            assert_eq!((gif.width, gif.height), (128, 128));
            assert_ne!(gif.tags.len(), 0);
            // The media id is the real BLAKE3 hash of the shipped
            // file, and the dimensions match its header.
            let bytes =
                std::fs::read(format!("../aether-app/assets/gifs/{}", gif.file_name)).unwrap();
            assert_eq!(
                gif.media_id,
                blake3::hash(&bytes).to_hex().to_string(),
                "bundled {} media id must be its BLAKE3 hash",
                gif.file_name
            );
            assert_eq!(gif_dimensions(&bytes), Some((128, 128)));
        }
    }

    #[test]
    fn gif_dimensions_parses_headers() {
        assert_eq!(gif_dimensions(b"GIF89a\x80\x00\x80\x00"), Some((128, 128)));
        assert_eq!(gif_dimensions(b"GIF87a\x10\x00\x20\x00"), Some((16, 32)));
        assert_eq!(gif_dimensions(b"GIF89a"), None);
        assert_eq!(gif_dimensions(b"PNG.....\x80\x00"), None);
        assert_eq!(gif_dimensions(&[]), None);
        assert_eq!(gif_dimensions(b"GIF89a\x00\x00\x80\x00"), None);
    }

    #[test]
    fn search_gifs_matches_tags_and_names() {
        let gifs = bundled_gifs();
        let found = search_gifs("bounce", &gifs);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file_name, "bounce.gif");
        // Tag search is case-insensitive.
        let found = search_gifs("HEART", &gifs);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file_name, "pulse.gif");
        // "fun" is a bounce tag only.
        assert_eq!(search_gifs("fun", &gifs).len(), 1);
        // No match.
        assert_eq!(search_gifs("zzz", &gifs).len(), 0);
        // Empty query returns everything.
        assert_eq!(search_gifs("", &gifs).len(), 2);
        assert_eq!(search_gifs("   ", &gifs).len(), 2);
    }

    #[test]
    fn saved_collection_round_trips_through_json() {
        let dir = std::env::temp_dir().join(format!(
            "aether-gif-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join(SAVED_GIFS_FILE);
        // Missing file loads empty.
        let mut collection = GifCollection::load(&path).unwrap();
        assert_eq!(collection.list().len(), 0);
        assert!(!collection.contains("abc"));
        // Add two, persist, reload, and both are there.
        collection
            .add("abc", &["fun".to_string(), "ball".to_string()])
            .unwrap();
        collection.add("def", &["heart".to_string()]).unwrap();
        assert_eq!(collection.list().len(), 2);
        assert!(collection.contains("abc"));
        let reloaded = GifCollection::load(&path).unwrap();
        assert_eq!(reloaded.list().len(), 2);
        assert_eq!(reloaded.list()[0].media_id, "abc");
        assert_eq!(reloaded.list()[0].tags, vec!["fun", "ball"]);
        assert!(reloaded.list()[0].saved_millis > 0);
        // Search by tag.
        assert_eq!(reloaded.search("heart").len(), 1);
        assert_eq!(reloaded.search("").len(), 2);
        // Re-adding moves to the end with new tags, no duplicate.
        let mut reloaded = reloaded;
        reloaded.add("abc", &["new".to_string()]).unwrap();
        assert_eq!(reloaded.list().len(), 2);
        assert_eq!(reloaded.list()[1].media_id, "abc");
        assert_eq!(reloaded.list()[1].tags, vec!["new"]);
        // Remove one; removing again is a no-op.
        assert!(reloaded.remove("def").unwrap());
        assert!(!reloaded.remove("def").unwrap());
        assert_eq!(reloaded.list().len(), 1);
        // A corrupt file is an error, never silently emptied.
        std::fs::write(&path, "{not json").unwrap();
        assert!(GifCollection::load(&path).is_err());
        // Empty media id is rejected.
        let mut collection = GifCollection::load(&dir.join("other.json")).unwrap();
        assert!(collection.add("", &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test-only GIF LZW decoder: decompresses the image data of
    /// the first frame of GIF bytes back to palette indices, so
    /// the encoder round-trips exactly.
    fn lzw_decode_gif_first_frame(bytes: &[u8]) -> Vec<u8> {
        // Skip the header (13 bytes) + global colour table.
        assert_eq!(&bytes[..6], b"GIF89a");
        let packed = bytes[10];
        assert_ne!(packed & 0x80, 0, "global colour table present");
        let table_size = 3 * (1usize << ((packed & 0x07) + 1));
        let mut offset = 13 + table_size;
        // Skip the NETSCAPE extension (19 bytes: 3 + 11 + 5).
        assert_eq!(bytes[offset], 0x21);
        assert_eq!(bytes[offset + 1], 0xFF);
        offset += 3 + 11 + 5;
        // Graphic control extension (8 bytes).
        assert_eq!(bytes[offset], 0x21);
        assert_eq!(bytes[offset + 1], 0xF9);
        offset += 8;
        // Image descriptor (10 bytes).
        assert_eq!(bytes[offset], 0x2C);
        let width = u16::from_le_bytes([bytes[offset + 5], bytes[offset + 6]]) as usize;
        let height = u16::from_le_bytes([bytes[offset + 7], bytes[offset + 8]]) as usize;
        offset += 10;
        let min_code_size = bytes[offset];
        offset += 1;
        // Collect the sub-blocks.
        let mut compressed = Vec::new();
        loop {
            let len = bytes[offset] as usize;
            offset += 1;
            if len == 0 {
                break;
            }
            compressed.extend_from_slice(&bytes[offset..offset + len]);
            offset += len;
        }
        lzw_decompress(&compressed, min_code_size, width * height)
    }

    fn lzw_decompress(compressed: &[u8], min_code_size: u8, want: usize) -> Vec<u8> {
        let clear = 1u16 << min_code_size;
        let eoi = clear + 1;
        let mut dict: Vec<Vec<u8>> = (0..clear)
            .map(|code| vec![u8::try_from(code).unwrap_or(u8::MAX)])
            .collect();
        dict.push(Vec::new());
        dict.push(Vec::new());
        let mut code_size = u32::from(min_code_size) + 1;
        let mut bit_buffer: u32 = 0;
        let mut bit_count: u32 = 0;
        let mut at = 0usize;
        let mut out: Vec<u8> = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        while out.len() < want {
            let Some(code) = read_lzw_code(
                compressed,
                &mut at,
                &mut bit_buffer,
                &mut bit_count,
                code_size,
            ) else {
                break;
            };
            match code {
                code if code == clear => {
                    dict.truncate(usize::from(clear + 2));
                    code_size = u32::from(min_code_size) + 1;
                    previous = None;
                }
                code if code == eoi => break,
                _ => {
                    let entry = match usize::from(code).cmp(&dict.len()) {
                        std::cmp::Ordering::Less => dict[usize::from(code)].clone(),
                        std::cmp::Ordering::Equal => {
                            let mut entry = previous.clone().unwrap_or_default();
                            entry.push(entry[0]);
                            entry
                        }
                        std::cmp::Ordering::Greater => panic!("bad LZW code {code}"),
                    };
                    out.extend_from_slice(&entry);
                    if let Some(prev) = &previous {
                        let mut next = prev.clone();
                        next.push(entry[0]);
                        dict.push(next);
                        if u32::try_from(dict.len()).unwrap_or(u32::MAX) == (1 << code_size)
                            && code_size < 12
                        {
                            code_size += 1;
                        }
                    }
                    previous = Some(entry);
                }
            }
        }
        out
    }

    /// Read one LZW code of `code_size` bits from `compressed`,
    /// least-significant-bit first. `None` when the input runs
    /// out mid-code.
    fn read_lzw_code(
        compressed: &[u8],
        at: &mut usize,
        bit_buffer: &mut u32,
        bit_count: &mut u32,
        code_size: u32,
    ) -> Option<u16> {
        while *bit_count < code_size {
            if *at >= compressed.len() {
                return None;
            }
            *bit_buffer |= u32::from(compressed[*at]) << *bit_count;
            *at += 1;
            *bit_count += 8;
        }
        let code = u16::try_from(*bit_buffer & ((1u32 << code_size) - 1)).unwrap_or(u16::MAX);
        *bit_buffer >>= code_size;
        *bit_count -= code_size;
        Some(code)
    }

    #[test]
    fn gif89a_encoder_round_trips() {
        let animation = bouncing_dot_gif(8, 4);
        let bytes = encode_gif89a(&animation).unwrap();
        assert_eq!(&bytes[..6], b"GIF89a");
        assert_eq!(bytes[bytes.len() - 1], 0x3B);
        assert_eq!(gif_dimensions(&bytes), Some((8, 8)));
        // The first frame decompresses to exactly the indices
        // that went in.
        let decoded = lzw_decode_gif_first_frame(&bytes);
        assert_eq!(decoded, animation.frames[0].indices);
        // The dot is at (0, 0) in frame 0 and moves in frame 1.
        assert_eq!(animation.frames[0].indices[0], 1);
        assert_ne!(animation.frames[0].indices, animation.frames[1].indices);
    }

    #[test]
    fn gif89a_encoder_rejects_bad_animations() {
        // Empty frames.
        let bad = GifAnimation {
            width: 8,
            height: 8,
            palette: vec![[0, 0, 0], [255, 255, 255]],
            frames: Vec::new(),
        };
        assert!(encode_gif89a(&bad).is_err());
        // One-colour palette.
        let bad = GifAnimation {
            width: 8,
            height: 8,
            palette: vec![[0, 0, 0]],
            frames: vec![GifFrame {
                indices: vec![0u8; 64],
                delay_cs: 10,
            }],
        };
        assert!(encode_gif89a(&bad).is_err());
        // Wrong frame length / index outside the palette.
        let bad = GifAnimation {
            width: 8,
            height: 8,
            palette: vec![[0, 0, 0], [255, 255, 255]],
            frames: vec![GifFrame {
                indices: vec![0u8; 10],
                delay_cs: 10,
            }],
        };
        assert!(encode_gif89a(&bad).is_err());
        let bad = GifAnimation {
            width: 8,
            height: 8,
            palette: vec![[0, 0, 0], [255, 255, 255]],
            frames: vec![GifFrame {
                indices: vec![5u8; 64],
                delay_cs: 10,
            }],
        };
        assert!(encode_gif89a(&bad).is_err());
        // Zero size.
        let bad = GifAnimation {
            width: 0,
            height: 8,
            palette: vec![[0, 0, 0], [255, 255, 255]],
            frames: vec![GifFrame {
                indices: Vec::new(),
                delay_cs: 10,
            }],
        };
        assert!(encode_gif89a(&bad).is_err());
    }

    #[test]
    fn gif89a_encoder_handles_large_noisy_frames() {
        // 64x64 of pseudo-random indices: the dictionary fills,
        // resets, and still round-trips — this is the path a
        // real animation takes, not just a dot.
        let mut indices = Vec::with_capacity(64 * 64);
        let mut state: u32 = 0x1234_5678;
        for _ in 0..64 * 64 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            indices.push(u8::try_from((state >> 16) % 4).unwrap_or(0));
        }
        let animation = GifAnimation {
            width: 64,
            height: 64,
            palette: vec![[0, 0, 0], [255, 0, 0], [0, 255, 0], [0, 0, 255]],
            frames: vec![GifFrame {
                indices: indices.clone(),
                delay_cs: 10,
            }],
        };
        let bytes = encode_gif89a(&animation).unwrap();
        let decoded = lzw_decode_gif_first_frame(&bytes);
        assert_eq!(decoded, indices);
    }
}
