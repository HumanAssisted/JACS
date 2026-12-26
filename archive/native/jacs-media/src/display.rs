//! What viewers show besides the decoded pixels of a PNG.
//!
//! A robust signature covers the decoded pixels, so that it survives services
//! that strip metadata. Its document also states the [`DisplayData`] of the
//! signed file: the size, colours, orientation and pixel shape. A verifier
//! reads the same from the file it has and compares.
//!
//! Values say what a viewer does, not how the file says it: tools write the
//! same colour profile or orientation in other bytes when they save a picture
//! again. A value that viewers assume anyway (sRGB, upright, square pixels) is
//! left out.

use crate::png::{
    ChunkList, PNG_SIGNATURE, build_chunk, itxt_text, parse_chunks, png_color_type, png_crc32,
};
use crate::{MediaError, sha256_bytes};
use std::collections::{BTreeMap, BTreeSet};

const COLOR: &str = "color";
const ORIENTATION: &str = "orientation";
const PIXEL_SHAPE: &str = "pixel_shape";

const SRGB: &str = "srgb";
const DISPLAY_P3: &str = "display-p3";
const UPRIGHT: &str = "1";
/// The file holds a value of this kind in a form that is not read here.
const UNREADABLE: &str = "unreadable";

/// Names to report at most of chunks that are not known.
const MAX_OTHER_NAMES: usize = 16;
/// Colour profiles are at most a few MiB. A file can hold one that unpacks to
/// far more.
const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;

/// What viewers show besides the pixel values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayData {
    pub width: u32,
    pub height: u32,
    /// Everything else that changes the picture, as names with the values in the
    /// file: `color`, `orientation` (as in EXIF), `pixel_shape`, and `chunk:iDOT`.
    pub shown: BTreeMap<String, BTreeSet<String>>,
    /// Names in `shown` with a value that only some viewers use, because of the
    /// place or the form in which the file has it.
    pub uncertain: BTreeSet<String>,
    /// Names of data that viewers ignore and signing leaves out: `chunk:` with
    /// an ancillary chunk that is not known, and `trailing_data` after the end.
    pub other: BTreeSet<String>,
}

impl DisplayData {
    fn show(&mut self, name: &str, value: impl Into<String>) {
        let values = self.shown.entry(name.to_string()).or_default();
        values.insert(value.into());
    }

    /// Leave out a value that viewers assume anyway. Next to another value it
    /// stays, because viewers can disagree which one counts.
    fn drop_default(&mut self, name: &str, default: &str) {
        let is_default = |values: &BTreeSet<String>| values.iter().eq([default]);
        if self.shown.get(name).is_some_and(is_default) {
            self.shown.remove(name);
            self.uncertain.remove(name);
        }
    }

    /// Add the values of `more`.
    fn add(&mut self, more: DisplayData) {
        for (name, values) in more.shown {
            self.shown.entry(name).or_default().extend(values);
        }
    }

    /// Add the values that only some viewers use.
    fn add_uncertain(&mut self, some: DisplayData) {
        for (name, values) in &some.shown {
            if !self
                .shown
                .get(name)
                .is_some_and(|known| values.is_subset(known))
            {
                self.uncertain.insert(name.clone());
            }
        }
        self.add(some);
    }
}

/// Read the display data of a PNG. A file that decoders show in different ways
/// is an error: animation, a wrong checksum, a chunk that is repeated or in the
/// wrong place, a pixel without a colour.
pub fn png_display_data(bytes: &[u8]) -> Result<DisplayData, MediaError> {
    let chunks = parse_chunks(bytes)?;
    let mut data = DisplayData::default();
    // What only some viewers use.
    let mut some = DisplayData::default();
    let mut in_header = true;
    let is_grey = is_grey(&chunks);
    for (index, &(kind, body, chunk)) in chunks.iter().enumerate() {
        if !chunk.ends_with(&png_crc32(kind, body).to_be_bytes()) || !is_clear(&chunks, index) {
            return Err(MediaError::Unsupported(format!(
                "decoders disagree about PNG chunk '{}'",
                String::from_utf8_lossy(kind)
            )));
        }
        match kind {
            b"IHDR" => {
                let size = |at| Some(u32::from_be_bytes(body.get(at..at + 4)?.try_into().ok()?));
                (data.width, data.height) = (size(0).unwrap_or(0), size(4).unwrap_or(0));
            }
            // Decoded into the pixels.
            b"PLTE" | b"tRNS" | b"IEND" => {}
            b"IDAT" => in_header = false,
            b"bKGD" | b"hIST" | b"sBIT" | b"sPLT" | b"tIME" => {}
            b"iCCP" | b"cICP" => {
                // Many viewers leave out colours for a picture in grey.
                let target = if is_grey { &mut some } else { &mut data };
                match (kind, body) {
                    (b"iCCP", _) => target.show(COLOR, profile_color(body, chunk)),
                    (_, [1, 13, 0, 1]) => target.show(COLOR, SRGB),
                    (_, [12, 13, 0, 1]) => target.show(COLOR, DISPLAY_P3),
                    _ => target.show(COLOR, digest("cICP", body)),
                }
            }
            b"sRGB" if body == [0] => data.show(COLOR, SRGB),
            b"sRGB" => data.show(COLOR, digest("sRGB", body)),
            // Every other colour chunk goes before these two, so the values of
            // sRGB never change a picture.
            b"gAMA" if body == SRGB_GAMMA => {}
            b"cHRM" if body == SRGB_PRIMARIES.map(u32::to_be_bytes).as_flattened() => {}
            b"cHRM" => {
                // Primaries count together with a gamma, a profile or a name.
                let alone = chunks.iter().all(|chunk| !gives_colors(chunk.0));
                let target = if alone { &mut some } else { &mut data };
                if body == P3_PRIMARIES.map(u32::to_be_bytes).as_flattened() {
                    target.show(COLOR, DISPLAY_P3);
                } else {
                    target.show(COLOR, digest("cHRM", body));
                }
            }
            b"gAMA" | b"mDCV" | b"cLLI" => {
                data.show(COLOR, digest(&String::from_utf8_lossy(kind), body));
            }
            b"pHYs" => read_density(body, &mut data),
            b"eXIf" => {
                let mut all = DisplayData::default();
                if read_exif(body, &mut all, &mut some).is_none() {
                    all.show(ORIENTATION, UNREADABLE);
                }
                // Many viewers read no EXIF after the image data.
                let target = if in_header { &mut data } else { &mut some };
                target.add(all);
            }
            b"iTXt" | b"tEXt" | b"zTXt" => read_text(kind, body, &mut some),
            // Apple decodes the rows in parallel by the offsets in this chunk.
            b"iDOT" => data.show("chunk:iDOT", digest("iDOT", body)),
            _ if data.other.len() < MAX_OTHER_NAMES => {
                let name = String::from_utf8_lossy(kind);
                data.other.insert(format!("chunk:{name}"));
            }
            _ => {}
        }
    }
    let end = PNG_SIGNATURE.len() + chunks.iter().map(|chunk| chunk.2.len()).sum::<usize>();
    if end < bytes.len() {
        data.other.insert("trailing_data".to_string());
    }
    data.add_uncertain(some);
    data.drop_default(COLOR, SRGB);
    data.drop_default(ORIENTATION, UPRIGHT);
    if png_color_type(&chunks) == Some(3) && !crate::robust::pixels_fit_palette(bytes, &chunks)? {
        return Err(MediaError::Unsupported(
            "PNG has a pixel without a colour in the palette".to_string(),
        ));
    }
    Ok(data)
}

/// Whether the pixels are stored in grey, with or without transparency.
fn is_grey(chunks: &ChunkList<'_>) -> bool {
    matches!(png_color_type(chunks), Some(0 | 4))
}

/// Whether a chunk of this type says how to show the colours.
fn gives_colors(kind: &[u8]) -> bool {
    matches!(kind, b"cICP" | b"iCCP" | b"sRGB" | b"gAMA")
}

/// Whether all decoders read the chunk at `index` in the same way.
fn is_clear(chunks: &ChunkList<'_>, index: usize) -> bool {
    let (kind, body, _) = chunks[index];
    // Asked only for chunks that a file has once: it can have very many others.
    let position = |kind: &[u8]| chunks.iter().position(|chunk| chunk.0 == kind);
    let first = |kind| position(kind) == Some(index);
    let before_data = |kind| first(kind) && position(b"IDAT") > Some(index);
    match kind {
        b"IHDR" => index == 0,
        b"IDAT" => index > 0 && chunks[index - 1].0 == b"IDAT" || first(kind),
        b"IEND" => body.is_empty(),
        b"PLTE" => before_data(kind),
        b"tRNS" => {
            // Without a palette it makes one colour transparent. A signed
            // picture has no such colour: the alpha channel has the signature.
            let fits = |at: usize| at < index && body.len() <= chunks[at].1.len() / 3;
            png_color_type(chunks) == Some(3)
                && before_data(kind)
                && position(b"PLTE").is_some_and(fits)
        }
        // The PNG specification asks for this order. Many viewers leave out a
        // chunk that comes too late.
        b"iCCP" | b"cICP" | b"sRGB" | b"gAMA" | b"cHRM" | b"mDCV" | b"cLLI" => {
            before_data(kind) && position(b"PLTE").is_none_or(|palette| palette > index)
        }
        b"pHYs" | b"iDOT" => before_data(kind),
        b"eXIf" => first(kind),
        // Some viewers show the frames and others the picture.
        b"acTL" | b"fcTL" | b"fdAT" => false,
        // A capital first letter: without knowing the chunk, nobody can show
        // the picture.
        _ => kind[0].is_ascii_lowercase() && kind.iter().all(u8::is_ascii_alphabetic),
    }
}

/// The chunks of `bytes` that robust signing writes again, because the decoded
/// pixels do not hold what they say. Of EXIF that is the orientation alone:
/// robust signing never kept other metadata, such as the place of a photo.
pub(crate) fn kept_chunks(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let chunks = parse_chunks(bytes)?;
    // The signed picture is stored in colour, where a profile for grey is wrong.
    let is_grey = is_grey(&chunks);
    let intact = |&&(kind, body, chunk): &&(&[u8], &[u8], &[u8])| {
        chunk.ends_with(&png_crc32(kind, body).to_be_bytes())
    };
    // Only where viewers look for them, see `is_clear`.
    let find = |wanted: &[u8], end: &[&[u8]]| {
        let mut header = chunks.iter().take_while(|chunk| !end.contains(&chunk.0));
        header.find(|chunk| chunk.0 == wanted).filter(intact)
    };
    let mut colors = Vec::new();
    for wanted in [
        b"cICP", b"iCCP", b"sRGB", b"gAMA", b"cHRM", b"mDCV", b"cLLI",
    ] {
        if let Some(found) = find(wanted, &[b"PLTE", b"IDAT"])
            && !(wanted == b"iCCP" && is_grey)
            // Alone they have no effect.
            && !(wanted == b"cHRM" && colors.is_empty())
        {
            colors.push(found);
        }
    }
    // Viewers assume sRGB without these chunks. With them, some programs write
    // another gamma when they save the picture again, and it counts as changed.
    // Non-default sRGB rendering intents (1..=3) are preserved rather than dropped.
    let is_default = |&&(kind, body, _): &&(&[u8], &[u8], &[u8])| match kind {
        b"sRGB" => body == [0],
        b"cICP" => body == [1, 13, 0, 1],
        b"gAMA" => body == SRGB_GAMMA,
        b"cHRM" => body == SRGB_PRIMARIES.map(u32::to_be_bytes).as_flattened(),
        _ => false,
    };
    if colors.iter().all(is_default) {
        colors.clear();
    }
    let mut kept: Vec<u8> = colors.iter().flat_map(|found| found.2).copied().collect();
    if let Some((_, _, chunk)) = find(b"pHYs", &[b"IDAT"]) {
        kept.extend_from_slice(chunk);
    }
    if let Some((_, body, _)) = find(b"eXIf", &[b"IDAT"]) {
        let mut data = DisplayData::default();
        if read_exif(body, &mut data, &mut DisplayData::default()).is_some()
            && let Some([orientation]) = data
                .shown
                .get(ORIENTATION)
                .map(|values| values.iter().collect::<Vec<_>>())
                .as_deref()
            && let Ok(orientation @ 2..=8) = orientation.parse::<u8>()
        {
            // One entry in big-endian order: tag 0x0112, a short, one value.
            let mut exif = *b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\0\0\0\0\0\0\0";
            exif[19] = orientation;
            kept.extend(build_chunk(b"eXIf", &exif));
        }
    }
    Ok(kept)
}

/// The display data of the file that robust signing writes for `bytes`.
pub fn robust_png_display_data(bytes: &[u8]) -> Result<DisplayData, MediaError> {
    let given = parse_chunks(bytes)?;
    let mut header = match given.first() {
        Some((b"IHDR", header, _)) if header.len() == 13 => header.to_vec(),
        _ => return Err(MediaError::Parse("PNG without IHDR chunk".to_string())),
    };
    header[8..].copy_from_slice(&[8, 6, 0, 0, 0]); // RGBA with 8 bits
    let signed = [
        PNG_SIGNATURE,
        &build_chunk(b"IHDR", &header),
        &kept_chunks(bytes)?,
        &build_chunk(b"IDAT", b""),
        &build_chunk(b"IEND", b""),
    ];
    png_display_data(&signed.concat())
}

/// A value that is only compared. It is short, because the signature has to fit
/// into the pixels: the value itself, or its hash if that is not longer.
fn digest(kind: &str, value: &[u8]) -> String {
    let hash = sha256_bytes(value);
    let short = if value.len() < hash.len() {
        value
    } else {
        &hash
    };
    format!("{kind}:{}", base64url(short))
}

fn base64url(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let byte = |at: usize| u32::from(chunk.get(at).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for digit in 0..=chunk.len() {
            out.push(DIGITS[(bits >> (18 - 6 * digit) & 63) as usize].into());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pixel shape
// ---------------------------------------------------------------------------

fn read_density(body: &[u8], data: &mut DisplayData) {
    let Ok(&[x0, x1, x2, x3, y0, y1, y2, y3, 0 | 1]) = <&[u8; 9]>::try_from(body) else {
        return data.show(PIXEL_SHAPE, UNREADABLE);
    };
    let density = |bytes| u64::from(u32::from_be_bytes(bytes));
    show_pixel_shape(density([x0, x1, x2, x3]), density([y0, y1, y2, y3]), data);
}

/// Pixels per unit in both directions. A density of 0 says nothing. The value is
/// the width of a pixel compared to its height, with three digits: tools round
/// densities when they save a picture again.
fn show_pixel_shape(x: u64, y: u64, data: &mut DisplayData) {
    if x != 0 && y != 0 {
        let shape = format!("{:.2e}", y as f64 / x as f64);
        if shape != "1.00e0" {
            data.show(PIXEL_SHAPE, shape);
        }
    }
}

// ---------------------------------------------------------------------------
// EXIF and XMP
// ---------------------------------------------------------------------------

/// Read the orientation and the pixel shape from the main directory of an EXIF
/// block. The other directories describe the thumbnail and the camera. Values that
/// only some viewers use go to `some`. `None` if the block is broken.
fn read_exif(exif: &[u8], data: &mut DisplayData, some: &mut DisplayData) -> Option<()> {
    // The prefix belongs into a JPEG.
    let (tiff, has_prefix) = match exif.strip_prefix(b"Exif\0\0") {
        Some(tiff) => (tiff, true),
        None => (exif, false),
    };
    let big_endian = match tiff.get(..4)? {
        b"MM\0*" => true,
        b"II*\0" => false,
        _ => return None,
    };
    let number = |at: usize, length: usize| -> Option<u32> {
        let bytes = tiff.get(at..at.checked_add(length)?)?;
        let join = |value, byte: &u8| (value << 8) | u32::from(*byte);
        Some(if big_endian {
            bytes.iter().fold(0, join)
        } else {
            bytes.iter().rev().fold(0, join)
        })
    };
    let directory = number(4, 4)? as usize;
    let mut density = [None, None];
    for index in 0..number(directory, 2)? as usize {
        // Tag (2 bytes), format (2), count (4), value or its offset (4).
        let entry = directory.checked_add(2 + 12 * index)?;
        let value = entry.checked_add(8)?;
        match number(entry, 2)? {
            0x0112 => {
                let format = number(entry.checked_add(2)?, 2)?;
                let count = number(entry.checked_add(4)?, 4)?;
                let inline_limit = match format {
                    3 => 2,
                    4 => 1,
                    _ => return None,
                };
                if count == 0 || count > inline_limit {
                    return None;
                }
                let orientation = match format {
                    3 => number(value, 2)?,
                    4 => number(value, 4)?,
                    _ => return None,
                };
                let is_usual = (format, count, has_prefix) == (3, 1, false);
                // Viewers show a value that is not defined upright.
                let orientation = match orientation {
                    2..=8 => orientation.to_string(),
                    _ => UPRIGHT.to_string(),
                };
                if is_usual {
                    data.show(ORIENTATION, orientation);
                } else {
                    some.show(ORIENTATION, orientation);
                }
            }
            tag @ (0x011a | 0x011b) => {
                let at = number(value, 4)? as usize;
                let fraction = number(at, 4).zip(at.checked_add(4).and_then(|at| number(at, 4)));
                density[tag as usize - 0x011a] = fraction;
            }
            _ => {}
        }
    }
    if let [Some((x, x_unit)), Some((y, y_unit))] = density {
        let scale = |value, unit| u64::from(value) * u64::from(unit);
        show_pixel_shape(scale(x, y_unit), scale(y, x_unit), some);
    }
    Some(())
}

/// Text can hold XMP, and EXIF or a colour profile under the keyword
/// `Raw profile type ...`. Some tools ignore the case of a keyword.
fn read_text(kind: &[u8], body: &[u8], data: &mut DisplayData) {
    let keyword = body.split(|&byte| byte == 0).next().unwrap_or(body);
    let raw_profile = keyword
        .split_at_checked(b"Raw profile type".len())
        .filter(|(start, _)| start.eq_ignore_ascii_case(b"Raw profile type"));
    if keyword.eq_ignore_ascii_case(b"XML:com.adobe.xmp") {
        let xmp = itxt_text(body).filter(|_| kind == b"iTXt");
        let orientations = xmp.and_then(|xmp| xmp_orientations(std::str::from_utf8(xmp).ok()?));
        match orientations {
            Some(values) => values.iter().for_each(|&v| data.show(ORIENTATION, v)),
            None => data.show(ORIENTATION, UNREADABLE),
        }
    } else if let Some((_, name)) = raw_profile {
        match name.trim_ascii().to_ascii_lowercase().as_slice() {
            b"icc" | b"icm" => data.show(COLOR, UNREADABLE),
            b"iptc" => {}
            _ => data.show(ORIENTATION, UNREADABLE),
        }
    }
}

/// The values of all `Orientation` properties of an XMP packet, written as an
/// attribute or as an element, with any namespace prefix. `None` if the packet
/// is no plain XML.
fn xmp_orientations(xmp: &str) -> Option<BTreeSet<&'static str>> {
    let is_orientation = |name: &str| name.rsplit(':').next() == Some("Orientation");
    let read = |value: &str| {
        let known = ["1", "2", "3", "4", "5", "6", "7", "8"];
        let found = known.into_iter().find(|&known| known == value.trim());
        found.unwrap_or(UNREADABLE)
    };
    // UTF-16 has zero bytes. A document type can define names for text.
    if xmp.contains('\0') || xmp.contains("<!DOCTYPE") {
        return None;
    }
    let mut values = BTreeSet::new();
    let mut rest = xmp;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        let not_a_tag = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")];
        if let Some((open, close)) = not_a_tag.iter().find(|part| rest.starts_with(part.0)) {
            let end = rest[open.len()..].find(close)?;
            rest = &rest[open.len() + end + close.len()..];
            continue;
        }
        if rest.starts_with("</") {
            rest = rest.split_once('>')?.1;
            continue;
        }
        let name_end = rest.find(|c: char| c.is_whitespace() || matches!(c, '>' | '/'))?;
        let name = &rest[1..name_end];
        rest = &rest[name_end..];
        // Attributes: a name, `=` and a quoted value.
        loop {
            rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
            if let Some(after) = rest.strip_prefix('>') {
                rest = after;
                break;
            }
            let (attribute, after) = rest.split_once('=')?;
            if attribute.contains(['<', '>']) {
                return None;
            }
            let after = after.trim_start();
            let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (value, after) = after[1..].split_once(quote)?;
            if is_orientation(attribute.trim()) {
                values.insert(read(value));
            }
            rest = after;
        }
        if is_orientation(name) {
            values.insert(read(rest.split('<').next().unwrap_or(rest)));
        }
    }
    Some(values)
}

// ---------------------------------------------------------------------------
// Colour profiles
// ---------------------------------------------------------------------------

/// Gamma and primaries of sRGB as PNG states them.
const SRGB_GAMMA: [u8; 4] = 45_455u32.to_be_bytes();
const SRGB_PRIMARIES: [u32; 8] = [
    31_270, 32_900, 64_000, 33_000, 30_000, 60_000, 15_000, 6_000,
];
const P3_PRIMARIES: [u32; 8] = [
    31_270, 32_900, 68_000, 32_000, 26_500, 69_000, 15_000, 6_000,
];

/// Red, green and blue of the two usual colour spaces, as XYZ in a profile.
const PROFILE_PRIMARIES: [(&str, [f64; 9]); 2] = [
    (
        SRGB,
        [
            0.4361, 0.2225, 0.0139, 0.3851, 0.7169, 0.0971, 0.1431, 0.0606, 0.7141,
        ],
    ),
    (
        DISPLAY_P3,
        [
            0.5151, 0.2412, -0.0011, 0.2920, 0.6922, 0.0419, 0.1571, 0.0666, 0.7841,
        ],
    ),
];
/// Largest difference from these numbers and from the sRGB curve, on a scale to
/// 1.0. Profiles of different makers differ by less.
const PROFILE_TOLERANCE: f64 = 0.001;

/// The colours of an iCCP chunk. Tools write the same profile in many ways.
fn profile_color(body: &[u8], chunk: &[u8]) -> String {
    match inflate_profile(chunk) {
        Some(profile) => matrix_profile_color(&profile).unwrap_or_else(|| digest("iCCP", &profile)),
        None => digest("iCCP", body),
    }
}

/// Unpack the profile with the PNG decoder: it has a limit for the size.
fn inflate_profile(chunk: &[u8]) -> Option<Vec<u8>> {
    let header = build_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    let file = [PNG_SIGNATURE, &header, chunk, &build_chunk(b"IDAT", b"")].concat();
    let limits = png::Limits {
        bytes: MAX_PROFILE_BYTES,
    };
    let decoder = png::Decoder::new_with_limits(std::io::Cursor::new(file), limits);
    let reader = decoder.read_info().ok()?;
    reader.info().icc_profile.as_ref().map(|icc| icc.to_vec())
}

/// Name the colours of a profile that consists of three primaries and three
/// curves, as most do. `None` for any other profile.
fn matrix_profile_color(profile: &[u8]) -> Option<String> {
    let size = u32::from_be_bytes(profile.get(..4)?.try_into().ok()?);
    let profile = profile.get(..size as usize)?;
    let number = |at: usize| {
        let bytes = profile.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    };
    // Viewers leave out a profile with another header: they expect the version 2
    // or 4, the class of a monitor, a relative/perceptual/saturation rendering
    // intent (0..=2; Absolute Colorimetric intent 3 depends on `wtpt`) and the
    // file mark.
    if !matches!(profile.get(8)?, 2 | 4)
        || profile.get(12..24)? != b"mntrRGB XYZ "
        || profile.get(36..40)? != b"acsp"
        || !matches!(profile.get(64..68)?, [0, 0, 0, 0..=2])
    {
        return None;
    }
    let mut parts: [Option<&[u8]>; 6] = [None; 6];
    for index in 0..number(128)? as usize {
        // Tag (4 bytes), offset (4), length (4).
        let entry = index.checked_mul(12)?.checked_add(132)?;
        let start = number(entry.checked_add(4)?)? as usize;
        let end = start.checked_add(number(entry.checked_add(8)?)? as usize)?;
        let part = match profile.get(entry..entry + 4)? {
            b"rXYZ" => 0,
            b"gXYZ" => 1,
            b"bXYZ" => 2,
            b"rTRC" => 3,
            b"gTRC" => 4,
            b"bTRC" => 5,
            // Names, notes and measurements do not change the colours.
            b"desc" | b"cprt" | b"wtpt" | b"bkpt" | b"chad" | b"chrm" | b"dmnd" | b"dmdd"
            | b"vued" | b"view" | b"lumi" | b"meas" | b"tech" => continue,
            // Benign Apple monitor metadata tags. Note that `aarg`/`aagg`/`aabg`
            // are active ColorSync TRC curves and MUST NOT be skipped.
            b"dscm" | b"mmod" | b"ndin" | b"vcgt" | b"vcgp" => {
                continue;
            }
            _ => return None,
        };
        if parts[part].replace(profile.get(start..end)?).is_some() {
            return None;
        }
    }
    let [
        Some(r),
        Some(g),
        Some(b),
        Some(r_curve),
        Some(g_curve),
        Some(b_curve),
    ] = parts
    else {
        return None;
    };
    let colors = [r.get(..20)?, g.get(..20)?, b.get(..20)?];
    let mut primaries = Vec::with_capacity(9);
    for color in colors {
        primaries.extend(fixed_numbers(color.strip_prefix(b"XYZ \0\0\0\0")?));
    }
    let curves = [curve(r_curve)?, curve(g_curve)?, curve(b_curve)?];
    let matches = |expected: &[f64; 9]| {
        let mut pairs = primaries.iter().zip(expected);
        pairs.all(|(actual, expected)| (actual - expected).abs() <= PROFILE_TOLERANCE)
    };
    let known = PROFILE_PRIMARIES.iter().find(|(_, known)| matches(known));
    if let Some((name, _)) = known
        && curves.iter().all(|curve| is_srgb_curve(curve))
    {
        return Some(name.to_string());
    }
    Some(digest("iCCP", &[colors, curves].concat().concat()))
}

/// Signed numbers with 16 bits after the binary point.
fn fixed_numbers(bytes: &[u8]) -> impl Iterator<Item = f64> {
    let words = bytes.as_chunks::<4>().0.iter();
    words.map(|word| f64::from(i32::from_be_bytes(*word)) / 65536.0)
}

/// A curve without the bytes that can follow it.
fn curve(body: &[u8]) -> Option<&[u8]> {
    let length = match body.get(..8)? {
        b"curv\0\0\0\0" => {
            let count = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?);
            (count as usize).checked_mul(2)?
        }
        b"para\0\0\0\0" => {
            let function = u16::from_be_bytes(body.get(8..10)?.try_into().ok()?);
            *[4, 12, 16, 20, 28].get(usize::from(function))?
        }
        _ => return None,
    };
    body.get(..length.checked_add(12)?)
}

fn is_srgb_curve(curve: &[u8]) -> bool {
    let near = |actual: f64, expected: f64| (actual - expected).abs() <= PROFILE_TOLERANCE;
    let (kind, values) = curve.split_at(12);
    if kind.starts_with(b"para") {
        // y = (a x + b) ^ g from d on, and c x below.
        let expected = [2.4, 1.0 / 1.055, 0.055 / 1.055, 1.0 / 12.92, 0.04045];
        return kind[8..10] == [0, 3]
            && fixed_numbers(values).zip(expected).all(|(v, e)| near(v, e));
    }
    let points = values.as_chunks::<2>().0;
    let last = points.len().saturating_sub(1) as f64;
    // With fewer points the straight lines between them are another curve.
    points.len() >= 256
        && points.iter().enumerate().all(|(index, point)| {
            let x = index as f64 / last;
            let y = if x < 0.04045 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            };
            near(f64::from(u16::from_be_bytes(*point)) / 65535.0, y)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    type Chunk<'a> = (&'a [u8; 4], &'a [u8]);

    /// Image data of one row: no filter, first colour (zlib, stored).
    const FIRST_COLOR: [u8; 13] = [0x78, 1, 1, 2, 0, 0xfd, 0xff, 0, 0, 0, 2, 0, 1];
    /// The same with the second colour.
    const SECOND_COLOR: [u8; 13] = [0x78, 1, 1, 2, 0, 0xfd, 0xff, 0, 1, 0, 3, 0, 2];
    const DATA: Chunk<'static> = (b"IDAT", &FIRST_COLOR);

    /// A PNG of one pixel with 8 bits for each value.
    fn small_png(color_type: u8, chunks: &[Chunk<'_>]) -> Vec<u8> {
        let header = [0, 0, 0, 1, 0, 0, 0, 1, 8, color_type, 0, 0, 0];
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(build_chunk(b"IHDR", &header));
        for (kind, body) in chunks {
            png.extend(build_chunk(kind, body));
        }
        png.extend(build_chunk(b"IEND", b""));
        png
    }

    fn read(chunks: &[Chunk<'_>]) -> DisplayData {
        png_display_data(&small_png(6, chunks)).unwrap()
    }

    /// The only value under `name`.
    fn value(chunks: &[Chunk<'_>], name: &str) -> Option<String> {
        let data = read(chunks);
        let values = data.shown.get(name)?;
        assert_eq!(values.len(), 1, "{data:?}");
        values.first().cloned()
    }

    /// An EXIF block with these entries (tag, format, value).
    fn exif(entries: &[(u16, u16, [u8; 4])]) -> Vec<u8> {
        let mut out = b"MM\0\x2a\0\0\0\x08".to_vec();
        out.extend((entries.len() as u16).to_be_bytes());
        for (tag, format, value) in entries {
            out.extend(tag.to_be_bytes());
            out.extend(format.to_be_bytes());
            out.extend(1u32.to_be_bytes());
            out.extend(value);
        }
        out.extend([0; 4]);
        out
    }

    /// Whether only some viewers use the value under `name`.
    fn is_uncertain(chunks: &[Chunk<'_>], name: &str) -> bool {
        read(chunks).uncertain.contains(name)
    }

    fn rotated(orientation: u8) -> Vec<u8> {
        exif(&[(0x0112, 3, [0, orientation, 0, 0])])
    }

    fn xmp(text: &str) -> Vec<u8> {
        [b"XML:com.adobe.xmp\0\0\0\0\0", text.as_bytes()].concat()
    }

    /// Curves of a profile: parameters of the sRGB formula, its values as a
    /// table, or a power.
    enum Curve {
        Formula,
        Table(usize),
        Power(u16),
    }

    /// A colour profile with three primaries and one curve for all colours.
    fn profile(primaries: &[f64; 9], curve: Curve, extra: Option<&[u8; 4]>) -> Vec<u8> {
        let fixed = |value: f64| ((value * 65536.0).round() as i32).to_be_bytes();
        let curve = match curve {
            Curve::Formula => {
                let mut body = b"para\0\0\0\0\0\x03\0\0".to_vec();
                for value in [2.4, 1.0 / 1.055, 0.055 / 1.055, 1.0 / 12.92, 0.04045] {
                    body.extend(fixed(value));
                }
                body
            }
            Curve::Table(points) => {
                let mut body = b"curv\0\0\0\0".to_vec();
                body.extend((points as u32).to_be_bytes());
                for index in 0..points {
                    let x = index as f64 / (points - 1) as f64;
                    let y = if x < 0.04045 {
                        x / 12.92
                    } else {
                        ((x + 0.055) / 1.055).powf(2.4)
                    };
                    body.extend(((y * 65535.0).round() as u16).to_be_bytes());
                }
                body
            }
            Curve::Power(gamma) => [&b"curv\0\0\0\0\0\0\0\x01"[..], &gamma.to_be_bytes()].concat(),
        };
        let mut tags = vec![(*b"desc", b"desc a name".to_vec())];
        for (name, xyz) in [b"rXYZ", b"gXYZ", b"bXYZ"]
            .into_iter()
            .zip(primaries.chunks(3))
        {
            let numbers: Vec<u8> = xyz.iter().flat_map(|&value| fixed(value)).collect();
            tags.push((*name, [b"XYZ \0\0\0\0", &numbers[..]].concat()));
        }
        for name in [b"rTRC", b"gTRC", b"bTRC"] {
            tags.push((*name, curve.clone()));
        }
        tags.extend(extra.map(|name| (*name, vec![1; 40])));

        let mut out = vec![0; 128];
        out[8] = 4; // version
        out[12..24].copy_from_slice(b"mntrRGB XYZ ");
        out[36..40].copy_from_slice(b"acsp");
        out.extend((tags.len() as u32).to_be_bytes());
        let mut offset = 132 + 12 * tags.len();
        for (name, body) in &tags {
            out.extend(name);
            out.extend((offset as u32).to_be_bytes());
            out.extend((body.len() as u32).to_be_bytes());
            offset += body.len();
        }
        tags.iter().for_each(|(_, body)| out.extend(body));
        let size = out.len() as u32;
        out[..4].copy_from_slice(&size.to_be_bytes());
        out
    }

    /// The body of an iCCP chunk with stored (not compressed) zlib data.
    fn iccp(name: &str, profile: &[u8]) -> Vec<u8> {
        let mut out = [name.as_bytes(), &[0, 0, 0x78, 1]].concat();
        let blocks = profile.chunks(65_535);
        let last = blocks.len() - 1;
        for (index, block) in blocks.enumerate() {
            out.push(u8::from(index == last));
            out.extend((block.len() as u16).to_le_bytes());
            out.extend((!(block.len() as u16)).to_le_bytes());
            out.extend(block);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in profile {
            a = (a + u32::from(byte)) % 65_521;
            b = (b + a) % 65_521;
        }
        out.extend((b << 16 | a).to_be_bytes());
        out
    }

    const SRGB_XYZ: [f64; 9] = PROFILE_PRIMARIES[0].1;
    const P3_XYZ: [f64; 9] = PROFILE_PRIMARIES[1].1;

    /// Tools write these chunks when they save a picture again.
    #[test]
    fn harmless_chunks_are_not_display_data() {
        let primaries = SRGB_PRIMARIES.map(u32::to_be_bytes);
        // The number of the orientation tag, 274 or 0x0112, as other values.
        let tag_number = exif(&[
            (0x010f, 4, [0x01, 0x12, 0x01, 0x12]),
            (0x927c, 7, [0x12, 0x01, 0x12, 0x01]),
            (0xa001, 3, [0x01, 0x12, 0, 0]),
        ]);
        let prose = "<x:xmpmeta><rdf:RDF><rdf:Description dc:title='Orientation: 6' a:b=\"1\">\
             <!-- <tiff:Orientation>6</tiff:Orientation> --><dc:subject>Orientation 6 of \
             tiff:Orientation=&quot;6&quot;</dc:subject><tiff:Orientation> 1 </tiff:Orientation>\
             </rdf:Description></rdf:RDF></x:xmpmeta>";
        let harmless: [Chunk<'_>; 20] = [
            (b"sRGB", &[0]),
            (b"cICP", &[1, 13, 0, 1]),
            (
                b"iCCP",
                &iccp("sRGB", &profile(&SRGB_XYZ, Curve::Formula, None)),
            ),
            (b"gAMA", &45_455u32.to_be_bytes()),
            (b"cHRM", primaries.as_flattened()),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 18, 1]),
            (b"pHYs", &[0, 0, 0, 0, 0, 0, 0, 1, 0]), // no density
            (b"bKGD", &[0; 6]),
            (b"tIME", &[7, 234, 12, 24, 0, 0, 0]),
            (b"tEXt", b"Software\0editor"),
            (b"zTXt", b"Raw profile type iptc\0\0data"),
            (b"iTXt", &xmp("<x:xmpmeta/>")),
            (b"iTXt", &xmp(prose)),
            (b"iTXt", &xmp("<?xpacket?><a tiff:Orientation = '1'/>")),
            (b"iTXt", b"JACS-Signature\0\0\0en\0\0payload"),
            (b"eXIf", &tag_number),
            (b"eXIf", &exif(&[])),
            (b"eXIf", &rotated(1)),
            (b"eXIf", &rotated(0)), // cameras write 0 for unknown
        ];
        let plain = read(&[DATA]);
        assert_eq!((plain.width, plain.height), (1, 1));
        assert!(plain.shown.is_empty() && plain.other.is_empty());
        for chunk in harmless {
            assert_eq!(read(&[chunk, DATA]), plain, "{chunk:02x?}");
        }
    }

    #[test]
    fn data_that_changes_the_display_has_a_name() {
        let density = exif(&[(0x011a, 5, [0, 0, 0, 38]), (0x011b, 5, [0, 0, 0, 46])]);
        let density = [
            &density[..],
            &[0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0, 144, 0, 0, 0, 1],
        ]
        .concat();
        let shown: [(&str, Chunk<'_>); 17] = [
            (COLOR, (b"gAMA", &100_000u32.to_be_bytes())),
            (COLOR, (b"cHRM", &[0; 32])),
            (COLOR, (b"iCCP", b"profile\0\0")),
            (COLOR, (b"cICP", &[9, 16, 0, 1])),
            (COLOR, (b"mDCV", &[1; 24])),
            (COLOR, (b"cLLI", &[1; 8])),
            (COLOR, (b"zTXt", b"Raw profile type icc\0\0")),
            (PIXEL_SHAPE, (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1])),
            (PIXEL_SHAPE, (b"eXIf", &density)),
            (ORIENTATION, (b"eXIf", &rotated(6))),
            (ORIENTATION, (b"eXIf", b"no exif")),
            (ORIENTATION, (b"tEXt", b"Raw profile type exif\0\nexif\n")),
            (ORIENTATION, (b"tEXt", b"raw profile type exif\0\nexif\n")),
            (ORIENTATION, (b"iTXt", &xmp("<a tiff:Orientation=\"6\"/>"))),
            (
                ORIENTATION,
                (b"iTXt", b"XML:com.adobe.xmp\0\x01\0\0\0compressed"),
            ),
            (ORIENTATION, (b"zTXt", b"XML:com.adobe.xmp\0\0compressed")),
            ("chunk:iDOT", (b"iDOT", &[0; 28])),
        ];
        for (name, chunk) in shown {
            assert!(value(&[chunk, DATA], name).is_some(), "{chunk:02x?}");
        }
        // The same ratio, also after rounding.
        let densities: [Chunk<'_>; 3] = [
            (b"eXIf", &density),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1]),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 37, 1]),
        ];
        for chunk in densities {
            assert_eq!(value(&[chunk, DATA], PIXEL_SHAPE).unwrap(), "2.00e0");
        }

        // Viewers ignore what they do not know, and what follows the picture.
        let other = read(&[(b"caBX", b"manifest"), DATA]);
        assert!(other.shown.is_empty());
        assert!(other.other.iter().eq(["chunk:caBX"]));
        let longer = [&small_png(6, &[DATA]), &b"another file"[..]].concat();
        let longer = png_display_data(&longer).unwrap();
        assert!(longer.shown.is_empty());
        assert!(longer.other.iter().eq(["trailing_data"]));
    }

    /// A value that viewers assume anyway counts next to another one: which of
    /// the two they use differs.
    #[test]
    fn a_default_next_to_another_value_is_kept() {
        let wide = iccp("P3", &profile(&P3_XYZ, Curve::Formula, None));
        let both = read(&[(b"iCCP", &wide), (b"sRGB", &[0]), DATA]);
        assert!(both.shown[COLOR].iter().eq([DISPLAY_P3, SRGB]));
        let packet = xmp("<a tiff:Orientation='6'/>");
        let both = read(&[(b"eXIf", &rotated(1)), (b"iTXt", &packet), DATA]);
        assert!(both.shown[ORIENTATION].iter().eq(["1", "6"]));
    }

    /// Decoders show these files in different ways.
    #[test]
    fn a_file_without_one_clear_picture_is_refused() {
        let read = |color_type, chunks: &[Chunk<'_>]| {
            png_display_data(&small_png(color_type, chunks)).map_err(|e| e.to_string())
        };
        let palette: Chunk<'_> = (b"PLTE", &[1, 2, 3, 4, 5, 6]);

        read(3, &[palette, (b"tRNS", &[0]), DATA, (b"IDAT", b"")]).unwrap();
        read(3, &[palette, (b"tRNS", &[0, 9]), DATA]).unwrap();
        for (name, color_type, chunks) in [
            // Repeated, in the wrong place, or too long.
            ("PLTE", 3, &[palette, palette, DATA][..]),
            (
                "tRNS",
                3,
                &[palette, (b"tRNS", &[0]), (b"tRNS", &[0]), DATA],
            ),
            ("tRNS", 3, &[palette, DATA, (b"tRNS", &[0])]),
            ("tRNS", 3, &[(b"tRNS", &[0]), palette, DATA]),
            ("tRNS", 3, &[palette, (b"tRNS", &[0; 3]), DATA]),
            ("sRGB", 6, &[(b"sRGB", &[0]), (b"sRGB", &[0]), DATA]),
            ("eXIf", 6, &[(b"eXIf", &[]), DATA, (b"eXIf", &[])]),
            // Many viewers leave out a colour chunk after the palette or the data.
            ("iCCP", 2, &[palette, (b"iCCP", b"a\0\0"), DATA]),
            ("cICP", 2, &[palette, (b"cICP", &[12, 13, 0, 1]), DATA]),
            ("sRGB", 2, &[palette, (b"sRGB", &[0]), DATA]),
            ("gAMA", 2, &[palette, (b"gAMA", &[0; 4]), DATA]),
            ("cHRM", 2, &[palette, (b"cHRM", &[0; 32]), DATA]),
            ("mDCV", 2, &[palette, (b"mDCV", &[0; 24]), DATA]),
            ("cLLI", 2, &[palette, (b"cLLI", &[0; 8]), DATA]),
            ("iCCP", 2, &[DATA, (b"iCCP", b"a\0\0")]),
            ("gAMA", 2, &[DATA, (b"gAMA", &[0; 4])]),
            ("pHYs", 2, &[DATA, (b"pHYs", &[0; 9])]),
            ("iDOT", 2, &[DATA, (b"iDOT", &[0; 28])]),
            ("IHDR", 6, &[(b"IHDR", &[0; 13]), DATA]),
            ("IDAT", 6, &[DATA, (b"tEXt", b""), DATA]),
            // The picture has no palette.
            ("tRNS", 2, &[(b"tRNS", &[0, 1, 0, 2, 0, 3]), DATA]),
            ("tRNS", 0, &[(b"tRNS", &[0, 1]), DATA]),
            // Animation.
            ("acTL", 6, &[(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]), DATA]),
            ("fcTL", 6, &[(b"fcTL", &[0; 26]), DATA]),
            ("fdAT", 6, &[DATA, (b"fdAT", &[0; 4])]),
            // Not known, and needed to show the picture.
            ("CgBI", 6, &[(b"CgBI", &[0; 4]), DATA]),
            ("a\nbc", 6, &[(b"a\nbc", b""), DATA]),
        ] {
            let error = read(color_type, chunks).expect_err(name);
            assert!(error.contains(&format!("'{name}'")), "{name}: {error}");
        }
        // The usual order.
        let density: Chunk<'_> = (b"pHYs", &[0; 9]);
        let given: &[Chunk<'_>] = &[(b"gAMA", &SRGB_GAMMA), palette, density, DATA];
        read(2, given).unwrap();
        // A pixel with the second colour of a palette with two or one.
        let second: Chunk<'_> = (b"IDAT", &SECOND_COLOR);
        read(3, &[palette, second]).unwrap();
        assert!(read(3, &[(b"PLTE", &[1, 2, 3]), second]).is_err());
        assert!(read(3, &[(b"PLTE", b""), DATA]).is_err());

        // A wrong checksum.
        let mut png = small_png(3, &[palette, (b"tRNS", &[0]), DATA]);
        let clear = png.windows(4).position(|kind| kind == b"tRNS").unwrap();
        png[clear + 5] ^= 1;
        assert!(png_display_data(&png).is_err());
        // Data in the last chunk.
        let end = build_chunk(b"IEND", b"");
        let png = small_png(6, &[DATA]);
        let png = [&png[..png.len() - end.len()], &build_chunk(b"IEND", b"x")].concat();
        assert!(png_display_data(&png).is_err());
    }

    /// Viewers differ in what they read, so such a value does not stand for the one
    /// that was signed.
    #[test]
    fn values_that_only_some_viewers_use_are_uncertain() {
        let usual = rotated(6);
        let long = exif(&[(0x0112, 4, [0, 0, 0, 6])]);
        let mut twice = rotated(6);
        twice[17] = 2; // values
        let packet = xmp("<a tiff:Orientation='6'/>");
        let wide = P3_PRIMARIES.map(u32::to_be_bytes);
        let wide: Chunk<'_> = (b"cHRM", wide.as_flattened());
        let gamma: Chunk<'_> = (b"gAMA", &SRGB_GAMMA);
        let resolution = exif(&[(0x011a, 5, [0, 0, 0, 38]), (0x011b, 5, [0, 0, 0, 46])]);
        let ratio = [0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0, 144, 0, 0, 0, 1];
        let resolution = [&resolution[..], &ratio].concat();
        let density: Chunk<'_> = (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1]);
        for (name, uncertain, chunks) in [
            (ORIENTATION, false, &[(b"eXIf", &usual[..]), DATA][..]),
            (ORIENTATION, true, &[DATA, (b"eXIf", &usual)]),
            (ORIENTATION, true, &[(b"eXIf", &long), DATA]),
            (ORIENTATION, true, &[(b"eXIf", &twice), DATA]),
            (
                ORIENTATION,
                true,
                &[(b"eXIf", &[b"Exif\0\0", &usual[..]].concat()), DATA],
            ),
            (ORIENTATION, true, &[(b"iTXt", &packet), DATA]),
            (
                ORIENTATION,
                false,
                &[(b"eXIf", &usual), DATA, (b"iTXt", &packet)],
            ),
            (COLOR, false, &[gamma, wide, DATA]),
            (COLOR, true, &[wide, DATA]),
            (PIXEL_SHAPE, true, &[(b"eXIf", &resolution), DATA]),
            (PIXEL_SHAPE, false, &[density, (b"eXIf", &resolution), DATA]),
        ] {
            assert!(value(chunks, name).is_some(), "{chunks:02x?}");
            assert_eq!(is_uncertain(chunks, name), uncertain, "{chunks:02x?}");
        }
        // A profile for colours in a picture that is stored in grey.
        let wide = iccp("P3", &profile(&P3_XYZ, Curve::Formula, None));
        for color in [(b"iCCP", &wide[..]), (b"cICP", &[9, 16, 0, 1])] {
            for (color_type, uncertain) in [(0, true), (4, true), (2, false), (6, false)] {
                let data = png_display_data(&small_png(color_type, &[color, DATA])).unwrap();
                assert!(data.shown.contains_key(COLOR));
                assert_eq!(data.uncertain.contains(COLOR), uncertain, "{color_type}");
            }
        }
        // Nothing to show, wherever it is.
        let upright = read(&[DATA, (b"eXIf", &rotated(1))]);
        assert_eq!(upright, read(&[DATA]));
    }

    #[test]
    fn values_that_are_only_compared_are_short_and_different() {
        for (bytes, text) in [
            (&b""[..], ""),
            (&[0xfb], "-w"),
            (&[0xfb, 0xff], "-_8"),
            (&[0xfb, 0xff, 0xbf], "-_-_"),
            (b"hello", "aGVsbG8"),
        ] {
            assert_eq!(base64url(bytes), text);
        }
        assert_eq!(digest("gAMA", &[0, 1, 0x86, 0xa0]), "gAMA:AAGGoA");
        // As long as a hash, so it could be one.
        let (long, longer) = (digest("cHRM", &[1; 32]), digest("cHRM", &[1; 33]));
        assert_eq!((long.len(), longer.len()), (5 + 43, 5 + 43));
        assert_ne!(long, digest("cHRM", &sha256_bytes(&[1; 32])));
        assert!(digest("cHRM", &[1; 31]).len() < long.len());
    }

    /// The time grows with the size of the file, not with its square.
    #[test]
    fn a_file_of_many_chunks_is_read_quickly() {
        let start = std::time::Instant::now();
        for (chunk, names) in [(b"tEXt", 0), (b"IDAT", 0), (b"abCd", 1)] {
            let mut chunks = vec![(b"tEXt", &b""[..]); 150_000];
            chunks.extend(vec![(chunk, &b""[..]); 150_000]);
            assert_eq!(read(&chunks).other.len(), names);
        }
        let names: Vec<[u8; 4]> = (0..2000u32)
            .map(|n| [97, 97, 65 + (n / 26 % 26) as u8, 97 + (n % 26) as u8])
            .collect();
        let chunks: Vec<_> = names.iter().map(|name| (name, &b""[..])).collect();
        assert_eq!(read(&chunks).other.len(), MAX_OTHER_NAMES);
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn exif_orientation_is_read_from_the_main_directory() {
        let of = |body: &[u8]| {
            let mut data = DisplayData::default();
            let mut some = DisplayData::default();
            let whole = read_exif(body, &mut data, &mut some).is_some();
            data.add(some);
            let values = data.shown.remove(ORIENTATION).unwrap_or_default();
            (whole, values.into_iter().collect::<Vec<_>>().join(" "))
        };
        for orientation in 1..=8 {
            let expected = (true, orientation.to_string());
            assert_eq!(of(&rotated(orientation)), expected);
            let little_endian = [
                b"II\x2a\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0",
                &[orientation, 0, 0, 0, 0, 0, 0, 0][..],
            ];
            assert_eq!(of(&little_endian.concat()), expected);
        }
        let long = exif(&[(0x0112, 4, [0, 0, 0, 6])]);
        assert_eq!(of(&long), (true, "6".to_string()));
        assert_eq!(of(&[b"Exif\0\0", &long[..]].concat()).1, "6");
        let two = exif(&[(0x0112, 3, [0, 1, 0, 0]), (0x0112, 3, [0, 6, 0, 0])]);
        assert_eq!(of(&two).1, "1 6");

        // The second directory describes the thumbnail.
        let mut thumbnail = exif(&[(0x010f, 3, [0; 4])]);
        let end = thumbnail.len() as u8;
        *thumbnail.last_mut().unwrap() = end;
        thumbnail.extend(&rotated(6)[8..]);
        assert_eq!(of(&thumbnail), (true, String::new()));

        // Broken blocks. None of them makes the reader panic or loop.
        for body in [
            &b""[..],
            b"MM\0*",
            b"MM\0*\xff\xff\xff\xff",
            b"MM\0*\0\0\0\x08\xff\xff",
        ] {
            assert!(!of(body).0, "{body:02x?}");
        }
        let text = exif(&[(0x0112, 2, *b"6\0\0\0")]);
        assert!(!of(&text).0);
        let sample = exif(&[
            (0x0112, 3, [0, 6, 0, 0]),
            (0x011a, 5, [0xff; 4]),
            (0x011b, 5, [0, 0, 0, 40]),
        ]);
        for length in 0..sample.len() {
            of(&sample[..length]);
            for byte in [0, 0xff] {
                let mut altered = sample.clone();
                altered[length] = byte;
                of(&altered);
            }
        }
    }

    #[test]
    fn xmp_orientation_is_read_as_xml() {
        let of = |text: &str| {
            let values = xmp_orientations(text)?;
            Some(values.into_iter().collect::<Vec<_>>().join(" "))
        };
        for (text, expected) in [
            ("", ""),
            ("no xml", ""),
            ("<a><b tiff:Orientation='3'/></a>", "3"),
            ("<a x='>' tiff:Orientation\n=\n\" 8 \">", "8"),
            ("<Orientation>5</Orientation>", "5"),
            ("<t:Orientation\n>\n6\n</t:Orientation>", "6"),
            ("<t:Orientation x='1'>6<!-- -->1</t:Orientation>", "6"),
            ("<a o:Orientation='2'/><b p:Orientation='7'/>", "2 7"),
            // Not a plain number.
            ("<a tiff:Orientation='&#54;'/>", UNREADABLE),
            ("<t:Orientation><![CDATA[6]]></t:Orientation>", UNREADABLE),
            (
                "<t:Orientation><rdf:value>6</rdf:value></t:Orientation>",
                UNREADABLE,
            ),
            ("<t:Orientation/>", UNREADABLE),
            // Another property, or no property.
            (
                "<a t:Orientations='6' Orientation:b='6' t='Orientation=6'/>",
                "",
            ),
            (
                "<![CDATA[<a t:Orientation='6'/>]]><?t Orientation='6'?>",
                "",
            ),
        ] {
            assert_eq!(of(text).as_deref(), Some(expected), "{text}");
        }
        for broken in [
            "<a",
            "<a b",
            "<a b>c='6'",
            "<a b=6>",
            "<a b='6>",
            "<!-- never closed",
            "<!DOCTYPE a [<!ENTITY b '6'>]><a/>",
            "<\0a\0/\0>\0",
        ] {
            assert_eq!(of(broken), None, "{broken}");
        }
        // The time grows with the length of the text.
        let start = std::time::Instant::now();
        for text in ["<a ", "<a b='", "<Orientation>", "<!--", "<a/>", "</"] {
            of(&text.repeat(1_000_000));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
    }

    /// Tools write the same colours with another name, order or curve.
    #[test]
    fn the_same_colours_have_one_name() {
        let color = |profile: &[u8]| value(&[(b"iCCP", &iccp("a", profile)), DATA], COLOR);
        for curve in [Curve::Formula, Curve::Table(1024), Curve::Table(4096)] {
            assert_eq!(color(&profile(&SRGB_XYZ, curve, None)), None);
        }
        for (curve, note) in [(Curve::Formula, b"cprt"), (Curve::Table(1024), b"vcgt")] {
            let color = color(&profile(&P3_XYZ, curve, Some(note)));
            assert_eq!(color.as_deref(), Some(DISPLAY_P3));
        }
        let primaries = P3_PRIMARIES.map(u32::to_be_bytes);
        let p3: [Chunk<'_>; 2] = [
            (b"cICP", &[12, 13, 0, 1]),
            (b"cHRM", primaries.as_flattened()),
        ];
        for chunk in p3 {
            let color = value(&[chunk, (b"gAMA", &SRGB_GAMMA), DATA], COLOR);
            assert_eq!(color.as_deref(), Some(DISPLAY_P3));
        }
        let limited_range = value(&[(b"cICP", &[12, 13, 0, 0]), DATA], COLOR);
        assert_ne!(limited_range.as_deref(), Some(DISPLAY_P3));

        // Other primaries, curves or tables are other colours.
        let mut redder = SRGB_XYZ;
        redder[0] += 0.002;
        let others = [
            profile(&redder, Curve::Formula, None),
            profile(&SRGB_XYZ, Curve::Power(0x0233), None),
            profile(&SRGB_XYZ, Curve::Power(0x0100), None),
            profile(&SRGB_XYZ, Curve::Table(2), None),
            profile(&SRGB_XYZ, Curve::Formula, Some(b"A2B0")),
            profile(&SRGB_XYZ, Curve::Formula, Some(b"rTRC")),
            profile(&SRGB_XYZ, Curve::Formula, Some(b"cicp")),
        ];
        let names: BTreeSet<_> = others.iter().map(|profile| color(profile)).collect();
        assert_eq!(names.len(), others.len(), "{names:?}");
        assert!(!names.contains(&None));

        // The name of a profile and its notes are no colours.
        let same = |name, extra| {
            let profile = profile(&redder, Curve::Power(0x0233), extra);
            value(&[(b"iCCP", &iccp(name, &profile)), DATA], COLOR)
        };
        assert_eq!(same("a", None), same("another name", Some(b"cprt")));
    }

    /// Viewers leave out a profile with a broken header, so it does not have the
    /// colours that its tables say.
    #[test]
    fn a_profile_that_viewers_refuse_has_other_colours() {
        let color = |profile: &[u8]| value(&[(b"iCCP", &iccp("a", profile)), DATA], COLOR);
        let sample = profile(&P3_XYZ, Curve::Formula, None);
        assert_eq!(color(&sample).as_deref(), Some(DISPLAY_P3));
        let longer = [&sample[..], &[0; 4]].concat();
        assert_eq!(color(&longer).as_deref(), Some(DISPLAY_P3));
        // Size, version, class, file mark and rendering intent.
        for (at, value) in [
            (2, 0xff),
            (3, 0x80),
            (8, 3),
            (8, 0),
            (12, 0),
            (36, 0),
            (64, 1),
        ] {
            let mut broken = sample.clone();
            broken[at] = value;
            assert_eq!(color(&broken), Some(digest("iCCP", &broken)), "{at}");
        }
    }

    #[test]
    fn a_broken_or_huge_profile_is_compared_and_not_read() {
        let sample = profile(&SRGB_XYZ, Curve::Formula, None);
        for length in 0..sample.len() {
            matrix_profile_color(&sample[..length]);
            for byte in [0, 0x7f, 0xff] {
                let mut altered = sample.clone();
                altered[length] = byte;
                matrix_profile_color(&altered);
            }
        }
        let mut huge = sample;
        huge.resize(MAX_PROFILE_BYTES + 1, 0);
        let body = iccp("a", &huge);
        assert_eq!(inflate_profile(&build_chunk(b"iCCP", &body)), None);
        let color = value(&[(b"iCCP", &body), DATA], COLOR);
        assert_eq!(color, Some(digest("iCCP", &body)));
    }

    /// A robust-signed file looks like the given one, and holds no other
    /// metadata of it.
    #[test]
    fn robust_signing_keeps_colours_orientation_and_pixel_shape() {
        let picture = image::RgbImage::from_fn(40, 30, |x, y| image::Rgb([x as u8, y as u8, 9]));
        let mut plain = std::io::Cursor::new(Vec::new());
        picture
            .write_to(&mut plain, image::ImageFormat::Png)
            .unwrap();
        let plain = plain.into_inner();
        let wide = iccp("P3", &profile(&P3_XYZ, Curve::Formula, None));
        let mut camera = rotated(6);
        camera.extend(b"Camera, place and time");
        let given: [Chunk<'_>; 9] = [
            (b"tEXt", b"Comment\0text"),
            (b"iCCP", &wide),
            (b"sRGB", &[0]),
            (b"gAMA", &50_000u32.to_be_bytes()),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1]),
            (b"caBX", b"manifest"),
            (b"eXIf", &camera),
            (b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
            (b"iTXt", &xmp("<a/>")),
        ];
        let chunks: Vec<u8> = given.iter().flat_map(|(k, b)| build_chunk(k, b)).collect();
        let input = [&plain[..33], &chunks, &plain[33..], b"trailing"].concat();

        let signed = crate::robust::embed_lsb_png(&input, "payload").unwrap();
        let payload = crate::robust::extract_lsb_png(&signed).unwrap();
        assert_eq!(payload.as_deref(), Some("payload"));
        let shown = png_display_data(&signed).unwrap();
        assert_eq!(shown, robust_png_display_data(&input).unwrap());
        assert_eq!((shown.width, shown.height), (40, 30));
        assert!(shown.shown[COLOR].contains(DISPLAY_P3));
        assert!(shown.shown[ORIENTATION].iter().eq(["6"]));
        assert!(shown.shown[PIXEL_SHAPE].iter().eq(["2.00e0"]));
        assert!(shown.other.is_empty());
        for (gone, kept) in [("Camera", "iCCP"), ("Comment", "eXIf"), ("caBX", "gAMA")] {
            let has = |text: &str| {
                signed
                    .windows(text.len())
                    .any(|part| part == text.as_bytes())
            };
            assert!(!has(gone) && has(kept), "{gone} {kept}");
        }

        // The hash is the one that version 0.17.0 calculates.
        let hash = crate::robust::canonical_hash_robust_png;
        assert_eq!(hash(&signed).unwrap(), hash(&plain).unwrap());
        // Signing the signed file again changes nothing more.
        assert_eq!(kept_chunks(&signed).unwrap(), kept_chunks(&input).unwrap());
    }

    /// Whatever the given file has, viewers show all that the signed file states.
    #[test]
    fn robust_signing_writes_no_uncertain_display_data() {
        let picture = image::RgbImage::from_pixel(16, 16, image::Rgb([1, 2, 3]));
        let mut plain = std::io::Cursor::new(Vec::new());
        picture
            .write_to(&mut plain, image::ImageFormat::Png)
            .unwrap();
        let plain = plain.into_inner();
        let data = plain.windows(4).position(|kind| kind == b"IDAT").unwrap() - 4;
        let end = plain.len() - 12;

        let wide = iccp("P3", &profile(&P3_XYZ, Curve::Formula, None));
        let primaries = P3_PRIMARIES.map(u32::to_be_bytes);
        let (turned, long) = (rotated(6), exif(&[(0x0112, 4, [0, 0, 0, 6])]));
        let packet = xmp("<a tiff:Orientation='6'/>");
        let chunks: [Chunk<'_>; 12] = [
            (b"PLTE", &[1, 2, 3]),
            (b"iCCP", &wide),
            (b"iCCP", b"broken"),
            (b"cHRM", primaries.as_flattened()),
            (b"cHRM", &[1; 32]),
            (b"gAMA", &[0, 0, 1, 0]),
            (b"cICP", &[12, 13, 0, 1]),
            (b"pHYs", &[0, 0, 0, 1, 0, 0, 0, 2, 0]),
            (b"pHYs", &[0, 0, 0, 1, 0, 0, 0, 2, 9]),
            (b"eXIf", &turned),
            (b"eXIf", &long),
            (b"iTXt", &packet),
        ];
        let written = chunks.map(|(kind, body)| build_chunk(kind, body));
        let mut kept = BTreeSet::new();
        // Two chunks before the image data and one after it.
        for (first, second, last) in (0..12 * 12 * 12).map(|n| (n % 12, n / 12 % 12, n / 144)) {
            let input = [
                &plain[..data],
                &written[first],
                &written[second],
                &plain[data..end],
                &written[last],
                &plain[end..],
            ]
            .concat();
            // The decoder accepts one palette, and only before the image data.
            if first == second && first == 0 || last == 0 {
                continue;
            }
            let signed = crate::robust::embed_lsb_png(&input, "payload").unwrap();
            let shown = png_display_data(&signed).unwrap();
            assert_eq!(shown, robust_png_display_data(&input).unwrap());
            assert!(shown.uncertain.is_empty() && shown.other.is_empty());
            kept.extend(shown.shown.into_keys());
        }
        assert!(kept.iter().eq([COLOR, ORIENTATION, PIXEL_SHAPE]));

        // A chunk that comes too late has no effect, also in the signed file.
        let late = |before: &[usize], after: &[usize]| {
            let chunks = |list: &[usize]| list.iter().flat_map(|&i| written[i].clone()).collect();
            let (before, after): (Vec<u8>, Vec<u8>) = (chunks(before), chunks(after));
            let parts = [
                &plain[..data],
                &before,
                &plain[data..end],
                &after,
                &plain[end..],
            ];
            kept_chunks(&parts.concat()).unwrap()
        };
        assert_eq!(late(&[0, 1], &[5, 7, 9]), b"");
        assert_eq!(late(&[1, 0], &[]), written[1]);
    }

    /// Other programs change them when they save a picture again. AppKit writes a
    /// gamma of 2.2, and ffmpeg names another gamma, so the signed file must not
    /// have them. Together with other colours they are kept.
    #[test]
    fn robust_signing_leaves_out_chunks_that_only_say_srgb() {
        let [narrow, wide] = [SRGB_PRIMARIES, P3_PRIMARIES].map(|xy| xy.map(u32::to_be_bytes));
        let name: Chunk<'_> = (b"sRGB", &[0]);
        let gamma: Chunk<'_> = (b"gAMA", &SRGB_GAMMA);
        let narrow: Chunk<'_> = (b"cHRM", narrow.as_flattened());
        let wide: Chunk<'_> = (b"cHRM", wide.as_flattened());
        for (chunks, count) in [
            (&[name, DATA][..], 0),
            (&[gamma, DATA], 0),
            (&[name, gamma, narrow, DATA], 0),
            (&[gamma, wide, DATA], 2),
            (&[(b"gAMA", &[0, 1, 0x86, 0xa0]), narrow, DATA], 2),
            (&[(b"cICP", &[12, 13, 0, 1]), name, DATA], 2),
        ] {
            let kept = kept_chunks(&small_png(6, chunks)).unwrap();
            let expected: Vec<u8> = chunks[..count]
                .iter()
                .flat_map(|(kind, body)| build_chunk(kind, body))
                .collect();
            assert_eq!(kept, expected, "{chunks:02x?}");
        }
    }

    /// The signed picture is stored in colour. A profile for grey is wrong there.
    #[test]
    fn robust_signing_leaves_out_a_profile_for_grey() {
        let grey = small_png(0, &[(b"iCCP", b"grey\0\0"), (b"gAMA", &[0, 0, 1, 1]), DATA]);
        let gamma = build_chunk(b"gAMA", &[0, 0, 1, 1]);
        assert_eq!(kept_chunks(&grey).unwrap(), gamma);
    }
}
