//! Covers and screenshots of listed plugins: `media.json` beside the index, signed by
//! the marketplace's key (`package::media`), and the image files beside each package.
//!
//! The index never carries media: browsers read index formats 1 and 2 strictly, and a
//! field they do not know would make them refuse the whole marketplace. A reader that
//! does not know `media.json` never fetches it. Each entry names the package it belongs
//! to (id, version and SHA-256), so media follow the package: listing a new version
//! drops the earlier version's media unless new ones come with it.
//!
//! The images come from plugin authors and are hostile input: each is read with its
//! role's byte limit, must be a PNG, JPEG or WebP under a matching extension, and its
//! dimensions are read from its own headers and held to the role's rules before
//! anything is signed.

use crate::read_bounded;
use crate::remote::{Fetch, download};
use package::index::{self, Entry, Index, PACKAGES_DIR, Packages};
use package::key::{PublicKey, SIGNATURE_LEN};
use package::media::{
    self, Image, ImageType, MAX_MEDIA, MAX_SCREENSHOTS, MEDIA_FILE, MEDIA_SIGNATURE_FILE, Media,
    Role, Screenshot,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Largest listing file read, in bytes; real ones are a few hundred.
const MAX_LISTING: usize = 16 * 1024;

/// The images a listing file names, read and checked, with their bytes.
pub(crate) struct Listing {
    pub cover: Option<(Image, Vec<u8>)>,
    pub screenshots: Vec<(Screenshot, Vec<u8>)>,
}

mod raw {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Listing {
        pub cover: Option<String>,
        #[serde(default)]
        pub screenshots: Vec<Shot>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Shot {
        pub file: String,
        pub caption: String,
    }
}

/// Reads the listing file at `path` (TOML: `cover = "<file>"` and `[[screenshots]]`
/// with `file` and `caption`, file names relative to the listing file's directory) and
/// every image it names, each checked for its role ([`read_image`]).
pub(crate) fn read_listing(path: &Path) -> Result<Listing, String> {
    let bytes = read_bounded(path, MAX_LISTING)?;
    let fail = |why: String| format!("{}: {why}", path.display());
    let text = std::str::from_utf8(&bytes).map_err(|_| fail("is not UTF-8".to_string()))?;
    let raw: raw::Listing =
        toml::from_str(text).map_err(|e| fail(format!("is not a valid file: {}", e.message())))?;
    if raw.screenshots.len() > MAX_SCREENSHOTS {
        return Err(fail(format!(
            "names {} screenshots; at most {MAX_SCREENSHOTS} are shown",
            raw.screenshots.len()
        )));
    }
    if raw.cover.is_none() && raw.screenshots.is_empty() {
        return Err(fail("names neither a cover nor a screenshot".to_string()));
    }
    let base = path.parent().unwrap_or(Path::new("."));
    let cover = raw
        .cover
        .map(|file| read_image(&base.join(file), Role::Cover))
        .transpose()?;
    let mut screenshots = Vec::new();
    for shot in raw.screenshots {
        let image_path = base.join(&shot.file);
        media::check_caption(&shot.caption)
            .map_err(|why| format!("{}: {why}", image_path.display()))?;
        let (image, bytes) = read_image(&image_path, Role::Screenshot)?;
        screenshots.push((
            Screenshot {
                image,
                caption: shot.caption,
            },
            bytes,
        ));
    }
    Ok(Listing { cover, screenshots })
}

/// Reads the image at `path` for `role`: at most the role's byte limit, a PNG, JPEG or
/// WebP whose extension names the type its bytes are, with dimensions the role allows.
pub(crate) fn read_image(path: &Path, role: Role) -> Result<(Image, Vec<u8>), String> {
    let named = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(ImageType::from_file_name)
        .ok_or_else(|| {
            format!(
                "{} is not a .png, .jpg, .jpeg or .webp file; covers and screenshots are \
                 PNG, JPEG or WebP images",
                path.display()
            )
        })?;
    let max = usize::try_from(role.max_bytes()).unwrap_or(usize::MAX);
    let bytes = read_bounded(path, max)?;
    let image = media::inspect(&bytes, role).map_err(|why| format!("{}: {why}", path.display()))?;
    if image.kind != named {
        return Err(format!(
            "{} is a {} image named as a {}; give it the extension of its type",
            path.display(),
            image.kind.name(),
            named.name()
        ));
    }
    Ok((image, bytes))
}

/// The media entry for the listed package `entry` from `listing`, and the files to
/// put beside the package, by the names readers derive.
pub(crate) fn prepare(listing: Listing, entry: &Entry) -> (media::Entry, Vec<(String, Vec<u8>)>) {
    let mut files = Vec::new();
    let cover = listing.cover.map(|(image, bytes)| {
        files.push((
            media::cover_file(&entry.id, &entry.version, image.kind),
            bytes,
        ));
        image
    });
    let mut screenshots = Vec::new();
    for (n, (shot, bytes)) in listing.screenshots.into_iter().enumerate() {
        files.push((
            media::screenshot_file(&entry.id, &entry.version, n + 1, shot.image.kind),
            bytes,
        ));
        screenshots.push(shot);
    }
    let media_entry = media::Entry {
        id: entry.id.clone(),
        version: entry.version.clone(),
        package_sha256: entry.sha256,
        cover,
        screenshots,
    };
    (media_entry, files)
}

/// Every image of `entry` with its role and file name, in the order readers show them.
pub(crate) fn files_of(entry: &media::Entry) -> Vec<(String, Role, &Image)> {
    let mut out = Vec::new();
    if let Some(cover) = &entry.cover {
        out.push((
            media::cover_file(&entry.id, &entry.version, cover.kind),
            Role::Cover,
            cover,
        ));
    }
    for (n, shot) in entry.screenshots.iter().enumerate() {
        out.push((
            media::screenshot_file(&entry.id, &entry.version, n + 1, shot.image.kind),
            Role::Screenshot,
            &shot.image,
        ));
    }
    out
}

/// The media file of the marketplace in `dir`, opened with `key` (the index's key):
/// `None` when it has none. A media file without its signature, or the reverse, is an
/// error.
pub(crate) fn read_media(dir: &Path, key: &PublicKey) -> Result<Option<Media>, String> {
    let file = dir.join(MEDIA_FILE);
    let signature = dir.join(MEDIA_SIGNATURE_FILE);
    match (
        std::fs::symlink_metadata(&file).is_ok(),
        std::fs::symlink_metadata(&signature).is_ok(),
    ) {
        (false, false) => return Ok(None),
        (true, true) => {}
        (true, false) => return Err(format!("{} has no signature", file.display())),
        (false, true) => return Err(format!("{} signs no media file", signature.display())),
    }
    let bytes = read_bounded(&file, MAX_MEDIA)?;
    let signature = read_bounded(&signature, SIGNATURE_LEN)?;
    media::open(&bytes, &signature, key)
        .map(Some)
        .map_err(|why| format!("{}: {why}", file.display()))
}

/// The bytes of `media` for `media.json`, refused unless the parser readers use
/// accepts them.
pub(crate) fn to_checked_json(media: &Media) -> Result<Vec<u8>, String> {
    let bytes = media.to_json();
    media::parse(&bytes).map_err(|why| format!("the new media file is refused: {why}"))?;
    Ok(bytes)
}

/// Paths under the packages directory that `media` lists for packages `index` lists,
/// for the check of unlisted files.
pub(crate) fn listed_paths(index: &Index, media: Option<&Media>) -> Vec<String> {
    let Some(media) = media else {
        return Vec::new();
    };
    index
        .plugins
        .iter()
        .filter_map(|entry| media.entry_for(entry))
        .flat_map(|m| {
            files_of(m)
                .into_iter()
                .map(|(file, _, _)| format!("{PACKAGES_DIR}/{}/{file}", m.id))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What is wrong with `media` against `index`, as messages: entries for no listed
/// package, and, with packages in the tree, every image file checked against its pin.
pub(crate) fn problems(dir: &Path, index: &Index, media: &Media) -> Vec<String> {
    let mut problems = stale(index, media);
    if index.packages == Packages::Tree {
        for entry in index.plugins.iter().filter_map(|e| media.entry_for(e)) {
            for (file, role, image) in files_of(entry) {
                let path = dir.join(PACKAGES_DIR).join(&entry.id).join(&file);
                let max = usize::try_from(role.max_bytes()).unwrap_or(usize::MAX);
                let result = read_bounded(&path, max).and_then(|bytes| {
                    media::check_image(image, role, &bytes).map_err(|why| why.to_string())
                });
                if let Err(why) = result {
                    problems.push(format!("{} {}: {file}: {why}", entry.id, entry.version));
                }
            }
        }
    }
    problems
}

/// Entries of `media` that match no package `index` lists.
fn stale(index: &Index, media: &Media) -> Vec<String> {
    media
        .plugins
        .iter()
        .filter(|m| {
            !index
                .plugins
                .iter()
                .any(|e| e.id == m.id && e.version == m.version && e.sha256 == m.package_sha256)
        })
        .map(|m| {
            format!(
                "{} lists media for {} {}, which is not the listed package; remove them with \
                 marketmaker media remove",
                MEDIA_FILE, m.id, m.version
            )
        })
        .collect()
}

/// Every image of `media` for packages `index` lists, downloaded from the address
/// readers derive in the marketplace at `base` and checked against its pin, as
/// messages; and the number of images checked.
pub(crate) fn remote_problems(
    base: &str,
    index: &Index,
    media: &Media,
    fetch: &dyn Fetch,
) -> (Vec<String>, usize) {
    let mut problems = Vec::new();
    let mut checked = 0;
    for entry in index.plugins.iter().filter_map(|e| media.entry_for(e)) {
        for (file, role, image) in files_of(entry) {
            checked += 1;
            let result = media::media_url(base, index.packages, &entry.id, &entry.version, &file)
                .map_err(|why| why.to_string())
                .and_then(|url| {
                    let bytes = download(fetch, &url, role.max_bytes())?;
                    media::check_image(image, role, &bytes).map_err(|why| format!("{url}: {why}"))
                });
            if let Err(why) = result {
                problems.push(format!("{} {}: {file}: {why}", entry.id, entry.version));
            }
        }
    }
    (problems, checked)
}

/// Where the files beside the package of `entry` go: its directory in the tree, or
/// `<upload>/<tag>/` for GitHub releases.
pub(crate) fn target_dir(
    dir: &Path,
    packages: Packages,
    entry: &Entry,
    upload: Option<&Path>,
) -> PathBuf {
    match packages {
        Packages::Tree => dir.join(PACKAGES_DIR).join(&entry.id),
        Packages::GithubReleases => upload
            .map(Path::to_path_buf)
            .unwrap_or_else(|| dir.join(crate::marketplace::UPLOAD_DIR))
            .join(index::release_tag(&entry.id, &entry.version)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::remote::Answer;
    use package::key::SigningKey;
    use package::version::Version;
    use std::collections::HashMap;

    /// CRC-32 as PNG uses it.
    fn crc32(parts: &[&[u8]]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for byte in parts.iter().flat_map(|p| p.iter()) {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// A PNG of `width` by `height` whose structure holds; `tag` varies its bytes.
    pub(crate) fn png(width: u32, height: u32, tag: u8) -> Vec<u8> {
        let chunk = |kind: &[u8; 4], data: &[u8]| {
            let mut out = (data.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            out.extend_from_slice(&crc32(&[kind, data]).to_be_bytes());
            out
        };
        let mut ihdr = width.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend(chunk(b"IHDR", &ihdr));
        out.extend(chunk(b"IDAT", &[0x78, 0x9C, tag, 0, 0, 1]));
        out.extend(chunk(b"IEND", &[]));
        out
    }

    struct Served(HashMap<String, Vec<u8>>);

    impl Fetch for Served {
        fn get(&self, url: &str, max: u64) -> Result<Answer, String> {
            let body = self
                .0
                .get(url)
                .ok_or_else(|| format!("no route to {url}"))?;
            if body.len() as u64 > max {
                return Err(format!("{url}: body over {max} bytes"));
            }
            Ok(Answer {
                status: 200,
                location: None,
                body: body.clone(),
            })
        }
        fn allows_http(&self) -> bool {
            false
        }
    }

    const BASE: &str = "https://raw.githubusercontent.com/example/market/HEAD/";

    fn listed() -> (Index, Media, Vec<u8>, Vec<u8>) {
        let key = SigningKey::from_seed(&[1; 32]).public_key();
        let entry = Entry {
            id: "org.example.weather".to_string(),
            name: "Weather".to_string(),
            description: "Current weather.".to_string(),
            publisher: "Example Org".to_string(),
            key,
            version: Version::parse("1.2.0").unwrap(),
            sha256: [7; 32],
            size: 100,
        };
        let cover = png(1600, 900, 0);
        let shot = png(1280, 800, 0);
        let cover_image = media::inspect(&cover, Role::Cover).unwrap();
        let shot_image = media::inspect(&shot, Role::Screenshot).unwrap();
        let listing = Listing {
            cover: Some((cover_image, cover.clone())),
            screenshots: vec![(
                Screenshot {
                    image: shot_image,
                    caption: "Choosing a city".to_string(),
                },
                shot.clone(),
            )],
        };
        let (media_entry, _) = prepare(listing, &entry);
        let index = Index {
            name: "Example plugins".to_string(),
            key,
            serial: 1,
            packages: Packages::GithubReleases,
            generated: 0,
            expires: 86_400,
            plugins: vec![entry],
        };
        let media = Media {
            key,
            serial: 1,
            plugins: vec![media_entry],
        };
        (index, media, cover, shot)
    }

    const RELEASE: &str =
        "https://github.com/example/market/releases/download/org.example.weather-1.2.0/";

    #[test]
    fn the_remote_check_downloads_each_image_from_the_package_s_release() {
        let (index, media, cover, shot) = listed();
        let served = Served(HashMap::from([
            (
                format!("{RELEASE}org.example.weather-1.2.0-cover.png"),
                cover.clone(),
            ),
            (
                format!("{RELEASE}org.example.weather-1.2.0-screenshot-1.png"),
                shot.clone(),
            ),
        ]));
        let (problems, checked) = remote_problems(BASE, &index, &media, &served);
        assert_eq!((problems.len(), checked), (0, 2), "{problems:?}");

        // Another image under the screenshot's name, and a missing cover.
        let served = Served(HashMap::from([(
            format!("{RELEASE}org.example.weather-1.2.0-screenshot-1.png"),
            png(1280, 800, 1),
        )]));
        let (problems, _) = remote_problems(BASE, &index, &media, &served);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("no route to"), "{problems:?}");
        assert!(problems[1].contains("SHA-256"), "{problems:?}");
    }

    #[test]
    fn media_of_another_package_are_stale() {
        let (mut index, media, _, _) = listed();
        assert!(stale(&index, &media).is_empty());
        index.plugins[0].sha256 = [8; 32];
        let problems = stale(&index, &media);
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].contains("marketmaker media remove"),
            "{problems:?}"
        );
        // Stale media are never downloaded, and their files never count as listed.
        let (problems, checked) = remote_problems(BASE, &index, &media, &Served(HashMap::new()));
        assert_eq!((problems.len(), checked), (0, 0));
        assert!(listed_paths(&index, Some(&media)).is_empty());
    }
}
