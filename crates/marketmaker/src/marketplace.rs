//! `marketmaker init|add|sign|check`: the maintainers' commands for a marketplace
//! repository (the browser's ADR 0039, `docs/plugins/marketplaces.md`).
//!
//! A marketplace is a directory under version control holding `index.json`, its
//! signature and the packages it lists, served as files from a base URL. The packages
//! are in the tree, or, for a repository on GitHub, attached to its releases (the
//! browser's ADR 0076): then `add` leaves the package in an upload directory for the
//! maintainer to attach to a release, and never uploads it. These commands write and
//! sign the index with the marketplace's key on the maintainer's machine and check a
//! checkout the way the browser checks what it downloads: the index with the `package`
//! crate's parser and signature rules, and every package with the same checks as an
//! install. Only `check --remote` talks to a network, to download the packages from the
//! addresses the browser derives (`remote`); committing, pushing and making releases
//! is the maintainer's.

use crate::media::{self as listing_media, files_of, read_listing, read_media};
use crate::remote::{Fetch, download};
use crate::unchecked::{Unchecked, parse as parse_manifest};
use crate::{Failure, open_key, read_bounded, read_key_file, write_replacing};
use package::container::{self, MAX_PACKAGE, Package};
use package::index::{
    self, Entry, INDEX_FILE, Index, MAX_INDEX, PACKAGES_DIR, Packages, Pin, SIGNATURE_FILE,
};
use package::key::{PublicKey, SIGNATURE_LEN};
use package::keyfile;
use package::media::{self, Media};
use package::rotation::accept_key;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

/// Days an index stays valid after signing unless `--days` says otherwise.
pub(crate) const DEFAULT_DAYS: i64 = 90;

/// Where `add` leaves packages for GitHub releases unless `--upload` says otherwise:
/// a directory of the marketplace's checkout that `init` has Git ignore.
pub(crate) const UPLOAD_DIR: &str = "upload";

/// Parses `--packages`: `tree` (the default) or `github-releases`.
pub(crate) fn packages(text: Option<&str>) -> Result<Packages, Failure> {
    match text {
        None => Ok(Packages::Tree),
        Some(text) => Packages::parse(text).ok_or_else(|| {
            Failure::Usage("--packages must be tree or github-releases".to_string())
        }),
    }
}

/// Seconds since the Unix epoch, from the system clock.
fn now() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "the system clock is set before 1970".to_string())
}

/// Parses `--days`: 1 to the index's longest lifetime.
pub(crate) fn days(text: Option<&str>) -> Result<i64, Failure> {
    let max = index::MAX_LIFETIME / 86_400;
    match text {
        None => Ok(DEFAULT_DAYS),
        Some(text) => match text.parse::<i64>() {
            Ok(days) if (1..=max).contains(&days) => Ok(days),
            _ => Err(Failure::Usage(format!(
                "--days must be a whole number from 1 to {max}"
            ))),
        },
    }
}

/// The public key of the key file at `path`, without asking for its passphrase.
fn public_key(path: &Path) -> Result<PublicKey, String> {
    keyfile::public_key(&read_key_file(path)?).map_err(|why| format!("{}: {why}", path.display()))
}

/// Signs `index` with the key at `key_path` and writes `index.json` and its signature
/// into `dir`. The index is checked by the parser the browser uses before the
/// passphrase is asked for.
fn sign_and_write(
    dir: &Path,
    index: &Index,
    key_path: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let bytes = index.to_json();
    index::parse(&bytes).map_err(|why| format!("the new index is refused: {why}"))?;
    let key = open_key(key_path, passphrase_file)?;
    if key.public_key() != index.key {
        return Err(Failure::Failed(format!(
            "{} is not the marketplace's key {}",
            key_path.display(),
            index.key.fingerprint()
        )));
    }
    let signature = index::sign(&bytes, &key);
    write_replacing(&dir.join(INDEX_FILE), &bytes)?;
    write_replacing(&dir.join(SIGNATURE_FILE), &signature)?;
    Ok(())
}

/// Reads `index.json` and its signature from `dir`.
pub(crate) fn read_index(dir: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bytes = read_bounded(&dir.join(INDEX_FILE), MAX_INDEX)?;
    let signature = read_bounded(&dir.join(SIGNATURE_FILE), SIGNATURE_LEN)?;
    Ok((bytes, signature))
}

/// `marketmaker init`: a new marketplace in `dir` with an empty index signed by
/// the key at `key_path`, and a README saying how users add it.
pub(crate) fn init(
    dir: &Path,
    name: &str,
    key_path: &Path,
    days: i64,
    packages: Packages,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    for file in [INDEX_FILE, SIGNATURE_FILE, "README.md", ".gitignore"] {
        if fs::symlink_metadata(dir.join(file)).is_ok() {
            return Err(Failure::Failed(format!(
                "{} already exists; a marketplace is never overwritten",
                dir.join(file).display()
            )));
        }
    }
    let key = public_key(key_path)?;
    let generated = now()?;
    let index = Index {
        name: name.to_string(),
        key,
        serial: 1,
        packages,
        generated,
        expires: generated + days * 86_400,
        plugins: Vec::new(),
    };
    // Check the name before creating anything.
    index::parse(&index.to_json()).map_err(|why| format!("the marketplace {why}"))?;
    fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    sign_and_write(dir, &index, key_path, passphrase_file)?;
    write_replacing(&dir.join("README.md"), readme(&index).as_bytes())?;
    if packages == Packages::GithubReleases {
        write_replacing(
            &dir.join(".gitignore"),
            format!("# Packages waiting to be attached to their releases.\n/{UPLOAD_DIR}/\n")
                .as_bytes(),
        )?;
    }
    println!("wrote a marketplace in {}", dir.display());
    println!("key fingerprint: {}", key.fingerprint());
    println!("expires: {}", index::format_time(index.expires));
    println!(
        "Add signed packages with: marketmaker add {} <package-file> --key {}",
        dir.display(),
        key_path.display()
    );
    Ok(())
}

fn readme(index: &Index) -> String {
    let location = match index.packages {
        Packages::Tree => format!("the plugins in `{PACKAGES_DIR}/`"),
        Packages::GithubReleases => {
            "the plugins, whose packages are attached to this repository's releases (one \
             release per version, tagged `<id>-<version>`),"
                .to_string()
        }
    };
    format!(
        "# {name}\n\
         \n\
         A plugin marketplace: `{INDEX_FILE}` lists {location} and\n\
         `{SIGNATURE_FILE}` is its signature by the marketplace's key.\n\
         \n\
         To add it in the browser (Settings, Plugins, Marketplaces), enter:\n\
         \n\
         - the address this repository's files are served from (for a GitHub repository,\n\
         \x20 `https://raw.githubusercontent.com/<owner>/<repository>/HEAD/`);\n\
         - the key fingerprint `{short}`\n\
         \x20 (in full: `{full}`).\n\
         \n\
         Every plugin is signed by its publisher, and the browser shows what it asks for\n\
         before installing it.\n\
         \n\
         Maintainers: `marketmaker add` lists a signed package, `marketmaker sign`\n\
         signs the index again (at least every 180 days, or it expires), and\n\
         `marketmaker check` checks a checkout (`--remote <url>` downloads every listed\n\
         package as the browser does).\n",
        name = index.name,
        short = index.key.fingerprint(),
        full = index.key.fingerprint().full(),
    )
}

/// A package's bytes checked as an install checks them, as far as this tool can: layout,
/// signature, digests, manifest and the files it names. Signed packages only.
pub(crate) fn checked_package(
    bytes: &[u8],
) -> Result<(Package<'_>, package::manifest::Manifest), String> {
    let read = container::read(bytes).map_err(|e| e.to_string())?;
    if read.is_unsigned() {
        return Err("the package is not signed; sign it with devkit sign".to_string());
    }
    let package = read.verify().map_err(|e| e.to_string())?;
    let manifest = parse_manifest(package.manifest(), &Unchecked::default())
        .map_err(|why| format!("its manifest is invalid: {why}"))?;
    package
        .check_manifest(&manifest)
        .map_err(|e| e.to_string())?;
    Ok((package, manifest))
}

/// The index of the marketplace in `dir`, verified with the key of the key file at
/// `key_path`, which must be the marketplace's; and that key.
fn open_own_index(dir: &Path, key_path: &Path) -> Result<(Index, PublicKey), Failure> {
    let key = public_key(key_path)?;
    let (bytes, signature) = read_index(dir)?;
    let listed =
        index::parse(&bytes).map_err(|why| format!("{}: {why}", dir.join(INDEX_FILE).display()))?;
    if listed.key != key {
        return Err(Failure::Failed(format!(
            "{} is not the marketplace's key {}",
            key_path.display(),
            listed.key.fingerprint()
        )));
    }
    let index = index::open(&bytes, &signature, Pin::Key(&key)).map_err(|why| {
        format!(
            "{}: {why}; if it was edited by hand, sign it again with marketmaker sign",
            dir.join(INDEX_FILE).display()
        )
    })?;
    Ok((index, key))
}

/// `media` with its serial raised, or a refusal at the highest serial.
fn raise_serial(mut media: Media) -> Result<Media, String> {
    if media.serial >= index::MAX_SERIAL {
        return Err("the media file's serial cannot be raised any further".to_string());
    }
    media.serial += 1;
    Ok(media)
}

/// Removes the files at `paths`; one already gone is no error.
fn remove_files(paths: &[std::path::PathBuf]) -> Result<(), String> {
    for path in paths {
        if let Err(err) = fs::remove_file(path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("cannot remove {}: {err}", path.display()));
        }
    }
    Ok(())
}

/// `marketmaker add`: lists the signed package at `package_path` in the
/// marketplace in `dir`, replacing the plugin's earlier version, and signs the index.
/// With packages in the tree, the package is copied to its path and the earlier one
/// removed; with packages in GitHub releases, it is copied to `<upload>/<tag>/<file>`
/// (`upload` defaults to `dir`'s [`UPLOAD_DIR`]) for the maintainer to attach to the
/// release of that tag. With `listing`, the cover and screenshots that file names are
/// checked, put beside the package and signed in `media.json`; without it, media of
/// the plugin's earlier version are dropped.
pub(crate) fn add(
    dir: &Path,
    package_path: &Path,
    key_path: &Path,
    days: i64,
    upload: Option<&Path>,
    listing: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let (mut index, key) = open_own_index(dir, key_path)?;
    if index.packages == Packages::Tree && upload.is_some() {
        return Err(Failure::Usage(
            "--upload is only for a marketplace whose packages are in GitHub releases".to_string(),
        ));
    }
    let package_bytes = read_bounded(package_path, MAX_PACKAGE)?;
    let listing = listing.map(read_listing).transpose()?;
    let (package, manifest) = checked_package(&package_bytes)
        .map_err(|why| format!("{}: {why}", package_path.display()))?;
    let earlier = index.entry(&manifest.id).cloned();
    if let Some(earlier) = &earlier {
        if manifest.version <= earlier.version {
            return Err(Failure::Failed(format!(
                "{} {} is not newer than the listed {}",
                manifest.id, manifest.version, earlier.version
            )));
        }
        accept_key(&earlier.key, &manifest.id, &package).map_err(|why| {
            format!(
                "{}: {why}; the listed version is signed by {}",
                package_path.display(),
                earlier.key.fingerprint()
            )
        })?;
    }
    let entry = Entry {
        id: manifest.id.clone(),
        name: manifest.name.clone(),
        description: manifest.description.clone(),
        publisher: manifest.publisher.name.clone(),
        key: *package.key(),
        version: manifest.version.clone(),
        sha256: Sha256::digest(&package_bytes).into(),
        size: package_bytes.len() as u64,
    };
    let target = match index.packages {
        Packages::Tree => dir.join(entry.package_path()),
        Packages::GithubReleases => upload
            .map(Path::to_path_buf)
            .unwrap_or_else(|| dir.join(UPLOAD_DIR))
            .join(index::release_tag(&entry.id, &entry.version))
            .join(index::package_file(&entry.id, &entry.version)),
    };
    index.plugins.retain(|e| e.id != entry.id);
    index.plugins.push(entry.clone());
    index.plugins.sort_by(|a, b| a.id.cmp(&b.id));
    index.serial += 1;
    index.generated = now()?;
    index.expires = index.generated + days * 86_400;
    // The media follow the package: new ones from the listing, or none for this
    // plugin, whose earlier media belong to the earlier version.
    let old_media = read_media(dir, &key)?;
    let earlier_media = old_media
        .as_ref()
        .and_then(|m| m.plugins.iter().find(|e| e.id == entry.id).cloned());
    let (new_media, media_files) = match listing {
        Some(listing) => {
            let (media_entry, files) = listing_media::prepare(listing, &entry);
            let mut media = old_media.unwrap_or(Media {
                key,
                serial: 0,
                plugins: Vec::new(),
            });
            media.plugins.retain(|e| e.id != entry.id);
            media.plugins.push(media_entry);
            media.plugins.sort_by(|a, b| a.id.cmp(&b.id));
            (Some(raise_serial(media)?), files)
        }
        None => match old_media {
            Some(mut media) if earlier_media.is_some() => {
                media.plugins.retain(|e| e.id != entry.id);
                (Some(raise_serial(media)?), Vec::new())
            }
            _ => (None, Vec::new()),
        },
    };
    let media_bytes = new_media
        .as_ref()
        .map(listing_media::to_checked_json)
        .transpose()?;
    // The index and the media are checked and signed before any file changes.
    let new_bytes = index.to_json();
    index::parse(&new_bytes).map_err(|why| format!("the new index is refused: {why}"))?;
    let signing = open_key(key_path, passphrase_file)?;
    let new_signature = index::sign(&new_bytes, &signing);
    let media_signature = media_bytes.as_ref().map(|b| media::sign(b, &signing));
    let beside = listing_media::target_dir(dir, index.packages, &entry, upload);
    fs::create_dir_all(&beside)
        .map_err(|err| format!("cannot create {}: {err}", beside.display()))?;
    write_replacing(&target, &package_bytes)?;
    for (file, bytes) in &media_files {
        write_replacing(&beside.join(file), bytes)?;
    }
    write_replacing(&dir.join(INDEX_FILE), &new_bytes)?;
    write_replacing(&dir.join(SIGNATURE_FILE), &new_signature)?;
    if let (Some(bytes), Some(signature)) = (&media_bytes, &media_signature) {
        write_replacing(&dir.join(media::MEDIA_FILE), bytes)?;
        write_replacing(&dir.join(media::MEDIA_SIGNATURE_FILE), signature)?;
    }
    if index.packages == Packages::Tree
        && let Some(earlier) = &earlier
    {
        let mut old = vec![dir.join(earlier.package_path())];
        if let Some(earlier_media) = &earlier_media {
            let directory = dir.join(PACKAGES_DIR).join(&earlier.id);
            old.extend(
                files_of(earlier_media)
                    .into_iter()
                    .map(|(file, _, _)| directory.join(file)),
            );
        }
        remove_files(&old)
            .map_err(|why| format!("listed {} {} but {why}", entry.id, entry.version))?;
    }
    if earlier_media.is_some() && media_files.is_empty() {
        println!(
            "The earlier version's cover and screenshots were dropped; add new ones with \
             --media, or later with marketmaker media set."
        );
    }
    match index.packages {
        Packages::Tree => {
            println!(
                "listed {} {} as {} (serial {}, expires {})",
                entry.id,
                entry.version,
                entry.package_path(),
                index.serial,
                index::format_time(index.expires)
            );
            if !media_files.is_empty() {
                println!(
                    "with a cover and screenshots: {}",
                    media_files
                        .iter()
                        .map(|(file, _)| format!("{PACKAGES_DIR}/{}/{file}", entry.id))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            println!("Commit and push the marketplace to publish it.");
        }
        Packages::GithubReleases => {
            let tag = index::release_tag(&entry.id, &entry.version);
            println!(
                "listed {} {} (serial {}, expires {}); its package is {}",
                entry.id,
                entry.version,
                index.serial,
                index::format_time(index.expires),
                target.display()
            );
            let mut attach = vec![target.display().to_string()];
            attach.extend(
                media_files
                    .iter()
                    .map(|(file, _)| beside.join(file).display().to_string()),
            );
            println!(
                "Attach {} to a release tagged {tag} of the marketplace's repository, for \
                 example: gh release create {tag} {}",
                if attach.len() == 1 { "it" } else { "them" },
                attach.join(" ")
            );
            println!(
                "Then commit and push the index, and check the result with marketmaker \
                 check {} --remote <the marketplace's URL>.",
                dir.display()
            );
        }
    }
    Ok(())
}

/// `marketmaker sign`: checks the marketplace in `dir` (its index may have been
/// edited by hand, for example to remove a plugin), raises the serial, renews the
/// expiry and signs the index.
pub(crate) fn sign(
    dir: &Path,
    key_path: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let bytes = read_bounded(&dir.join(INDEX_FILE), MAX_INDEX)?;
    let mut index =
        index::parse(&bytes).map_err(|why| format!("{}: {why}", dir.join(INDEX_FILE).display()))?;
    let mut problems = Vec::new();
    let media = read_media(dir, &index.key).unwrap_or_else(|why| {
        problems.push(why);
        None
    });
    problems.extend(problems_with_packages(dir, &index, media.as_ref()));
    if let Some(media) = &media {
        problems.extend(listing_media::problems(dir, &index, media));
    }
    if !problems.is_empty() {
        return Err(Failure::Failed(format!(
            "the marketplace is not signed, because:\n  {}",
            problems.join("\n  ")
        )));
    }
    if index.serial >= index::MAX_SERIAL {
        return Err(Failure::Failed(
            "the index's serial cannot be raised any further".to_string(),
        ));
    }
    index.serial += 1;
    index.generated = now()?;
    index.expires = index.generated + days * 86_400;
    sign_and_write(dir, &index, key_path, passphrase_file)?;
    println!(
        "signed {} (serial {}, expires {})",
        dir.join(INDEX_FILE).display(),
        index.serial,
        index::format_time(index.expires)
    );
    Ok(())
}

/// `marketmaker media set`: the cover and screenshots the listing file at `listing`
/// names become those of the listed version of `id`, signed in `media.json`; the index
/// does not change. The images go beside the package: in its directory of the tree,
/// or in `<upload>/<tag>/` for the maintainer to attach to the package's release.
pub(crate) fn media_set(
    dir: &Path,
    id: &str,
    listing: &Path,
    key_path: &Path,
    upload: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let (index, key) = open_own_index(dir, key_path)?;
    if index.packages == Packages::Tree && upload.is_some() {
        return Err(Failure::Usage(
            "--upload is only for a marketplace whose packages are in GitHub releases".to_string(),
        ));
    }
    let entry = listed_entry(&index, id)?;
    let listing = read_listing(listing)?;
    let old_media = read_media(dir, &key)?;
    let earlier = old_media
        .as_ref()
        .and_then(|m| m.plugins.iter().find(|e| e.id == id).cloned());
    let (media_entry, files) = listing_media::prepare(listing, entry);
    let mut media = old_media.unwrap_or(Media {
        key,
        serial: 0,
        plugins: Vec::new(),
    });
    media.plugins.retain(|e| e.id != id);
    media.plugins.push(media_entry);
    media.plugins.sort_by(|a, b| a.id.cmp(&b.id));
    let media = raise_serial(media)?;
    let bytes = listing_media::to_checked_json(&media)?;
    let signing = open_key(key_path, passphrase_file)?;
    let signature = media::sign(&bytes, &signing);
    let beside = listing_media::target_dir(dir, index.packages, entry, upload);
    fs::create_dir_all(&beside)
        .map_err(|err| format!("cannot create {}: {err}", beside.display()))?;
    for (file, contents) in &files {
        write_replacing(&beside.join(file), contents)?;
    }
    write_replacing(&dir.join(media::MEDIA_FILE), &bytes)?;
    write_replacing(&dir.join(media::MEDIA_SIGNATURE_FILE), &signature)?;
    if index.packages == Packages::Tree
        && let Some(earlier) = &earlier
    {
        let kept: Vec<&String> = files.iter().map(|(file, _)| file).collect();
        let old: Vec<_> = files_of(earlier)
            .into_iter()
            .filter(|(file, _, _)| !kept.contains(&file))
            .map(|(file, _, _)| beside.join(file))
            .collect();
        remove_files(&old).map_err(|why| format!("signed the media of {id} but {why}"))?;
    }
    let paths: Vec<String> = files
        .iter()
        .map(|(file, _)| beside.join(file).display().to_string())
        .collect();
    println!(
        "signed the media of {id} {} (media serial {}): {}",
        entry.version,
        media.serial,
        paths.join(", ")
    );
    match index.packages {
        Packages::Tree => println!("Commit and push the marketplace to publish them."),
        Packages::GithubReleases => {
            let tag = index::release_tag(&entry.id, &entry.version);
            println!(
                "Attach them to the release {tag}, replacing earlier ones, for example: gh \
                 release upload {tag} --clobber {}",
                paths.join(" ")
            );
            println!(
                "Then commit and push {} and {}.",
                media::MEDIA_FILE,
                media::MEDIA_SIGNATURE_FILE
            );
        }
    }
    Ok(())
}

/// `marketmaker media remove`: `id` shows no cover or screenshots any more; signs
/// `media.json` without them. In the tree, their files are removed.
pub(crate) fn media_remove(
    dir: &Path,
    id: &str,
    key_path: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let (index, key) = open_own_index(dir, key_path)?;
    let mut media = read_media(dir, &key)?
        .ok_or_else(|| format!("{} has no {}", dir.display(), media::MEDIA_FILE))?;
    let Some(earlier) = media.plugins.iter().find(|e| e.id == id).cloned() else {
        return Err(Failure::Failed(format!(
            "{} lists no media for {id}",
            media::MEDIA_FILE
        )));
    };
    media.plugins.retain(|e| e.id != id);
    let media = raise_serial(media)?;
    let bytes = listing_media::to_checked_json(&media)?;
    let signing = open_key(key_path, passphrase_file)?;
    let signature = media::sign(&bytes, &signing);
    write_replacing(&dir.join(media::MEDIA_FILE), &bytes)?;
    write_replacing(&dir.join(media::MEDIA_SIGNATURE_FILE), &signature)?;
    if index.packages == Packages::Tree {
        let directory = dir.join(PACKAGES_DIR).join(id);
        let old: Vec<_> = files_of(&earlier)
            .into_iter()
            .map(|(file, _, _)| directory.join(file))
            .collect();
        remove_files(&old).map_err(|why| format!("removed the media of {id} but {why}"))?;
    }
    println!(
        "removed the media of {id} (media serial {}); commit and push {} and {}",
        media.serial,
        media::MEDIA_FILE,
        media::MEDIA_SIGNATURE_FILE
    );
    Ok(())
}

/// The entry `index` lists for `id`.
fn listed_entry<'a>(index: &'a Index, id: &str) -> Result<&'a Entry, Failure> {
    index
        .entry(id)
        .ok_or_else(|| Failure::Failed(format!("{id} is not listed; list it with marketmaker add")))
}

/// `marketmaker check`: the index's signature (with the key `fingerprint` names,
/// when given), the index, its expiry, and every package against its entry; files in
/// the packages directory that the index does not list are problems too. Packages in
/// GitHub releases are not in the checkout: with `remote` (the marketplace's URL, as
/// users add it) every listed package is downloaded through `fetch` from the address
/// the browser derives, and checked the same way.
pub(crate) fn check(
    dir: &Path,
    fingerprint: Option<&str>,
    remote: Option<&str>,
    fetch: &dyn Fetch,
) -> Result<(), Failure> {
    let base = remote
        .map(|url| index::base_url(url).map_err(|why| Failure::Failed(why.to_string())))
        .transpose()?;
    let (bytes, signature) = read_index(dir)?;
    let parsed =
        index::parse(&bytes).map_err(|why| format!("{}: {why}", dir.join(INDEX_FILE).display()))?;
    let pin = match fingerprint {
        Some(text) => Pin::Fingerprint(text),
        None => Pin::Key(&parsed.key),
    };
    let index = index::open(&bytes, &signature, pin)
        .map_err(|why| format!("{}: {why}", dir.join(INDEX_FILE).display()))?;
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let mut problems = Vec::new();
    if let Err(why) = index::check_fresh(&index, &sha256, None, now()?) {
        problems.push(why.to_string());
    }
    let media = read_media(dir, &index.key).unwrap_or_else(|why| {
        problems.push(why);
        None
    });
    problems.extend(problems_with_packages(dir, &index, media.as_ref()));
    if let Some(media) = &media {
        problems.extend(listing_media::problems(dir, &index, media));
    }
    let mut images_downloaded = 0;
    if let Some(base) = &base {
        problems.extend(remote_problems(base, &index, fetch));
        if let Some(media) = &media {
            let (more, checked) = listing_media::remote_problems(base, &index, media, fetch);
            problems.extend(more);
            images_downloaded = checked;
        }
    }
    if !problems.is_empty() {
        return Err(Failure::Failed(format!(
            "the marketplace in {} has problems:\n  {}",
            dir.display(),
            problems.join("\n  ")
        )));
    }
    println!(
        "{}: {} plugin(s), serial {}, key {}, expires {}",
        index.name,
        index.plugins.len(),
        index.serial,
        index.key.fingerprint(),
        index::format_time(index.expires)
    );
    if let Some(media) = &media {
        let shown: Vec<_> = index
            .plugins
            .iter()
            .filter_map(|e| media.entry_for(e))
            .collect();
        println!(
            "media: {} cover(s) and {} screenshot(s) for {} plugin(s), serial {}",
            shown.iter().filter(|m| m.cover.is_some()).count(),
            shown.iter().map(|m| m.screenshots.len()).sum::<usize>(),
            shown.len(),
            media.serial
        );
    }
    match (index.packages, &base) {
        (Packages::GithubReleases, None) => println!(
            "The packages are in GitHub releases and were not checked; add --remote \
             <the marketplace's URL> to download and check them."
        ),
        (_, Some(base)) => {
            // Name where the packages came from: for GitHub releases that is github.com,
            // not the base URL's host.
            let first = index
                .plugins
                .first()
                .and_then(|entry| index.package_url(base, entry).ok());
            println!(
                "Downloaded and checked {} package(s) and {images_downloaded} image(s) from {}.",
                index.plugins.len(),
                index::origin_of(first.as_deref().unwrap_or(base))
            )
        }
        (Packages::Tree, None) => {}
    }
    Ok(())
}

/// Every listed package downloaded from the address the browser derives for it in the
/// marketplace at `base`, and checked against its entry, as messages.
fn remote_problems(base: &str, index: &Index, fetch: &dyn Fetch) -> Vec<String> {
    let mut problems = Vec::new();
    for entry in &index.plugins {
        let result = index
            .package_url(base, entry)
            .map_err(|why| why.to_string())
            .and_then(|url| {
                let bytes = download(fetch, &url, MAX_PACKAGE as u64)?;
                check_bytes(entry, &bytes, &url)
            });
        if let Err(why) = result {
            problems.push(format!("{} {}: {why}", entry.id, entry.version));
        }
    }
    problems
}

/// Every listed package in the tree checked against its entry, and every unlisted file
/// in the packages directory (the covers and screenshots `media` pins for listed
/// packages are listed), as messages. With packages in GitHub releases, any file there
/// is unlisted.
fn problems_with_packages(dir: &Path, index: &Index, media: Option<&Media>) -> Vec<String> {
    let mut problems = Vec::new();
    let in_tree = index.packages == Packages::Tree;
    for entry in index.plugins.iter().filter(|_| in_tree) {
        if let Err(why) = check_listed(dir, entry) {
            problems.push(format!("{} {}: {why}", entry.id, entry.version));
        }
    }
    let listed: Vec<String> = if in_tree {
        index
            .plugins
            .iter()
            .map(Entry::package_path)
            .chain(listing_media::listed_paths(index, media))
            .collect()
    } else {
        Vec::new()
    };
    match unlisted(dir, &listed) {
        Ok(extra) => problems.extend(
            extra
                .into_iter()
                .map(|path| format!("{path} is not listed in the index")),
        ),
        Err(why) => problems.push(why),
    }
    problems
}

fn check_listed(dir: &Path, entry: &Entry) -> Result<(), String> {
    let path = dir.join(entry.package_path());
    let metadata = fs::symlink_metadata(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let bytes = read_bounded(&path, MAX_PACKAGE)?;
    check_bytes(entry, &bytes, &path.display().to_string())
}

/// Checks the package `bytes` (named `shown` in messages) against `entry`: its size
/// and SHA-256 first, as the browser checks a download before reading anything else of
/// it, then the package itself and what the entry says about it.
pub(crate) fn check_bytes(entry: &Entry, bytes: &[u8], shown: &str) -> Result<(), String> {
    if bytes.len() as u64 != entry.size {
        return Err(format!(
            "{shown} is {} bytes, the index says {}",
            bytes.len(),
            entry.size
        ));
    }
    if <[u8; 32]>::from(Sha256::digest(bytes)) != entry.sha256 {
        return Err(format!("{shown} does not have the SHA-256 the index gives"));
    }
    let (package, manifest) = checked_package(bytes)?;
    if manifest.id != entry.id || manifest.version != entry.version {
        return Err(format!(
            "the package is {} {}",
            manifest.id, manifest.version
        ));
    }
    if *package.key() != entry.key {
        return Err(format!(
            "the package is signed by {}, the index says {}",
            package.key().fingerprint(),
            entry.key.fingerprint()
        ));
    }
    if manifest.name != entry.name
        || manifest.description != entry.description
        || manifest.publisher.name != entry.publisher
    {
        return Err(
            "the index's name, description or publisher differs from the package's manifest"
                .to_string(),
        );
    }
    Ok(())
}

/// Files and directories under the packages directory other than the `listed` package
/// paths and their directories.
fn unlisted(dir: &Path, listed: &[String]) -> Result<Vec<String>, String> {
    let root = dir.join(PACKAGES_DIR);
    let mut extra = Vec::new();
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(extra),
        Err(err) => return Err(format!("cannot list {}: {err}", root.display())),
    };
    for plugin in entries {
        let plugin = plugin.map_err(|err| format!("cannot list {}: {err}", root.display()))?;
        let name = format!("{PACKAGES_DIR}/{}", plugin.file_name().to_string_lossy());
        let kind = plugin
            .file_type()
            .map_err(|err| format!("cannot read {name}: {err}"))?;
        if !kind.is_dir() {
            extra.push(name);
            continue;
        }
        let files =
            fs::read_dir(plugin.path()).map_err(|err| format!("cannot list {name}: {err}"))?;
        for file in files {
            let file = file.map_err(|err| format!("cannot list {name}: {err}"))?;
            let path = format!("{name}/{}", file.file_name().to_string_lossy());
            if !listed.contains(&path) {
                extra.push(path);
            }
        }
    }
    extra.sort();
    Ok(extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::Answer;
    use package::key::SigningKey;
    use std::collections::HashMap;

    const MANIFEST: &str = r#"{
  "manifest_version": 1,
  "id": "org.example.weather",
  "name": "Weather",
  "version": "1.2.0",
  "api": 1,
  "description": "Current weather.",
  "publisher": { "name": "Example Org" },
  "icon": "icon.png"
}"#;

    const BASE: &str = "https://raw.githubusercontent.com/example/market/HEAD/";
    const RELEASE: &str = "https://github.com/example/market/releases/download/org.example.weather-1.2.0/org.example.weather-1.2.0.nlplugin";
    const ASSET: &str = "https://release-assets.githubusercontent.com/a/1?sig=s";

    /// A package signed by the publisher key of seed 2.
    fn signed_package() -> Vec<u8> {
        let files: [(&str, &[u8]); 2] =
            [("plugin.json", MANIFEST.as_bytes()), ("icon.png", b"PNG")];
        let unsigned = container::write(&files).unwrap();
        container::sign(&unsigned, &SigningKey::from_seed(&[2; 32])).unwrap()
    }

    fn index_listing(bytes: &[u8]) -> Index {
        Index {
            name: "Example plugins".to_string(),
            key: SigningKey::from_seed(&[1; 32]).public_key(),
            serial: 1,
            packages: Packages::GithubReleases,
            generated: 1_796_292_000,
            expires: 1_796_292_000 + 86_400,
            plugins: vec![Entry {
                id: "org.example.weather".to_string(),
                name: "Weather".to_string(),
                description: "Current weather.".to_string(),
                publisher: "Example Org".to_string(),
                key: SigningKey::from_seed(&[2; 32]).public_key(),
                version: package::version::Version::parse("1.2.0").unwrap(),
                sha256: Sha256::digest(bytes).into(),
                size: bytes.len() as u64,
            }],
        }
    }

    /// GitHub as the browser sees it: the release download redirects to the asset.
    struct GitHub(HashMap<&'static str, Answer>);

    impl Fetch for GitHub {
        fn get(&self, url: &str, _max: u64) -> Result<Answer, String> {
            let answer = self
                .0
                .get(url)
                .ok_or_else(|| format!("no route to {url}"))?;
            Ok(Answer {
                status: answer.status,
                location: answer.location.clone(),
                body: answer.body.clone(),
            })
        }
        fn allows_http(&self) -> bool {
            false
        }
    }

    fn github(asset: Answer) -> GitHub {
        GitHub(HashMap::from([
            (
                RELEASE,
                Answer {
                    status: 302,
                    location: Some(ASSET.to_string()),
                    body: Vec::new(),
                },
            ),
            (ASSET, asset),
        ]))
    }

    fn ok_answer(body: Vec<u8>) -> Answer {
        Answer {
            status: 200,
            location: None,
            body,
        }
    }

    #[test]
    fn a_package_attached_to_its_release_passes_the_remote_check() {
        let bytes = signed_package();
        let index = index_listing(&bytes);
        assert_eq!(
            remote_problems(BASE, &index, &github(ok_answer(bytes))),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_remote_check_reports_a_changed_missing_or_other_package() {
        let bytes = signed_package();
        let index = index_listing(&bytes);
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        let problems = remote_problems(BASE, &index, &github(ok_answer(changed)));
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].contains("does not have the SHA-256"),
            "{problems:?}"
        );

        let missing = Answer {
            status: 404,
            location: None,
            body: Vec::new(),
        };
        let problems = remote_problems(BASE, &index, &github(missing));
        assert_eq!(
            problems,
            vec!["org.example.weather 1.2.0: https://release-assets.githubusercontent.com answers HTTP 404".to_string()]
        );

        let shorter = remote_problems(BASE, &index, &github(ok_answer(bytes[..10].to_vec())));
        assert!(shorter[0].contains("is 10 bytes"), "{shorter:?}");
    }

    #[test]
    fn releases_need_a_github_repository_as_the_marketplace_url() {
        let bytes = signed_package();
        let index = index_listing(&bytes);
        let problems = remote_problems(
            "https://plugins.example.org/",
            &index,
            &github(ok_answer(bytes)),
        );
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].contains("not a GitHub repository"),
            "{problems:?}"
        );
    }

    #[test]
    fn packages_names_tree_and_github_releases_only() {
        assert_eq!(packages(None).ok(), Some(Packages::Tree));
        assert_eq!(packages(Some("tree")).ok(), Some(Packages::Tree));
        assert_eq!(
            packages(Some("github-releases")).ok(),
            Some(Packages::GithubReleases)
        );
        for bad in ["", "Tree", "releases", "github_releases", "git"] {
            assert!(
                matches!(packages(Some(bad)), Err(Failure::Usage(_))),
                "{bad}"
            );
        }
    }
}
