//! `devkit marketplace`: the maintainers' commands for a marketplace repository
//! (ADR 0039, `docs/plugins/marketplaces.md`).
//!
//! A marketplace is a directory under version control holding `index.json`, its
//! signature and the packages it lists, served as files from a base URL. These commands
//! write and sign the index with the marketplace's key on the maintainer's machine and
//! check a checkout the way the browser checks what it downloads: the index with the
//! `package` crate's parser and signature rules, and every package with the same checks
//! as an install. Nothing here talks to a network or a Git server; committing and
//! pushing is the maintainer's.

use crate::project::{Unchecked, parse as parse_manifest};
use crate::{Failure, open_key, read_bounded, read_key_file, write_replacing};
use package::container::{self, MAX_PACKAGE, Package};
use package::index::{
    self, Entry, INDEX_FILE, Index, MAX_INDEX, PACKAGES_DIR, Pin, SIGNATURE_FILE,
};
use package::key::{PublicKey, SIGNATURE_LEN};
use package::keyfile;
use package::rotation::accept_key;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

/// Days an index stays valid after signing unless `--days` says otherwise.
pub(crate) const DEFAULT_DAYS: i64 = 90;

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
fn read_index(dir: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bytes = read_bounded(&dir.join(INDEX_FILE), MAX_INDEX)?;
    let signature = read_bounded(&dir.join(SIGNATURE_FILE), SIGNATURE_LEN)?;
    Ok((bytes, signature))
}

/// `devkit marketplace init`: a new marketplace in `dir` with an empty index signed by
/// the key at `key_path`, and a README saying how users add it.
pub(crate) fn init(
    dir: &Path,
    name: &str,
    key_path: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    for file in [INDEX_FILE, SIGNATURE_FILE, "README.md"] {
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
        generated,
        expires: generated + days * 86_400,
        plugins: Vec::new(),
    };
    // Check the name before creating anything.
    index::parse(&index.to_json()).map_err(|why| format!("the marketplace {why}"))?;
    fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    sign_and_write(dir, &index, key_path, passphrase_file)?;
    write_replacing(&dir.join("README.md"), readme(&index).as_bytes())?;
    println!("wrote a marketplace in {}", dir.display());
    println!("key fingerprint: {}", key.fingerprint());
    println!("expires: {}", index::format_time(index.expires));
    println!(
        "Add signed packages with: devkit marketplace add {} <package-file> --key {}",
        dir.display(),
        key_path.display()
    );
    Ok(())
}

fn readme(index: &Index) -> String {
    format!(
        "# {name}\n\
         \n\
         A plugin marketplace: `{INDEX_FILE}` lists the plugins in `{PACKAGES_DIR}/`, and\n\
         `{SIGNATURE_FILE}` is its signature by the marketplace's key.\n\
         \n\
         To add it in the browser (Settings, Plugins, Marketplaces), enter:\n\
         \n\
         - the address this repository's files are served from (for a GitHub repository,\n\
         \x20 `https://github.com/<owner>/<repository>`);\n\
         - the key fingerprint `{short}`\n\
         \x20 (in full: `{full}`).\n\
         \n\
         Every plugin is signed by its publisher, and the browser shows what it asks for\n\
         before installing it.\n\
         \n\
         Maintainers: `devkit marketplace add` lists a signed package, `devkit marketplace\n\
         sign` signs the index again (at least every 180 days, or it expires), and\n\
         `devkit marketplace check` checks a checkout.\n",
        name = index.name,
        short = index.key.fingerprint(),
        full = index.key.fingerprint().full(),
    )
}

/// A package's bytes checked as an install checks them, as far as this tool can: layout,
/// signature, digests, manifest and the files it names. Signed packages only.
fn checked_package(bytes: &[u8]) -> Result<(Package<'_>, package::manifest::Manifest), String> {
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

/// `devkit marketplace add`: lists the signed package at `package_path` in the
/// marketplace in `dir`, replacing the plugin's earlier version, and signs the index.
pub(crate) fn add(
    dir: &Path,
    package_path: &Path,
    key_path: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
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
    let mut index = index::open(&bytes, &signature, Pin::Key(&key)).map_err(|why| {
        format!(
            "{}: {why}; if it was edited by hand, sign it again with devkit marketplace sign",
            dir.join(INDEX_FILE).display()
        )
    })?;
    let package_bytes = read_bounded(package_path, MAX_PACKAGE)?;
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
    let target = dir.join(entry.package_path());
    index.plugins.retain(|e| e.id != entry.id);
    index.plugins.push(entry.clone());
    index.plugins.sort_by(|a, b| a.id.cmp(&b.id));
    index.serial += 1;
    index.generated = now()?;
    index.expires = index.generated + days * 86_400;
    // The index is checked and signed before any file changes.
    let new_bytes = index.to_json();
    index::parse(&new_bytes).map_err(|why| format!("the new index is refused: {why}"))?;
    let signing = open_key(key_path, passphrase_file)?;
    let new_signature = index::sign(&new_bytes, &signing);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
    }
    write_replacing(&target, &package_bytes)?;
    write_replacing(&dir.join(INDEX_FILE), &new_bytes)?;
    write_replacing(&dir.join(SIGNATURE_FILE), &new_signature)?;
    if let Some(earlier) = earlier {
        let old = dir.join(earlier.package_path());
        if let Err(err) = fs::remove_file(&old)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(Failure::Failed(format!(
                "listed {} {} but cannot remove the earlier package {}: {err}",
                entry.id,
                entry.version,
                old.display()
            )));
        }
    }
    println!(
        "listed {} {} as {} (serial {}, expires {})",
        entry.id,
        entry.version,
        entry.package_path(),
        index.serial,
        index::format_time(index.expires)
    );
    println!("Commit and push the marketplace to publish it.");
    Ok(())
}

/// `devkit marketplace sign`: checks the marketplace in `dir` (its index may have been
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
    let problems = problems_with_packages(dir, &index);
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

/// `devkit marketplace check`: the index's signature (with the key `fingerprint` names,
/// when given), the index, its expiry, and every package against its entry; files in
/// the packages directory that the index does not list are problems too.
pub(crate) fn check(dir: &Path, fingerprint: Option<&str>) -> Result<(), Failure> {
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
    problems.extend(problems_with_packages(dir, &index));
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
    Ok(())
}

/// Every listed package checked against its entry, and every unlisted file in the
/// packages directory, as messages.
fn problems_with_packages(dir: &Path, index: &Index) -> Vec<String> {
    let mut problems = Vec::new();
    for entry in &index.plugins {
        if let Err(why) = check_listed(dir, entry) {
            problems.push(format!("{} {}: {why}", entry.id, entry.version));
        }
    }
    let listed: Vec<String> = index.plugins.iter().map(Entry::package_path).collect();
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
    if bytes.len() as u64 != entry.size {
        return Err(format!(
            "{} is {} bytes, the index says {}",
            path.display(),
            bytes.len(),
            entry.size
        ));
    }
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != entry.sha256 {
        return Err(format!(
            "{} does not have the SHA-256 the index gives",
            path.display()
        ));
    }
    let (package, manifest) = checked_package(&bytes)?;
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
