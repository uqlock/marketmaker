//! `devkit release delegate|add|sign`: the maintainers' commands for the browser's
//! release manifest (`package::releases`, ADR 0056).
//!
//! The browser fetches the manifest once a day and tells the user when a newer release
//! exists. `delegate` signs, with the offline root key, the delegation that lets the
//! online release key sign manifests for a time (`delegation.json`, kept next to the
//! manifest and carried by it). `add` puts a release into the manifest from its built
//! files: their kinds come from their names, and their sizes and SHA-256 values are
//! computed here, never typed, so the manifest names exactly the files that were built.
//! `sign` signs the manifest again unchanged but for a new serial and expiry (before
//! it expires, which is at most two weeks after signing), carrying the current
//! delegation. Both raise the serial, so browsers refuse the older copy from then on.
//! `embed` appends the signed manifest to an AppImage it lists, which the root-owned
//! installer reads before anything else of the file (ADR 0058).
//! Nothing here talks to a network: hosting the two files is the maintainers'.

use crate::{Failure, open_key, read_bounded, read_key_file, write_replacing};
use package::key::{PublicKey, SIGNATURE_LEN};
use package::keyfile;
use package::releases::{
    self, ARCHS, Arch, Artifact, Channel, Delegation, KINDS, Kind, MAX_ARTIFACT_SIZE,
    MAX_DELEGATION_FILE, MAX_DELEGATION_LIFETIME, MAX_LIFETIME, MAX_MANIFEST, MAX_RELEASES,
    MAX_SERIAL, Manifest, Release,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;

/// The manifest's file in the output directory; the browser fetches it from the URL it
/// is built with, and its signature from the same URL with `.sig` added.
pub(crate) const MANIFEST_FILE: &str = "releases.json";
/// The detached signature of [`MANIFEST_FILE`].
pub(crate) const SIGNATURE_FILE: &str = "releases.json.sig";
/// The root key's current delegation to the release key; not published by itself
/// (every manifest carries it).
pub(crate) const DELEGATION_FILE: &str = "delegation.json";

/// Days a manifest stays valid after signing unless `--days` says otherwise. The
/// browser reports an expired manifest instead of a release, so it is signed again
/// (`devkit release sign`) before then, about weekly.
const DEFAULT_DAYS: i64 = 7;

/// Days a delegation runs unless `--days` says otherwise.
const DEFAULT_DELEGATION_DAYS: i64 = 365;

/// Parses `--days` for a manifest: 1 to its longest lifetime.
pub(crate) fn days(text: Option<&str>) -> Result<i64, Failure> {
    parse_days(text, DEFAULT_DAYS, MAX_LIFETIME / 86_400)
}

/// Parses `--days` for a delegation: 1 to its longest lifetime.
pub(crate) fn delegation_days(text: Option<&str>) -> Result<i64, Failure> {
    parse_days(
        text,
        DEFAULT_DELEGATION_DAYS,
        MAX_DELEGATION_LIFETIME / 86_400,
    )
}

fn parse_days(text: Option<&str>, default: i64, max: i64) -> Result<i64, Failure> {
    match text {
        None => Ok(default),
        Some(text) => match text.parse::<i64>() {
            Ok(days) if (1..=max).contains(&days) => Ok(days),
            _ => Err(Failure::Usage(format!(
                "--days must be a whole number from 1 to {max}"
            ))),
        },
    }
}

/// Parses `--arch`: one of the architectures the project builds.
pub(crate) fn arch(text: Option<&str>) -> Result<Option<Arch>, Failure> {
    text.map(|name| {
        Arch::from_name(name).ok_or_else(|| {
            Failure::Usage(format!(
                "--arch must be one of {}",
                ARCHS.map(Arch::name).join(", ")
            ))
        })
    })
    .transpose()
}

/// What `add` and `sign` share: where the manifest is and how it is signed.
pub(crate) struct Signing<'a> {
    pub dir: &'a Path,
    pub key: &'a Path,
    pub days: i64,
    /// The architecture of the manifest's files: required for a new manifest, and
    /// checked against an existing one's.
    pub arch: Option<Arch>,
    pub passphrase_file: Option<&'a Path>,
}

/// One built file: its kind from its name, its size and SHA-256 read from it.
pub(crate) fn artifact(path: &Path) -> Result<Artifact, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name in UTF-8", path.display()))?;
    let kind = Kind::of_file(name).ok_or_else(|| {
        format!(
            "{} is not a release file: its name does not end in .tar.gz, .tar.xz, \
             .tar.zst, .deb, .rpm, .AppImage or .msi",
            path.display()
        )
    })?;
    releases::check_file_name(name, kind).map_err(|why| format!("{}: {why}", path.display()))?;
    let mut file =
        fs::File::open(path).map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut size: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
        if size > MAX_ARTIFACT_SIZE {
            return Err(format!(
                "{} is larger than {MAX_ARTIFACT_SIZE} bytes",
                path.display()
            ));
        }
    }
    if size == 0 {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(Artifact {
        kind,
        file: name.to_string(),
        size,
        sha256: hasher.finalize().into(),
    })
}

/// The delegation in `dir` and the root key that signed it; `None` if there is none.
fn read_delegation(dir: &Path) -> Result<Option<(PublicKey, Delegation)>, String> {
    let path = dir.join(DELEGATION_FILE);
    if !path.exists() {
        return Ok(None);
    }
    releases::parse_delegation_file(&read_bounded(&path, MAX_DELEGATION_FILE)?)
        .map(Some)
        .map_err(|why| format!("{}: {why}", path.display()))
}

/// The manifest already in `dir`, checked against the root key `root`; `None` if
/// there is none yet.
fn read_existing(dir: &Path, root: &PublicKey) -> Result<Option<Manifest>, String> {
    let path = dir.join(MANIFEST_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_bounded(&path, MAX_MANIFEST)?;
    let signature = read_bounded(&dir.join(SIGNATURE_FILE), SIGNATURE_LEN)?;
    releases::open(&bytes, &signature, root)
        .map(Some)
        .map_err(|why| format!("{}: {why}", path.display()))
}

fn now() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "the system clock is set before 1970".to_string())
}

/// Reads the existing manifest, lets `change` turn its releases into the new ones, and
/// signs the result with a raised serial and a new expiry. `change` gets `None` when
/// there is no manifest yet.
fn update(
    signing: &Signing<'_>,
    change: impl FnOnce(Option<Vec<Release>>) -> Result<Vec<Release>, Failure>,
) -> Result<Manifest, Failure> {
    let public = keyfile::public_key(&read_key_file(signing.key)?)
        .map_err(|why| format!("{}: {why}", signing.key.display()))?;
    let (root, delegation) = read_delegation(signing.dir)?.ok_or_else(|| {
        Failure::Failed(format!(
            "{} has no {DELEGATION_FILE}; delegate to the release key first (devkit \
             release delegate)",
            signing.dir.display()
        ))
    })?;
    if delegation.key != public {
        return Err(Failure::Failed(format!(
            "{} delegates to the key {}, not to {} ({})",
            signing.dir.join(DELEGATION_FILE).display(),
            delegation.key.fingerprint(),
            public.fingerprint(),
            signing.key.display()
        )));
    }
    let now = now()?;
    if delegation.expires <= now + signing.days * 86_400 {
        return Err(Failure::Failed(format!(
            "the delegation in {} expires on {}, before the manifest would; delegate \
             again first (devkit release delegate)",
            signing.dir.display(),
            package::index::format_time(delegation.expires)
        )));
    }
    let existing = read_existing(signing.dir, &root)?;
    let serial = existing.as_ref().map_or(1, |m| m.serial + 1);
    let existing_arch = existing.as_ref().map(|m| m.arch);
    let releases = change(existing.map(|m| m.releases))?;
    let arch = match (existing_arch, signing.arch) {
        (Some(existing), Some(arch)) if existing != arch => {
            return Err(Failure::Failed(format!(
                "the manifest in {} is for {}, not {}; each architecture has a manifest \
                 (a directory) of its own",
                signing.dir.display(),
                existing.name(),
                arch.name()
            )));
        }
        (Some(existing), _) => existing,
        (None, Some(arch)) => arch,
        (None, None) => {
            return Err(Failure::Usage(
                "--arch is required for a new manifest".to_string(),
            ));
        }
    };
    let manifest = Manifest {
        serial,
        generated: now,
        expires: now + signing.days * 86_400,
        channel: Channel::Stable,
        arch,
        delegation,
        releases,
    };
    let bytes = manifest.to_json();
    releases::parse(&bytes).map_err(|why| format!("the new manifest is refused: {why}"))?;
    let key = open_key(signing.key, signing.passphrase_file)?;
    let signature = releases::sign(&bytes, &key);
    fs::create_dir_all(signing.dir)
        .map_err(|err| format!("cannot create {}: {err}", signing.dir.display()))?;
    write_replacing(&signing.dir.join(MANIFEST_FILE), &bytes)?;
    write_replacing(&signing.dir.join(SIGNATURE_FILE), &signature)?;
    Ok(manifest)
}

/// `devkit release add`: adds the release `version` made of the files `artifacts` to
/// the manifest in `signing.dir` (made if missing) and signs it. A version already
/// listed is refused, never replaced: browsers may have seen its hashes.
pub(crate) fn add(
    signing: &Signing<'_>,
    version: &str,
    date: &str,
    notes: &str,
    minimum: &str,
    artifacts: &[&Path],
) -> Result<(), Failure> {
    let version = releases::release_version(version).map_err(Failure::Usage)?;
    releases::check_date(date).map_err(Failure::Usage)?;
    releases::check_notes_url(notes).map_err(Failure::Usage)?;
    let minimum = releases::release_version(minimum)
        .map_err(|why| Failure::Usage(format!("--minimum: {why}")))?;
    if minimum > version {
        return Err(Failure::Usage(format!(
            "--minimum {minimum} is newer than the release {version}"
        )));
    }
    let mut files: Vec<Artifact> = Vec::with_capacity(artifacts.len());
    for path in artifacts {
        let artifact = artifact(path)?;
        if files.iter().any(|a| a.kind == artifact.kind) {
            return Err(Failure::Failed(format!(
                "more than one {} file: a release has at most one of each kind ({})",
                artifact.kind.name(),
                KINDS.map(Kind::name).join(", ")
            )));
        }
        files.push(artifact);
    }
    files.sort_by_key(|a| a.kind);
    let release = Release {
        version: version.clone(),
        date: date.to_string(),
        notes: notes.to_string(),
        minimum,
        artifacts: files,
    };
    let count = release.artifacts.len();
    let manifest = update(signing, |existing| {
        let mut releases = existing.unwrap_or_default();
        if releases.iter().any(|r| r.version == version) {
            return Err(Failure::Failed(format!(
                "{version} is already in the manifest; a listed release is never changed, \
                 so publish it as a new version"
            )));
        }
        let at = releases
            .iter()
            .position(|r| r.version < version)
            .unwrap_or(releases.len());
        releases.insert(at, release);
        releases.truncate(MAX_RELEASES);
        Ok(releases)
    })?;
    println!(
        "{}: serial {}, {version} ({count} files) added; newest {} of {}",
        signing.dir.join(MANIFEST_FILE).display(),
        manifest.serial,
        manifest.newest().version,
        manifest.releases.len()
    );
    Ok(())
}

/// `devkit release delegate`: signs with the root key at `root` a delegation to the
/// release key at `to`, running for `days`, and writes it to `dir` (made if missing)
/// with a serial above the one there. A delegation to a new release key revokes the
/// old key for every browser that sees a manifest carrying it. The manifest must be
/// signed again to carry it.
pub(crate) fn delegate(
    dir: &Path,
    root: &Path,
    to: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let key = keyfile::public_key(&read_key_file(to)?)
        .map_err(|why| format!("{}: {why}", to.display()))?;
    let root_public = keyfile::public_key(&read_key_file(root)?)
        .map_err(|why| format!("{}: {why}", root.display()))?;
    if key == root_public {
        return Err(Failure::Failed(
            "the release key is the root key; the root key only signs delegations".to_string(),
        ));
    }
    let previous = read_delegation(dir)?;
    if let Some((previous_root, _)) = &previous
        && *previous_root != root_public
    {
        return Err(Failure::Failed(format!(
            "{} was signed by the root key {}, not {} ({}); browsers know only one root key",
            dir.join(DELEGATION_FILE).display(),
            previous_root.fingerprint(),
            root_public.fingerprint(),
            root.display()
        )));
    }
    let serial = previous.as_ref().map_or(1, |(_, d)| d.serial + 1);
    if serial > MAX_SERIAL {
        return Err(Failure::Failed(
            "the delegation serial is exhausted".to_string(),
        ));
    }
    let expires = now()? + days * 86_400;
    let root_key = open_key(root, passphrase_file)?;
    let delegation = Delegation::sign(&root_key, key, serial, expires);
    fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    write_replacing(
        &dir.join(DELEGATION_FILE),
        &releases::delegation_file(&root_public, &delegation),
    )?;
    println!(
        "{}: serial {serial}, release key {} until {}; sign the manifest again (devkit \
         release sign) to publish it",
        dir.join(DELEGATION_FILE).display(),
        key.fingerprint(),
        package::index::format_time(expires)
    );
    Ok(())
}

/// `devkit release embed`: writes `out`, the AppImage `image` followed by the signed
/// manifest in `dir` (`package::releases::embedded_trailer`). The manifest must verify
/// under the root key of the delegation in `dir` and list `image`'s exact size and
/// SHA-256 as an AppImage: the published file is the one the installer accepts.
pub(crate) fn embed(dir: &Path, image: &Path, out: &Path) -> Result<(), Failure> {
    let (root, _) = read_delegation(dir)?.ok_or_else(|| {
        Failure::Failed(format!(
            "{} has no {DELEGATION_FILE}; delegate to the release key first (devkit release \
             delegate)",
            dir.display()
        ))
    })?;
    let manifest = read_existing(dir, &root)?.ok_or_else(|| {
        Failure::Failed(format!(
            "{} has no {MANIFEST_FILE}; add the release first (devkit release add)",
            dir.display()
        ))
    })?;
    let artifact = artifact(image)?;
    if artifact.kind != Kind::AppImage {
        return Err(Failure::Failed(format!(
            "{} is not an AppImage; only an AppImage carries its manifest",
            image.display()
        )));
    }
    let release = manifest
        .release_of(Kind::AppImage, artifact.size, &artifact.sha256)
        .ok_or_else(|| {
            Failure::Failed(format!(
                "the manifest in {} does not list {} with its size and SHA-256; add it (devkit \
                 release add) and embed the file that was added",
                dir.display(),
                image.display()
            ))
        })?;
    let mut bytes =
        fs::read(image).map_err(|err| format!("cannot read {}: {err}", image.display()))?;
    let tail = &bytes[bytes.len() - releases::embedded_tail_len(bytes.len() as u64)..];
    if releases::split_embedded(bytes.len() as u64, tail)
        .ok()
        .flatten()
        .is_some()
    {
        return Err(Failure::Failed(format!(
            "{} already carries a manifest",
            image.display()
        )));
    }
    let manifest_bytes = read_bounded(&dir.join(MANIFEST_FILE), MAX_MANIFEST)?;
    let signature: [u8; SIGNATURE_LEN] = read_bounded(&dir.join(SIGNATURE_FILE), SIGNATURE_LEN)?
        .try_into()
        .map_err(|_| format!("{} is not a signature", dir.join(SIGNATURE_FILE).display()))?;
    let trailer = releases::embedded_trailer(&manifest_bytes, &signature).ok_or_else(|| {
        format!(
            "{} is too large to embed",
            dir.join(MANIFEST_FILE).display()
        )
    })?;
    bytes.extend_from_slice(&trailer);
    write_replacing(out, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out, fs::Permissions::from_mode(0o755))
            .map_err(|err| format!("cannot make {} executable: {err}", out.display()))?;
    }
    println!(
        "{}: release {} with manifest serial {} ({} bytes before it)",
        out.display(),
        release.version,
        manifest.serial,
        artifact.size
    );
    Ok(())
}

/// `devkit release sign`: signs the manifest in `signing.dir` again with a raised
/// serial and a new expiry, carrying the delegation in the directory.
pub(crate) fn sign(signing: &Signing<'_>) -> Result<(), Failure> {
    let manifest = update(signing, |existing| {
        existing.ok_or_else(|| {
            Failure::Failed(format!(
                "{} has no {MANIFEST_FILE}; add a release first (devkit release add)",
                signing.dir.display()
            ))
        })
    })?;
    println!(
        "{}: serial {}, valid until {}, signed by {}",
        signing.dir.join(MANIFEST_FILE).display(),
        manifest.serial,
        package::index::format_time(manifest.expires),
        manifest.key().fingerprint()
    );
    Ok(())
}
