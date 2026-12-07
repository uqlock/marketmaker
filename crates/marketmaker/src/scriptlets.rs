//! `devkit scriptlets add` and `devkit scriptlets remove`: the maintainers' commands
//! for the manifest of reviewed uBlock Origin versions (`package::resources`, ADR 0054).
//!
//! The browser downloads uBlock Origin's scriptlet files from uBlock Origin's own
//! repository, by commit, and accepts only files whose SHA-256 a manifest signed with
//! the project's key lists. After reviewing a uBlock Origin commit, a maintainer runs
//! `add` on a checkout of exactly that commit: it lists the files the browser
//! downloads (every module in `src/js/resources/` and the modules they import),
//! hashes them, adds the release in front of those already in the manifest, raises the
//! serial and signs the result. The checkout must be clean and at the commit named, so
//! the hashes are those of the reviewed code. `remove` takes a release out again, for
//! one found harmful after it was signed. Nothing here talks to a network: hosting
//! the two files is the maintainer's.

use crate::{Failure, open_key, read_bounded, read_key_file, write_replacing};
use package::key::{PublicKey, SIGNATURE_LEN};
use package::keyfile;
use package::resources::{
    self, MAX_FILES, MAX_LIFETIME, MAX_MANIFEST, MAX_RELEASES, Manifest, Release,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The manifest's file in the output directory; the browser fetches it from the URL it
/// is configured with, and its signature from the same URL with `.sig` added.
pub(crate) const MANIFEST_FILE: &str = "scriptlets-manifest.json";
/// The detached signature of [`MANIFEST_FILE`].
pub(crate) const SIGNATURE_FILE: &str = "scriptlets-manifest.json.sig";

/// The directory, inside uBlock Origin's repository, whose modules are the resources.
const RESOURCES_DIR: &str = "src/js/resources";
/// Largest module read from the checkout; the browser refuses larger ones too.
const MAX_MODULE: usize = 1024 * 1024;
/// Days a manifest stays valid after signing unless `--days` says otherwise.
const DEFAULT_DAYS: i64 = 90;

/// Parses `--days`: 1 to the manifest's longest lifetime.
pub(crate) fn days(text: Option<&str>) -> Result<i64, Failure> {
    let max = MAX_LIFETIME / 86_400;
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

/// The relative module paths `text` imports (`import ... from './x.js'`,
/// `import './x.js'`), in order. Only plain string literals right after `from` or
/// `import` count; that is how uBlock Origin's resource modules import each other.
pub(crate) fn imports(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        if !line.starts_with("import ") && !line.starts_with("} from ") {
            continue;
        }
        let rest = match line.rfind(" from ") {
            Some(at) => &line[at + " from ".len()..],
            None => &line["import ".len()..],
        };
        let rest = rest.trim_start();
        let Some(quote) = rest.chars().next().filter(|c| *c == '\'' || *c == '"') else {
            continue;
        };
        if let Some(end) = rest[1..].find(quote) {
            let path = &rest[1..1 + end];
            if path.starts_with("./") || path.starts_with("../") {
                found.push(path.to_string());
            }
        }
    }
    found
}

/// Resolves the relative import `target` of the module at `from` (both repository
/// paths with `/`); `None` if it leaves the repository.
fn resolve(from: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for segment in target.split('/') {
        match segment {
            "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The files the browser downloads from the checkout at `root`, with their SHA-256:
/// every `.js` module in [`RESOURCES_DIR`] and every module they import, transitively,
/// sorted by path. Each path must be one the manifest accepts.
pub(crate) fn release_files(root: &Path) -> Result<Vec<(String, [u8; 32])>, String> {
    let dir = root.join(RESOURCES_DIR);
    let entries =
        fs::read_dir(&dir).map_err(|err| format!("cannot read {}: {err}", dir.display()))?;
    let mut pending = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot read {}: {err}", dir.display()))?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| format!("{} holds a file whose name is not UTF-8", dir.display()))?;
        if name.ends_with(".js") {
            pending.push(format!("{RESOURCES_DIR}/{name}"));
        }
    }
    let mut seen = BTreeSet::new();
    let mut files = Vec::new();
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        resources::check_path(&path).map_err(|why| format!("{path}: {why}"))?;
        let bytes = read_bounded(&root.join(&path), MAX_MODULE)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| format!("{path} is not UTF-8"))?;
        for target in imports(text) {
            let resolved = resolve(&path, &target)
                .ok_or_else(|| format!("{path} imports {target}, outside the repository"))?;
            pending.push(resolved);
        }
        files.push((path, Sha256::digest(&bytes).into()));
        if files.len() > MAX_FILES {
            return Err(format!("the release has more than {MAX_FILES} files"));
        }
    }
    if files.is_empty() {
        return Err(format!("{} holds no module", dir.display()));
    }
    files.sort();
    Ok(files)
}

/// Checks that the checkout at `root` is clean and at `commit`, through `git`.
fn check_checkout(root: &Path, commit: &str) -> Result<(), String> {
    let git = |args: &[&str]| -> Result<String, String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .map_err(|err| format!("cannot run git: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "git {} failed in {}: {}",
                args.join(" "),
                root.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    let head = git(&["rev-parse", "HEAD"])?;
    if head != commit {
        return Err(format!(
            "{} is at commit {head}, not the reviewed commit {commit}",
            root.display()
        ));
    }
    let changes = git(&[
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        "src/js",
    ])?;
    if !changes.is_empty() {
        return Err(format!(
            "{} has changes in src/js that are not in commit {commit}:\n{changes}",
            root.display()
        ));
    }
    Ok(())
}

/// The manifest already in `dir`, checked with `key`; `None` if there is none yet.
fn read_existing(dir: &Path, key: &PublicKey) -> Result<Option<Manifest>, String> {
    let path = dir.join(MANIFEST_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_bounded(&path, MAX_MANIFEST)?;
    let signature = read_bounded(&dir.join(SIGNATURE_FILE), SIGNATURE_LEN)?;
    resources::open(&bytes, &signature, key)
        .map(Some)
        .map_err(|why| format!("{}: {why}", path.display()))
}

/// `devkit scriptlets add`: adds the release at `commit` (version `version`) of the
/// checkout at `checkout` in front of the manifest in `dir` (made if missing), and
/// signs it with the key at `key_path`, valid for `days` days.
pub(crate) fn add(
    dir: &Path,
    checkout: &Path,
    version: &str,
    commit: &str,
    key_path: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    resources::check_version(version).map_err(Failure::Usage)?;
    resources::check_commit(commit).map_err(Failure::Usage)?;
    check_checkout(checkout, commit)?;
    let files = release_files(checkout)?;
    let public = keyfile::public_key(&read_key_file(key_path)?)
        .map_err(|why| format!("{}: {why}", key_path.display()))?;
    let existing = read_existing(dir, &public)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "the system clock is set before 1970".to_string())?;
    let release = Release {
        version: version.to_string(),
        commit: commit.to_string(),
        files,
    };
    let mut releases = vec![release];
    let mut serial = 1;
    if let Some(existing) = existing {
        serial = existing.serial + 1;
        releases.extend(existing.releases.into_iter().filter(|r| r.commit != commit));
    }
    releases.truncate(MAX_RELEASES);
    let manifest = Manifest {
        key: public,
        serial,
        generated: now,
        expires: now + days * 86_400,
        releases,
    };
    let bytes = manifest.to_json();
    resources::parse(&bytes).map_err(|why| format!("the new manifest is refused: {why}"))?;
    let key = open_key(key_path, passphrase_file)?;
    let signature = resources::sign(&bytes, &key);
    fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    write_replacing(&dir.join(MANIFEST_FILE), &bytes)?;
    write_replacing(&dir.join(SIGNATURE_FILE), &signature)?;
    println!(
        "{}: serial {serial}, uBlock Origin {version} ({} files) first of {}",
        dir.join(MANIFEST_FILE).display(),
        manifest.releases[0].files.len(),
        manifest.releases.len()
    );
    Ok(())
}

/// `devkit scriptlets remove`: drops the release at `commit` from the manifest in `dir`
/// and signs the rest again with the key at `key_path`, valid for `days` days, so that
/// a release found harmful after it was signed is accepted no longer. A browser that
/// fetches the new manifest unloads the release. The manifest must keep at least one
/// release; the release compiled into the browser stays accepted whatever the manifest
/// says, and revoking it needs a new browser release.
pub(crate) fn remove(
    dir: &Path,
    commit: &str,
    key_path: &Path,
    days: i64,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    resources::check_commit(commit).map_err(Failure::Usage)?;
    let public = keyfile::public_key(&read_key_file(key_path)?)
        .map_err(|why| format!("{}: {why}", key_path.display()))?;
    let existing = read_existing(dir, &public)?
        .ok_or_else(|| format!("{} holds no manifest", dir.join(MANIFEST_FILE).display()))?;
    if !existing.releases.iter().any(|r| r.commit == commit) {
        return Err(Failure::Failed(format!(
            "the manifest lists no release at commit {commit}"
        )));
    }
    let releases: Vec<Release> = existing
        .releases
        .into_iter()
        .filter(|r| r.commit != commit)
        .collect();
    if releases.is_empty() {
        return Err(Failure::Failed(format!(
            "commit {commit} is the manifest's only release, and a manifest lists at least \
             one; add a reviewed release first (the one built into the browser, for example), \
             then remove this one"
        )));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "the system clock is set before 1970".to_string())?;
    let manifest = Manifest {
        key: public,
        serial: existing.serial + 1,
        generated: now,
        expires: now + days * 86_400,
        releases,
    };
    let bytes = manifest.to_json();
    resources::parse(&bytes).map_err(|why| format!("the new manifest is refused: {why}"))?;
    let key = open_key(key_path, passphrase_file)?;
    let signature = resources::sign(&bytes, &key);
    write_replacing(&dir.join(MANIFEST_FILE), &bytes)?;
    write_replacing(&dir.join(SIGNATURE_FILE), &signature)?;
    println!(
        "{}: serial {}, commit {commit} removed, uBlock Origin {} first of {}",
        dir.join(MANIFEST_FILE).display(),
        manifest.serial,
        manifest.releases[0].version,
        manifest.releases.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_are_the_relative_string_literals_after_from_or_import() {
        let text = "import { a } from './a.js';\n\
                    import {\n    b,\n} from '../b.js';\n\
                    import './side.js';\n\
                    import x from \"./double.js\";\n\
                    import y from 'https://example.org/y.js';\n\
                    const s = \"import z from './not-code.js'\";\n\
                    // import w from './comment.js';\n";
        assert_eq!(
            imports(text),
            ["./a.js", "../b.js", "./side.js", "./double.js"]
        );
    }

    #[test]
    fn imports_resolve_inside_the_repository_only() {
        assert_eq!(
            resolve("src/js/resources/a.js", "./b.js").as_deref(),
            Some("src/js/resources/b.js")
        );
        assert_eq!(
            resolve("src/js/resources/a.js", "../c.js").as_deref(),
            Some("src/js/c.js")
        );
        assert_eq!(resolve("src/a.js", "../../x.js"), None);
    }
}
