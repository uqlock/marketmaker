//! `marketmaker submission check|fetch`: plugins of other publishers submitted to a
//! marketplace through pull requests, as the official registry takes them (the
//! browser's `docs/plugins/marketplaces.md`, section 6).
//!
//! A publisher adds or changes `plugins/<id>.toml` (and, the first time,
//! `publishers/<fingerprint>.toml`), naming a signed package it hosts and its SHA-256.
//! `check` is what CI runs on the pull request: it needs no key and trusts nothing the
//! pull request brings. Authorization comes from the base branch only: its signed index
//! (opened with the marketplace's pinned fingerprint), its publisher files and its
//! plugin files. `fetch` is the maintainer's first step after merging: the same checks
//! against the checkout, and the verified package written where `marketmaker add`
//! takes it. Signing (`add`), attaching the package to its release and committing stay
//! separate steps, so the marketplace key is used only on the maintainer's machine and
//! never in a process that talks to a network.
//!
//! Every package is downloaded over HTTPS (redirects only under the browser's rule),
//! at most `package::container::MAX_PACKAGE` bytes, and its SHA-256 compared with the
//! plugin file's before any of it is parsed.

use crate::marketplace::{check_bytes, checked_package, read_index};
use crate::registry::{
    self, PLUGINS_DIR, PUBLISHERS_DIR, Plugin, Publisher, RemoteImage, file_path, hex, stem_in,
};
use crate::remote::{Fetch, download};
use crate::review::{Label, review};
use crate::{Failure, read_bounded, write_replacing};
use package::container::MAX_PACKAGE;
use package::index::{self, INDEX_FILE, Index, Packages, Pin};
use package::key::PublicKey;
use package::media::{self, Image, Role};
use package::rotation::{KeyDecision, accept_key};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// Most files and directories read from a checkout when comparing two of them.
const MAX_TREE_ENTRIES: usize = 100_000;

/// The marketplace a submission is checked against: its signed index, and where the
/// packages it lists are.
struct Listed<'a> {
    index: Index,
    /// The checkout holding the index (and, for a tree marketplace, its packages).
    dir: &'a Path,
    /// The marketplace's URL as users add it, from which release packages are derived.
    base_url: String,
}

/// A submitted version that passed every check.
#[derive(Debug)]
struct Accepted {
    bytes: Vec<u8>,
    name: String,
    labels: BTreeSet<Label>,
    notes: Vec<String>,
    /// The cover, then the screenshots, downloaded and checked.
    images: Vec<Fetched>,
}

/// A cover or screenshot of a submission, downloaded and checked.
#[derive(Debug)]
struct Fetched {
    role: Role,
    image: Image,
    caption: Option<String>,
    bytes: Vec<u8>,
}

/// Downloads `remote` for `role`, at most the role's byte limit, and checks it: the
/// SHA-256 the plugin file gives before anything else, then the image itself.
fn fetch_image(remote: &RemoteImage, role: Role, fetch: &dyn Fetch) -> Result<Fetched, String> {
    let bytes = download(fetch, &remote.url, role.max_bytes())?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != remote.sha256 {
        return Err(format!(
            "the image at {} has the SHA-256 {}, not the {} its plugin file gives",
            remote.url,
            hex(&Sha256::digest(&bytes)),
            hex(&remote.sha256)
        ));
    }
    let image = media::inspect(&bytes, role).map_err(|why| format!("{}: {why}", remote.url))?;
    Ok(Fetched {
        role,
        image,
        caption: remote.caption.clone(),
        bytes,
    })
}

/// Opens the index in `dir` with the marketplace's key: the one `fingerprint` names
/// (short or full), or the index's own when none is given. Its freshness does not
/// matter here: a submission is listed by `add`, which signs it again.
fn open_listed<'a>(
    dir: &'a Path,
    fingerprint: Option<&str>,
    remote: &str,
) -> Result<Listed<'a>, Failure> {
    let base_url = index::base_url(remote).map_err(|why| Failure::Usage(why.to_string()))?;
    let (bytes, signature) = read_index(dir)?;
    let shown = dir.join(INDEX_FILE);
    let parsed = index::parse(&bytes).map_err(|why| format!("{}: {why}", shown.display()))?;
    let pin = match fingerprint {
        Some(text) => Pin::Fingerprint(text),
        None => Pin::Key(&parsed.key),
    };
    let index = index::open(&bytes, &signature, pin)
        .map_err(|why| format!("{}: {why}", shown.display()))?;
    Ok(Listed {
        index,
        dir,
        base_url,
    })
}

/// The listed package of `entry`, checked against it: from the tree, or downloaded
/// from its release.
fn listed_package(
    listed: &Listed<'_>,
    entry: &index::Entry,
    fetch: &dyn Fetch,
) -> Result<Vec<u8>, String> {
    let (bytes, shown) = match listed.index.packages {
        Packages::Tree => {
            let path = listed.dir.join(entry.package_path());
            (
                read_regular(&path, MAX_PACKAGE)?,
                path.display().to_string(),
            )
        }
        Packages::GithubReleases => {
            let url = listed
                .index
                .package_url(&listed.base_url, entry)
                .map_err(|why| why.to_string())?;
            (download(fetch, &url, MAX_PACKAGE as u64)?, url)
        }
    };
    check_bytes(entry, &bytes, &shown)?;
    Ok(bytes)
}

/// Letters and digits of `name`, lowercased: names equal under this are too close to
/// tell apart on a card ("uqLock", "UQ-Lock", "uq lock").
fn skeleton(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Refuses a publisher name that another publisher file or another key's listed
/// plugins already use, so that no one can publish as someone else. A listed plugin
/// `id` itself is left to the key rotation check. With `handed_over_from`, the listed
/// key of the plugin being updated, that key's publisher file and plugins may share the
/// name: the update is accepted only if that key handed the plugin over to the new
/// one, which the caller checks.
fn check_publisher_name(
    fingerprint: &str,
    publisher: &Publisher,
    publishers: &[(String, Publisher)],
    index: &Index,
    id: Option<&str>,
    handed_over_from: Option<&PublicKey>,
) -> Result<(), String> {
    let name = skeleton(&publisher.name);
    let vouched = |key: &PublicKey| Some(key) == handed_over_from;
    if let Some((other, _)) = publishers
        .iter()
        .find(|(other, p)| other != fingerprint && !vouched(&p.key) && skeleton(&p.name) == name)
    {
        return Err(format!(
            "the publisher name {:?} is taken by {}",
            publisher.name,
            file_path(PUBLISHERS_DIR, other)
        ));
    }
    if let Some(entry) = index.plugins.iter().find(|e| {
        e.key != publisher.key
            && !vouched(&e.key)
            && Some(e.id.as_str()) != id
            && skeleton(&e.publisher) == name
    }) {
        return Err(format!(
            "the publisher name {:?} is the publisher of the listed {}, signed by another \
             key ({}); if the publisher changed its key, a maintainer lists it by hand",
            publisher.name,
            entry.id,
            entry.key.fingerprint()
        ));
    }
    Ok(())
}

/// Every check of a submitted version against the marketplace, in the order the
/// browser would read it: the listed version first, then the download (its SHA-256
/// before anything else), the package's signature and manifest, the publisher, the
/// key that signed the listed version, the plugin's name, and the review it needs.
fn check_plugin(
    plugin: &Plugin,
    publisher: &Publisher,
    publishers: &[(String, Publisher)],
    listed: &Listed<'_>,
    fetch: &dyn Fetch,
) -> Result<Accepted, String> {
    let entry = listed.index.entry(&plugin.id);
    if let Some(entry) = entry
        && plugin.version <= entry.version
    {
        return Err(format!(
            "{} {} is not newer than the listed {}",
            plugin.id, plugin.version, entry.version
        ));
    }
    check_publisher_name(
        &plugin.publisher,
        publisher,
        publishers,
        &listed.index,
        Some(&plugin.id),
        entry.map(|e| &e.key),
    )?;
    let bytes = download(fetch, &plugin.url, MAX_PACKAGE as u64)?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != plugin.sha256 {
        return Err(format!(
            "the package at {} has the SHA-256 {}, not the {} its plugin file gives",
            plugin.url,
            hex(&Sha256::digest(&bytes)),
            hex(&plugin.sha256)
        ));
    }
    let (package, manifest) =
        checked_package(&bytes).map_err(|why| format!("the package at {}: {why}", plugin.url))?;
    if manifest.id != plugin.id || manifest.version != plugin.version {
        return Err(format!(
            "the package is {} {}, the plugin file asks for {} {}",
            manifest.id, manifest.version, plugin.id, plugin.version
        ));
    }
    if *package.key() != publisher.key {
        return Err(format!(
            "the package is signed by {}, not by the publisher key {} the plugin file names",
            package.key().fingerprint(),
            publisher.key.fingerprint()
        ));
    }
    if manifest.publisher.name != publisher.name {
        return Err(format!(
            "the package's manifest names the publisher {:?}, its publisher file {:?}",
            manifest.publisher.name, publisher.name
        ));
    }
    let mut notes = Vec::new();
    if let Some(entry) = entry {
        match accept_key(&entry.key, &plugin.id, &package) {
            Ok(KeyDecision::Same) => {}
            Ok(KeyDecision::Rotated { from, to }) => notes.push(format!(
                "the publisher key changes from {} to {} through the package's key \
                 rotation statement",
                from.fingerprint(),
                to.fingerprint()
            )),
            Err(why) => {
                return Err(format!(
                    "{} is listed, signed by {}, and this package is not its update: {why}",
                    plugin.id,
                    entry.key.fingerprint()
                ));
            }
        }
    }
    let name = skeleton(&manifest.name);
    if let Some(other) = listed
        .index
        .plugins
        .iter()
        .find(|e| e.id != plugin.id && skeleton(&e.name) == name)
    {
        return Err(format!(
            "the plugin's name {:?} is too close to the listed {} ({:?})",
            manifest.name, other.id, other.name
        ));
    }
    let previous = match entry {
        Some(entry) => {
            let bytes = listed_package(listed, entry, fetch).map_err(|why| {
                format!(
                    "cannot read the listed {} {} to compare: {why}",
                    entry.id, entry.version
                )
            })?;
            Some(checked_package(&bytes)?.1)
        }
        None => None,
    };
    let (labels, review_notes) = review(previous.as_ref(), &manifest);
    notes.extend(review_notes);
    let mut images = Vec::new();
    if let Some(cover) = &plugin.cover {
        images.push(fetch_image(cover, Role::Cover, fetch)?);
    }
    for shot in &plugin.screenshots {
        images.push(fetch_image(shot, Role::Screenshot, fetch)?);
    }
    if !images.is_empty() {
        notes.push(format!(
            "the plugin file shows {} image(s) with the listing: look at them, they appear on \
             the marketplace's pages as they are",
            images.len()
        ));
    }
    let name = manifest.name.clone();
    Ok(Accepted {
        bytes,
        name,
        labels,
        notes,
        images,
    })
}

/// Decides whether `submitter` may submit for the publisher file `stem`, from the base
/// branch's version (`base`) when there is one: a new publisher file only lists who
/// may submit for it and is flagged for a maintainer to confirm; a changed one is
/// flagged too. A new publisher file for a key that already signs plugins `index`
/// lists is refused: a public key proves nothing about who copies it into a file, so
/// those files are a maintainer's to add.
fn authorize(
    stem: &str,
    base: Option<&Publisher>,
    head: &Publisher,
    submitter: &str,
    index: &Index,
) -> Result<BTreeSet<Label>, String> {
    let shown = file_path(PUBLISHERS_DIR, stem);
    let mut labels = BTreeSet::new();
    match base {
        None => {
            let signed: Vec<&str> = index
                .plugins
                .iter()
                .filter(|e| e.key == head.key)
                .map(|e| e.id.as_str())
                .collect();
            if !signed.is_empty() {
                return Err(format!(
                    "{shown} is new, but its key already signs the listed {}; anyone can                      copy a public key, so a maintainer adds publisher files for listed keys",
                    signed.join(", ")
                ));
            }
            if !head.allows(submitter) {
                return Err(format!(
                    "the pull request's author {submitter} is not in the github list of \
                     the new {shown}"
                ));
            }
            labels.insert(Label::NewPublisher);
        }
        Some(base) => {
            if !base.allows(submitter) {
                return Err(format!(
                    "the pull request's author {submitter} is not one of the GitHub \
                     accounts {shown} lists on the base branch; one of them must submit, or \
                     add {submitter} there first"
                ));
            }
            if base.key != head.key {
                return Err(format!("{shown} changes its key; keys are never changed"));
            }
            if base != head {
                labels.insert(Label::PublisherChanged);
            }
        }
    }
    Ok(labels)
}

/// What changed in a file between two checkouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Modified,
    Removed,
}

/// A path in a checkout: a regular file or a directory; anything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
}

/// Every file and directory under `root`, by `/`-separated relative path, except the
/// top-level `.git`. Symbolic links and special files are refused: a pull request could
/// otherwise add a link that reads as another file.
fn tree(root: &Path) -> Result<BTreeMap<String, Kind>, String> {
    let mut found = BTreeMap::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let entries =
            fs::read_dir(&dir).map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
            let name = entry.file_name().into_string().map_err(|name| {
                format!(
                    "{} holds a name that is not UTF-8: {}",
                    dir.display(),
                    name.to_string_lossy()
                )
            })?;
            if prefix.is_empty() && name == ".git" {
                continue;
            }
            let path = format!("{prefix}{name}");
            let kind = entry
                .file_type()
                .map_err(|err| format!("cannot read {path}: {err}"))?;
            if kind.is_dir() {
                pending.push((entry.path(), format!("{path}/")));
                found.insert(path, Kind::Dir);
            } else if kind.is_file() {
                found.insert(path, Kind::File);
            } else {
                return Err(format!(
                    "{path} is a symbolic link or special file; a registry holds only \
                     regular files"
                ));
            }
            if found.len() > MAX_TREE_ENTRIES {
                return Err(format!(
                    "{} holds more than {MAX_TREE_ENTRIES} files and directories",
                    root.display()
                ));
            }
        }
    }
    Ok(found)
}

/// Whether the files `a` and `b` have the same contents, read in step without holding
/// either whole.
fn same_contents(a: &Path, b: &Path) -> Result<bool, String> {
    let open = |path: &Path| {
        fs::File::open(path).map_err(|err| format!("cannot open {}: {err}", path.display()))
    };
    let (file_a, file_b) = (open(a)?, open(b)?);
    let length = |file: &fs::File, path: &Path| {
        file.metadata()
            .map(|m| m.len())
            .map_err(|err| format!("cannot read {}: {err}", path.display()))
    };
    if length(&file_a, a)? != length(&file_b, b)? {
        return Ok(false);
    }
    let (mut reader_a, mut reader_b) = (BufReader::new(file_a), BufReader::new(file_b));
    let (mut chunk_a, mut chunk_b) = ([0u8; 8192], [0u8; 8192]);
    loop {
        let read_a = read_full(&mut reader_a, &mut chunk_a, a)?;
        let read_b = read_full(&mut reader_b, &mut chunk_b, b)?;
        if chunk_a[..read_a] != chunk_b[..read_b] {
            return Ok(false);
        }
        if read_a == 0 {
            return Ok(true);
        }
    }
}

/// Fills `buffer` from `reader` as far as the file goes; fewer bytes only at its end.
fn read_full(reader: &mut impl Read, buffer: &mut [u8], path: &Path) -> Result<usize, String> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
        }
    }
    Ok(filled)
}

/// The files that differ between the checkouts `base` and `head`, by path.
fn changes(base: &Path, head: &Path) -> Result<Vec<(String, Change)>, String> {
    let before = tree(base)?;
    let after = tree(head)?;
    let mut changed = Vec::new();
    let paths: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for path in paths {
        let change = match (before.get(path), after.get(path)) {
            (Some(Kind::File), Some(Kind::File)) => {
                if same_contents(&base.join(path), &head.join(path))? {
                    continue;
                }
                Change::Modified
            }
            (_, Some(Kind::File)) => Change::Added,
            (Some(Kind::File), _) => Change::Removed,
            _ => continue,
        };
        changed.push((path.clone(), change));
    }
    Ok(changed)
}

/// Reads the regular file at `path`, at most `max` bytes; a link or anything else is
/// refused.
fn read_regular(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    read_bounded(path, max)
}

/// The submission file `<dir>/<stem>.toml` of the checkout `root`, or `None` when it
/// does not exist.
fn read_optional(root: &Path, dir: &str, stem: &str) -> Result<Option<Vec<u8>>, String> {
    let path = root.join(file_path(dir, stem));
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => read_regular(&path, registry::MAX_FILE).map(Some),
    }
}

fn publisher_in(root: &Path, stem: &str) -> Result<Option<Publisher>, String> {
    read_optional(root, PUBLISHERS_DIR, stem)?
        .map(|bytes| registry::parse_publisher(stem, &bytes))
        .transpose()
}

fn plugin_in(root: &Path, stem: &str, local_http: bool) -> Result<Option<Plugin>, String> {
    read_optional(root, PLUGINS_DIR, stem)?
        .map(|bytes| registry::parse_plugin(stem, &bytes, local_http))
        .transpose()
}

/// Every publisher file of the checkout `root`, by fingerprint.
fn all_publishers(root: &Path) -> Result<Vec<(String, Publisher)>, String> {
    let dir = root.join(PUBLISHERS_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot list {}: {err}", dir.display())),
    };
    let mut publishers = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = format!("{PUBLISHERS_DIR}/{name}");
        let Some(stem) = stem_in(PUBLISHERS_DIR, &path) else {
            return Err(format!(
                "{path} is not a publisher file (<fingerprint>.toml)"
            ));
        };
        let bytes = read_regular(&entry.path(), registry::MAX_FILE)?;
        publishers.push((stem.to_string(), registry::parse_publisher(stem, &bytes)?));
    }
    publishers.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(publishers)
}

/// Why a submission waits for each label, for the reviewer.
fn label_reason(label: Label) -> &'static str {
    match label {
        Label::CapabilitiesAdded | Label::NewHost => {
            "the reviewer confirms the reason the pull request gives"
        }
        Label::HighGrade => "the reviewer checks that the plugin needs these capabilities",
        Label::Sensitive => {
            "the source is reviewed at its tag, the build is reproduced, and both \
             maintainers approve"
        }
        Label::NewPublisher => {
            "a maintainer confirms who the publisher is and that its GitHub accounts \
             belong to it"
        }
        Label::PublisherChanged => "a maintainer confirms the change to the publisher file",
    }
}

fn print_review(labels: &BTreeSet<Label>, notes: &[String]) {
    for note in notes {
        println!("  {note}");
    }
    if labels.is_empty() {
        println!("labels: none (one maintainer approves)");
    } else {
        println!(
            "labels: {}",
            labels
                .iter()
                .map(|l| l.name())
                .collect::<Vec<_>>()
                .join(", ")
        );
        for label in labels {
            println!("  {}: {}", label.name(), label_reason(*label));
        }
    }
}

/// The labels as the result file the labelling workflow reads: `{"labels": [...]}`.
/// Label names are fixed ASCII, so no escaping is needed.
fn result_json(labels: &BTreeSet<Label>) -> String {
    let names: Vec<String> = labels.iter().map(|l| format!("\"{}\"", l.name())).collect();
    format!("{{\"labels\": [{}]}}\n", names.join(", "))
}

/// `marketmaker submission check`: the pull request whose base branch is checked out
/// in `base` and whose merge result is checked out in `head`, opened by the GitHub
/// user `submitter`. It must change one `plugins/<id>.toml` (and at most its publisher
/// file) or one publisher file alone, and nothing else. With `result`, the labels the
/// pull request gets are written there for the labelling workflow.
#[expect(
    clippy::too_many_arguments,
    reason = "one parameter per command-line option, plus the injected network"
)]
pub(crate) fn check(
    base: &Path,
    head: &Path,
    submitter: &str,
    fingerprint: Option<&str>,
    remote: &str,
    result: Option<&Path>,
    fetch: &dyn Fetch,
    local_http: bool,
) -> Result<(), Failure> {
    registry::check_login(submitter).map_err(|why| Failure::Usage(format!("--submitter {why}")))?;
    let listed = open_listed(base, fingerprint, remote)?;
    let changed = changes(base, head)?;
    let mut plugins = Vec::new();
    let mut publishers = Vec::new();
    let mut problems = Vec::new();
    for (path, change) in &changed {
        if *change == Change::Removed {
            problems.push(format!(
                "{path} is removed; plugins are withdrawn and files removed by a maintainer"
            ));
        } else if let Some(stem) = stem_in(PLUGINS_DIR, path) {
            plugins.push(stem);
        } else if let Some(stem) = stem_in(PUBLISHERS_DIR, path) {
            publishers.push(stem);
        } else {
            problems.push(format!(
                "{path} is changed; a submission changes only plugins/<id>.toml and \
                 publishers/<fingerprint>.toml"
            ));
        }
    }
    if changed.is_empty() {
        problems.push("the pull request changes no file".to_string());
    }
    if plugins.len() > 1 {
        problems.push(format!(
            "the pull request changes {} plugin files; submit one plugin per pull request",
            plugins.len()
        ));
    }
    if publishers.len() > 1 {
        problems.push(format!(
            "the pull request changes {} publisher files; change at most one",
            publishers.len()
        ));
    }
    if !problems.is_empty() {
        return Err(Failure::Failed(format!(
            "the submission is refused:\n  {}",
            problems.join("\n  ")
        )));
    }
    let refused = |why: String| Failure::Failed(format!("the submission is refused: {why}"));
    let head_publishers = all_publishers(head).map_err(refused)?;
    let labels = match plugins.first() {
        Some(stem) => {
            let plugin = plugin_in(head, stem, local_http)
                .map_err(refused)?
                .ok_or_else(|| refused(format!("{} is missing", file_path(PLUGINS_DIR, stem))))?;
            if let Some(other) = publishers.first()
                && *other != plugin.publisher
            {
                return Err(refused(format!(
                    "the pull request changes {}, but the plugin's publisher is {}",
                    file_path(PUBLISHERS_DIR, other),
                    plugin.publisher
                )));
            }
            let publisher = publisher_in(head, &plugin.publisher)
                .map_err(refused)?
                .ok_or_else(|| {
                    refused(format!(
                        "{} names the publisher {}, and there is no {}; add it in this pull \
                         request",
                        file_path(PLUGINS_DIR, stem),
                        plugin.publisher,
                        file_path(PUBLISHERS_DIR, &plugin.publisher)
                    ))
                })?;
            let base_publisher = publisher_in(base, &plugin.publisher).map_err(refused)?;
            let mut labels = authorize(
                &plugin.publisher,
                base_publisher.as_ref(),
                &publisher,
                submitter,
                &listed.index,
            )
            .map_err(refused)?;
            if let Some(before) = plugin_in(base, stem, true).map_err(refused)?
                && before.publisher != plugin.publisher
                && listed.index.entry(stem).is_none()
            {
                return Err(refused(format!(
                    "{} belongs to the publisher {}; a plugin id is never handed to another \
                     publisher before it is listed",
                    file_path(PLUGINS_DIR, stem),
                    before.publisher
                )));
            }
            let accepted = check_plugin(&plugin, &publisher, &head_publishers, &listed, fetch)
                .map_err(refused)?;
            labels.extend(accepted.labels.iter().copied());
            println!(
                "{} {} ({}) by {} ({}), {} bytes, signed by its publisher's key",
                plugin.id,
                plugin.version,
                accepted.name,
                publisher.name,
                plugin.publisher,
                accepted.bytes.len()
            );
            println!("source: {}", plugin.source);
            print_review(&labels, &accepted.notes);
            labels
        }
        None => {
            let Some(stem) = publishers.first() else {
                return Err(refused(
                    "the pull request changes no submission file".into(),
                ));
            };
            let publisher = publisher_in(head, stem).map_err(refused)?.ok_or_else(|| {
                refused(format!("{} is missing", file_path(PUBLISHERS_DIR, stem)))
            })?;
            let base_publisher = publisher_in(base, stem).map_err(refused)?;
            let labels = authorize(
                stem,
                base_publisher.as_ref(),
                &publisher,
                submitter,
                &listed.index,
            )
            .map_err(refused)?;
            check_publisher_name(
                stem,
                &publisher,
                &head_publishers,
                &listed.index,
                None,
                None,
            )
            .map_err(refused)?;
            println!("publisher {} ({stem})", publisher.name);
            print_review(&labels, &[]);
            labels
        }
    };
    if let Some(path) = result {
        write_replacing(path, result_json(&labels).as_bytes())?;
    }
    Ok(())
}

/// `marketmaker submission fetch`: after a submission is merged, checks
/// `plugins/<id>.toml` of the marketplace checkout `dir` as `check` did, against the
/// index there, and writes the verified package to `<upload>/<id>-<version>/` (`upload`
/// defaults to `dir`'s upload directory) for `marketmaker add`. It opens no key.
pub(crate) fn fetch(
    dir: &Path,
    id: &str,
    fingerprint: Option<&str>,
    remote: &str,
    upload: Option<&Path>,
    fetch: &dyn Fetch,
    local_http: bool,
) -> Result<(), Failure> {
    package::manifest::check_id(id).map_err(|why| Failure::Usage(format!("the id {why}")))?;
    let listed = open_listed(dir, fingerprint, remote)?;
    let plugin = plugin_in(dir, id, local_http)?.ok_or_else(|| {
        format!(
            "{} does not exist",
            dir.join(file_path(PLUGINS_DIR, id)).display()
        )
    })?;
    let publisher = publisher_in(dir, &plugin.publisher)?.ok_or_else(|| {
        format!(
            "{} does not exist",
            dir.join(file_path(PUBLISHERS_DIR, &plugin.publisher))
                .display()
        )
    })?;
    let publishers = all_publishers(dir)?;
    let accepted = check_plugin(&plugin, &publisher, &publishers, &listed, fetch)
        .map_err(|why| format!("{id}: {why}"))?;
    let tag = index::release_tag(&plugin.id, &plugin.version);
    let target: PathBuf = upload
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join(crate::marketplace::UPLOAD_DIR))
        .join(&tag)
        .join(index::package_file(&plugin.id, &plugin.version));
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
    }
    write_replacing(&target, &accepted.bytes)?;
    let listing = match target.parent() {
        Some(parent) if !accepted.images.is_empty() => {
            Some(write_listing(parent, &plugin, &accepted.images)?)
        }
        _ => None,
    };
    println!(
        "{} {} ({}) by {} ({}): every check passed",
        plugin.id, plugin.version, accepted.name, publisher.name, plugin.publisher
    );
    println!("source: {}", plugin.source);
    print_review(&accepted.labels, &accepted.notes);
    println!(
        "(new-publisher and publisher-changed are decided on the pull request, against its \
         base branch, and are not shown here)"
    );
    println!("package: {}", target.display());
    if let Some(listing) = &listing {
        println!(
            "cover and screenshots: {} (list them with marketmaker add --media {})",
            listing.display(),
            listing.display()
        );
    }
    println!("release tag: {tag}");
    Ok(())
}

/// Writes the images of a submission into `dir` under the names readers derive, and
/// a listing file naming them for `marketmaker add --media`; returns its path.
fn write_listing(dir: &Path, plugin: &Plugin, images: &[Fetched]) -> Result<PathBuf, String> {
    let mut cover = String::new();
    let mut screenshots = String::new();
    let mut number = 0;
    for fetched in images {
        let file = match fetched.role {
            Role::Cover => media::cover_file(&plugin.id, &plugin.version, fetched.image.kind),
            Role::Screenshot => {
                number += 1;
                media::screenshot_file(&plugin.id, &plugin.version, number, fetched.image.kind)
            }
        };
        write_replacing(&dir.join(&file), &fetched.bytes)?;
        match fetched.role {
            Role::Cover => cover = format!("cover = {}\n", toml_string(&file)),
            Role::Screenshot => screenshots.push_str(&format!(
                "\n[[screenshots]]\nfile = {}\ncaption = {}\n",
                toml_string(&file),
                toml_string(fetched.caption.as_deref().unwrap_or_default())
            )),
        }
    }
    let listing = format!("# Written by marketmaker submission fetch.\n{cover}{screenshots}");
    let path = dir.join("listing.toml");
    write_replacing(&path, listing.as_bytes())?;
    Ok(path)
}

/// `text` as a TOML basic string. Captions are plain text (no control characters, as
/// `package::media::check_caption` holds them), so only quotes and backslashes need
/// escaping.
fn toml_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests;
