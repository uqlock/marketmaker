use super::*;
use crate::remote::Answer;
use package::container::{self, ROTATION_PATH};
use package::index::Entry;
use package::key::{PublicKey, SigningKey};
use package::rotation::{Rotation, Statement};
use package::version::Version;
use std::collections::HashMap;

const BASE: &str = "https://raw.githubusercontent.com/example/market/HEAD/";
const URL: &str =
    "https://github.com/alice/weather/releases/download/v1.3.0/org.example.weather-1.3.0.nlplugin";
const LISTED_URL: &str = "https://github.com/example/market/releases/download/org.example.weather-1.2.0/org.example.weather-1.2.0.nlplugin";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32])
}

fn public(seed: u8) -> PublicKey {
    key(seed).public_key()
}

fn manifest(id: &str, name: &str, version: &str, publisher: &str, capabilities: &[&str]) -> String {
    let list: Vec<String> = capabilities.iter().map(|c| format!("{c:?}")).collect();
    format!(
        r#"{{
  "manifest_version": 1,
  "id": {id:?},
  "name": {name:?},
  "version": {version:?},
  "api": 1,
  "description": "Current weather.",
  "publisher": {{ "name": {publisher:?} }},
  "icon": "icon.png",
  "capabilities": {{ "required": [{}] }}
}}"#,
        list.join(", ")
    )
}

/// A package of `manifest` signed by the key of `signer`, with `rotation` as its key
/// rotation chain.
fn package_of(manifest: &str, signer: u8, rotation: Option<&[u8]>) -> Vec<u8> {
    let mut files: Vec<(&str, &[u8])> =
        vec![("plugin.json", manifest.as_bytes()), ("icon.png", b"PNG")];
    if let Some(rotation) = rotation {
        files.push((ROTATION_PATH, rotation));
    }
    container::sign(&container::write(&files).unwrap(), &key(signer)).unwrap()
}

fn weather(version: &str, signer: u8, capabilities: &[&str]) -> Vec<u8> {
    package_of(
        &manifest(
            "org.example.weather",
            "Weather",
            version,
            "Example Org",
            capabilities,
        ),
        signer,
        None,
    )
}

fn entry_for(
    bytes: &[u8],
    id: &str,
    name: &str,
    publisher: &str,
    signer: u8,
    version: &str,
) -> Entry {
    Entry {
        id: id.to_string(),
        name: name.to_string(),
        description: "Current weather.".to_string(),
        publisher: publisher.to_string(),
        key: public(signer),
        version: Version::parse(version).unwrap(),
        sha256: Sha256::digest(bytes).into(),
        size: bytes.len() as u64,
    }
}

fn listed(plugins: Vec<Entry>) -> Listed<'static> {
    Listed {
        index: Index {
            name: "Example plugins".to_string(),
            key: public(1),
            serial: 1,
            packages: Packages::GithubReleases,
            generated: 1_796_292_000,
            expires: 1_796_292_000 + 86_400,
            plugins,
        },
        dir: Path::new("/nonexistent"),
        base_url: BASE.to_string(),
    }
}

fn publisher(name: &str, seed: u8) -> Publisher {
    Publisher {
        name: name.to_string(),
        key: public(seed),
        github: vec!["alice".to_string()],
    }
}

fn plugin(version: &str, bytes: &[u8], seed: u8) -> Plugin {
    Plugin {
        id: "org.example.weather".to_string(),
        publisher: public(seed).fingerprint().to_string(),
        source: "https://github.com/alice/weather".to_string(),
        version: Version::parse(version).unwrap(),
        url: URL.to_string(),
        sha256: Sha256::digest(bytes).into(),
        cover: None,
        screenshots: Vec::new(),
    }
}

/// Canned answers by URL; a body over the limit fails as the real client does.
struct Canned(HashMap<String, Vec<u8>>);

impl Fetch for Canned {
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

fn serving(routes: &[(&str, &[u8])]) -> Canned {
    Canned(
        routes
            .iter()
            .map(|(url, body)| (url.to_string(), body.to_vec()))
            .collect(),
    )
}

fn label_names(labels: &BTreeSet<Label>) -> Vec<&'static str> {
    labels.iter().map(|l| l.name()).collect()
}

#[test]
fn a_new_plugin_signed_by_its_publisher_is_accepted() {
    let bytes = weather("1.3.0", 2, &["tabs.urls"]);
    let accepted = check_plugin(
        &plugin("1.3.0", &bytes, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &serving(&[(URL, &bytes)]),
    )
    .unwrap();
    assert_eq!(accepted.bytes, bytes);
    assert_eq!(accepted.name, "Weather");
    assert_eq!(label_names(&accepted.labels), ["high-grade"]);
}

#[test]
fn a_digest_mismatch_is_refused_before_the_package_is_read() {
    let garbage = b"not a package at all".to_vec();
    let bytes = weather("1.3.0", 2, &[]);
    let error = check_plugin(
        &plugin("1.3.0", &bytes, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &serving(&[(URL, &garbage)]),
    )
    .unwrap_err();
    assert!(error.contains("has the SHA-256"), "{error}");
    assert!(
        error.contains(&registry::hex(&Sha256::digest(&bytes))),
        "{error}"
    );
}

#[test]
fn an_oversized_package_is_refused_while_it_downloads() {
    let huge = vec![0u8; MAX_PACKAGE + 1];
    let error = check_plugin(
        &plugin("1.3.0", &huge, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &serving(&[(URL, &huge)]),
    )
    .unwrap_err();
    assert!(error.contains("over 16777216 bytes"), "{error}");
}

#[test]
fn packages_that_do_not_match_their_files_are_refused() {
    let cases: Vec<(Vec<u8>, Publisher, &str)> = vec![
        // Signed by another key than the publisher file's.
        (
            weather("1.3.0", 3, &[]),
            publisher("Example Org", 2),
            "not by the publisher key",
        ),
        // Another version than the plugin file asks for.
        (
            weather("1.4.0", 2, &[]),
            publisher("Example Org", 2),
            "the plugin file asks for",
        ),
        // A manifest naming someone else as its publisher.
        (
            package_of(
                &manifest("org.example.weather", "Weather", "1.3.0", "uqLock", &[]),
                2,
                None,
            ),
            publisher("Example Org", 2),
            "names the publisher \"uqLock\"",
        ),
        // Not signed at all.
        (
            container::write(&[
                (
                    "plugin.json",
                    manifest(
                        "org.example.weather",
                        "Weather",
                        "1.3.0",
                        "Example Org",
                        &[],
                    )
                    .as_bytes(),
                ),
                ("icon.png", b"PNG"),
            ])
            .unwrap(),
            publisher("Example Org", 2),
            "not signed",
        ),
    ];
    for (bytes, publisher, expected) in cases {
        let error = check_plugin(
            &plugin("1.3.0", &bytes, 2),
            &publisher,
            &[],
            &listed(Vec::new()),
            &serving(&[(URL, &bytes)]),
        )
        .unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn an_update_must_be_newer_than_the_listed_version() {
    let old = weather("1.2.0", 2, &[]);
    for version in ["1.2.0", "1.1.9", "1.2.0-beta.1"] {
        let bytes = weather(version, 2, &[]);
        let error = check_plugin(
            &plugin(version, &bytes, 2),
            &publisher("Example Org", 2),
            &[],
            &listed(vec![entry_for(
                &old,
                "org.example.weather",
                "Weather",
                "Example Org",
                2,
                "1.2.0",
            )]),
            &serving(&[(URL, &bytes)]),
        )
        .unwrap_err();
        assert!(
            error.contains("is not newer than the listed 1.2.0"),
            "{version}: {error}"
        );
    }
}

#[test]
fn an_update_is_labelled_against_the_listed_package_from_its_release() {
    let old = weather("1.2.0", 2, &["net:api.example.org"]);
    let new = weather(
        "1.3.0",
        2,
        &[
            "net:api.example.org",
            "net:cdn.example.org",
            "input.emulate",
        ],
    );
    let accepted = check_plugin(
        &plugin("1.3.0", &new, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(vec![entry_for(
            &old,
            "org.example.weather",
            "Weather",
            "Example Org",
            2,
            "1.2.0",
        )]),
        &serving(&[(URL, &new), (LISTED_URL, &old)]),
    )
    .unwrap();
    assert_eq!(
        label_names(&accepted.labels),
        ["capabilities-added", "new-host", "sensitive"]
    );
    assert!(
        accepted
            .notes
            .iter()
            .any(|n| n.contains("added since 1.2.0: input.emulate, net:cdn.example.org")),
        "{:?}",
        accepted.notes
    );

    // A release asset that is not the listed package stops the review.
    let error = check_plugin(
        &plugin("1.3.0", &new, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(vec![entry_for(
            &old,
            "org.example.weather",
            "Weather",
            "Example Org",
            2,
            "1.2.0",
        )]),
        &serving(&[(URL, &new), (LISTED_URL, &new)]),
    )
    .unwrap_err();
    assert!(
        error.contains("cannot read the listed org.example.weather 1.2.0"),
        "{error}"
    );
}

#[test]
fn a_listed_id_cannot_be_taken_by_another_publisher() {
    let old = weather("1.2.0", 2, &[]);
    // Publisher 3 signs a newer version of publisher 2's plugin, under its own name.
    let squat = package_of(
        &manifest("org.example.weather", "Weather", "9.0.0", "Squatter", &[]),
        3,
        None,
    );
    let error = check_plugin(
        &plugin("9.0.0", &squat, 3),
        &publisher("Squatter", 3),
        &[],
        &listed(vec![entry_for(
            &old,
            "org.example.weather",
            "Weather",
            "Example Org",
            2,
            "1.2.0",
        )]),
        &serving(&[(URL, &squat)]),
    )
    .unwrap_err();
    assert!(error.contains("is listed, signed by"), "{error}");
    assert!(
        error.contains("carries no key rotation statement"),
        "{error}"
    );
}

#[test]
fn a_key_rotated_by_the_listed_key_is_accepted() {
    let old = weather("1.2.0", 2, &[]);
    let statement = Statement::sign("org.example.weather", &key(2), &public(3)).unwrap();
    let rotation = Rotation::new(vec![statement]).unwrap().to_json();
    let new = package_of(
        &manifest(
            "org.example.weather",
            "Weather",
            "1.3.0",
            "Example Org",
            &[],
        ),
        3,
        Some(&rotation),
    );
    // The old key's publisher file and its other listed plugins keep the same name.
    let ruler = package_of(
        &manifest("org.example.ruler", "Ruler", "1.0.0", "Example Org", &[]),
        2,
        None,
    );
    let accepted = check_plugin(
        &plugin("1.3.0", &new, 3),
        &publisher("Example Org", 3),
        &[(
            public(2).fingerprint().to_string(),
            publisher("Example Org", 2),
        )],
        &listed(vec![
            entry_for(
                &ruler,
                "org.example.ruler",
                "Ruler",
                "Example Org",
                2,
                "1.0.0",
            ),
            entry_for(
                &old,
                "org.example.weather",
                "Weather",
                "Example Org",
                2,
                "1.2.0",
            ),
        ]),
        &serving(&[(URL, &new), (LISTED_URL, &old)]),
    )
    .unwrap();
    assert!(
        accepted.notes[0].contains("changes from") && accepted.notes[0].contains("rotation"),
        "{:?}",
        accepted.notes
    );
}

#[test]
fn a_shared_publisher_name_does_not_stand_in_for_a_handover() {
    let old = weather("1.2.0", 2, &[]);
    // Key 3 claims a handover from key 4, not from the listed key 2.
    let statement = Statement::sign("org.example.weather", &key(4), &public(3)).unwrap();
    let rotation = Rotation::new(vec![statement]).unwrap().to_json();
    let new = package_of(
        &manifest(
            "org.example.weather",
            "Weather",
            "1.3.0",
            "Example Org",
            &[],
        ),
        3,
        Some(&rotation),
    );
    let error = check_plugin(
        &plugin("1.3.0", &new, 3),
        &publisher("Example Org", 3),
        &[(
            public(2).fingerprint().to_string(),
            publisher("Example Org", 2),
        )],
        &listed(vec![entry_for(
            &old,
            "org.example.weather",
            "Weather",
            "Example Org",
            2,
            "1.2.0",
        )]),
        &serving(&[(URL, &new), (LISTED_URL, &old)]),
    )
    .unwrap_err();
    assert!(
        error.contains("does not start from the pinned key"),
        "{error}"
    );
}

#[test]
fn names_too_close_to_another_publisher_or_plugin_are_refused() {
    let uqlock = package_of(
        &manifest("com.uqlock.bangs", "Bangs", "0.2.0", "uqLock", &[]),
        5,
        None,
    );
    let index = vec![entry_for(
        &uqlock,
        "com.uqlock.bangs",
        "Bangs",
        "uqLock",
        5,
        "0.2.0",
    )];

    // A publisher file claiming a listed publisher's name with another key.
    for name in ["uqLock", "UQ-LOCK", "uq lock"] {
        let bytes = package_of(
            &manifest("org.example.weather", "Weather", "1.3.0", name, &[]),
            2,
            None,
        );
        let error = check_plugin(
            &plugin("1.3.0", &bytes, 2),
            &publisher(name, 2),
            &[],
            &listed(index.clone()),
            &serving(&[(URL, &bytes)]),
        )
        .unwrap_err();
        assert!(error.contains("signed by another key"), "{name}: {error}");
    }

    // The same name in another publisher file.
    let bytes = weather("1.3.0", 2, &[]);
    let other = public(9).fingerprint().to_string();
    let error = check_plugin(
        &plugin("1.3.0", &bytes, 2),
        &publisher("Example Org", 2),
        &[(other.clone(), publisher("example-org", 9))],
        &listed(Vec::new()),
        &serving(&[(URL, &bytes)]),
    )
    .unwrap_err();
    assert!(
        error.contains(&format!("taken by publishers/{other}.toml")),
        "{error}"
    );

    // A plugin named like a listed one.
    let bangs = package_of(
        &manifest("org.example.weather", "BANGS!", "1.3.0", "Example Org", &[]),
        2,
        None,
    );
    let error = check_plugin(
        &plugin("1.3.0", &bangs, 2),
        &publisher("Example Org", 2),
        &[],
        &listed(index),
        &serving(&[(URL, &bangs)]),
    )
    .unwrap_err();
    assert!(
        error.contains("too close to the listed com.uqlock.bangs"),
        "{error}"
    );
}

#[test]
fn authorization_comes_from_the_base_branch() {
    let fp = public(2).fingerprint().to_string();
    let base = publisher("Example Org", 2);
    let none = listed(Vec::new()).index;

    // Listed on the base branch: accepted, case-insensitively.
    assert!(
        authorize(&fp, Some(&base), &base, "Alice", &none)
            .unwrap()
            .is_empty()
    );

    // Adding oneself in the pull request does not count.
    let mut head = base.clone();
    head.github.push("mallory".to_string());
    let error = authorize(&fp, Some(&base), &head, "mallory", &none).unwrap_err();
    assert!(error.contains("not one of the GitHub accounts"), "{error}");

    // A listed account changing the file is flagged.
    assert_eq!(
        label_names(&authorize(&fp, Some(&base), &head, "alice", &none).unwrap()),
        ["publisher-changed"]
    );

    // A new publisher file is flagged, and lists its submitter.
    assert_eq!(
        label_names(&authorize(&fp, None, &base, "alice", &none).unwrap()),
        ["new-publisher"]
    );
    let error = authorize(&fp, None, &base, "bob", &none).unwrap_err();
    assert!(error.contains("not in the github list"), "{error}");

    // A copied key that already signs listed plugins gets no new publisher file.
    let bytes = weather("1.2.0", 2, &[]);
    let signing = listed(vec![entry_for(
        &bytes,
        "org.example.weather",
        "Weather",
        "Example Org",
        2,
        "1.2.0",
    )])
    .index;
    let error = authorize(&fp, None, &base, "alice", &signing).unwrap_err();
    assert!(
        error.contains("already signs the listed org.example.weather"),
        "{error}"
    );
    // An existing file for that key is fine.
    assert!(authorize(&fp, Some(&base), &base, "alice", &signing).is_ok());

    // A key never changes.
    let error = authorize(
        &fp,
        Some(&base),
        &publisher("Example Org", 3),
        "alice",
        &none,
    )
    .unwrap_err();
    assert!(error.contains("changes its key"), "{error}");
}

/// A directory under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("marketmaker-unit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn write(&self, path: &str, contents: &[u8]) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn changes_between_checkouts_are_found_by_contents() {
    let scratch = Scratch::new("changes");
    for side in ["base", "head"] {
        scratch.write(&format!("{side}/index.json"), b"{}");
        scratch.write(&format!("{side}/plugins/org.a.b.toml"), b"same");
        scratch.write(&format!("{side}/.git/HEAD"), side.as_bytes());
    }
    scratch.write("base/plugins/org.a.c.toml", b"before");
    scratch.write("head/plugins/org.a.c.toml", b"after!");
    scratch.write("base/README.md", b"gone");
    scratch.write("head/publishers/ABCD.toml", b"new");
    let changed = changes(&scratch.0.join("base"), &scratch.0.join("head")).unwrap();
    assert_eq!(
        changed,
        vec![
            ("README.md".to_string(), Change::Removed),
            ("plugins/org.a.c.toml".to_string(), Change::Modified),
            ("publishers/ABCD.toml".to_string(), Change::Added),
        ]
    );
}

#[cfg(unix)]
#[test]
fn links_in_a_checkout_are_refused() {
    let scratch = Scratch::new("links");
    scratch.write("base/index.json", b"{}");
    scratch.write("head/index.json", b"{}");
    fs::create_dir_all(scratch.0.join("head/plugins")).unwrap();
    std::os::unix::fs::symlink("../index.json", scratch.0.join("head/plugins/org.a.b.toml"))
        .unwrap();
    let error = changes(&scratch.0.join("base"), &scratch.0.join("head")).unwrap_err();
    assert!(
        error.contains("plugins/org.a.b.toml is a symbolic link"),
        "{error}"
    );
}

#[test]
fn the_result_file_lists_label_names() {
    assert_eq!(result_json(&BTreeSet::new()), "{\"labels\": []}\n");
    let labels = BTreeSet::from([Label::Sensitive, Label::NewPublisher]);
    assert_eq!(
        result_json(&labels),
        "{\"labels\": [\"sensitive\", \"new-publisher\"]}\n"
    );
}

#[test]
fn a_submission_s_images_are_checked_and_written_with_a_listing() {
    use crate::media::tests::png;
    use crate::registry::RemoteImage;
    let bytes = weather("1.3.0", 2, &[]);
    let cover = png(1600, 900, 0);
    let shot = png(1280, 800, 0);
    let cover_url = "https://github.com/alice/weather/releases/download/v1.3.0/cover.png";
    let shot_url = "https://github.com/alice/weather/releases/download/v1.3.0/shot.png";
    let remote = |url: &str, bytes: &[u8], caption: Option<&str>| RemoteImage {
        url: url.to_string(),
        sha256: Sha256::digest(bytes).into(),
        caption: caption.map(str::to_string),
    };
    let mut submitted = plugin("1.3.0", &bytes, 2);
    submitted.cover = Some(remote(cover_url, &cover, None));
    submitted.screenshots = vec![remote(shot_url, &shot, Some("A \"quoted\" city"))];
    let served = serving(&[(URL, &bytes), (cover_url, &cover), (shot_url, &shot)]);
    let accepted = check_plugin(
        &submitted,
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &served,
    )
    .unwrap();
    assert_eq!(accepted.images.len(), 2);
    assert!(accepted.notes.iter().any(|n| n.contains("2 image(s)")));

    // The listing `fetch` writes is the one `add --media` reads back.
    let dir = std::env::temp_dir().join(format!("marketmaker-listing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = write_listing(&dir, &submitted, &accepted.images).unwrap();
    let listing = crate::media::read_listing(&path).unwrap();
    assert_eq!(listing.cover.unwrap().1, cover);
    assert_eq!(listing.screenshots[0].0.caption, "A \"quoted\" city");
    assert!(
        dir.join("org.example.weather-1.3.0-screenshot-1.png")
            .is_file()
    );
    fs::remove_dir_all(&dir).unwrap();

    // An image that is not the one the plugin file pins, or not an image at all.
    let other = png(1280, 800, 1);
    let served = serving(&[(URL, &bytes), (cover_url, &cover), (shot_url, &other)]);
    let error = check_plugin(
        &submitted,
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &served,
    )
    .unwrap_err();
    assert!(error.contains("SHA-256"), "{error}");
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec();
    submitted.cover = Some(remote(cover_url, &svg, None));
    let served = serving(&[(URL, &bytes), (cover_url, &svg), (shot_url, &shot)]);
    let error = check_plugin(
        &submitted,
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &served,
    )
    .unwrap_err();
    assert!(error.contains("not a PNG, JPEG or WebP"), "{error}");
    // A cover over its byte limit fails while it downloads.
    let big = vec![0u8; 1024 * 1024 + 1];
    submitted.cover = Some(remote(cover_url, &big, None));
    let served = serving(&[(URL, &bytes), (cover_url, &big), (shot_url, &shot)]);
    let error = check_plugin(
        &submitted,
        &publisher("Example Org", 2),
        &[],
        &listed(Vec::new()),
        &served,
    )
    .unwrap_err();
    assert!(error.contains("over 1048576 bytes"), "{error}");
}
