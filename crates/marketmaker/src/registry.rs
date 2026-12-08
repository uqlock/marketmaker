//! The submission files of a marketplace that takes plugins from other publishers
//! through pull requests (the official registry, `uqlock/registry`):
//! `publishers/<fingerprint>.toml` and `plugins/<id>.toml`.
//!
//! Whoever opens a pull request writes these files, so they are hostile input. Each is
//! read with a size bound, parsed with unknown and duplicate fields refused, and checked
//! field by field before anything else uses it. They only ask for a plugin to be
//! listed: the marketplace's signed index stays the only record of what is listed, and
//! a package is trusted only for what its publisher's signature and the checks of
//! `marketplace` say about it.

use package::index::MAX_LOCATION;
use package::key::PublicKey;
use package::manifest::{MAX_PUBLISHER_NAME, check_id};
use package::media::{self, MAX_SCREENSHOTS};
use package::version::Version;
use serde::Deserialize;

/// The directory of publisher files, one per publisher key.
pub(crate) const PUBLISHERS_DIR: &str = "publishers";
/// The directory of plugin files, one per plugin id.
pub(crate) const PLUGINS_DIR: &str = "plugins";
/// Largest submission file read, in bytes; real ones are a few hundred.
pub(crate) const MAX_FILE: usize = 16 * 1024;
/// Most GitHub accounts a publisher file may list.
const MAX_ACCOUNTS: usize = 32;
/// GitHub's longest user name.
const MAX_LOGIN: usize = 39;
/// The extension of submission files.
const EXTENSION: &str = ".toml";

/// `publishers/<fingerprint>.toml`: who a publisher key belongs to and which GitHub
/// accounts may submit its plugins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Publisher {
    /// The publisher's name, which every manifest signed by `key` must give as its
    /// `publisher.name`.
    pub name: String,
    /// The publisher's public key; the file is named after its short fingerprint.
    pub key: PublicKey,
    /// GitHub user names allowed to submit for this key, as written.
    pub github: Vec<String>,
}

impl Publisher {
    /// Whether the GitHub user `login` may submit for this publisher. GitHub user
    /// names are case-insensitive.
    pub(crate) fn allows(&self, login: &str) -> bool {
        self.github.iter().any(|a| a.eq_ignore_ascii_case(login))
    }
}

/// `plugins/<id>.toml`: the version of a plugin its publisher asks to be listed, and
/// where the publisher hosts its package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plugin {
    /// The plugin's id, which is also the file's name.
    pub id: String,
    /// The short fingerprint of the publisher key, naming its publisher file.
    pub publisher: String,
    /// The plugin's source repository, for reviewers.
    pub source: String,
    /// The version to list.
    pub version: Version,
    /// Where the publisher hosts that version's signed package.
    pub url: String,
    /// The package's SHA-256.
    pub sha256: [u8; 32],
    /// The cover to show with that version, hosted by the publisher.
    pub cover: Option<RemoteImage>,
    /// The screenshots to show with it, in order, at most [`MAX_SCREENSHOTS`].
    pub screenshots: Vec<RemoteImage>,
}

/// A cover or screenshot a plugin file names: where the publisher hosts it, its
/// SHA-256, and for a screenshot its caption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteImage {
    pub url: String,
    pub sha256: [u8; 32],
    pub caption: Option<String>,
}

mod raw {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Publisher {
        pub name: String,
        pub key: String,
        pub github: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Plugin {
        pub id: String,
        pub publisher: String,
        pub source: String,
        pub package: Package,
        pub cover: Option<Image>,
        #[serde(default)]
        pub screenshots: Vec<Screenshot>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Image {
        pub url: String,
        pub sha256: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Screenshot {
        pub url: String,
        pub sha256: String,
        pub caption: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Package {
        pub version: String,
        pub url: String,
        pub sha256: String,
    }
}

/// The name a file of `dir` must have for `stem`.
pub(crate) fn file_path(dir: &str, stem: &str) -> String {
    format!("{dir}/{stem}{EXTENSION}")
}

/// The stem of `path` when it is a submission file directly in `dir`
/// (`<dir>/<stem>.toml`), as a pull request's changed paths name them.
pub(crate) fn stem_in<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    let stem = path
        .strip_prefix(dir)?
        .strip_prefix('/')?
        .strip_suffix(EXTENSION)?;
    (!stem.is_empty() && !stem.contains('/')).then_some(stem)
}

fn parse_toml<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_string())?;
    toml::from_str(text).map_err(|e| format!("is not a valid file: {}", e.message()))
}

/// Parses the publisher file `bytes` named `stem` (`<stem>.toml`): `name`, `key` (64
/// hex digits) and `github` (one or more GitHub user names), nothing else. The stem
/// must be the key's short fingerprint as `devkit key show` prints it.
pub(crate) fn parse_publisher(stem: &str, bytes: &[u8]) -> Result<Publisher, String> {
    let shown = file_path(PUBLISHERS_DIR, stem);
    let fail = |why: String| format!("{shown} {why}");
    if bytes.len() > MAX_FILE {
        return Err(fail(format!("is larger than {MAX_FILE} bytes")));
    }
    let raw: raw::Publisher = parse_toml(bytes).map_err(fail)?;
    check_publisher_name(&raw.name).map_err(|why| fail(format!("name {why}")))?;
    let key = PublicKey::from_hex(&raw.key)
        .map_err(|why| fail(format!("key is not a public key in hex: {why}")))?;
    let fingerprint = key.fingerprint().to_string();
    if stem != fingerprint {
        return Err(fail(format!(
            "is not named after its key's fingerprint: name it {}",
            file_path(PUBLISHERS_DIR, &fingerprint)
        )));
    }
    if raw.github.is_empty() || raw.github.len() > MAX_ACCOUNTS {
        return Err(fail(format!(
            "github must list 1 to {MAX_ACCOUNTS} GitHub user names"
        )));
    }
    for (i, login) in raw.github.iter().enumerate() {
        check_login(login).map_err(|why| fail(format!("github {why}")))?;
        if raw.github[..i]
            .iter()
            .any(|l| l.eq_ignore_ascii_case(login))
        {
            return Err(fail(format!("github lists {login} twice")));
        }
    }
    Ok(Publisher {
        name: raw.name,
        key,
        github: raw.github,
    })
}

/// Parses the plugin file `bytes` named `stem` (`<stem>.toml`): `id` (the stem),
/// `publisher` (a publisher file's short fingerprint), `source` (an HTTPS address) and
/// `[package]` with `version`, `url` (HTTPS) and `sha256` (64 lowercase hex digits),
/// and optionally `[cover]` (`url`, `sha256`) and up to [`MAX_SCREENSHOTS`]
/// `[[screenshots]]` (`url`, `sha256`, `caption`), nothing else. Plain-HTTP package addresses on the loopback interface are accepted
/// only with `local_http`, for tests against a local server.
pub(crate) fn parse_plugin(stem: &str, bytes: &[u8], local_http: bool) -> Result<Plugin, String> {
    let shown = file_path(PLUGINS_DIR, stem);
    let fail = |why: String| format!("{shown} {why}");
    if bytes.len() > MAX_FILE {
        return Err(fail(format!("is larger than {MAX_FILE} bytes")));
    }
    let raw: raw::Plugin = parse_toml(bytes).map_err(fail)?;
    check_id(&raw.id).map_err(|why| fail(format!("id {why}")))?;
    if raw.id != stem {
        return Err(fail(format!(
            "gives the id {:?}; the file must be named after its plugin's id",
            raw.id
        )));
    }
    check_fingerprint(&raw.publisher).map_err(|why| fail(format!("publisher {why}")))?;
    check_https(&raw.source, false).map_err(|why| fail(format!("source {why}")))?;
    let version = Version::parse(&raw.package.version)
        .map_err(|why| fail(format!("package.version {why}")))?;
    check_https(&raw.package.url, local_http).map_err(|why| fail(format!("package.url {why}")))?;
    let sha256 = sha256_hex(&raw.package.sha256).ok_or_else(|| {
        fail("package.sha256 is not 64 lowercase hexadecimal digits (sha256sum's output)".into())
    })?;
    let image = |field: String, url: String, sha256: &str, caption: Option<String>| {
        check_https(&url, local_http).map_err(|why| fail(format!("{field}.url {why}")))?;
        let sha256 = sha256_hex(sha256).ok_or_else(|| {
            fail(format!(
                "{field}.sha256 is not 64 lowercase hexadecimal digits (sha256sum's output)"
            ))
        })?;
        if let Some(caption) = &caption {
            media::check_caption(caption).map_err(|why| fail(format!("{field}.{why}")))?;
        }
        Ok::<_, String>(RemoteImage {
            url,
            sha256,
            caption,
        })
    };
    let cover = raw
        .cover
        .map(|c| image("cover".to_string(), c.url, &c.sha256, None))
        .transpose()?;
    if raw.screenshots.len() > MAX_SCREENSHOTS {
        return Err(fail(format!(
            "names {} screenshots; at most {MAX_SCREENSHOTS} are shown",
            raw.screenshots.len()
        )));
    }
    let screenshots = raw
        .screenshots
        .into_iter()
        .enumerate()
        .map(|(n, s)| {
            image(
                format!("screenshots[{n}]"),
                s.url,
                &s.sha256,
                Some(s.caption),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Plugin {
        id: raw.id,
        publisher: raw.publisher,
        source: raw.source,
        version,
        url: raw.package.url,
        sha256,
        cover,
        screenshots,
    })
}

/// A publisher name: what a manifest's `publisher.name` may be (at most
/// [`MAX_PUBLISHER_NAME`] characters), without control characters or surrounding
/// spaces. The manifest's own rules apply when a package names it.
fn check_publisher_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > MAX_PUBLISHER_NAME {
        return Err(format!("must be 1 to {MAX_PUBLISHER_NAME} characters"));
    }
    if name.trim() != name || name.chars().any(char::is_control) {
        return Err("has surrounding spaces or control characters".to_string());
    }
    Ok(())
}

/// A GitHub user name: 1 to 39 ASCII letters, digits and single hyphens, not starting
/// or ending with a hyphen (GitHub's rule for new accounts).
pub(crate) fn check_login(login: &str) -> Result<(), String> {
    let valid = !login.is_empty()
        && login.len() <= MAX_LOGIN
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--");
    if valid {
        Ok(())
    } else {
        Err(format!("{login:?} is not a GitHub user name"))
    }
}

/// A short fingerprint as `devkit key show` prints it: five groups of four base32
/// characters (`A`-`Z`, `2`-`7`) separated by `-`.
fn check_fingerprint(text: &str) -> Result<(), String> {
    let groups: Vec<&str> = text.split('-').collect();
    let valid = groups.len() == 5
        && groups.iter().all(|g| {
            g.len() == 4
                && g.bytes()
                    .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{text:?} is not a short key fingerprint like ABCD-EFGH-IJKL-MNOP-QRST \
             (devkit key show prints it)"
        ))
    }
}

/// An address a download may start from: `https://` with a host and no user name, in
/// printable ASCII, at most [`MAX_LOCATION`] bytes; the rule the browser applies to the
/// addresses a package download is redirected to (`package::index::redirect_target`).
/// With `local_http`, `http://127.0.0.1:<port>/` addresses too.
fn check_https(url: &str, local_http: bool) -> Result<(), String> {
    if url.len() > MAX_LOCATION || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "must be at most {MAX_LOCATION} bytes of printable ASCII without spaces"
        ));
    }
    let rest = match url.strip_prefix("https://") {
        Some(rest) => rest,
        None if local_http && url.starts_with("http://127.0.0.1:") => &url["http://".len()..],
        None => return Err(format!("{url:?} does not start with https://")),
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return Err(format!("{url:?} has no host or has a user name"));
    }
    Ok(())
}

/// 64 lowercase hexadecimal digits as bytes.
fn sha256_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Lowercase hexadecimal, as `sha256sum` prints a digest.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use package::key::SigningKey;

    fn key() -> PublicKey {
        SigningKey::from_seed(&[7; 32]).public_key()
    }

    fn publisher_text(name: &str, key_hex: &str, github: &str) -> String {
        format!("name = {name:?}\nkey = {key_hex:?}\ngithub = {github}\n")
    }

    const SHA: &str = "0941386958fc0d976984655c47e54fa0af4328431f4d8b4d2b376a7c1228957c";

    fn plugin_text(id: &str, publisher: &str, url: &str, sha: &str) -> String {
        format!(
            "id = {id:?}\npublisher = {publisher:?}\nsource = \"https://github.com/example/hello\"\n\n\
             [package]\nversion = \"0.1.0\"\nurl = {url:?}\nsha256 = {sha:?}\n"
        )
    }

    const URL: &str = "https://github.com/example/hello/releases/download/v0.1.0/org.example.hello-0.1.0.nlplugin";

    #[test]
    fn a_publisher_file_is_read_and_named_after_its_key() {
        let fingerprint = key().fingerprint().to_string();
        let text = publisher_text("Example Org", &key().to_hex(), r#"["alice", "Bob-2"]"#);
        let publisher = parse_publisher(&fingerprint, text.as_bytes()).unwrap();
        assert_eq!(publisher.name, "Example Org");
        assert_eq!(publisher.key, key());
        assert!(publisher.allows("ALICE"));
        assert!(publisher.allows("bob-2"));
        assert!(!publisher.allows("carol"));
        assert!(!publisher.allows("alice "));

        let other = SigningKey::from_seed(&[8; 32]).public_key();
        let error = parse_publisher(&other.fingerprint().to_string(), text.as_bytes()).unwrap_err();
        assert!(
            error.contains(&format!("name it publishers/{fingerprint}.toml")),
            "{error}"
        );
        // The full fingerprint or a lowercase one is not the file's name.
        for stem in [key().fingerprint().full(), fingerprint.to_lowercase()] {
            assert!(parse_publisher(&stem, text.as_bytes()).is_err(), "{stem}");
        }
    }

    #[test]
    fn hostile_publisher_files_are_refused() {
        let fingerprint = key().fingerprint().to_string();
        let hex = key().to_hex();
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "missing field"),
            ("name = \"X\"\nname = \"Y\"\n".to_string(), "duplicate key"),
            (
                format!("{}admin = true\n", publisher_text("X", &hex, r#"["a"]"#)),
                "unknown field",
            ),
            (
                publisher_text("X", &hex.to_uppercase(), r#"["a"]"#),
                "key is not",
            ),
            (publisher_text("X", &hex[..62], r#"["a"]"#), "key is not"),
            (publisher_text("X", &fingerprint, r#"["a"]"#), "key is not"),
            (publisher_text("X", &hex, "[]"), "1 to 32"),
            (publisher_text("X", &hex, r#""alice""#), "invalid type"),
            (
                publisher_text("X", &hex, r#"["-alice"]"#),
                "not a GitHub user name",
            ),
            (
                publisher_text("X", &hex, r#"["al--ice"]"#),
                "not a GitHub user name",
            ),
            (
                publisher_text("X", &hex, r#"["al ice"]"#),
                "not a GitHub user name",
            ),
            (
                publisher_text("X", &hex, r#"["alicé"]"#),
                "not a GitHub user name",
            ),
            (
                publisher_text("X", &hex, &format!("[{:?}]", "a".repeat(40))),
                "not a GitHub",
            ),
            (publisher_text("X", &hex, r#"["alice", "ALICE"]"#), "twice"),
            (publisher_text("", &hex, r#"["a"]"#), "1 to 64"),
            (
                publisher_text(" uqLock", &hex, r#"["a"]"#),
                "surrounding spaces",
            ),
            (
                format!("name = \"uq\\u0007Lock\"\nkey = {hex:?}\ngithub = [\"a\"]\n"),
                "control",
            ),
            (publisher_text(&"x".repeat(65), &hex, r#"["a"]"#), "1 to 64"),
        ];
        for (text, expected) in cases {
            let error = parse_publisher(&fingerprint, text.as_bytes()).unwrap_err();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
        let error = parse_publisher(&fingerprint, &[0xff, 0xfe]).unwrap_err();
        assert!(error.contains("not UTF-8"), "{error}");
        let huge = format!("name = \"{}\"", "x".repeat(MAX_FILE));
        assert!(
            parse_publisher(&fingerprint, huge.as_bytes())
                .unwrap_err()
                .contains("larger than")
        );
        let deep = format!("name = {}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(parse_publisher(&fingerprint, deep.as_bytes()).is_err());
    }

    #[test]
    fn a_plugin_file_is_read_and_named_after_its_id() {
        let fingerprint = key().fingerprint().to_string();
        let text = plugin_text("org.example.hello", &fingerprint, URL, SHA);
        let plugin = parse_plugin("org.example.hello", text.as_bytes(), false).unwrap();
        assert_eq!(plugin.id, "org.example.hello");
        assert_eq!(plugin.publisher, fingerprint);
        assert_eq!(plugin.version, Version::parse("0.1.0").unwrap());
        assert_eq!(plugin.url, URL);
        assert_eq!(hex(&plugin.sha256), SHA);
        let error = parse_plugin("org.example.other", text.as_bytes(), false).unwrap_err();
        assert!(error.contains("named after its plugin's id"), "{error}");
    }

    #[test]
    fn hostile_plugin_files_are_refused() {
        let fp = key().fingerprint().to_string();
        let id = "org.example.hello";
        let cases: Vec<(String, &str)> = vec![
            (plugin_text("Org.Example.Hello", &fp, URL, SHA), "id "),
            (plugin_text("browser.hello", &fp, URL, SHA), "id "),
            (
                plugin_text(id, &fp.to_lowercase(), URL, SHA),
                "short key fingerprint",
            ),
            (
                plugin_text(id, &key().fingerprint().full(), URL, SHA),
                "short key fingerprint",
            ),
            (
                plugin_text(id, &key().to_hex(), URL, SHA),
                "short key fingerprint",
            ),
            (
                plugin_text(id, &fp, "http://example.org/p.nlplugin", SHA),
                "https://",
            ),
            (
                plugin_text(id, &fp, "https://user@example.org/p", SHA),
                "user name",
            ),
            (plugin_text(id, &fp, "https:///p", SHA), "no host"),
            (
                plugin_text(id, &fp, "https://example.org/a b", SHA),
                "printable ASCII",
            ),
            (plugin_text(id, &fp, "file:///etc/passwd", SHA), "https://"),
            (
                plugin_text(id, &fp, "http://127.0.0.1:8080/p", SHA),
                "https://",
            ),
            (plugin_text(id, &fp, URL, &SHA.to_uppercase()), "sha256"),
            (plugin_text(id, &fp, URL, &SHA[..63]), "sha256"),
            (
                plugin_text(id, &fp, URL, &format!("{}g", &SHA[..63])),
                "sha256",
            ),
            (
                plugin_text(id, &fp, URL, SHA).replace("0.1.0", "01.0"),
                "package.version",
            ),
            (
                format!("{}\n[extra]\nx = 1\n", plugin_text(id, &fp, URL, SHA)),
                "unknown field",
            ),
            (
                plugin_text(id, &fp, URL, SHA).replace("[package]", "[package]\nsize = 1"),
                "unknown field",
            ),
            // After `[package]`, a second `id` belongs to the package table.
            (
                format!("{}id = {id:?}\n", plugin_text(id, &fp, URL, SHA)),
                "unknown field",
            ),
        ];
        for (text, expected) in cases {
            let error = parse_plugin(id, text.as_bytes(), false).unwrap_err();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
        // A key repeated in the root table, after the package table, is a duplicate.
        let repeated = format!(
            "id = {id:?}\nid = {id:?}\npublisher = {fp:?}\nsource = \"https://x.org\"\n\
             [package]\nversion = \"0.1.0\"\nurl = {URL:?}\nsha256 = {SHA:?}\n"
        );
        assert!(parse_plugin(id, repeated.as_bytes(), false).is_err());
    }

    #[test]
    fn a_plugin_file_may_name_a_cover_and_screenshots() {
        let fp = key().fingerprint().to_string();
        let id = "org.example.hello";
        let text = format!(
            "{}\n[cover]\nurl = \"https://example.org/cover.webp\"\nsha256 = {SHA:?}\n\n\
             [[screenshots]]\nurl = \"https://example.org/1.png\"\nsha256 = {SHA:?}\n\
             caption = \"The answer in the address bar\"\n",
            plugin_text(id, &fp, URL, SHA)
        );
        let plugin = parse_plugin(id, text.as_bytes(), false).unwrap();
        assert_eq!(plugin.cover.unwrap().url, "https://example.org/cover.webp");
        assert_eq!(
            plugin.screenshots[0].caption.as_deref(),
            Some("The answer in the address bar")
        );
        let plain = parse_plugin(id, plugin_text(id, &fp, URL, SHA).as_bytes(), false).unwrap();
        assert!(plain.cover.is_none() && plain.screenshots.is_empty());
    }

    #[test]
    fn hostile_images_in_plugin_files_are_refused() {
        let fp = key().fingerprint().to_string();
        let id = "org.example.hello";
        let base = plugin_text(id, &fp, URL, SHA);
        let shot = |url: &str, sha: &str, caption: &str| {
            format!("\n[[screenshots]]\nurl = {url:?}\nsha256 = {sha:?}\ncaption = {caption:?}\n")
        };
        let cases: Vec<(String, &str)> = vec![
            (
                format!("{base}\n[cover]\nurl = \"http://example.org/c.png\"\nsha256 = {SHA:?}\n"),
                "cover.url",
            ),
            (
                format!("{base}\n[cover]\nurl = \"https://example.org/c.png\"\nsha256 = \"00\"\n"),
                "cover.sha256",
            ),
            (
                format!(
                    "{base}\n[cover]\nurl = \"https://example.org/c.png\"\nsha256 = {SHA:?}\ncaption = \"x\"\n"
                ),
                "unknown field",
            ),
            (
                format!(
                    "{base}{}",
                    shot("https://user@example.org/1.png", SHA, "One")
                ),
                "screenshots[0].url",
            ),
            (
                format!("{base}{}", shot("https://example.org/1.png", SHA, "")),
                "caption is empty",
            ),
            (
                format!(
                    "{base}\n[[screenshots]]\nurl = \"https://example.org/1.png\"\n\
                     sha256 = {SHA:?}\ncaption = \"Bidi \\u202Egnp\"\n"
                ),
                "U+202E",
            ),
            (
                format!(
                    "{base}\n[[screenshots]]\nurl = \"https://example.org/1.png\"\nsha256 = {SHA:?}\n"
                ),
                "missing field",
            ),
            (
                format!(
                    "{base}{}",
                    shot("https://example.org/1.png", SHA, "Again").repeat(7)
                ),
                "names 7 screenshots",
            ),
        ];
        for (text, expected) in cases {
            let error = parse_plugin(id, text.as_bytes(), false).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    #[test]
    fn plain_http_is_only_for_the_loopback_interface_in_tests() {
        let fp = key().fingerprint().to_string();
        let local = plugin_text("org.example.hello", &fp, "http://127.0.0.1:8080/p", SHA);
        assert!(parse_plugin("org.example.hello", local.as_bytes(), true).is_ok());
        for url in [
            "http://127.0.0.2:8080/p",
            "http://localhost:8080/p",
            "http://127.0.0.1.example.org/p",
            "http://example.org/p",
        ] {
            let text = plugin_text("org.example.hello", &fp, url, SHA);
            assert!(
                parse_plugin("org.example.hello", text.as_bytes(), true).is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn stems_are_files_directly_in_their_directory() {
        assert_eq!(stem_in("plugins", "plugins/org.a.b.toml"), Some("org.a.b"));
        for path in [
            "plugins/.toml",
            "plugins/a/b.toml",
            "plugins/a.json",
            "pluginsx/a.toml",
            "publishers/a.toml",
            "plugins",
        ] {
            assert_eq!(stem_in("plugins", path), None, "{path}");
        }
    }
}
