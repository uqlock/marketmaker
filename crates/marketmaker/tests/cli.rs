//! Runs the `marketmaker` binary on throwaway directories: keys and marketplaces,
//! checked with the `package` crate the browser verifies marketplaces with. Passphrases
//! come from files (standard input is not a terminal here); each key file costs a few
//! Argon2id runs at production costs. The packages a marketplace lists are packed and
//! signed here with the `package` crate, as `devkit pack` and `devkit sign` write them.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the failing line like the tests that call them"
)]

use package::container;
use package::keyfile;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A directory under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("marketmaker-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn marketmaker(dir: &Scratch, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_marketmaker"))
        .args(args)
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failed(output: Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: "), "{stderr}");
    stderr
}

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

fn plugin_dir(dir: &Scratch) -> PathBuf {
    dir.write("plugin/plugin.json", MANIFEST.as_bytes());
    dir.write("plugin/icon.png", b"PNG");
    dir.write("plugin/widgets/now.json", b"{}");
    dir.write("plugin/licence.txt", b"MIT");
    dir.path("plugin")
}

fn new_key(dir: &Scratch, name: &str) -> PathBuf {
    let passphrase = dir.write("passphrase", b"correct horse battery staple\n");
    ok(marketmaker(
        dir,
        &[
            "key",
            "new",
            name,
            "--passphrase-file",
            passphrase.to_str().unwrap(),
        ],
    ));
    dir.path(name)
}

fn public_key(path: &Path) -> package::key::PublicKey {
    keyfile::public_key(&fs::read(path).unwrap()).unwrap()
}

/// The files under `dir` as package paths and contents.
fn files_under(root: &Path, dir: &Path, files: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(root, &path, files);
        } else {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            files.push((name.replace('\\', "/"), fs::read(&path).unwrap()));
        }
    }
}

/// Packs the directory `from` into the unsigned package `out`, as `devkit pack` does.
fn pack(dir: &Scratch, from: &str, out: &str) {
    let mut files = Vec::new();
    files_under(&dir.path(from), &dir.path(from), &mut files);
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_slice()))
        .collect();
    fs::write(dir.path(out), container::write(&borrowed).unwrap()).unwrap();
}

/// Signs the package `name` with the key file `key`, as `devkit sign` does.
fn sign(dir: &Scratch, key: &str, name: &str) {
    let key = keyfile::open(
        &fs::read(dir.path(key)).unwrap(),
        "correct horse battery staple",
    )
    .unwrap();
    let signed = container::sign(&fs::read(dir.path(name)).unwrap(), &key).unwrap();
    fs::write(dir.path(name), signed).unwrap();
}

#[test]
fn makes_a_key_and_shows_it() {
    let dir = Scratch::new("key");
    let key = new_key(&dir, "publisher.key");
    let file = fs::read(&key).unwrap();
    assert_eq!(file.len(), keyfile::KEY_FILE_LEN);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let public = public_key(&key);
    let shown = ok(marketmaker(&dir, &["key", "show", "publisher.key"]));
    assert!(shown.contains(&public.to_hex()), "{shown}");
    assert!(shown.contains(&public.fingerprint().to_string()), "{shown}");
    // The trailing line break of the passphrase file is not part of the passphrase.
    assert!(keyfile::open(&file, "correct horse battery staple").is_ok());

    // A key file is never overwritten.
    let error = failed(
        marketmaker(
            &dir,
            &[
                "key",
                "new",
                "publisher.key",
                "--passphrase-file",
                "passphrase",
            ],
        ),
        1,
    );
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(fs::read(&key).unwrap(), file);
}

#[test]
fn command_line_mistakes_are_usage_errors() {
    let dir = Scratch::new("usage");
    for args in [
        &[][..],
        &["frobnicate"],
        &["key"],
        &["key", "show"],
        &["key", "show", "a", "b"],
        &["key", "new", "k", "--passphrase", "secret"],
        &["key", "new", "k", "--passphrase-file"],
        &["check", "m", "--fingerprint", "a", "--fingerprint", "b"],
    ] {
        let error = failed(marketmaker(&dir, args), 2);
        assert!(error.contains("usage:"), "{args:?}: {error}");
    }
}

#[test]
fn without_a_terminal_or_passphrase_file_nothing_is_asked() {
    let dir = Scratch::new("tty");
    let error = failed(marketmaker(&dir, &["key", "new", "k.key"]), 1);
    assert!(error.contains("--passphrase-file"), "{error}");
    assert!(!dir.path("k.key").exists());
}

// ---------------------------------------------------------------------------
// Marketplaces
// ---------------------------------------------------------------------------

const WEATHER: &str = "org.example.weather";

/// Packs the plugin directory at `version`, signed with `key`; returns the package's
/// path relative to `dir`.
fn signed_package(dir: &Scratch, version: &str, key: &str) -> String {
    let manifest = MANIFEST.replace("\"1.2.0\"", &format!("\"{version}\""));
    plugin_dir(dir);
    dir.write("plugin/plugin.json", manifest.as_bytes());
    let name = format!("{WEATHER}-{version}.nlplugin");
    pack(dir, "plugin", &name);
    sign(dir, key, &name);
    name
}

fn marketplace(dir: &Scratch, args: &[&str]) -> Output {
    let mut all = args.to_vec();
    all.extend_from_slice(&["--passphrase-file", "passphrase"]);
    marketmaker(dir, &all)
}

fn index_of(dir: &Scratch) -> package::index::Index {
    let bytes = fs::read(dir.path("market/index.json")).unwrap();
    let signature = fs::read(dir.path("market/index.json.sig")).unwrap();
    let key = public_key(&dir.path("market.key"));
    package::index::open(&bytes, &signature, package::index::Pin::Key(&key)).unwrap()
}

fn check_market(dir: &Scratch) -> Output {
    marketmaker(dir, &["check", "market"])
}

#[test]
fn a_marketplace_lists_signed_packages_and_replaces_them_with_newer_ones() {
    let dir = Scratch::new("market");
    let market_key = new_key(&dir, "market.key");
    let publisher = new_key(&dir, "publisher.key");
    let out = ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
        ],
    ));
    let fingerprint = public_key(&market_key).fingerprint();
    assert!(out.contains(&fingerprint.to_string()), "{out}");
    let readme = fs::read_to_string(dir.path("market/README.md")).unwrap();
    assert!(readme.contains(&fingerprint.to_string()), "{readme}");
    assert!(readme.contains(&fingerprint.full()), "{readme}");
    let empty = index_of(&dir);
    assert_eq!(empty.name, "Example plugins");
    assert_eq!(empty.serial, 1);
    assert!(empty.plugins.is_empty());
    assert_eq!(empty.expires - empty.generated, 90 * 86_400);
    ok(check_market(&dir));

    let first = signed_package(&dir, "1.2.0", "publisher.key");
    ok(marketplace(
        &dir,
        &[
            "add",
            "market",
            &first,
            "--key",
            "market.key",
            "--days",
            "30",
        ],
    ));
    let index = index_of(&dir);
    assert_eq!(index.serial, 2);
    assert_eq!(index.expires - index.generated, 30 * 86_400);
    let entry = index.entry(WEATHER).unwrap();
    assert_eq!(entry.name, "Weather");
    assert_eq!(entry.description, "Current weather.");
    assert_eq!(entry.publisher, "Example Org");
    assert_eq!(entry.key, public_key(&publisher));
    assert_eq!(entry.version.to_string(), "1.2.0");
    let listed = fs::read(dir.path(&format!("market/{}", entry.package_path()))).unwrap();
    assert_eq!(listed, fs::read(dir.path(&first)).unwrap());
    assert_eq!(entry.size, listed.len() as u64);
    let out = ok(check_market(&dir));
    assert!(out.contains("1 plugin(s), serial 2"), "{out}");
    for given in [fingerprint.to_string(), fingerprint.full()] {
        ok(marketmaker(
            &dir,
            &["check", "market", "--fingerprint", &given],
        ));
    }
    let other = public_key(&publisher).fingerprint().to_string();
    let error = failed(
        marketmaker(&dir, &["check", "market", "--fingerprint", &other]),
        1,
    );
    assert!(error.contains("not the fingerprint given"), "{error}");

    // The same version again, or an older one, is refused and changes nothing.
    for version in ["1.2.0", "1.1.9"] {
        let again = signed_package(&dir, version, "publisher.key");
        let error = failed(
            marketplace(&dir, &["add", "market", &again, "--key", "market.key"]),
            1,
        );
        assert!(
            error.contains("is not newer than the listed 1.2.0"),
            "{error}"
        );
    }
    assert_eq!(index_of(&dir).serial, 2);

    // A newer version replaces the entry and its file.
    let second = signed_package(&dir, "1.3.0", "publisher.key");
    ok(marketplace(
        &dir,
        &["add", "market", &second, "--key", "market.key"],
    ));
    let index = index_of(&dir);
    assert_eq!(index.serial, 3);
    assert_eq!(index.plugins.len(), 1);
    assert_eq!(index.entry(WEATHER).unwrap().version.to_string(), "1.3.0");
    assert!(
        !dir.path(&format!(
            "market/packages/{WEATHER}/{WEATHER}-1.2.0.nlplugin"
        ))
        .exists()
    );
    ok(check_market(&dir));

    // Another publisher's package for the same id, without a rotation statement.
    new_key(&dir, "impostor.key");
    let impostor = signed_package(&dir, "2.0.0", "impostor.key");
    let error = failed(
        marketplace(&dir, &["add", "market", &impostor, "--key", "market.key"]),
        1,
    );
    assert!(error.contains("not by the pinned key"), "{error}");
    assert_eq!(index_of(&dir).serial, 3);
}

#[test]
fn marketplace_commands_refuse_what_the_browser_would_refuse() {
    let dir = Scratch::new("market-refuse");
    new_key(&dir, "market.key");
    new_key(&dir, "publisher.key");
    ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
        ],
    ));
    // A marketplace is never overwritten.
    let error = failed(
        marketplace(
            &dir,
            &["init", "market", "--name", "Other", "--key", "market.key"],
        ),
        1,
    );
    assert!(error.contains("already exists"), "{error}");
    // Names follow the index's text rules.
    let error = failed(
        marketplace(
            &dir,
            &["init", "bad", "--name", " padded", "--key", "market.key"],
        ),
        1,
    );
    assert!(error.contains("name"), "{error}");
    assert!(!dir.path("bad/index.json").exists());

    // An unsigned package, and a key that is not the marketplace's.
    plugin_dir(&dir);
    pack(&dir, "plugin", "unsigned.nlplugin");
    let error = failed(
        marketplace(
            &dir,
            &["add", "market", "unsigned.nlplugin", "--key", "market.key"],
        ),
        1,
    );
    assert!(error.contains("not signed"), "{error}");
    let package = signed_package(&dir, "1.2.0", "publisher.key");
    let error = failed(
        marketplace(&dir, &["add", "market", &package, "--key", "publisher.key"]),
        1,
    );
    assert!(error.contains("is not the marketplace's key"), "{error}");
    ok(marketplace(
        &dir,
        &["add", "market", &package, "--key", "market.key"],
    ));
    let listed = dir.path(&format!(
        "market/packages/{WEATHER}/{WEATHER}-1.2.0.nlplugin"
    ));

    // A changed package.
    let original = fs::read(&listed).unwrap();
    let mut changed = original.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    fs::write(&listed, &changed).unwrap();
    let error = failed(check_market(&dir), 1);
    assert!(error.contains("SHA-256"), "{error}");
    fs::write(&listed, &original).unwrap();

    // Files the index does not list.
    dir.write("market/packages/org.example.other/x.nlplugin", b"x");
    dir.write("market/packages/stray.txt", b"x");
    let error = failed(check_market(&dir), 1);
    assert!(
        error.contains("packages/org.example.other/x.nlplugin is not listed"),
        "{error}"
    );
    assert!(
        error.contains("packages/stray.txt is not listed"),
        "{error}"
    );
    // Signing again refuses while the problems remain.
    let error = failed(
        marketplace(&dir, &["sign", "market", "--key", "market.key"]),
        1,
    );
    assert!(error.contains("is not listed"), "{error}");
    fs::remove_dir_all(dir.path("market/packages/org.example.other")).unwrap();
    fs::remove_file(dir.path("market/packages/stray.txt")).unwrap();
    ok(check_market(&dir));

    // A hand edit breaks the signature until the index is signed again.
    let index_path = dir.path("market/index.json");
    let text = fs::read_to_string(&index_path).unwrap();
    fs::write(
        &index_path,
        text.replace("Example plugins", "Edited plugins"),
    )
    .unwrap();
    let error = failed(check_market(&dir), 1);
    assert!(error.contains("does not verify"), "{error}");
    let error = failed(
        marketplace(&dir, &["add", "market", &package, "--key", "market.key"]),
        1,
    );
    assert!(error.contains("marketmaker sign"), "{error}");
    let out = ok(marketplace(
        &dir,
        &["sign", "market", "--key", "market.key", "--days", "180"],
    ));
    assert!(out.contains("serial 3"), "{out}");
    assert_eq!(index_of(&dir).name, "Edited plugins");
    ok(check_market(&dir));

    // A removed package's file must go with its entry.
    fs::remove_file(&listed).unwrap();
    let error = failed(check_market(&dir), 1);
    assert!(error.contains("cannot read"), "{error}");
}

#[test]
fn an_expired_marketplace_fails_its_check_until_signed_again() {
    let dir = Scratch::new("market-expired");
    let key_path = new_key(&dir, "market.key");
    ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
        ],
    ));
    let key = keyfile::open(
        &fs::read(&key_path).unwrap(),
        "correct horse battery staple",
    )
    .unwrap();
    let mut index = index_of(&dir);
    index.generated = package::index::parse_time("2020-01-01T00:00:00Z").unwrap();
    index.expires = package::index::parse_time("2020-03-01T00:00:00Z").unwrap();
    let bytes = index.to_json();
    fs::write(dir.path("market/index.json"), &bytes).unwrap();
    fs::write(
        dir.path("market/index.json.sig"),
        package::index::sign(&bytes, &key),
    )
    .unwrap();
    let error = failed(check_market(&dir), 1);
    assert!(error.contains("expired on 2020-03-01T00:00:00Z"), "{error}");
    ok(marketplace(
        &dir,
        &["sign", "market", "--key", "market.key"],
    ));
    ok(check_market(&dir));
}

#[test]
fn marketplace_command_line_mistakes_are_usage_errors() {
    let dir = Scratch::new("market-usage");
    for args in [
        &["marketplace"][..],
        &["list"],
        &["init", "m", "--key", "k"],
        &["init", "m", "--name", "n"],
        &["init", "m", "--name", "n", "--key", "k", "--days", "0"],
        &["init", "m", "--name", "n", "--key", "k", "--days", "181"],
        &["init", "m", "--name", "n", "--key", "k", "--days", "ninety"],
        &["add", "m", "--key", "k"],
        &["sign", "m"],
        &["check"],
        &["check", "m", "--key", "k"],
        &["check", "m", "--remote"],
        &[
            "init",
            "m",
            "--name",
            "n",
            "--key",
            "k",
            "--packages",
            "lfs",
        ],
        &[
            "init",
            "m",
            "--name",
            "n",
            "--key",
            "k",
            "--packages",
            "Tree",
        ],
        &["add", "m", "p", "--key", "k", "--upload"],
    ] {
        let error = failed(marketmaker(&dir, args), 2);
        assert!(error.contains("usage:"), "{args:?}: {error}");
    }
}

#[test]
fn a_marketplace_with_packages_in_releases_leaves_them_for_upload() {
    let dir = Scratch::new("market-releases");
    new_key(&dir, "market.key");
    new_key(&dir, "publisher.key");
    ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
            "--packages",
            "github-releases",
        ],
    ));
    let raw = fs::read_to_string(dir.path("market/index.json")).unwrap();
    assert!(
        raw.starts_with("{\n  \"format\": 2,\n  \"packages\": \"github-releases\",\n"),
        "{raw}"
    );
    assert_eq!(
        index_of(&dir).packages,
        package::index::Packages::GithubReleases
    );
    assert_eq!(
        fs::read_to_string(dir.path("market/.gitignore")).unwrap(),
        "# Packages waiting to be attached to their releases.\n/upload/\n"
    );
    let readme = fs::read_to_string(dir.path("market/README.md")).unwrap();
    assert!(
        readme.contains("attached to this repository's releases"),
        "{readme}"
    );

    let first = signed_package(&dir, "1.2.0", "publisher.key");
    let out = ok(marketplace(
        &dir,
        &["add", "market", &first, "--key", "market.key"],
    ));
    let tag = format!("{WEATHER}-1.2.0");
    assert!(out.contains(&format!("gh release create {tag} ")), "{out}");
    let uploaded = dir.path(&format!("market/upload/{tag}/{WEATHER}-1.2.0.nlplugin"));
    assert_eq!(
        fs::read(&uploaded).unwrap(),
        fs::read(dir.path(&first)).unwrap()
    );
    assert!(!dir.path("market/packages").exists());
    let entry = index_of(&dir).entry(WEATHER).unwrap().clone();
    assert_eq!(entry.version.to_string(), "1.2.0");

    // A local check cannot see the releases and says so; packages in the tree are a
    // problem, since the index does not list them there.
    let out = ok(check_market(&dir));
    assert!(out.contains("were not checked; add --remote"), "{out}");
    dir.write(
        &format!("market/packages/{WEATHER}/{WEATHER}-1.2.0.nlplugin"),
        b"stray",
    );
    let error = failed(check_market(&dir), 1);
    assert!(error.contains("is not listed in the index"), "{error}");
    fs::remove_dir_all(dir.path("market/packages")).unwrap();

    // A newer version goes to its own tag, in the directory --upload names; the
    // earlier one is left alone, as its release is.
    let second = signed_package(&dir, "1.3.0", "publisher.key");
    ok(marketplace(
        &dir,
        &[
            "add",
            "market",
            &second,
            "--key",
            "market.key",
            "--upload",
            "elsewhere",
        ],
    ));
    assert!(
        dir.path(&format!(
            "elsewhere/{WEATHER}-1.3.0/{WEATHER}-1.3.0.nlplugin"
        ))
        .is_file()
    );
    assert!(uploaded.is_file());
    assert_eq!(
        index_of(&dir).entry(WEATHER).unwrap().version.to_string(),
        "1.3.0"
    );
    ok(check_market(&dir));
}

#[test]
fn upload_is_refused_for_packages_in_the_tree() {
    let dir = Scratch::new("market-upload-tree");
    new_key(&dir, "market.key");
    new_key(&dir, "publisher.key");
    ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
        ],
    ));
    let first = signed_package(&dir, "1.2.0", "publisher.key");
    let error = failed(
        marketplace(
            &dir,
            &[
                "add",
                "market",
                &first,
                "--key",
                "market.key",
                "--upload",
                "u",
            ],
        ),
        2,
    );
    assert!(error.contains("--upload is only for"), "{error}");
    assert!(index_of(&dir).plugins.is_empty());
}

#[test]
fn the_remote_check_needs_a_marketplace_url_the_browser_accepts() {
    let dir = Scratch::new("market-remote-url");
    new_key(&dir, "market.key");
    ok(marketplace(
        &dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
        ],
    ));
    for url in [
        "http://example.org/",
        "ftp://example.org/",
        "https://user@example.org/",
    ] {
        let error = failed(marketmaker(&dir, &["check", "market", "--remote", url]), 1);
        assert!(error.contains("the marketplace URL"), "{url}: {error}");
    }
}

/// Serves `body` at every path of a local port, over plain HTTP, for as long as the
/// test runs; returns the port. Debug builds of `marketmaker` download from it when
/// `MARKETMAKER_TEST_LOCAL_HTTP` is `1`.
fn serve(body: Vec<u8>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    port
}

/// Runs `marketmaker` with plain HTTP to 127.0.0.1 allowed (debug builds only).
fn marketmaker_local(dir: &Scratch, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_marketmaker"))
        .args(args)
        .current_dir(&dir.0)
        .env("MARKETMAKER_TEST_LOCAL_HTTP", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(entry.file_name()));
        } else {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const MARKET_URL: &str = "https://raw.githubusercontent.com/example/market/HEAD/";

/// A marketplace with packages in releases checked out twice, as a pull request's
/// base branch (`base`) and its merge result (`head`), and a publisher's signed
/// package served locally; returns the package's URL.
fn submission_setup(dir: &Scratch) -> String {
    new_key(dir, "market.key");
    new_key(dir, "publisher.key");
    ok(marketplace(
        dir,
        &[
            "init",
            "market",
            "--name",
            "Example plugins",
            "--key",
            "market.key",
            "--packages",
            "github-releases",
        ],
    ));
    copy_dir(&dir.path("market"), &dir.path("base"));
    copy_dir(&dir.path("market"), &dir.path("head"));
    let name = signed_package(dir, "1.2.0", "publisher.key");
    let bytes = fs::read(dir.path(&name)).unwrap();
    let port = serve(bytes.clone());
    let url = format!("http://127.0.0.1:{port}/{name}");
    let key = public_key(&dir.path("publisher.key"));
    let fingerprint = key.fingerprint().to_string();
    dir.write(
        &format!("head/publishers/{fingerprint}.toml"),
        format!(
            "name = \"Example Org\"\nkey = \"{}\"\ngithub = [\"alice\"]\n",
            key.to_hex()
        )
        .as_bytes(),
    );
    dir.write(
        &format!("head/plugins/{WEATHER}.toml"),
        format!(
            "id = \"{WEATHER}\"\npublisher = \"{fingerprint}\"\n\
             source = \"https://github.com/example/weather\"\n\n[package]\n\
             version = \"1.2.0\"\nurl = \"{url}\"\nsha256 = \"{}\"\n",
            sha256_hex(&bytes)
        )
        .as_bytes(),
    );
    url
}

fn submission_check(dir: &Scratch, submitter: &str) -> Output {
    marketmaker_local(
        dir,
        &[
            "submission",
            "check",
            "--base",
            "base",
            "--head",
            "head",
            "--submitter",
            submitter,
            "--remote",
            MARKET_URL,
            "--result",
            "result.json",
        ],
    )
}

#[test]
fn a_submission_is_checked_then_fetched_and_listed() {
    let dir = Scratch::new("submission");
    submission_setup(&dir);

    let out = ok(submission_check(&dir, "Alice"));
    assert!(
        out.contains("org.example.weather 1.2.0 (Weather) by Example Org"),
        "{out}"
    );
    assert!(out.contains("labels: new-publisher"), "{out}");
    assert_eq!(
        fs::read_to_string(dir.path("result.json")).unwrap(),
        "{\"labels\": [\"new-publisher\"]}\n"
    );

    // The merged checkout: fetched, then listed by `add` with the marketplace's key.
    let out = ok(marketmaker_local(
        &dir,
        &[
            "submission",
            "fetch",
            "head",
            WEATHER,
            "--remote",
            MARKET_URL,
        ],
    ));
    let package = format!("head/upload/{WEATHER}-1.2.0/{WEATHER}-1.2.0.nlplugin");
    assert!(out.contains(&format!("package: {package}")), "{out}");
    assert!(
        out.contains(&format!("release tag: {WEATHER}-1.2.0")),
        "{out}"
    );
    ok(marketplace(
        &dir,
        &["add", "head", &package, "--key", "market.key"],
    ));
    let out = ok(marketmaker(&dir, &["check", "head"]));
    assert!(out.contains("1 plugin(s), serial 2"), "{out}");

    // Listed now, the same version is no longer newer.
    let error = failed(
        marketmaker_local(
            &dir,
            &[
                "submission",
                "fetch",
                "head",
                WEATHER,
                "--remote",
                MARKET_URL,
            ],
        ),
        1,
    );
    assert!(
        error.contains("is not newer than the listed 1.2.0"),
        "{error}"
    );
}

#[test]
fn submissions_are_refused_for_what_they_must_not_do() {
    let dir = Scratch::new("submission-refusals");
    let url = submission_setup(&dir);

    // An author the new publisher file does not list.
    let error = failed(submission_check(&dir, "mallory"), 1);
    assert!(
        error.contains("mallory is not in the github list"),
        "{error}"
    );
    assert!(!dir.path("result.json").exists());

    // Plain HTTP without the debug hook is refused when the plugin file is read.
    let error = failed(
        marketmaker(
            &dir,
            &[
                "submission",
                "check",
                "--base",
                "base",
                "--head",
                "head",
                "--submitter",
                "alice",
                "--remote",
                MARKET_URL,
            ],
        ),
        1,
    );
    assert!(error.contains("does not start with https://"), "{error}");

    // A digest that is not the package's.
    let plugin_file = dir.path(&format!("head/plugins/{WEATHER}.toml"));
    let original = fs::read_to_string(&plugin_file).unwrap();
    let digest = original.lines().last().unwrap().to_string();
    let wrong = format!("sha256 = \"{}\"", "0".repeat(64));
    fs::write(&plugin_file, original.replace(&digest, &wrong)).unwrap();
    let error = failed(submission_check(&dir, "alice"), 1);
    assert!(
        error.contains(&format!("the package at {url} has the SHA-256")),
        "{error}"
    );
    fs::write(&plugin_file, &original).unwrap();

    // Anything besides the submission files.
    for (path, contents) in [
        ("head/index.json", b"{}".as_slice()),
        ("head/.github/workflows/check.yml", b"on: push"),
        ("head/plugins/org.example.other.toml", b"id = 1"),
    ] {
        let before = fs::read(dir.path(path)).ok();
        dir.write(path, contents);
        let error = failed(submission_check(&dir, "alice"), 1);
        assert!(
            error.contains("the submission is refused"),
            "{path}: {error}"
        );
        match before {
            Some(bytes) => fs::write(dir.path(path), bytes).unwrap(),
            None => fs::remove_file(dir.path(path)).unwrap(),
        }
    }
    // Put back, the submission passes again.
    ok(submission_check(&dir, "alice"));
}

#[test]
fn submission_command_line_mistakes_are_usage_errors() {
    let dir = Scratch::new("submission-usage");
    for args in [
        &[
            "submission",
            "check",
            "--base",
            "b",
            "--head",
            "h",
            "--remote",
            MARKET_URL,
        ][..],
        &[
            "submission",
            "check",
            "--base",
            "b",
            "--head",
            "h",
            "--submitter",
            "a",
        ],
        &[
            "submission",
            "check",
            "--base",
            "b",
            "--head",
            "h",
            "--submitter",
            "not a login",
            "--remote",
            MARKET_URL,
        ],
        &["submission", "fetch", "market", "--remote", MARKET_URL],
        &[
            "submission",
            "fetch",
            "market",
            "Not.An.Id",
            "--remote",
            MARKET_URL,
        ],
        &[
            "submission",
            "fetch",
            "market",
            WEATHER,
            "--remote",
            "http://example.org/",
        ],
        &["submission", "list"],
    ] {
        failed(marketmaker(&dir, args), 2);
    }
}
