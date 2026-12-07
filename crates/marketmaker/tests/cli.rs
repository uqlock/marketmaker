//! Runs the `devkit` binary on throwaway directories: keys, rotation, packing and
//! signing, checked with the `package` crate the browser verifies packages with.
//! Passphrases come from files (standard input is not a terminal here); each key file
//! costs a few Argon2id runs at production costs.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the failing line like the tests that call them"
)]

use package::container;
use package::keyfile;
use package::names::PACKAGE_EXTENSION;
use package::rotation::{KeyDecision, accept_key};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A directory under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("devkit-test-{}-{name}", std::process::id()));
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

fn devkit(dir: &Scratch, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_devkit"))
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
    ok(devkit(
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
    let shown = ok(devkit(&dir, &["key", "show", "publisher.key"]));
    assert!(shown.contains(&public.to_hex()), "{shown}");
    assert!(shown.contains(&public.fingerprint().to_string()), "{shown}");
    // The trailing line break of the passphrase file is not part of the passphrase.
    assert!(keyfile::open(&file, "correct horse battery staple").is_ok());

    // A key file is never overwritten.
    let error = failed(
        devkit(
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
fn packs_and_signs_a_plugin_directory() {
    let dir = Scratch::new("pack");
    plugin_dir(&dir);
    let key = new_key(&dir, "publisher.key");
    let out = ok(devkit(&dir, &["pack", "plugin"]));
    assert!(out.contains("not signed"), "{out}");
    let package_path = dir.path("org.example.weather-1.2.0.nlplugin");
    let unsigned = fs::read(&package_path).unwrap();
    assert!(container::read(&unsigned).unwrap().is_unsigned());

    ok(devkit(
        &dir,
        &[
            "sign",
            "--key",
            "publisher.key",
            "org.example.weather-1.2.0.nlplugin",
            "--passphrase-file",
            "passphrase",
        ],
    ));
    let signed = fs::read(&package_path).unwrap();
    let package = container::read(&signed).unwrap().verify().unwrap();
    assert_eq!(package.key(), &public_key(&key));
    assert_eq!(package.manifest(), MANIFEST.as_bytes());
    let paths: Vec<&str> = package.entries().iter().map(|e| e.path()).collect();
    assert_eq!(
        paths,
        ["plugin.json", "icon.png", "licence.txt", "widgets/now.json"]
    );
}

#[test]
fn a_wrong_passphrase_leaves_the_package_unsigned() {
    let dir = Scratch::new("wrong");
    plugin_dir(&dir);
    new_key(&dir, "publisher.key");
    ok(devkit(&dir, &["pack", "plugin", "--out", "out.nlplugin"]));
    let before = fs::read(dir.path("out.nlplugin")).unwrap();
    dir.write("wrong", b"incorrect");
    let error = failed(
        devkit(
            &dir,
            &[
                "sign",
                "--key",
                "publisher.key",
                "out.nlplugin",
                "--passphrase-file",
                "wrong",
            ],
        ),
        1,
    );
    assert!(error.contains("passphrase is wrong"), "{error}");
    assert_eq!(fs::read(dir.path("out.nlplugin")).unwrap(), before);
}

#[test]
fn pack_refuses_what_a_package_cannot_hold() {
    let dir = Scratch::new("refuse");
    plugin_dir(&dir);
    for (name, expected) in [
        ("plugin/Cargo.toml", "Cargo.toml"),
        ("plugin/src/lib.rs", "lib.rs"),
        ("plugin/Icon.png", "Icon.png"),
        ("plugin/a/b/c/d/e.json", "segments"),
        ("plugin/two.wasm", "more than one .wasm"),
    ] {
        let extra = dir.write(name, b"x");
        if name.ends_with(".wasm") {
            dir.write("plugin/one.wasm", b"x");
        }
        let error = failed(devkit(&dir, &["pack", "plugin", "--out", "x.nlplugin"]), 1);
        assert!(error.contains(expected), "{name}: {error}");
        fs::remove_file(&extra).unwrap();
        let _ = fs::remove_file(dir.path("plugin/one.wasm"));
        let _ = fs::remove_dir_all(dir.path("plugin/src"));
        let _ = fs::remove_dir_all(dir.path("plugin/a"));
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("icon.png", dir.path("plugin/link.png")).unwrap();
        let error = failed(devkit(&dir, &["pack", "plugin", "--out", "x.nlplugin"]), 1);
        assert!(error.contains("link"), "{error}");
        fs::remove_file(dir.path("plugin/link.png")).unwrap();
    }
    fs::remove_file(dir.path("plugin/plugin.json")).unwrap();
    let error = failed(devkit(&dir, &["pack", "plugin", "--out", "x.nlplugin"]), 1);
    assert!(error.contains("plugin.json"), "{error}");
    assert!(!dir.path("x.nlplugin").exists());
}

#[test]
fn rotation_lets_a_new_key_sign_updates() {
    let dir = Scratch::new("rotate");
    let plugin = plugin_dir(&dir);
    let first = new_key(&dir, "first.key");
    let second = new_key(&dir, "second.key");
    let third = new_key(&dir, "third.key");
    let statement = plugin.join("key-rotation.json");
    let statement_arg = statement.to_str().unwrap();
    for (old, new) in [("first.key", "second.key"), ("second.key", "third.key")] {
        ok(devkit(
            &dir,
            &[
                "key",
                "rotate",
                "--old",
                old,
                "--new",
                new,
                "--id",
                "org.example.weather",
                "--out",
                statement_arg,
                "--passphrase-file",
                "passphrase",
            ],
        ));
    }
    ok(devkit(
        &dir,
        &["pack", "plugin", "--out", "update.nlplugin"],
    ));

    // Signing with a key the chain does not end at fails.
    let error = failed(
        devkit(
            &dir,
            &[
                "sign",
                "--key",
                "second.key",
                "update.nlplugin",
                "--passphrase-file",
                "passphrase",
            ],
        ),
        1,
    );
    assert!(error.contains("rotation"), "{error}");

    ok(devkit(
        &dir,
        &[
            "sign",
            "--key",
            "third.key",
            "update.nlplugin",
            "--passphrase-file",
            "passphrase",
        ],
    ));
    let bytes = fs::read(dir.path("update.nlplugin")).unwrap();
    let package = container::read(&bytes).unwrap().verify().unwrap();
    for pinned in [&first, &second] {
        assert_eq!(
            accept_key(&public_key(pinned), "org.example.weather", &package),
            Ok(KeyDecision::Rotated {
                from: public_key(pinned),
                to: public_key(&third)
            })
        );
    }

    // A statement that does not continue the chain is refused, and the file is kept.
    let before = fs::read(&statement).unwrap();
    let error = failed(
        devkit(
            &dir,
            &[
                "key",
                "rotate",
                "--old",
                "first.key",
                "--new",
                "third.key",
                "--id",
                "org.example.weather",
                "--out",
                statement_arg,
                "--passphrase-file",
                "passphrase",
            ],
        ),
        1,
    );
    assert!(error.contains("statement"), "{error}");
    assert_eq!(fs::read(&statement).unwrap(), before);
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
        &["sign", "p.nlplugin"],
        &["sign", "--key", "a", "--key", "b", "p.nlplugin"],
        &["key", "rotate", "--old", "a", "--new", "b", "--out", "c"],
    ] {
        let error = failed(devkit(&dir, args), 2);
        assert!(error.contains("usage:"), "{args:?}: {error}");
    }
}

#[test]
fn without_a_terminal_or_passphrase_file_nothing_is_asked() {
    let dir = Scratch::new("tty");
    let error = failed(devkit(&dir, &["key", "new", "k.key"]), 1);
    assert!(error.contains("--passphrase-file"), "{error}");
    assert!(!dir.path("k.key").exists());
}

/// The repository's JavaScript SDK, with its dependencies installed.
fn sdk() -> PathBuf {
    let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/js");
    assert!(
        sdk.join("node_modules/esbuild").is_dir(),
        "the JavaScript SDK's dependencies are not installed: run npm --prefix sdk/js ci"
    );
    sdk
}

/// Checks, packs and signs the build of `project`, verifies the signed package with
/// the `package` crate and returns its file paths, sorted.
fn ship(dir: &Scratch, project: &str, id: &str) -> Vec<String> {
    ok(devkit(dir, &["check", &format!("{project}/dist")]));
    let key = new_key(dir, &format!("{project}.key"));
    ok(devkit(dir, &["pack", &format!("{project}/dist")]));
    let file = format!("{id}-0.1.0.{PACKAGE_EXTENSION}");
    ok(devkit(
        dir,
        &[
            "sign",
            "--key",
            key.to_str().unwrap(),
            &file,
            "--passphrase-file",
            "passphrase",
        ],
    ));
    let signed = fs::read(dir.path(&file)).unwrap();
    let package = container::read(&signed).unwrap().verify().unwrap();
    assert_eq!(package.key(), &public_key(&key));
    let mut paths: Vec<String> = package
        .entries()
        .iter()
        .map(|e| e.path().to_string())
        .collect();
    paths.sort();
    paths
}

#[test]
fn the_wasm_rust_template_builds_checks_packs_and_signs() {
    let dir = Scratch::new("template-rust");
    ok(devkit(
        &dir,
        &[
            "new",
            "rs",
            "--id",
            "org.example.rusty",
            "--template",
            "wasm-rust",
            "--name",
            "Rusty",
        ],
    ));
    let manifest = fs::read_to_string(dir.path("rs/plugin.json")).unwrap();
    assert!(
        manifest.contains(r#""id": "org.example.rusty""#),
        "{manifest}"
    );
    assert!(manifest.contains(r#""name": "Rusty""#), "{manifest}");
    let built = ok(devkit(&dir, &["build", "rs"]));
    assert!(built.contains("logic logic.wasm"), "{built}");
    let module = fs::read(dir.path("rs/dist/logic.wasm")).unwrap();
    assert!(module.starts_with(b"\0asm\x01\0\0\0"));
    assert_eq!(
        ship(&dir, "rs", "org.example.rusty"),
        ["icon.png", "logic.wasm", "plugin.json"]
    );
}

#[test]
fn the_js_widget_template_builds_checks_packs_and_signs() {
    let dir = Scratch::new("template-js");
    ok(devkit(
        &dir,
        &[
            "new",
            "js",
            "--id",
            "org.example.hello",
            "--template",
            "js-widget",
        ],
    ));
    assert!(
        fs::read_to_string(dir.path("js/.npmrc"))
            .unwrap()
            .contains("ignore-scripts=true")
    );
    // Without the SDK installed in the project, nothing runs and the error says why.
    let error = failed(devkit(&dir, &["build", "js"]), 1);
    assert!(error.contains("@uqlock/widgets"), "{error}");
    let sdk = sdk();
    ok(devkit(
        &dir,
        &["build", "js", "--sdk", sdk.to_str().unwrap()],
    ));
    let widget = fs::read_to_string(dir.path("js/dist/widgets/hello.json")).unwrap();
    assert!(widget.contains(r#""kind": "stack""#), "{widget}");
    assert!(widget.contains(r#""logic": false"#), "{widget}");
    assert_eq!(
        ship(&dir, "js", "org.example.hello"),
        ["icon.png", "plugin.json", "widgets/hello.json"]
    );
}

#[test]
fn a_javascript_logic_module_is_bundled_under_the_name_the_manifest_gives() {
    let dir = Scratch::new("logic-js");
    let manifest = MANIFEST.replace(
        r#""icon": "icon.png""#,
        r#""icon": "icon.png", "logic": { "module": "main.js" }"#,
    );
    dir.write("p/plugin.json", manifest.as_bytes());
    dir.write("p/icon.png", b"PNG");
    dir.write("p/package.json", b"{}");
    let sdk = sdk();
    // The SDK's own logic fixture, as a project's logic entry.
    let counter = fs::read(sdk.join("test/plugin/counter.tsx")).unwrap();
    dir.write("p/src/logic.tsx", &counter);
    ok(devkit(
        &dir,
        &["build", "p", "--sdk", sdk.to_str().unwrap()],
    ));
    let bundle = fs::read_to_string(dir.path("p/dist/main.js")).unwrap();
    assert!(bundle.contains("widget_render"), "not the logic runtime");
    assert!(bundle.contains("export"), "not an ES module");
    // A .wasm module is not what a JavaScript project builds.
    let wasm = MANIFEST.replace(
        r#""icon": "icon.png""#,
        r#""icon": "icon.png", "logic": { "module": "main.wasm" }"#,
    );
    dir.write("p/plugin.json", wasm.as_bytes());
    let error = failed(
        devkit(&dir, &["build", "p", "--sdk", sdk.to_str().unwrap()]),
        1,
    );
    assert!(error.contains("main.wasm is not a .js module"), "{error}");
}

/// Copies the files of `from` (one level of subdirectories) into `to`.
fn copy_project(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_project(&entry.path(), &target);
        } else {
            fs::create_dir_all(to).unwrap();
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn the_demo_plugin_builds_where_its_manifest_names_its_files() {
    let dir = Scratch::new("demo");
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/demo-counter");
    copy_project(&demo, &dir.path("demo"));
    // What the build must make, not what the copy already holds.
    fs::remove_dir_all(dir.path("demo/build")).unwrap();
    // Without a package.json the project is a JavaScript one only when --sdk says so.
    let error = failed(devkit(&dir, &["build", "demo"]), 1);
    assert!(error.contains("needs --sdk"), "{error}");
    let sdk = sdk();
    ok(devkit(
        &dir,
        &["build", "demo", "--sdk", sdk.to_str().unwrap()],
    ));
    // The widget lands where the manifest names it, as the committed build has it.
    assert_eq!(
        fs::read(dir.path("demo/dist/build/counter.json")).unwrap(),
        fs::read(demo.join("build/counter.json")).unwrap()
    );
    assert!(!dir.path("demo/dist/widgets").exists());
    let bundle = fs::read_to_string(dir.path("demo/dist/build/logic.js")).unwrap();
    assert!(bundle.contains("widget_render"), "not the logic runtime");
    assert_eq!(
        ship(&dir, "demo", "org.example.demo.counter"),
        [
            "build/counter.json",
            "build/logic.js",
            "icon.png",
            "plugin.json"
        ]
    );
    // The SDK writes every widget into one directory, so a manifest naming two is refused.
    let manifest = fs::read_to_string(dir.path("demo/plugin.json")).unwrap().replace(
        r#"[{ "id": "counter", "file": "build/counter.json" }]"#,
        r#"[{ "id": "counter", "file": "build/counter.json" }, { "id": "other", "file": "more/other.json" }]"#,
    );
    assert!(manifest.contains("more/other.json"));
    dir.write("demo/plugin.json", manifest.as_bytes());
    let error = failed(
        devkit(&dir, &["build", "demo", "--sdk", sdk.to_str().unwrap()]),
        1,
    );
    assert!(error.contains("more than one directory"), "{error}");
}

#[test]
fn new_refuses_bad_ids_names_templates_and_existing_directories() {
    let dir = Scratch::new("new-refusals");
    let new = |args: &[&str]| devkit(&dir, &[&["new"][..], args].concat());
    for args in [
        &["p", "--id", "Org.Example.Caps", "--template", "js-widget"][..],
        &["p", "--id", "example", "--template", "js-widget"],
        &["p", "--id", "org.example.p", "--template", "react"],
        &[
            "p",
            "--id",
            "org.example.p",
            "--template",
            "js-widget",
            "--name",
            "A \"quoted\" name",
        ],
        &[
            "p",
            "--id",
            "org.example.p",
            "--template",
            "js-widget",
            "--name",
            "Back\\slash",
        ],
        &[
            "p",
            "--id",
            "org.example.p",
            "--template",
            "js-widget",
            "--name",
            "",
        ],
        &["p", "--id", "org.example.p"],
        &["p", "--template", "js-widget"],
    ] {
        failed(new(args), 2);
        assert!(!dir.path("p").exists(), "{args:?}");
    }
    let taken = dir.write("taken/keep.txt", b"mine");
    let error = failed(
        new(&["taken", "--id", "org.example.p", "--template", "wasm-rust"]),
        1,
    );
    assert!(error.contains("cannot create"), "{error}");
    assert_eq!(fs::read(&taken).unwrap(), b"mine");
}

#[test]
fn build_replaces_only_an_earlier_build() {
    let dir = Scratch::new("build-dist");
    ok(devkit(
        &dir,
        &[
            "new",
            "rs",
            "--id",
            "org.example.rs",
            "--template",
            "wasm-rust",
        ],
    ));
    let notes = dir.write("rs/dist/notes.txt", b"not a build");
    let error = failed(devkit(&dir, &["build", "rs"]), 1);
    assert!(error.contains("is not an earlier build"), "{error}");
    assert_eq!(fs::read(&notes).unwrap(), b"not a build");
}

/// A WebAssembly module importing only `from.field`, a function of type 0.
fn module_importing(from: &str, field: &str) -> Vec<u8> {
    let mut section = vec![1, u8::try_from(from.len()).unwrap()];
    section.extend_from_slice(from.as_bytes());
    section.push(u8::try_from(field.len()).unwrap());
    section.extend_from_slice(field.as_bytes());
    section.extend_from_slice(&[0, 0]);
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    module.push(2);
    module.push(u8::try_from(section.len()).unwrap());
    module.extend(section);
    module
}

#[test]
fn check_refuses_missing_files_and_foreign_imports_and_lists_what_the_browser_decides() {
    let dir = Scratch::new("check");
    let manifest = MANIFEST.replace(
        r#""icon": "icon.png""#,
        r#""icon": "icon.png", "logic": { "module": "logic.wasm" },
  "capabilities": { "required": ["tabs.read"], "optional": ["tabs.origins"] },
  "events": [{ "kind": "tab.created", "wake": true }]"#,
    );
    dir.write("p/plugin.json", manifest.as_bytes());
    dir.write("p/icon.png", b"PNG");
    let error = failed(devkit(&dir, &["check", "p"]), 1);
    assert!(error.contains("names logic.wasm"), "{error}");

    for (from, field) in [
        ("env", "abort"),
        ("nl", "nl_exec"),
        ("wasi_snapshot_preview1", "fd_write"),
    ] {
        dir.write("p/logic.wasm", &module_importing(from, field));
        let error = failed(devkit(&dir, &["check", "p"]), 1);
        assert!(
            error.contains(&format!("imports {from}.{field}")),
            "{error}"
        );
    }
    dir.write("p/logic.wasm", b"not a module");
    let error = failed(devkit(&dir, &["check", "p"]), 1);
    assert!(error.contains("not a WebAssembly module"), "{error}");

    dir.write("p/logic.wasm", &module_importing("nl", "nl_log"));
    let out = ok(devkit(&dir, &["check", "p"]));
    for decided in [
        "capability tabs.read",
        "capability tabs.origins",
        "event kind tab.created",
    ] {
        assert!(out.contains(decided), "{decided}: {out}");
    }
    assert!(out.contains("org.example.weather 1.2.0: 3 files"), "{out}");

    // A manifest the package format refuses is refused here too.
    dir.write("p/plugin.json", MANIFEST.replace("1.2.0", "one").as_bytes());
    let error = failed(devkit(&dir, &["check", "p"]), 1);
    assert!(error.contains("version"), "{error}");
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
    ok(devkit(dir, &["pack", "plugin", "--out", &name]));
    ok(devkit(
        dir,
        &[
            "sign",
            "--key",
            key,
            &name,
            "--passphrase-file",
            "passphrase",
        ],
    ));
    name
}

fn marketplace(dir: &Scratch, args: &[&str]) -> Output {
    let mut all = vec!["marketplace"];
    all.extend_from_slice(args);
    all.extend_from_slice(&["--passphrase-file", "passphrase"]);
    devkit(dir, &all)
}

fn index_of(dir: &Scratch) -> package::index::Index {
    let bytes = fs::read(dir.path("market/index.json")).unwrap();
    let signature = fs::read(dir.path("market/index.json.sig")).unwrap();
    let key = public_key(&dir.path("market.key"));
    package::index::open(&bytes, &signature, package::index::Pin::Key(&key)).unwrap()
}

fn check_market(dir: &Scratch) -> Output {
    devkit(dir, &["marketplace", "check", "market"])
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
        ok(devkit(
            &dir,
            &["marketplace", "check", "market", "--fingerprint", &given],
        ));
    }
    let other = public_key(&publisher).fingerprint().to_string();
    let error = failed(
        devkit(
            &dir,
            &["marketplace", "check", "market", "--fingerprint", &other],
        ),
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
    ok(devkit(
        &dir,
        &["pack", "plugin", "--out", "unsigned.nlplugin"],
    ));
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
    assert!(error.contains("devkit marketplace sign"), "{error}");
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
        &["marketplace", "list"],
        &["marketplace", "init", "m", "--key", "k"],
        &["marketplace", "init", "m", "--name", "n"],
        &[
            "marketplace",
            "init",
            "m",
            "--name",
            "n",
            "--key",
            "k",
            "--days",
            "0",
        ],
        &[
            "marketplace",
            "init",
            "m",
            "--name",
            "n",
            "--key",
            "k",
            "--days",
            "181",
        ],
        &[
            "marketplace",
            "init",
            "m",
            "--name",
            "n",
            "--key",
            "k",
            "--days",
            "ninety",
        ],
        &["marketplace", "add", "m", "--key", "k"],
        &["marketplace", "sign", "m"],
        &["marketplace", "check"],
        &["marketplace", "check", "m", "--key", "k"],
    ] {
        let error = failed(devkit(&dir, args), 2);
        assert!(error.contains("usage:"), "{args:?}: {error}");
    }
}

/// Runs `git` in `dir`, failing the test with git's message.
fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        // Fails with the OS error (NotFound) where git is missing: these tests need it.
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// A checkout in uBlock Origin's layout with hand-written modules (no uBlock Origin
/// code), committed; returns its directory and commit.
fn resource_checkout(dir: &Scratch) -> (PathBuf, String) {
    dir.write(
        "checkout/src/js/resources/base.js",
        b"export const registerScriptlet = () => {};\n",
    );
    dir.write(
        "checkout/src/js/resources/mark.js",
        b"import { registerScriptlet } from './base.js';\nimport { parse } from '../parser.js';\nfunction mark() { parse(); }\nregisterScriptlet(mark, { name: 'mark.js' });\n",
    );
    dir.write("checkout/src/js/parser.js", b"export function parse() {}\n");
    dir.write(
        "checkout/src/js/unrelated.js",
        b"export const notDownloaded = 1;\n",
    );
    let checkout = dir.path("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["add", "."]);
    git(&checkout, &["commit", "-q", "-m", "one"]);
    let commit = git(&checkout, &["rev-parse", "HEAD"]);
    (checkout, commit)
}

fn sha256_of(path: &Path) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(fs::read(path).unwrap()).into()
}

fn opened_manifest(dir: &Scratch, key: &Path) -> package::resources::Manifest {
    let bytes = fs::read(dir.path("out/scriptlets-manifest.json")).unwrap();
    let signature = fs::read(dir.path("out/scriptlets-manifest.json.sig")).unwrap();
    package::resources::open(&bytes, &signature, &public_key(key)).unwrap()
}

#[test]
fn scriptlets_add_signs_a_manifest_of_a_clean_checkout() {
    let dir = Scratch::new("scriptlets");
    let key = new_key(&dir, "project.key");
    let (checkout, first) = resource_checkout(&dir);
    let passphrase = dir.path("passphrase");
    let add = |version: &str, commit: &str| {
        devkit(
            &dir,
            &[
                "scriptlets",
                "add",
                "out",
                checkout.to_str().unwrap(),
                "--version",
                version,
                "--commit",
                commit,
                "--key",
                "project.key",
                "--passphrase-file",
                passphrase.to_str().unwrap(),
            ],
        )
    };
    ok(add("1.0.0", &first));
    let manifest = opened_manifest(&dir, &key);
    assert_eq!(manifest.serial, 1);
    assert_eq!(manifest.releases.len(), 1);
    let release = &manifest.releases[0];
    assert_eq!(
        (release.version.as_str(), release.commit.as_str()),
        ("1.0.0", first.as_str())
    );
    // The resource modules and what they import, never the rest of the repository.
    let expected: Vec<(String, [u8; 32])> = [
        "src/js/parser.js",
        "src/js/resources/base.js",
        "src/js/resources/mark.js",
    ]
    .iter()
    .map(|p| (p.to_string(), sha256_of(&checkout.join(p))))
    .collect();
    assert_eq!(release.files, expected);

    // A checkout that is not at the named commit, or not clean, is refused.
    let wrong = "0".repeat(40);
    assert!(failed(add("1.0.1", &wrong), 1).contains("not the reviewed commit"));
    fs::write(
        checkout.join("src/js/parser.js"),
        "export function parse() { evil(); }\n",
    )
    .unwrap();
    assert!(failed(add("1.0.1", &first), 1).contains("has changes in src/js"));
    git(&checkout, &["commit", "-q", "-am", "two"]);
    let second = git(&checkout, &["rev-parse", "HEAD"]);
    assert_eq!(
        opened_manifest(&dir, &key).serial,
        1,
        "a refused run changed the manifest"
    );

    // A new release goes first, the serial rises, the old release stays.
    ok(add("1.0.1", &second));
    let manifest = opened_manifest(&dir, &key);
    assert_eq!(manifest.serial, 2);
    let commits: Vec<&str> = manifest
        .releases
        .iter()
        .map(|r| r.commit.as_str())
        .collect();
    assert_eq!(commits, [second.as_str(), first.as_str()]);

    // Another key cannot add to a manifest signed with the project's.
    new_key(&dir, "other.key");
    let other = devkit(
        &dir,
        &[
            "scriptlets",
            "add",
            "out",
            checkout.to_str().unwrap(),
            "--version",
            "1.0.2",
            "--commit",
            &second,
            "--key",
            "other.key",
            "--passphrase-file",
            passphrase.to_str().unwrap(),
        ],
    );
    assert!(failed(other, 1).contains("signature"));
}

#[test]
fn scriptlets_remove_revokes_a_release_and_signs_the_rest_again() {
    let dir = Scratch::new("scriptlets-remove");
    let key = new_key(&dir, "project.key");
    let (checkout, first) = resource_checkout(&dir);
    let passphrase = dir.path("passphrase");
    let passphrase = passphrase.to_str().unwrap();
    let add = |version: &str, commit: &str| {
        devkit(
            &dir,
            &[
                "scriptlets",
                "add",
                "out",
                checkout.to_str().unwrap(),
                "--version",
                version,
                "--commit",
                commit,
                "--key",
                "project.key",
                "--passphrase-file",
                passphrase,
            ],
        )
    };
    let remove = |commit: &str| {
        devkit(
            &dir,
            &[
                "scriptlets",
                "remove",
                "out",
                "--commit",
                commit,
                "--key",
                "project.key",
                "--passphrase-file",
                passphrase,
            ],
        )
    };
    ok(add("1.0.0", &first));
    // The only release cannot go: a manifest lists at least one.
    assert!(failed(remove(&first), 1).contains("only release"));
    fs::write(
        checkout.join("src/js/parser.js"),
        "export function parse() { evil(); }\n",
    )
    .unwrap();
    git(&checkout, &["commit", "-q", "-am", "two"]);
    let bad = git(&checkout, &["rev-parse", "HEAD"]);
    ok(add("1.0.1", &bad));
    assert_eq!(opened_manifest(&dir, &key).serial, 2);

    // The bad release is revoked: the rest stays, the serial rises, and it verifies.
    ok(remove(&bad));
    let manifest = opened_manifest(&dir, &key);
    assert_eq!(manifest.serial, 3);
    let commits: Vec<&str> = manifest
        .releases
        .iter()
        .map(|r| r.commit.as_str())
        .collect();
    assert_eq!(commits, [first.as_str()]);

    // A commit the manifest does not list is refused, and changes nothing.
    assert!(failed(remove(&bad), 1).contains("lists no release"));
    assert!(failed(remove("not-a-commit"), 2).contains("commit"));
    assert_eq!(opened_manifest(&dir, &key).serial, 3);
}

fn opened_releases(dir: &Scratch, root: &Path) -> package::releases::Manifest {
    let bytes = fs::read(dir.path("out/releases.json")).unwrap();
    let signature = fs::read(dir.path("out/releases.json.sig")).unwrap();
    package::releases::open(&bytes, &signature, &public_key(root)).unwrap()
}

/// `devkit release delegate out --root <root> --to <to> <extra>`.
fn release_delegate(dir: &Scratch, root: &str, to: &str, extra: &[&str]) -> Output {
    let passphrase = dir.path("passphrase");
    let mut args = vec!["release", "delegate", "out", "--root", root, "--to", to];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--passphrase-file", passphrase.to_str().unwrap()]);
    devkit(dir, &args)
}

/// `devkit release add out <files> --version <v> --arch x86_64 ...`, signed with `key`.
fn release_add(dir: &Scratch, key: &str, version: &str, files: &[&str]) -> Output {
    let passphrase = dir.path("passphrase");
    let mut args = vec!["release", "add", "out"];
    args.extend_from_slice(files);
    args.extend_from_slice(&[
        "--version",
        version,
        "--date",
        "2026-12-05",
        "--notes",
        "https://example.org/releases",
        "--minimum",
        "0.9.0",
        "--arch",
        "x86_64",
        "--key",
        key,
        "--passphrase-file",
        passphrase.to_str().unwrap(),
    ]);
    devkit(dir, &args)
}

#[test]
fn release_add_lists_built_files_with_computed_sizes_and_hashes() {
    use package::releases::{Arch, Kind};
    let dir = Scratch::new("release-add");
    let root = new_key(&dir, "root.key");
    let key = new_key(&dir, "release.key");
    let tarball = dir.write("dist/browser-1.0.0-x86_64.tar.zst", b"the install tree");
    let deb = dir.write("dist/browser_1.0.0_amd64.deb", b"a debian package, longer");
    // Nothing is signed before the root key delegates to the release key.
    let error = failed(
        release_add(&dir, "release.key", "1.0.0", &[deb.to_str().unwrap()]),
        1,
    );
    assert!(
        error.contains("delegate to the release key first"),
        "{error}"
    );
    ok(release_delegate(&dir, "root.key", "release.key", &[]));
    ok(release_add(
        &dir,
        "release.key",
        "1.0.0",
        &[deb.to_str().unwrap(), tarball.to_str().unwrap()],
    ));
    let manifest = opened_releases(&dir, &root);
    assert_eq!(manifest.serial, 1);
    assert_eq!(manifest.arch, Arch::X86_64);
    assert_eq!(*manifest.key(), public_key(&key));
    assert_eq!(manifest.delegation.serial, 1);
    assert_eq!(manifest.expires - manifest.generated, 7 * 86_400);
    let release = manifest.newest();
    assert_eq!(release.version.to_string(), "1.0.0");
    assert_eq!(release.minimum.to_string(), "0.9.0");
    assert_eq!(release.notes, "https://example.org/releases");
    let listed: Vec<(Kind, &str, u64, [u8; 32])> = release
        .artifacts
        .iter()
        .map(|a| (a.kind, a.file.as_str(), a.size, a.sha256))
        .collect();
    assert_eq!(
        listed,
        [
            (
                Kind::Tarball,
                "browser-1.0.0-x86_64.tar.zst",
                16,
                sha256_of(&tarball)
            ),
            (Kind::Deb, "browser_1.0.0_amd64.deb", 24, sha256_of(&deb)),
        ]
    );

    // A newer release goes first, an older one after it; the serial rises each time.
    let rpm = dir.write("dist/browser-1.1.0.x86_64.rpm", b"rpm");
    ok(release_add(
        &dir,
        "release.key",
        "1.1.0",
        &[rpm.to_str().unwrap()],
    ));
    let appimage = dir.write("dist/browser-0.9.5-x86_64.AppImage", b"appimage");
    ok(release_add(
        &dir,
        "release.key",
        "0.9.5",
        &[appimage.to_str().unwrap()],
    ));
    let manifest = opened_releases(&dir, &root);
    assert_eq!(manifest.serial, 3);
    let versions: Vec<String> = manifest
        .releases
        .iter()
        .map(|r| r.version.to_string())
        .collect();
    assert_eq!(versions, ["1.1.0", "1.0.0", "0.9.5"]);

    // Refused, leaving the manifest as it was: a version already listed, a file of no
    // known kind, two files of one kind, an empty file, a key not delegated to,
    // another architecture.
    let tarball = tarball.to_str().unwrap();
    let stray = dir.write("dist/SHA256SUMS", b"sums");
    let empty = dir.write("dist/browser-2.0.0.deb", b"");
    let second_deb = dir.write("dist/browser-2.0.0-alt.deb", b"another deb");
    let error = failed(release_add(&dir, "release.key", "1.0.0", &[tarball]), 1);
    assert!(error.contains("already in the manifest"), "{error}");
    let error = failed(
        release_add(&dir, "release.key", "2.0.0", &[stray.to_str().unwrap()]),
        1,
    );
    assert!(error.contains("is not a release file"), "{error}");
    let error = failed(
        release_add(
            &dir,
            "release.key",
            "2.0.0",
            &[deb.to_str().unwrap(), second_deb.to_str().unwrap()],
        ),
        1,
    );
    assert!(error.contains("more than one deb file"), "{error}");
    let error = failed(
        release_add(&dir, "release.key", "2.0.0", &[empty.to_str().unwrap()]),
        1,
    );
    assert!(error.contains("is empty"), "{error}");
    new_key(&dir, "other.key");
    let error = failed(release_add(&dir, "other.key", "2.0.0", &[tarball]), 1);
    assert!(error.contains("delegates to the key"), "{error}");
    let passphrase = dir.path("passphrase");
    let error = failed(
        devkit(
            &dir,
            &[
                "release",
                "add",
                "out",
                tarball,
                "--version",
                "2.0.0",
                "--date",
                "2026-12-05",
                "--notes",
                "https://example.org/releases",
                "--minimum",
                "0.9.0",
                "--arch",
                "aarch64",
                "--key",
                "release.key",
                "--passphrase-file",
                passphrase.to_str().unwrap(),
            ],
        ),
        1,
    );
    assert!(error.contains("is for x86_64, not aarch64"), "{error}");
    assert_eq!(opened_releases(&dir, &root).serial, 3);
}

#[test]
fn release_sign_renews_the_manifest_and_a_new_delegation_replaces_the_release_key() {
    let dir = Scratch::new("release-sign");
    let root = new_key(&dir, "root.key");
    let old = new_key(&dir, "old.key");
    let passphrase = dir.path("passphrase");
    let passphrase = passphrase.to_str().unwrap();
    let sign = |key: &str, extra: &[&str]| {
        let mut args = vec!["release", "sign", "out", "--key", key];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--passphrase-file", passphrase]);
        devkit(&dir, &args)
    };
    ok(release_delegate(
        &dir,
        "root.key",
        "old.key",
        &["--days", "100"],
    ));
    let error = failed(sign("old.key", &[]), 1);
    assert!(error.contains("add a release first"), "{error}");
    let deb = dir.write("dist/browser_1.0.0_amd64.deb", b"deb");
    ok(release_add(
        &dir,
        "old.key",
        "1.0.0",
        &[deb.to_str().unwrap()],
    ));
    let first = opened_releases(&dir, &root);
    assert_eq!(*first.key(), public_key(&old));
    // Delegated a moment before the manifest was signed.
    let runs = first.delegation.expires - first.generated;
    assert!(
        (100 * 86_400 - 120..=100 * 86_400).contains(&runs),
        "{runs}"
    );
    ok(sign("old.key", &["--days", "14"]));
    let renewed = opened_releases(&dir, &root);
    assert_eq!(renewed.serial, 2);
    assert_eq!(renewed.releases, first.releases);
    assert_eq!(renewed.expires - renewed.generated, 14 * 86_400);

    // The root delegates to a new release key: the old one can sign no more, the new
    // one carries on the serials with the higher delegation.
    let new = new_key(&dir, "new.key");
    ok(release_delegate(&dir, "root.key", "new.key", &[]));
    let error = failed(sign("old.key", &[]), 1);
    assert!(error.contains("delegates to the key"), "{error}");
    ok(sign("new.key", &[]));
    let replaced = opened_releases(&dir, &root);
    assert_eq!(*replaced.key(), public_key(&new));
    assert_eq!(replaced.delegation.serial, 2);
    assert_eq!(replaced.serial, 3);
    assert_eq!(replaced.releases, first.releases);

    // Refused: a delegation by another root key, to the root key itself, and a
    // manifest that would outlive its delegation.
    new_key(&dir, "other-root.key");
    let error = failed(release_delegate(&dir, "other-root.key", "new.key", &[]), 1);
    assert!(error.contains("browsers know only one root key"), "{error}");
    let error = failed(release_delegate(&dir, "root.key", "root.key", &[]), 1);
    assert!(error.contains("only signs delegations"), "{error}");
    ok(release_delegate(
        &dir,
        "root.key",
        "new.key",
        &["--days", "3"],
    ));
    let error = failed(sign("new.key", &[]), 1);
    assert!(error.contains("before the manifest would"), "{error}");
    assert_eq!(opened_releases(&dir, &root).serial, 3);
}

#[test]
fn release_command_line_mistakes_are_usage_errors() {
    let dir = Scratch::new("release-usage");
    new_key(&dir, "release.key");
    let file = dir.write("browser_1.0.0_amd64.deb", b"deb");
    let file = file.to_str().unwrap();
    let common = ["--notes", "https://example.org/n", "--key", "release.key"];
    for (extra, why) in [
        (
            vec![
                "out",
                file,
                "--version",
                "1.0.0+build",
                "--minimum",
                "1.0.0",
                "--date",
                "2026-12-05",
            ],
            "build metadata",
        ),
        (
            vec![
                "out",
                file,
                "--version",
                "1.0.0",
                "--minimum",
                "1.1.0",
                "--date",
                "2026-12-05",
            ],
            "newer than the release",
        ),
        (
            vec!["out", file, "--minimum", "1.0.0", "--date", "2026-12-05"],
            "--version is required",
        ),
        (
            vec![
                "out",
                "--version",
                "1.0.0",
                "--minimum",
                "1.0.0",
                "--date",
                "2026-12-05",
            ],
            "at least 2",
        ),
        (
            vec![
                "out",
                file,
                "--version",
                "1.0.0",
                "--minimum",
                "1.0.0",
                "--date",
                "05/12/2026",
            ],
            "YYYY-MM-DD",
        ),
        (
            vec![
                "out",
                file,
                "--version",
                "1.0.0",
                "--minimum",
                "1.0.0",
                "--date",
                "2026-12-05",
                "--arch",
                "arm64",
            ],
            "--arch must be one of x86_64, aarch64",
        ),
    ] {
        let mut args = vec!["release", "add"];
        args.extend(extra);
        args.extend(common);
        let error = failed(devkit(&dir, &args), 2);
        assert!(
            error.contains(why) && error.contains("usage:"),
            "{why}: {error}"
        );
    }
    let error = failed(
        devkit(
            &dir,
            &[
                "release",
                "sign",
                "out",
                "--key",
                "release.key",
                "--days",
                "15",
            ],
        ),
        2,
    );
    assert!(
        error.contains("--days must be a whole number from 1 to 14"),
        "{error}"
    );
    let error = failed(
        devkit(
            &dir,
            &[
                "release",
                "delegate",
                "out",
                "--root",
                "release.key",
                "--to",
                "release.key",
                "--days",
                "401",
            ],
        ),
        2,
    );
    assert!(error.contains("from 1 to 400"), "{error}");
    let error = failed(
        devkit(
            &dir,
            &["release", "delegate", "out", "--root", "release.key"],
        ),
        2,
    );
    assert!(error.contains("--to is required"), "{error}");
}

#[test]
fn release_embed_appends_the_signed_manifest_to_the_appimage_it_lists() {
    use package::releases::{Kind, embedded_tail_len, split_embedded};
    let dir = Scratch::new("release-embed");
    let root = new_key(&dir, "root.key");
    new_key(&dir, "release.key");
    let image = dir.write(
        "dist/browser-1.0.0-x86_64.AppImage",
        b"\x7fELF runtime and squashfs image",
    );
    let other = dir.write("dist/browser-1.0.1-x86_64.AppImage", b"another build");
    let image_arg = image.to_str().unwrap();
    let embed =
        |file: &str, out: &str| devkit(&dir, &["release", "embed", "out", file, "--out", out]);
    // Nothing to embed before a delegation and a manifest exist.
    assert!(failed(embed(image_arg, "published.AppImage"), 1).contains("delegate"));
    ok(release_delegate(&dir, "root.key", "release.key", &[]));
    assert!(failed(embed(image_arg, "published.AppImage"), 1).contains("add the release first"));
    ok(release_add(&dir, "release.key", "1.0.0", &[image_arg]));
    // A file the manifest does not list is refused: the installer would refuse it.
    let error = failed(embed(other.to_str().unwrap(), "published.AppImage"), 1);
    assert!(error.contains("does not list"), "{error}");
    ok(embed(image_arg, "published.AppImage"));
    let published = fs::read(dir.path("published.AppImage")).unwrap();
    let original = fs::read(&image).unwrap();
    assert!(published.starts_with(&original));
    let tail = &published[published.len() - embedded_tail_len(published.len() as u64)..];
    let embedded = split_embedded(published.len() as u64, tail)
        .unwrap()
        .unwrap();
    assert_eq!(embedded.image_len, original.len() as u64);
    let manifest =
        package::releases::open(embedded.manifest, embedded.signature, &public_key(&root)).unwrap();
    assert!(
        manifest
            .release_of(Kind::AppImage, original.len() as u64, &sha256_of(&image))
            .is_some()
    );
    // A file that carries a manifest already is not given a second one.
    let again = dir.path("published.AppImage");
    let error = failed(embed(again.to_str().unwrap(), "twice.AppImage"), 1);
    assert!(
        error.contains("does not list") || error.contains("already"),
        "{error}"
    );
}
