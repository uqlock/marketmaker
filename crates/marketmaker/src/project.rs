//! A plugin's project directory: `new` writes one from a template, `build` turns its
//! sources into a package directory (`dist/`) and `check` validates a package
//! directory before it is packed.
//!
//! Two kinds of project: a JavaScript one (a `package.json`, or neither file and an SDK
//! given with `--sdk`) whose widgets and logic the
//! JavaScript SDK's `bin/build.mjs` compiles with Node, and a Rust one (a `Cargo.toml`)
//! built for `wasm32-unknown-unknown` with the author's own `cargo`. Neither build
//! installs anything: the SDK must already be installed, and npm runs no install
//! scripts in the templates (`.npmrc`).
//!
//! `check` runs what this tool can run: the container's rules, the manifest's structure
//! and limits (`package::manifest::parse`), every file the manifest names, and the
//! imports of a WebAssembly module. The names the browser's catalogs decide
//! (capabilities, event kinds, menu contexts, hotkeys, pieces) and the widget layouts are
//! checked by the browser at install; `check` lists those it could not decide.

use crate::wasm;
use crate::{Failure, collect, read_bounded};
use package::container::{self, MANIFEST_PATH};
use package::manifest::{self, Manifest, Vocabulary};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The JavaScript SDK's package name, which widget sources import; it must match
/// `sdk/js/package.json`.
pub(crate) const SDK_PACKAGE: &str = "@uqlock/widgets";

/// Where `build` writes the package directory, inside the project.
pub(crate) const OUT_DIR: &str = "dist";

/// The templates `new` writes, by name.
pub(crate) const TEMPLATES: [&str; 2] = ["js-widget", "wasm-rust"];

const ICON: &[u8] = include_bytes!("../templates/icon.png");

/// The files of `template` as `(path, contents)`, with `{{id}}` and `{{name}}` still in
/// them.
fn template_files(template: &str) -> Option<Vec<(&'static str, &'static [u8])>> {
    match template {
        "js-widget" => Some(vec![
            (
                MANIFEST_PATH,
                include_bytes!("../templates/js-widget/plugin.json"),
            ),
            (
                "package.json",
                include_bytes!("../templates/js-widget/package.json"),
            ),
            (".npmrc", include_bytes!("../templates/js-widget/npmrc")),
            (
                "src/widgets/hello.tsx",
                include_bytes!("../templates/js-widget/src/widgets/hello.tsx"),
            ),
            ("icon.png", ICON),
        ]),
        "wasm-rust" => Some(vec![
            (
                MANIFEST_PATH,
                include_bytes!("../templates/wasm-rust/plugin.json"),
            ),
            (
                "Cargo.toml",
                include_bytes!("../templates/wasm-rust/Cargo.toml.in"),
            ),
            (
                "src/lib.rs",
                include_bytes!("../templates/wasm-rust/src/lib.rs"),
            ),
            ("icon.png", ICON),
        ]),
        _ => None,
    }
}

/// Writes a new project for the plugin `id` called `name` into `dir`, which must not
/// exist yet.
pub(crate) fn new(dir: &Path, id: &str, name: &str, template: &str) -> Result<(), Failure> {
    let Some(files) = template_files(template) else {
        return Err(Failure::Usage(format!(
            "unknown template {template:?}; the templates are {}",
            TEMPLATES.join(", ")
        )));
    };
    manifest::check_id(id).map_err(|why| Failure::Usage(format!("--id {id:?}: {why}")))?;
    // The name goes into JSON strings as written.
    if name.is_empty()
        || name
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(Failure::Usage(format!(
            "--name {name:?} must be plain text without quotes, backslashes or control characters"
        )));
    }
    fs::create_dir(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    for (path, contents) in files {
        let file = dir.join(path);
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
        }
        let contents = match std::str::from_utf8(contents) {
            Ok(text) => text
                .replace("{{id}}", id)
                .replace("{{name}}", name)
                .into_bytes(),
            Err(_) => contents.to_vec(),
        };
        fs::write(&file, contents)
            .map_err(|err| format!("cannot write {}: {err}", file.display()))?;
    }
    // The template must itself pass the checks that do not need a build.
    let written = read_bounded(&dir.join(MANIFEST_PATH), manifest::MAX_MANIFEST)?;
    parse(&written, &Unchecked::default())
        .map_err(|why| format!("the template's manifest is refused: {why}"))?;
    println!("wrote {} from the {template} template", dir.display());
    match template {
        "js-widget" => println!(
            "Install the JavaScript SDK ({SDK_PACKAGE}) into {}, then run: devkit build {}",
            dir.join("node_modules").display(),
            dir.display()
        ),
        _ => println!("Build it with: devkit build {}", dir.display()),
    }
    Ok(())
}

/// A vocabulary that accepts every name and records the ones it was asked about: the
/// browser's catalogs decide them, and they are not part of this tool.
#[derive(Default)]
pub(crate) struct Unchecked {
    names: RefCell<BTreeSet<String>>,
}

impl Unchecked {
    fn note(&self, what: &str, name: &str) {
        self.names.borrow_mut().insert(format!("{what} {name}"));
    }
}

impl Vocabulary for Unchecked {
    fn is_capability(&self, name: &str) -> bool {
        self.note("capability", name);
        true
    }
    fn reveals_browsing_data(&self, capability: &str) -> bool {
        self.note(
            "whether this capability allows the local store:",
            capability,
        );
        false
    }
    fn is_event_kind(&self, kind: &str) -> bool {
        self.note("event kind", kind);
        true
    }
    fn is_menu_context(&self, context: &str) -> bool {
        self.note("menu context", context);
        true
    }
    fn check_when(&self, predicate: &str) -> Result<(), String> {
        self.note("menu predicate", predicate);
        Ok(())
    }
    fn check_hotkey(&self, chord: &str) -> Result<(), String> {
        self.note("hotkey", chord);
        Ok(())
    }
    fn is_piece(&self, name: &str) -> bool {
        self.note("replaced piece", name);
        true
    }
}

pub(crate) fn parse(bytes: &[u8], vocabulary: &Unchecked) -> Result<Manifest, String> {
    manifest::parse(bytes, vocabulary).map_err(|why| why.to_string())
}

/// Builds the project in `dir` into `dir/dist`, then checks the result. `sdk` is the
/// JavaScript SDK's directory (default: the one installed in the project).
pub(crate) fn build(dir: &Path, sdk: Option<&Path>) -> Result<(), Failure> {
    // The builds run in the project, so every path given to them is absolute.
    let dir =
        &fs::canonicalize(dir).map_err(|err| format!("cannot open {}: {err}", dir.display()))?;
    let sdk = match sdk {
        Some(sdk) => Some(
            fs::canonicalize(sdk).map_err(|err| format!("cannot open {}: {err}", sdk.display()))?,
        ),
        None => None,
    };
    let sdk = sdk.as_deref();
    let manifest_bytes = read_bounded(&dir.join(MANIFEST_PATH), manifest::MAX_MANIFEST)?;
    let manifest = parse(&manifest_bytes, &Unchecked::default())
        .map_err(|why| format!("{}: {why}", dir.join(MANIFEST_PATH).display()))?;
    let out = dir.join(OUT_DIR);
    if fs::symlink_metadata(&out).is_ok() {
        // Only a directory this command made is replaced: it holds a manifest.
        if !out.join(MANIFEST_PATH).is_file() || out.is_symlink() {
            return Err(Failure::Failed(format!(
                "{} exists and is not an earlier build; move it away first",
                out.display()
            )));
        }
        fs::remove_dir_all(&out)
            .map_err(|err| format!("cannot remove the earlier build {}: {err}", out.display()))?;
    }
    fs::create_dir(&out).map_err(|err| format!("cannot create {}: {err}", out.display()))?;
    // The manifest first: it marks the directory as a build, which the next build may
    // replace even when this one fails.
    fs::write(out.join(MANIFEST_PATH), &manifest_bytes)
        .map_err(|err| format!("cannot write {}: {err}", out.join(MANIFEST_PATH).display()))?;
    let logic = manifest
        .logic
        .as_ref()
        .map(|l| l.module.as_str().to_string());
    let widgets_dir = widget_dir(&manifest)?;
    if dir.join("package.json").is_file() {
        build_js(dir, &out, sdk, logic.as_deref(), &widgets_dir)?;
    } else if dir.join("Cargo.toml").is_file() {
        let Some(logic) = logic else {
            return Err(Failure::Failed(format!(
                "{} names no logic module, so there is nothing to build from Cargo.toml",
                dir.join(MANIFEST_PATH).display()
            )));
        };
        build_rust(dir, &out, &logic)?;
    } else if sdk.is_some() {
        // A project without a package.json that builds against a given SDK, as the
        // repository's examples do.
        build_js(dir, &out, sdk, logic.as_deref(), &widgets_dir)?;
    } else {
        return Err(Failure::Failed(format!(
            "{} has neither a package.json nor a Cargo.toml to build from \
             (a JavaScript project without a package.json needs --sdk)",
            dir.display()
        )));
    }
    // What the build did not make is copied from the project as it is.
    for named in manifest.files() {
        let target = out.join(named.as_str());
        if target.exists() {
            continue;
        }
        let source = dir.join(named.as_str());
        if !source.is_file() {
            return Err(Failure::Failed(format!(
                "the manifest names {named}, which the build did not make and {} does not hold",
                dir.display()
            )));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
        }
        fs::copy(&source, &target)
            .map_err(|err| format!("cannot copy {}: {err}", source.display()))?;
    }
    println!("built {}", out.display());
    check(&out)
}

/// The directory, in the package, that the manifest's widget files are in: `widgets`
/// when it names none. The SDK writes every compiled widget into one directory, so
/// widget files in several directories are refused.
fn widget_dir(manifest: &Manifest) -> Result<String, Failure> {
    let mut dirs = manifest.contributes.widgets.iter().map(|w| {
        w.file
            .as_str()
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent)
    });
    let Some(first) = dirs.next() else {
        return Ok("widgets".to_string());
    };
    if let Some(other) = dirs.find(|d| *d != first) {
        return Err(Failure::Failed(format!(
            "the manifest's widget files are in more than one directory ({first:?} and \
             {other:?}), and the build writes every widget into one"
        )));
    }
    Ok(first.to_string())
}

fn build_js(
    dir: &Path,
    out: &Path,
    sdk: Option<&Path>,
    logic: Option<&str>,
    widgets_out: &str,
) -> Result<(), Failure> {
    let sdk = match sdk {
        Some(sdk) => sdk.to_path_buf(),
        None => dir.join("node_modules").join(SDK_PACKAGE),
    };
    let script = sdk.join("bin").join("build.mjs");
    if !script.is_file() {
        return Err(Failure::Failed(format!(
            "the JavaScript SDK is not at {}: install {SDK_PACKAGE} into the project \
             (npm runs no install scripts there) or give its directory with --sdk",
            sdk.display()
        )));
    }
    let mut args: Vec<String> = Vec::new();
    let widgets_dir = dir.join("src").join("widgets");
    let mut sources = Vec::new();
    if widgets_dir.is_dir() {
        for entry in fs::read_dir(&widgets_dir)
            .map_err(|err| format!("cannot list {}: {err}", widgets_dir.display()))?
        {
            let path = entry
                .map_err(|err| format!("cannot list {}: {err}", widgets_dir.display()))?
                .path();
            if path.extension().is_some_and(|e| e == "tsx" || e == "ts") {
                sources.push(path);
            }
        }
    }
    // A project with few widgets may keep them in one file.
    sources.extend(
        ["widgets.tsx", "widgets.ts"]
            .iter()
            .map(|name| dir.join("src").join(name))
            .filter(|path| path.is_file()),
    );
    sources.sort();
    if !sources.is_empty() {
        args.push("--out".to_string());
        args.push(out.join(widgets_out).display().to_string());
        args.extend(sources.iter().map(|p| p.display().to_string()));
    }
    if let Some(logic) = logic {
        if !logic.ends_with(".js") {
            return Err(Failure::Failed(format!(
                "the manifest's logic module {logic} is not a .js module, which is what a \
                 JavaScript project builds"
            )));
        }
        let entry = ["logic.tsx", "logic.ts"]
            .iter()
            .map(|name| dir.join("src").join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                format!(
                    "the manifest names the logic module {logic}, but {} has no logic.tsx or logic.ts",
                    dir.join("src").display()
                )
            })?;
        args.push("--logic".to_string());
        args.push(entry.display().to_string());
        args.push("--logic-out".to_string());
        args.push(out.join(logic).display().to_string());
    }
    if args.is_empty() {
        return Err(Failure::Failed(format!(
            "{} has no widget sources in src/widgets or src/widgets.tsx and the manifest \
             names no logic module",
            dir.display()
        )));
    }
    run(
        Command::new("node")
            .arg(&script)
            .args(&args)
            .current_dir(dir),
        "node",
    )
}

fn build_rust(dir: &Path, out: &Path, logic: &str) -> Result<(), Failure> {
    if !logic.ends_with(".wasm") {
        return Err(Failure::Failed(format!(
            "the manifest's logic module {logic} is not a .wasm module, which is what a Rust \
             project builds"
        )));
    }
    let target_dir = dir.join("target");
    run(
        Command::new("cargo")
            .args(["build", "--release", "--target", "wasm32-unknown-unknown"])
            .arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .current_dir(dir),
        "cargo",
    )?;
    let release = target_dir.join("wasm32-unknown-unknown").join("release");
    let modules: Vec<PathBuf> = fs::read_dir(&release)
        .map_err(|err| format!("cannot list {}: {err}", release.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "wasm"))
        .collect();
    let [module] = modules.as_slice() else {
        return Err(Failure::Failed(format!(
            "expected one WebAssembly module in {}, found {}",
            release.display(),
            modules.len()
        )));
    };
    let target = out.join(logic);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
    }
    fs::copy(module, &target).map_err(|err| format!("cannot copy {}: {err}", module.display()))?;
    Ok(())
}

/// Runs `command` and fails, naming `program`, when it cannot start or does not succeed.
fn run(command: &mut Command, program: &str) -> Result<(), Failure> {
    let status = command
        .status()
        .map_err(|err| format!("cannot run {program}: {err}; is it installed and on the PATH?"))?;
    if !status.success() {
        return Err(Failure::Failed(format!("{program} failed ({status})")));
    }
    Ok(())
}

/// Checks the package directory `dir` as far as this tool can, and prints what it
/// found and what only the browser decides.
pub(crate) fn check(dir: &Path) -> Result<(), Failure> {
    let mut files = Vec::new();
    collect(dir, dir, 0, &mut files)?;
    let Some((_, manifest_bytes)) = files.iter().find(|(path, _)| path == MANIFEST_PATH) else {
        return Err(Failure::Failed(format!(
            "{} has no {MANIFEST_PATH}",
            dir.display()
        )));
    };
    let unchecked = Unchecked::default();
    let manifest = parse(manifest_bytes, &unchecked)
        .map_err(|why| format!("{}: {why}", dir.join(MANIFEST_PATH).display()))?;
    for named in manifest.files() {
        if !files.iter().any(|(path, _)| path == named.as_str()) {
            return Err(Failure::Failed(format!(
                "the manifest names {named}, which {} does not hold",
                dir.display()
            )));
        }
    }
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_slice()))
        .collect();
    let package = container::write(&borrowed).map_err(|why| why.to_string())?;
    if let Some(logic) = &manifest.logic {
        let module = logic.module.as_str();
        if module.ends_with(".wasm") {
            let bytes = files
                .iter()
                .find(|(path, _)| path == module)
                .map(|(_, contents)| contents.as_slice())
                .unwrap_or_default();
            let refused = wasm::refused_import(bytes).map_err(|why| format!("{module}: {why}"))?;
            if let Some(why) = refused {
                return Err(Failure::Failed(format!("{module}: {why}")));
            }
        }
        println!(
            "logic {module}: {} bytes",
            files
                .iter()
                .find(|(path, _)| path == module)
                .map_or(0, |(_, contents)| contents.len())
        );
    }
    println!(
        "{} {}: {} files, {} bytes packed",
        manifest.id,
        manifest.version,
        files.len(),
        package.len()
    );
    let names = unchecked.names.into_inner();
    if !names.is_empty() {
        println!("Decided by the browser at install, not checked here:");
        for name in names {
            println!("  {name}");
        }
    }
    if !manifest.contributes.widgets.is_empty() || !manifest.contributes.themes.is_empty() {
        println!("Widget layouts and theme files are checked by the browser at install.");
    }
    Ok(())
}
