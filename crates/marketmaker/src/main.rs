//! `devkit`: the plugin author's tool for projects, publisher keys and packages.
//!
//! It writes a project from a template, builds and checks it, makes and rotates
//! publisher keys, packs a plugin directory into a package and signs it, and keeps
//! marketplaces: their signed index and the packages they list (`marketplace`), and
//! signs the browser's manifest of reviewed uBlock Origin versions (`scriptlets`) and
//! its manifest of releases (`release`).
//! Every format, signature and check lives in the `package` crate, which the browser
//! uses to verify what this tool writes; this binary only reads and writes files, runs
//! the builds (Node, cargo, and `git` to check a uBlock Origin checkout), asks for
//! passphrases and draws randomness from the operating system.
//!
//! The names the browser's catalogs decide (capabilities, event kinds, menu contexts,
//! hotkeys, pieces) and widget layouts are not part of this tool: `check` lists them,
//! and the browser checks them when the package is installed.

mod marketplace;
mod passphrase;
mod project;
mod release;
mod scriptlets;
mod wasm;

use package::container::{self, MANIFEST_PATH, MAX_ENTRIES, MAX_FILE, MAX_PACKAGE};
use package::key::{PublicKey, SEED_LEN, SigningKey};
use package::keyfile::{self, KEY_FILE_LEN, NONCE_LEN, SALT_LEN};
use package::manifest;
use package::names::PACKAGE_EXTENSION;
use package::path::MAX_SEGMENTS;
use package::rotation::{Rotation, Statement};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE: &str = "\
usage:
  devkit new <dir> --id <plugin-id> --template js-widget|wasm-rust [--name <name>]
  devkit build <dir> [--sdk <javascript-sdk-dir>]
  devkit check <package-dir>
  devkit key new <key-file> [--passphrase-file <file>]
  devkit key show <key-file>
  devkit key rotate --old <key-file> --new <key-file> --id <plugin-id> --out <key-rotation.json>
                    [--passphrase-file <file>]
  devkit pack <plugin-dir> [--out <package-file>]
  devkit sign --key <key-file> <package-file> [--passphrase-file <file>]
  devkit marketplace init <dir> --name <name> --key <key-file> [--days <n>]
                          [--passphrase-file <file>]
  devkit marketplace add <dir> <package-file> --key <key-file> [--days <n>]
                         [--passphrase-file <file>]
  devkit marketplace sign <dir> --key <key-file> [--days <n>] [--passphrase-file <file>]
  devkit marketplace check <dir> [--fingerprint <fingerprint>]
  devkit scriptlets add <dir> <ublock-origin-checkout> --version <version> --commit <commit>
                        --key <key-file> [--days <n>] [--passphrase-file <file>]
  devkit scriptlets remove <dir> --commit <commit> --key <key-file> [--days <n>]
                           [--passphrase-file <file>]
  devkit release delegate <dir> --root <key-file> --to <key-file> [--days <n>]
                          [--passphrase-file <file>]
  devkit release add <dir> <release-file>... --version <version> --date <YYYY-MM-DD>
                     --notes <https-url> --minimum <version> --key <key-file>
                     [--arch x86_64|aarch64] [--days <n>] [--passphrase-file <file>]
  devkit release sign <dir> --key <key-file> [--days <n>] [--passphrase-file <file>]
  devkit release embed <dir> <AppImage> --out <file>

`build` writes <dir>/dist, the directory to check, pack and sign; it replaces an
earlier build there. A passphrase file holds the passphrase, optionally followed by one line break. Without
one, the passphrase is asked for on the terminal. A marketplace's index is signed with
its own key (made with `key new`) and is valid for --days days (default 90, at most
180) after signing. `scriptlets add` adds a reviewed uBlock Origin commit, checked out
clean, to the browser's manifest in <dir> and signs it with the project's key;
`scriptlets remove` drops a release from it and signs it again.
`release delegate` signs with the offline root key (--root) a delegation letting the
release key (--to; only its public half is read) sign the release manifest in <dir> for
--days days (default 365, at most 400); a delegation to a new key revokes the old one.
`release add` adds a release, made of the built files given (.tar.gz, .tar.xz, .tar.zst,
.deb, .rpm, .AppImage, .msi; their sizes and SHA-256 are computed), to the browser's
release manifest in <dir> (one per architecture; --arch for a new one); copies older
than --minimum are told they must update. `release add` and `release sign` (which signs
it again with a new serial and expiry) sign with the release key, carrying the
delegation in <dir>; a manifest is valid for --days days (default 7, at most 14).
`release embed` writes --out: the AppImage given, which the manifest in <dir> must list,
followed by that signed manifest, which the installer checks before anything else.";

/// How a command failed.
enum Failure {
    /// The command line is wrong: the usage is printed too.
    Usage(String),
    /// The command ran and failed.
    Failed(String),
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure::Failed(why)
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(arg) => {
                eprintln!("error: the argument {} is not UTF-8", arg.to_string_lossy());
                return ExitCode::from(2);
            }
        }
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(why)) => {
            eprintln!("error: {why}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Failed(why)) => {
            eprintln!("error: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["key", "new", rest @ ..] => {
            let args = Args::parse(rest, &["--passphrase-file"], 1)?;
            key_new(
                Path::new(&args.positional[0]),
                args.path("--passphrase-file"),
            )
        }
        ["key", "show", rest @ ..] => {
            let args = Args::parse(rest, &[], 1)?;
            key_show(Path::new(&args.positional[0]))
        }
        ["key", "rotate", rest @ ..] => {
            let args = Args::parse(
                rest,
                &["--old", "--new", "--id", "--out", "--passphrase-file"],
                0,
            )?;
            key_rotate(
                &args.required("--old")?,
                &args.required("--new")?,
                args.value("--id").ok_or_else(|| missing("--id"))?,
                &args.required("--out")?,
                args.path("--passphrase-file"),
            )
        }
        ["new", rest @ ..] => {
            let args = Args::parse(rest, &["--id", "--name", "--template"], 1)?;
            project::new(
                Path::new(&args.positional[0]),
                args.value("--id").ok_or_else(|| missing("--id"))?,
                args.value("--name").unwrap_or("New plugin"),
                args.value("--template")
                    .ok_or_else(|| missing("--template"))?,
            )
        }
        ["build", rest @ ..] => {
            let args = Args::parse(rest, &["--sdk"], 1)?;
            project::build(Path::new(&args.positional[0]), args.path("--sdk"))
        }
        ["check", rest @ ..] => {
            let args = Args::parse(rest, &[], 1)?;
            project::check(Path::new(&args.positional[0]))
        }
        ["pack", rest @ ..] => {
            let args = Args::parse(rest, &["--out"], 1)?;
            pack(Path::new(&args.positional[0]), args.path("--out"))
        }
        ["sign", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--passphrase-file"], 1)?;
            sign(
                &args.required("--key")?,
                Path::new(&args.positional[0]),
                args.path("--passphrase-file"),
            )
        }
        ["marketplace", "init", rest @ ..] => {
            let args = Args::parse(rest, &["--name", "--key", "--days", "--passphrase-file"], 1)?;
            marketplace::init(
                Path::new(&args.positional[0]),
                args.value("--name").ok_or_else(|| missing("--name"))?,
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["marketplace", "add", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--days", "--passphrase-file"], 2)?;
            marketplace::add(
                Path::new(&args.positional[0]),
                Path::new(&args.positional[1]),
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["marketplace", "sign", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--days", "--passphrase-file"], 1)?;
            marketplace::sign(
                Path::new(&args.positional[0]),
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["marketplace", "check", rest @ ..] => {
            let args = Args::parse(rest, &["--fingerprint"], 1)?;
            marketplace::check(Path::new(&args.positional[0]), args.value("--fingerprint"))
        }
        ["scriptlets", "add", rest @ ..] => {
            let args = Args::parse(
                rest,
                &[
                    "--version",
                    "--commit",
                    "--key",
                    "--days",
                    "--passphrase-file",
                ],
                2,
            )?;
            scriptlets::add(
                Path::new(&args.positional[0]),
                Path::new(&args.positional[1]),
                args.value("--version")
                    .ok_or_else(|| missing("--version"))?,
                args.value("--commit").ok_or_else(|| missing("--commit"))?,
                &args.required("--key")?,
                scriptlets::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["scriptlets", "remove", rest @ ..] => {
            let args = Args::parse(
                rest,
                &["--commit", "--key", "--days", "--passphrase-file"],
                1,
            )?;
            scriptlets::remove(
                Path::new(&args.positional[0]),
                args.value("--commit").ok_or_else(|| missing("--commit"))?,
                &args.required("--key")?,
                scriptlets::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["release", "add", rest @ ..] => {
            let args = Args::parse_at_least(
                rest,
                &[
                    "--version",
                    "--date",
                    "--notes",
                    "--minimum",
                    "--key",
                    "--arch",
                    "--days",
                    "--passphrase-file",
                ],
                2,
            )?;
            let key = args.required("--key")?;
            let files: Vec<&Path> = args.positional[1..].iter().map(Path::new).collect();
            release::add(
                &release::Signing {
                    dir: Path::new(&args.positional[0]),
                    key: &key,
                    days: release::days(args.value("--days"))?,
                    arch: release::arch(args.value("--arch"))?,
                    passphrase_file: args.path("--passphrase-file"),
                },
                args.value("--version")
                    .ok_or_else(|| missing("--version"))?,
                args.value("--date").ok_or_else(|| missing("--date"))?,
                args.value("--notes").ok_or_else(|| missing("--notes"))?,
                args.value("--minimum")
                    .ok_or_else(|| missing("--minimum"))?,
                &files,
            )
        }
        ["release", "delegate", rest @ ..] => {
            let args = Args::parse(rest, &["--root", "--to", "--days", "--passphrase-file"], 1)?;
            let root = args.required("--root")?;
            let to = args.required("--to")?;
            release::delegate(
                Path::new(&args.positional[0]),
                &root,
                &to,
                release::delegation_days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["release", "sign", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--days", "--passphrase-file"], 1)?;
            let key = args.required("--key")?;
            release::sign(&release::Signing {
                dir: Path::new(&args.positional[0]),
                key: &key,
                days: release::days(args.value("--days"))?,
                arch: None,
                passphrase_file: args.path("--passphrase-file"),
            })
        }
        ["release", "embed", rest @ ..] => {
            let args = Args::parse(rest, &["--out"], 2)?;
            let out = args.required("--out")?;
            release::embed(
                Path::new(&args.positional[0]),
                Path::new(&args.positional[1]),
                &out,
            )
        }
        [] => Err(Failure::Usage("no command".to_string())),
        [command, ..] => Err(Failure::Usage(format!("unknown command {command:?}"))),
    }
}

fn missing(option: &str) -> Failure {
    Failure::Usage(format!("{option} is required"))
}

/// A command's arguments: positional ones, and options that each take a value.
struct Args {
    positional: Vec<String>,
    options: HashMap<String, String>,
}

impl Args {
    /// Splits `words` into exactly `positional` positional arguments and the `options`
    /// allowed, each given at most once as `--name value`.
    fn parse(words: &[&str], options: &[&str], positional: usize) -> Result<Args, Failure> {
        let args = Args::split(words, options)?;
        if args.positional.len() != positional {
            return Err(Failure::Usage(format!(
                "expected {positional} argument(s) besides the options, got {}",
                args.positional.len()
            )));
        }
        Ok(args)
    }

    /// Like [`Args::parse`], with `positional` or more positional arguments.
    fn parse_at_least(
        words: &[&str],
        options: &[&str],
        positional: usize,
    ) -> Result<Args, Failure> {
        let args = Args::split(words, options)?;
        if args.positional.len() < positional {
            return Err(Failure::Usage(format!(
                "expected at least {positional} argument(s) besides the options, got {}",
                args.positional.len()
            )));
        }
        Ok(args)
    }

    /// Splits `words` into positional arguments and the `options` allowed.
    fn split(words: &[&str], options: &[&str]) -> Result<Args, Failure> {
        let mut args = Args {
            positional: Vec::new(),
            options: HashMap::new(),
        };
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if word.starts_with('-') {
                if !options.contains(word) {
                    return Err(Failure::Usage(format!("unknown option {word:?}")));
                }
                let Some(value) = words.next() else {
                    return Err(Failure::Usage(format!("{word} needs a value")));
                };
                if args
                    .options
                    .insert(word.to_string(), value.to_string())
                    .is_some()
                {
                    return Err(Failure::Usage(format!("{word} is given more than once")));
                }
            } else {
                args.positional.push(word.to_string());
            }
        }
        Ok(args)
    }

    fn value(&self, option: &str) -> Option<&str> {
        self.options.get(option).map(String::as_str)
    }

    fn path(&self, option: &str) -> Option<&Path> {
        self.value(option).map(Path::new)
    }

    fn required(&self, option: &str) -> Result<PathBuf, Failure> {
        self.path(option)
            .map(Path::to_path_buf)
            .ok_or_else(|| missing(option))
    }
}

/// Reads at most `max` bytes from `path`; a longer file is refused.
pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let file =
        fs::File::open(path).map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    if bytes.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// Replaces `path` with `bytes`: written to a new file next to it, then renamed over
/// it, so a failure never leaves a half-written file.
fn write_replacing(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut temporary: OsString = path.as_os_str().to_owned();
    temporary.push(format!(".tmp-{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let result = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, path));
    result.map_err(|err| {
        // The temporary file is ours; a failure to remove it leaves only a stray file.
        let _ = fs::remove_file(&temporary);
        format!("cannot write {}: {err}", path.display())
    })
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, String> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *bytes)
        .map_err(|err| format!("cannot get random bytes from the operating system: {err}"))?;
    Ok(bytes)
}

fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    read_bounded(path, KEY_FILE_LEN)
}

fn open_key(path: &Path, passphrase_file: Option<&Path>) -> Result<SigningKey, String> {
    let file = read_key_file(path)?;
    // Check the layout before asking for a passphrase.
    keyfile::public_key(&file).map_err(|why| format!("{}: {why}", path.display()))?;
    let passphrase = match passphrase_file {
        Some(source) => passphrase::from_file(source)?,
        None => passphrase::prompt(&format!("passphrase for {}", path.display()))?,
    };
    keyfile::open(&file, &passphrase).map_err(|why| format!("{}: {why}", path.display()))
}

fn print_key(key: &PublicKey) {
    let fingerprint = key.fingerprint();
    println!("public key:  {}", key.to_hex());
    println!("fingerprint: {fingerprint}");
    println!("full:        {}", fingerprint.full());
}

fn key_new(path: &Path, passphrase_file: Option<&Path>) -> Result<(), Failure> {
    if path.exists() {
        return Err(Failure::Failed(format!(
            "{} already exists; a key file is never overwritten",
            path.display()
        )));
    }
    let passphrase = match passphrase_file {
        Some(source) => passphrase::from_file(source)?,
        None => {
            let first = passphrase::prompt("new passphrase")?;
            let second = passphrase::prompt("the same passphrase again")?;
            if first != second {
                return Err(Failure::Failed("the passphrases differ".to_string()));
            }
            first
        }
    };
    let seed = random::<SEED_LEN>()?;
    let salt = random::<SALT_LEN>()?;
    let nonce = random::<NONCE_LEN>()?;
    let key = SigningKey::from_seed(&seed);
    let sealed = keyfile::seal(&key, &passphrase, &salt, &nonce).map_err(|e| e.to_string())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| {
            file.write_all(&sealed)?;
            file.sync_all()
        })
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    println!("wrote {}", path.display());
    print_key(&key.public_key());
    println!(
        "Keep the file and its passphrase safe: a lost key cannot be rotated, and its \
         plugins can only be published again as new plugins."
    );
    Ok(())
}

fn key_show(path: &Path) -> Result<(), Failure> {
    let file = read_key_file(path)?;
    let key = keyfile::public_key(&file).map_err(|why| format!("{}: {why}", path.display()))?;
    print_key(&key);
    Ok(())
}

fn key_rotate(
    old: &Path,
    new: &Path,
    id: &str,
    out: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let new_key = keyfile::public_key(&read_key_file(new)?)
        .map_err(|why| format!("{}: {why}", new.display()))?;
    let existing = match fs::symlink_metadata(out) {
        Ok(_) => Some(
            Rotation::parse(&read_bounded(out, package::rotation::MAX_ROTATION_FILE)?)
                .map_err(|why| format!("{}: {why}", out.display()))?,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("cannot read {}: {err}", out.display()).into()),
    };
    let old_key = open_key(old, passphrase_file)?;
    let statement = Statement::sign(id, &old_key, &new_key).map_err(|e| e.to_string())?;
    let rotation = match existing {
        Some(chain) => chain.extend(statement),
        None => Rotation::new(vec![statement]),
    }
    .map_err(|why| format!("{}: {why}", out.display()))?;
    write_replacing(out, &rotation.to_json())?;
    println!(
        "wrote {} ({} statement(s)); the chain ends at {}",
        out.display(),
        rotation.statements().len(),
        new_key.fingerprint()
    );
    println!(
        "Put it in the plugin directory as {} and sign the next package with the new key.",
        container::ROTATION_PATH
    );
    Ok(())
}

/// Collects the regular files under `dir` as package paths and contents. Anything that
/// cannot be in a package (a link, a special file, a name or extension the container
/// refuses, too many or too large files) is an error naming it: nothing is skipped.
fn collect(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside {}", path.display(), root.display()))?;
        let Some(name) = relative.to_str() else {
            return Err(format!("{}: the name is not UTF-8", path.display()));
        };
        let name = name.replace(std::path::MAIN_SEPARATOR, "/");
        let kind = entry
            .file_type()
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        if kind.is_dir() {
            if depth + 1 >= MAX_SEGMENTS {
                return Err(format!(
                    "{}: a package path has at most {MAX_SEGMENTS} segments",
                    path.display()
                ));
            }
            collect(root, &path, depth + 1, files)?;
        } else if kind.is_file() {
            container::check_entry_path(&name)
                .map_err(|why| format!("{} cannot be packed: its path {why}", path.display()))?;
            if files.len() == MAX_ENTRIES {
                return Err(format!(
                    "{} holds more than {MAX_ENTRIES} files",
                    root.display()
                ));
            }
            let contents = read_bounded(&path, MAX_FILE)?;
            files.push((name, contents));
        } else {
            return Err(format!(
                "{} cannot be packed: it is a link or special file, and packages hold \
                 regular files only",
                path.display()
            ));
        }
    }
    Ok(())
}

fn pack(dir: &Path, out: Option<&Path>) -> Result<(), Failure> {
    let mut files = Vec::new();
    collect(dir, dir, 0, &mut files)?;
    let Some((_, manifest)) = files.iter().find(|(path, _)| path == MANIFEST_PATH) else {
        return Err(Failure::Failed(format!(
            "{} has no {MANIFEST_PATH}",
            dir.display()
        )));
    };
    let (id, version) = manifest::identity(manifest)
        .map_err(|why| format!("{}: {why}", dir.join(MANIFEST_PATH).display()))?;
    let out = match out {
        Some(out) => out.to_path_buf(),
        None => PathBuf::from(format!("{id}-{version}.{PACKAGE_EXTENSION}")),
    };
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_slice()))
        .collect();
    let package = container::write(&borrowed).map_err(|why| why.to_string())?;
    write_replacing(&out, &package)?;
    println!(
        "wrote {}: {} files, {} bytes, not signed yet",
        out.display(),
        files.len(),
        package.len()
    );
    println!(
        "Sign it with: devkit sign --key <key-file> {}",
        out.display()
    );
    Ok(())
}

fn sign(
    key_path: &Path,
    package_path: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), Failure> {
    let unsigned = read_bounded(package_path, MAX_PACKAGE)?;
    // Check the layout before asking for a passphrase.
    container::read(&unsigned).map_err(|why| format!("{}: {why}", package_path.display()))?;
    let key = open_key(key_path, passphrase_file)?;
    let signed = container::sign(&unsigned, &key)
        .map_err(|why| format!("{}: {why}", package_path.display()))?;
    write_replacing(package_path, &signed)?;
    println!("signed {}", package_path.display());
    print_key(&key.public_key());
    Ok(())
}
