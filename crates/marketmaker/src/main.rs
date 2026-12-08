//! `marketmaker`: the tool of a plugin marketplace's maintainers.
//!
//! It makes and shows marketplace keys (key files like publishers' keys), and keeps a
//! marketplace: its signed index and the packages it lists (`marketplace`), and checks
//! plugins other publishers submit to it through pull requests (`submission`).
//! Every format, signature and check lives in the `package` crate (uqlock/commons),
//! which the browser uses to verify what this tool writes; this binary only reads and
//! writes files, asks for passphrases and draws randomness from the operating system.

mod marketplace;
mod media;
mod passphrase;
mod registry;
mod remote;
mod review;
mod submission;
mod unchecked;

use package::key::{PublicKey, SEED_LEN, SigningKey};
use package::keyfile::{self, KEY_FILE_LEN, NONCE_LEN, SALT_LEN};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE: &str = "\
usage:
  marketmaker key new <key-file> [--passphrase-file <file>]
  marketmaker key show <key-file>
  marketmaker init <dir> --name <name> --key <key-file> [--days <n>]
                   [--packages tree|github-releases] [--passphrase-file <file>]
  marketmaker add <dir> <package-file> --key <key-file> [--days <n>]
                  [--upload <dir>] [--media <listing-file>] [--passphrase-file <file>]
  marketmaker sign <dir> --key <key-file> [--days <n>] [--passphrase-file <file>]
  marketmaker media set <dir> <plugin-id> --media <listing-file> --key <key-file>
                        [--upload <dir>] [--passphrase-file <file>]
  marketmaker media remove <dir> <plugin-id> --key <key-file> [--passphrase-file <file>]
  marketmaker check <dir> [--fingerprint <fingerprint>] [--remote <url>]
  marketmaker submission check --base <dir> --head <dir> --submitter <github-user>
                               --remote <url> [--fingerprint <fingerprint>]
                               [--result <file>]
  marketmaker submission fetch <dir> <plugin-id> --remote <url>
                               [--fingerprint <fingerprint>] [--upload <dir>]

A passphrase file holds the passphrase, optionally followed by one line break. Without
one, the passphrase is asked for on the terminal. A marketplace's index is signed with
its own key (made with `key new`) and is valid for --days days (default 90, at most
180) after signing.

--packages github-releases keeps the packages out of the repository, attached to its
GitHub releases (tag <id>-<version>); `add` then leaves each package in --upload
(default <dir>/upload) for you to attach, and `check --remote <url>` downloads every
listed package from where the browser will, with <url> as users add the marketplace.

A listing file (--media) names a plugin's cover and screenshots, which are signed in
media.json beside the index and put beside the package (in the tree, or in --upload
for its release):

  cover = \"cover.webp\"            # PNG, JPEG or WebP, exactly 16:9, 960 to 3840 wide, 1 MiB
  [[screenshots]]                 # up to 6: landscape up to 21:9, 2 MiB each
  file = \"screenshots/1.webp\"
  caption = \"What the screenshot shows\"

`add` without --media drops the earlier version's media; `media set` changes those of
the listed version without changing the index.

`submission check` checks a pull request to a marketplace that takes submissions
(publishers/<fingerprint>.toml, plugins/<id>.toml): <base> is its base branch, <head>
its merge result. `submission fetch` checks a merged plugins/<id>.toml again and writes
its package where `add` takes it. Neither opens a key.";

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
        ["init", rest @ ..] => {
            let args = Args::parse(
                rest,
                &[
                    "--name",
                    "--key",
                    "--days",
                    "--packages",
                    "--passphrase-file",
                ],
                1,
            )?;
            marketplace::init(
                Path::new(&args.positional[0]),
                args.value("--name").ok_or_else(|| missing("--name"))?,
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                marketplace::packages(args.value("--packages"))?,
                args.path("--passphrase-file"),
            )
        }
        ["add", rest @ ..] => {
            let args = Args::parse(
                rest,
                &[
                    "--key",
                    "--days",
                    "--upload",
                    "--media",
                    "--passphrase-file",
                ],
                2,
            )?;
            marketplace::add(
                Path::new(&args.positional[0]),
                Path::new(&args.positional[1]),
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                args.path("--upload"),
                args.path("--media"),
                args.path("--passphrase-file"),
            )
        }
        ["sign", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--days", "--passphrase-file"], 1)?;
            marketplace::sign(
                Path::new(&args.positional[0]),
                &args.required("--key")?,
                marketplace::days(args.value("--days"))?,
                args.path("--passphrase-file"),
            )
        }
        ["media", "set", rest @ ..] => {
            let args = Args::parse(
                rest,
                &["--media", "--key", "--upload", "--passphrase-file"],
                2,
            )?;
            marketplace::media_set(
                Path::new(&args.positional[0]),
                &args.positional[1],
                &args.required("--media")?,
                &args.required("--key")?,
                args.path("--upload"),
                args.path("--passphrase-file"),
            )
        }
        ["media", "remove", rest @ ..] => {
            let args = Args::parse(rest, &["--key", "--passphrase-file"], 2)?;
            marketplace::media_remove(
                Path::new(&args.positional[0]),
                &args.positional[1],
                &args.required("--key")?,
                args.path("--passphrase-file"),
            )
        }
        ["check", rest @ ..] => {
            let args = Args::parse(rest, &["--fingerprint", "--remote"], 1)?;
            marketplace::check(
                Path::new(&args.positional[0]),
                args.value("--fingerprint"),
                args.value("--remote"),
                &remote::Http::new(false),
            )
        }
        ["submission", "check", rest @ ..] => {
            let args = Args::parse(
                rest,
                &[
                    "--base",
                    "--head",
                    "--submitter",
                    "--remote",
                    "--fingerprint",
                    "--result",
                ],
                0,
            )?;
            let local_http = local_http();
            submission::check(
                &args.required("--base")?,
                &args.required("--head")?,
                args.value("--submitter")
                    .ok_or_else(|| missing("--submitter"))?,
                args.value("--fingerprint"),
                args.value("--remote").ok_or_else(|| missing("--remote"))?,
                args.path("--result"),
                &remote::Http::new(local_http),
                local_http,
            )
        }
        ["submission", "fetch", rest @ ..] => {
            let args = Args::parse(rest, &["--remote", "--fingerprint", "--upload"], 2)?;
            let local_http = local_http();
            submission::fetch(
                Path::new(&args.positional[0]),
                &args.positional[1],
                args.value("--fingerprint"),
                args.value("--remote").ok_or_else(|| missing("--remote"))?,
                args.path("--upload"),
                &remote::Http::new(local_http),
                local_http,
            )
        }
        [] => Err(Failure::Usage("no command".to_string())),
        [command, ..] => Err(Failure::Usage(format!("unknown command {command:?}"))),
    }
}

/// The environment variable that lets a debug build download submitted packages over
/// plain HTTP from 127.0.0.1, for the integration tests' local server.
#[cfg(debug_assertions)]
const LOCAL_HTTP_VAR: &str = "MARKETMAKER_TEST_LOCAL_HTTP";

/// Whether submitted packages may come over plain HTTP from 127.0.0.1: only in a debug
/// build with [`LOCAL_HTTP_VAR`] set to `1`. Release builds (`cargo install`) do not
/// contain the check, so nothing in their environment turns HTTP on.
#[cfg(debug_assertions)]
fn local_http() -> bool {
    std::env::var_os(LOCAL_HTTP_VAR).is_some_and(|value| value == "1")
}

#[cfg(not(debug_assertions))]
fn local_http() -> bool {
    false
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
        "Keep the file and its passphrase safe: the browser pins a marketplace's key, and \
         after a key change its users must remove the marketplace and add it again with \
         the new fingerprint."
    );
    Ok(())
}

fn key_show(path: &Path) -> Result<(), Failure> {
    let file = read_key_file(path)?;
    let key = keyfile::public_key(&file).map_err(|why| format!("{}: {why}", path.display()))?;
    print_key(&key);
    Ok(())
}
