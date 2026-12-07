//! Passphrases for publisher key files, read from a file or typed at the terminal.
//!
//! A passphrase never comes from the command line, where other users can read it in
//! the process list and where it ends up in shell history. Typed passphrases are not
//! echoed. Buffers holding a passphrase are zeroed on drop.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Longest passphrase read, in bytes.
const MAX_PASSPHRASE: usize = 1024;

/// The passphrase in `file`: its contents without one final line break (`\n` or
/// `\r\n`), which must be UTF-8.
pub fn from_file(file: &Path) -> Result<Zeroizing<String>, String> {
    let bytes = Zeroizing::new(crate::read_bounded(file, MAX_PASSPHRASE)?);
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("the passphrase in {} is not UTF-8", file.display()))?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(Zeroizing::new(text.to_string()))
}

/// Asks for a passphrase on the terminal with `prompt`, without echoing what is typed.
/// Fails when standard input is not a terminal: use a passphrase file then.
pub fn prompt(prompt: &str) -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "standard input is not a terminal; give the passphrase with --passphrase-file"
                .to_string(),
        );
    }
    eprint!("{prompt}: ");
    std::io::stderr()
        .flush()
        .map_err(|err| format!("cannot write the prompt: {err}"))?;
    let _quiet = echo::off()?;
    // Reserved up front so the buffer does not reallocate and leave copies behind.
    let mut line = Zeroizing::new(String::with_capacity(MAX_PASSPHRASE + 2));
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|err| format!("cannot read the passphrase: {err}"))?;
    if line.len() > MAX_PASSPHRASE + 1 {
        return Err(format!(
            "the passphrase is longer than {MAX_PASSPHRASE} bytes"
        ));
    }
    let text = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(&line);
    Ok(Zeroizing::new(text.to_string()))
}

#[cfg(unix)]
mod echo {
    use std::mem::MaybeUninit;

    /// Terminal echo is off while this lives; dropping it restores the attributes.
    pub struct Quiet {
        saved: libc::termios,
    }

    /// Turns echo off on standard input, keeping the echo of the final line break so
    /// the next output starts on a new line.
    pub fn off() -> Result<Quiet, String> {
        let mut attributes = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: standard input is an open descriptor for the life of the process, and
        // `attributes` points to writable memory of the size of a `termios`.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, attributes.as_mut_ptr()) } != 0 {
            return Err(format!(
                "cannot read the terminal's attributes: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `tcgetattr` returned 0, so it filled in every field.
        let saved = unsafe { attributes.assume_init() };
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        // SAFETY: standard input is open and `quiet` is a valid `termios` copied from
        // the terminal's own.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(format!(
                "cannot turn off the terminal's echo: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Quiet { saved })
    }

    impl Drop for Quiet {
        fn drop(&mut self) {
            // SAFETY: standard input is open and `saved` is the terminal's own
            // attributes as `tcgetattr` returned them.
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.saved) } != 0 {
                eprintln!(
                    "warning: cannot restore the terminal's echo ({}); run `stty echo`",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}

#[cfg(not(unix))]
mod echo {
    /// Placeholder for the terminal state on platforms without termios.
    pub struct Quiet;

    /// Typed passphrases are only read where echo can be turned off.
    pub fn off() -> Result<Quiet, String> {
        Err(format!(
            "reading a passphrase from the terminal is not supported on {}; give it with \
             --passphrase-file",
            std::env::consts::OS
        ))
    }
}
