# marketmaker

The tool of plugin marketplace maintainers for the Nyzuri browser
([uqlock/browser](https://github.com/uqlock/browser)). A marketplace is a directory under
version control (usually a Git repository) holding `index.json`, its signature by the
marketplace's key, and the signed plugin packages it lists, served as plain files from a
base URL; a marketplace on GitHub may keep its packages in the repository's releases
instead. Users add a marketplace in the browser with its URL and its key's fingerprint.

`marketmaker` makes and shows marketplace keys, writes and signs the index, lists signed
packages in it, and checks a checkout the way the browser checks what it downloads. Every
format, signature and check comes from the `package` crate of
[uqlock/commons](https://github.com/uqlock/commons), the same code the browser uses.
Only `check --remote` talks to a network, to download the listed packages as the
browser would; committing, pushing and making releases is yours.

Plugin authors build, pack and sign packages with
[devkit](https://github.com/uqlock/devkit).

## Status

Pre-release (0.0.1, not published to crates.io). Install from a checkout.

## Install

Prerequisites: Rust through `rustup` (the toolchain in `rust-toolchain.toml` is selected
automatically).

```sh
cargo install --locked --path crates/marketmaker
```

## Usage

```sh
marketmaker key new market.key                          # asks for a passphrase
marketmaker key show market.key                         # the fingerprint users add it with
marketmaker init market --name "Example plugins" --key market.key
marketmaker add market org.example.hello-0.1.0.nlplugin --key market.key
marketmaker sign market --key market.key                # renew before the index expires
marketmaker check market --fingerprint <fingerprint>
```

`init`, `add` and `sign` sign the index, which is valid for `--days` days after signing
(default 90, at most 180): sign it again before it expires, or browsers refuse it. `add`
accepts only packages signed by their publisher, and a newer version of a listed plugin
only from the same key or one its rotation chain names. `marketmaker` with no arguments
prints the full usage. Passphrases never come from the command line: from a file given
with `--passphrase-file`, or typed at the terminal without echo.

The browser pins a marketplace's key: keep the key file and its passphrase safe, since
after a key change users must remove the marketplace and add it again with the new
fingerprint. The format and the browser's checks are described in the browser's
`docs/plugins/marketplaces.md`, ADR 0039 and ADR 0076.

### Packages in GitHub releases

A marketplace on GitHub can keep its packages out of the repository, each attached to a
release tagged `<id>-<version>` of that same repository (ADR 0076). GitHub then counts
each package's downloads, and old versions do not grow the repository. The browser
derives each package's address from the marketplace's URL, so the index cannot point
anywhere else.

```sh
marketmaker init market --name "Example plugins" --key market.key --packages github-releases
marketmaker add market org.example.hello-0.1.0.nlplugin --key market.key
gh release create org.example.hello-0.1.0 market/upload/org.example.hello-0.1.0/org.example.hello-0.1.0.nlplugin
git -C market add index.json index.json.sig && git -C market commit -m "add org.example.hello 0.1.0" && git -C market push
marketmaker check market --remote https://raw.githubusercontent.com/<owner>/<repo>/HEAD/
```

`add` leaves the package in `upload/` (Git ignores it; `--upload <dir>` puts it
elsewhere) and never uploads it. Attach it before pushing the index, or browsers fail to
install the new version until you do. `check --remote` downloads every listed package
from the address the browser will use, following GitHub's redirect to its asset host
under the browser's rules, and checks it against the index; run it in CI after each
push.

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Security

Report vulnerabilities as described in the browser's
[SECURITY.md](https://github.com/uqlock/browser/blob/main/SECURITY.md), not in public
issues.

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT licence](LICENSE-MIT), at your option. Unless you state otherwise, any contribution
you submit for inclusion is dual-licensed as above, without any additional terms or
conditions.
