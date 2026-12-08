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
Only `check --remote` and the `submission` commands talk to a network, to download
packages as the browser would; committing, pushing and making releases is yours.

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

### Covers and screenshots

A marketplace can show a cover and up to six screenshots for each plugin it lists. A
listing file names them, with paths relative to it:

```toml
cover = "cover.webp"

[[screenshots]]
file = "screenshots/1.webp"
caption = "Percentages and units answered in the address bar"
```

```sh
marketmaker add market org.example.hello-0.1.0.nlplugin --key market.key --media listing/listing.toml
marketmaker media set market org.example.hello --media listing/listing.toml --key market.key
marketmaker media remove market org.example.hello --key market.key
```

| | Cover | Screenshot |
|---|---|---|
| Formats | PNG, JPEG or WebP, under the matching extension (`.png`, `.jpg`/`.jpeg`, `.webp`); no SVG, no animation | the same |
| Size | exactly 16:9, from 960 by 540 to 3840 by 2160 pixels | landscape, from square to 21:9, 640 to 3840 wide, 360 to 2400 high |
| File | at most 1 MiB | at most 2 MiB |
| Text | the plugin's name stands for it | a caption of 1 to 140 characters, shown with it and read out in its place |

Each image is read from its own bytes, never trusted by its name: the type is sniffed,
the dimensions are read from its headers after its structure is walked (PNG chunks
and their CRCs, JPEG markers up to the scan, WebP chunks), and anything else is
refused before the key is opened. The images are signed in `media.json` beside the
index (`media.json.sig`), each pinned by type, dimensions, size and SHA-256, and put
beside the package: in `packages/<id>/` of the tree, or in the upload directory to be
attached to the package's release, named `<id>-<version>-cover.<ext>` and
`<id>-<version>-screenshot-<n>.<ext>`. Readers derive these addresses as they derive a
package's.

The index does not change: browsers read it strictly and would refuse a marketplace
whose index had fields they do not know, so media are a file of their own, which
readers that do not know it never fetch. Each media entry names the package it belongs
to (id, version and SHA-256): `add` without `--media` drops the earlier version's
media, and `media set` changes the listed version's without signing the index again.
`check` verifies `media.json` and every image in the tree; `check --remote` downloads
the images from their releases too.

### Submissions from other publishers

A marketplace on GitHub can take plugins from other publishers through pull requests,
as the official registry does. Publishers add two kinds of files, which never list
anything by themselves:

- `publishers/<fingerprint>.toml`, named after the key's short fingerprint
  (`devkit key show`):

  ```toml
  name = "Example Org"            # every manifest signed by this key gives it as publisher.name
  key = "<64 hex digits>"         # the public key, as `devkit key show` prints it
  github = ["alice", "bob"]       # GitHub accounts that may submit for this key
  ```

- `plugins/<id>.toml`, one per plugin:

  ```toml
  id = "org.example.hello"
  publisher = "ABCD-EFGH-IJKL-MNOP-QRST"   # the publisher file's fingerprint
  source = "https://github.com/example/hello"

  [package]                                 # the version to list
  version = "0.1.0"
  url = "https://github.com/example/hello/releases/download/v0.1.0/org.example.hello-0.1.0.nlplugin"
  sha256 = "<sha256sum of the package>"

  [cover]                                   # optional: shown on the marketplace's pages
  url = "https://github.com/example/hello/releases/download/v0.1.0/cover.webp"
  sha256 = "<sha256sum of the image>"

  [[screenshots]]                           # optional, up to six
  url = "https://github.com/example/hello/releases/download/v0.1.0/1.webp"
  sha256 = "<sha256sum of the image>"
  caption = "What the screenshot shows"
  ```

CI runs `submission check` on every pull request. It needs no key and reads the pull
request only as data: `--base` is a checkout of the base branch, `--head` one of the
merge result, `--submitter` the pull request's author.

```sh
marketmaker submission check --base base --head head --submitter alice \
  --remote https://raw.githubusercontent.com/<owner>/<repo>/HEAD/ \
  --fingerprint <marketplace fingerprint> --result result.json
```

It refuses a pull request that changes anything but one `plugins/<id>.toml` (and at
most that plugin's publisher file) or one publisher file alone, removes a file, or adds
a link. Who may submit comes from the base branch only: an existing publisher file's
`github` list must name the author, and a new publisher file is labelled
`new-publisher` for a maintainer to confirm who it is. Anyone can copy a public key,
so a new publisher file for a key that already signs listed plugins is refused: a
maintainer adds those. The package is downloaded over
HTTPS (redirects only under the browser's rule, at most 16 MiB), its SHA-256 compared
with the plugin file's before anything else (the cover and screenshots likewise, then
held to the rules above), and then checked as `add` checks it:
signed by the publisher file's key, a valid manifest whose id, version and publisher
name are the files', newer than the listed version, and for a listed plugin signed by
its listed key or one that key rotated to, so no one can take another publisher's id.
Publisher and plugin names too close to another publisher's or plugin's are refused.
The result names the labels the pull request needs:

| Label | When | Review |
|---|---|---|
| `capabilities-added` | an update lists a capability the listed version does not | the reviewer confirms the reason the pull request gives |
| `new-host` | an update adds a `net:<host>` | as above |
| `high-grade` | the version lists a High or Critical capability | the reviewer checks the plugin needs it |
| `sensitive` | the version lists a Sensitive capability, or one `marketmaker` does not know | source review at its tag, a reproducible build, both maintainers approve |
| `new-publisher` | the publisher file is new | a maintainer confirms the publisher |
| `publisher-changed` | an existing publisher file changes | a maintainer confirms the change |

For an update, the listed version is downloaded from its release to compare
capabilities. The grades copy the browser's `docs/plugins/permissions.md`; labels guide
the review and are no acceptance check.

After merging, a maintainer lists the plugin in three steps, each with one kind of
access:

```sh
# 1. Network, no key: the same checks against the merged checkout, and the package
#    written to upload/<id>-<version>/ (prints its path and release tag), with its
#    images and a listing.toml naming them when the plugin file has any.
marketmaker submission fetch . org.example.hello --remote https://raw.githubusercontent.com/<owner>/<repo>/HEAD/
# 2. Key, no network: list and sign.
marketmaker add . upload/org.example.hello-0.1.0/org.example.hello-0.1.0.nlplugin --key market.key \
  --media upload/org.example.hello-0.1.0/listing.toml   # only when fetch wrote one
# 3. GitHub, no key: attach the package (and its images) to its release, commit, push.
gh release create org.example.hello-0.1.0 upload/org.example.hello-0.1.0/org.example.hello-0.1.0*
git add index.json index.json.sig   # and media.json, media.json.sig when add wrote them
git commit -m "feat: list org.example.hello 0.1.0"
```

The package is attached to the marketplace's own release because the browser derives
every package's address from the marketplace's URL (ADR 0076): an index never points
at the publisher's host. A CI result is advice for the reviewer, not a gate: the check
workflow of a pull request runs as the pull request has it, so `submission fetch`
checks everything again on the maintainer's machine before the key is used.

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
