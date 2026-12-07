//! What review a submitted plugin version needs: the labels a registry puts on its pull
//! request (the browser's `docs/plugins/marketplaces.md`, section 6.3), from the
//! capabilities its manifest lists and how they differ from the listed version's.
//!
//! Labels are review policy, not an acceptance check: the browser decides what a
//! capability means and asks the user for it at install, whatever a marketplace's
//! review was. The grades below copy the catalog of the browser's
//! `docs/plugins/permissions.md`, section 2, which this tool cannot read. A name the
//! table does not know is reviewed as sensitive, so a table older than the browser's
//! catalog asks for more review, never less.

use package::manifest::{Capability, Manifest};
use std::collections::BTreeSet;

/// A label on a submission's pull request, which decides how it is reviewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Label {
    /// An update lists a capability the listed version does not: the reviewer confirms
    /// the reason the pull request gives.
    CapabilitiesAdded,
    /// An update lists a `net:<host>` the listed version does not.
    NewHost,
    /// The version lists a capability of the High or Critical grade.
    HighGrade,
    /// The version lists a capability of the Sensitive grade (automation, credentials,
    /// programs, D-Bus, screen capture, input) or one this table does not know: the
    /// source is reviewed at its tag and the build reproduced, and both maintainers
    /// approve.
    Sensitive,
    /// The publisher file is new: a maintainer confirms who the publisher is.
    NewPublisher,
    /// The pull request changes an existing publisher file (its name or accounts).
    PublisherChanged,
}

impl Label {
    /// Every label, so that rules over labels can be checked for each.
    #[cfg(test)]
    pub(crate) const ALL: [Label; 6] = [
        Label::CapabilitiesAdded,
        Label::NewHost,
        Label::HighGrade,
        Label::Sensitive,
        Label::NewPublisher,
        Label::PublisherChanged,
    ];

    /// The label's name on GitHub.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Label::CapabilitiesAdded => "capabilities-added",
            Label::NewHost => "new-host",
            Label::HighGrade => "high-grade",
            Label::Sensitive => "sensitive",
            Label::NewPublisher => "new-publisher",
            Label::PublisherChanged => "publisher-changed",
        }
    }
}

/// A capability's grade in the browser's catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Grade {
    Low,
    Medium,
    High,
    Critical,
    Sensitive,
}

/// The catalog's capabilities by grade (`docs/plugins/permissions.md`, section 2).
/// `net:<host>` is Medium and not listed here.
const GRADES: &[(Grade, &[&str])] = &[
    (
        Grade::Low,
        &[
            "browser.events",
            "notify",
            "clipboard.write",
            "theme.apply",
            "device.gamepad",
            "desktop.tray",
            "desktop.notifications",
            "desktop.media",
            "system.power",
            "system.network",
            "system.disk",
        ],
    ),
    (
        Grade::Medium,
        &[
            "tabs.read",
            "tabs.write",
            "workspaces.read",
            "workspaces.write",
            "net:user",
            "omnibox.keyword",
            "files.pick",
            "device.midi",
            "desktop.shortcuts",
            "desktop.autostart",
            "shield.lists",
            "page.styles",
            "page.rules",
        ],
    ),
    (
        Grade::High,
        &[
            "tabs.origins",
            "tabs.urls",
            "history.read",
            "downloads.read",
            "shield.read",
            "files.read",
            "device.midi.sysex",
            "device.bluetooth",
            "page.redirect",
            "ui.html",
        ],
    ),
    (
        Grade::Critical,
        &[
            "omnibox.suggest",
            "page.read",
            "clipboard.read",
            "tabs.private",
            "containers.protected",
            "files.write",
            "device.hid",
            "device.serial",
            "capture.camera",
            "capture.microphone",
            "page.scripts",
            "page.scripts.main",
        ],
    ),
    (
        Grade::Sensitive,
        &[
            "automation",
            "credentials.fill",
            "credentials.provide",
            "capture.screen",
            "input.emulate",
            "input.capture",
        ],
    ),
];

/// Prefixes of capabilities granted per declared resource, all Sensitive:
/// `program:<id>` runs a declared program, `dbus:<id>` calls a declared interface.
const SENSITIVE_PREFIXES: &[&str] = &["program:", "dbus:"];

/// The grade of `capability`, and whether the table knows it; an unknown one is
/// [`Grade::Sensitive`].
pub(crate) fn grade(capability: &Capability) -> (Grade, bool) {
    let name = match capability {
        Capability::Net(_) => return (Grade::Medium, true),
        Capability::Named(name) => name.as_str(),
    };
    if SENSITIVE_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return (Grade::Sensitive, true);
    }
    GRADES
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map(|(grade, _)| (*grade, true))
        .unwrap_or((Grade::Sensitive, false))
}

/// Every capability `manifest` lists, required or optional: an optional one can be
/// granted later without another review.
fn capabilities(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .required
        .iter()
        .chain(&manifest.optional)
        .map(ToString::to_string)
        .collect()
}

/// The review `current` needs, as labels and lines for the reviewer, against the
/// listed version `previous` (none for a plugin not listed yet).
/// `capabilities-added` and `new-host` are only for updates; `high-grade` and
/// `sensitive` follow from every capability `current` lists.
pub(crate) fn review(
    previous: Option<&Manifest>,
    current: &Manifest,
) -> (BTreeSet<Label>, Vec<String>) {
    let mut labels = BTreeSet::new();
    let mut notes = Vec::new();
    for capability in current.required.iter().chain(&current.optional) {
        let (grade, known) = grade(capability);
        if !known {
            notes.push(format!(
                "{capability} is not in marketmaker's grade table: reviewed as sensitive"
            ));
        }
        match grade {
            Grade::High | Grade::Critical => {
                labels.insert(Label::HighGrade);
            }
            Grade::Sensitive => {
                labels.insert(Label::Sensitive);
            }
            Grade::Low | Grade::Medium => {}
        }
    }
    let now = capabilities(current);
    match previous {
        None => {
            if now.is_empty() {
                notes.push("capabilities: none".to_string());
            } else {
                notes.push(format!(
                    "capabilities: {}",
                    now.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        Some(previous) => {
            let before = capabilities(previous);
            let added: Vec<&String> = now.difference(&before).collect();
            let removed: Vec<&String> = before.difference(&now).collect();
            if !added.is_empty() {
                labels.insert(Label::CapabilitiesAdded);
                if added
                    .iter()
                    .any(|c| c.starts_with("net:") && *c != "net:user")
                {
                    labels.insert(Label::NewHost);
                }
                notes.push(format!(
                    "capabilities added since {}: {}",
                    previous.version,
                    join(&added)
                ));
            }
            if !removed.is_empty() {
                notes.push(format!(
                    "capabilities removed since {}: {}",
                    previous.version,
                    join(&removed)
                ));
            }
            if added.is_empty() && removed.is_empty() {
                notes.push(format!(
                    "capabilities: unchanged since {}",
                    previous.version
                ));
            }
        }
    }
    (labels, notes)
}

fn join(names: &[&String]) -> String {
    names
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unchecked::{Unchecked, parse};

    fn manifest(required: &[&str], optional: &[&str]) -> Manifest {
        let list = |names: &[&str]| {
            names
                .iter()
                .map(|n| format!("{n:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let text = format!(
            r#"{{
  "manifest_version": 1,
  "id": "org.example.weather",
  "name": "Weather",
  "version": "1.2.0",
  "api": 1,
  "description": "Current weather.",
  "publisher": {{ "name": "Example Org" }},
  "icon": "icon.png",
  "capabilities": {{ "required": [{}], "optional": [{}] }}
}}"#,
            list(required),
            list(optional)
        );
        parse(text.as_bytes(), &Unchecked::default()).unwrap()
    }

    fn names(labels: &BTreeSet<Label>) -> Vec<&'static str> {
        labels.iter().map(|l| l.name()).collect()
    }

    #[test]
    fn grades_follow_the_permissions_table() {
        // Hand-copied from the browser's docs/plugins/permissions.md, section 2.
        let named = |n: &str| Capability::Named(n.to_string());
        for (name, expected) in [
            ("notify", Grade::Low),
            ("tabs.read", Grade::Medium),
            ("net:user", Grade::Medium),
            ("page.styles", Grade::Medium),
            ("tabs.urls", Grade::High),
            ("ui.html", Grade::High),
            ("page.read", Grade::Critical),
            ("omnibox.suggest", Grade::Critical),
            ("page.scripts.main", Grade::Critical),
            ("automation", Grade::Sensitive),
            ("credentials.fill", Grade::Sensitive),
            ("program:backup", Grade::Sensitive),
            ("dbus:player", Grade::Sensitive),
        ] {
            assert_eq!(grade(&named(name)), (expected, true), "{name}");
        }
        assert_eq!(
            grade(&Capability::Net("api.example.org".to_string())),
            (Grade::Medium, true)
        );
        for unknown in ["tabs.everything", "Notify", "notify ", ""] {
            assert_eq!(
                grade(&named(unknown)),
                (Grade::Sensitive, false),
                "{unknown:?}"
            );
        }
    }

    #[test]
    fn the_grade_table_names_each_capability_once() {
        let mut all: Vec<&str> = GRADES.iter().flat_map(|(_, n)| n.iter().copied()).collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count);
    }

    #[test]
    fn label_names_are_distinct_and_lowercase() {
        let mut names: Vec<&str> = Label::ALL.iter().map(|l| l.name()).collect();
        assert!(
            names
                .iter()
                .all(|n| n.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Label::ALL.len());
    }

    #[test]
    fn a_new_plugin_is_labelled_by_its_grades_only() {
        let (labels, _) = review(None, &manifest(&["notify", "net:api.example.org"], &[]));
        assert!(labels.is_empty(), "{labels:?}");
        let (labels, _) = review(None, &manifest(&["tabs.urls"], &["input.emulate"]));
        assert_eq!(names(&labels), ["high-grade", "sensitive"]);
        // Optional capabilities count: they can be granted later without a review.
        let (labels, _) = review(None, &manifest(&[], &["page.read"]));
        assert_eq!(names(&labels), ["high-grade"]);
    }

    #[test]
    fn an_update_is_labelled_by_what_it_adds() {
        let before = manifest(&["notify", "net:api.example.org"], &[]);
        let (labels, notes) = review(Some(&before), &manifest(&["notify"], &[]));
        assert!(labels.is_empty(), "{labels:?}");
        assert!(
            notes[0].contains("removed since 1.2.0: net:api.example.org"),
            "{notes:?}"
        );

        let (labels, _) = review(
            Some(&before),
            &manifest(
                &["notify", "net:api.example.org", "net:cdn.example.org"],
                &[],
            ),
        );
        assert_eq!(names(&labels), ["capabilities-added", "new-host"]);

        let (labels, notes) = review(Some(&before), &manifest(&["notify"], &["tabs.read"]));
        assert_eq!(names(&labels), ["capabilities-added"]);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("added since 1.2.0: tabs.read")),
            "{notes:?}"
        );

        // net:user names no host: it is a capability, not a new host.
        let (labels, _) = review(Some(&before), &manifest(&["notify", "net:user"], &[]));
        assert_eq!(names(&labels), ["capabilities-added"]);

        // A capability moved from required to optional is not added.
        let (labels, _) = review(
            Some(&before),
            &manifest(&["notify"], &["net:api.example.org"]),
        );
        assert!(labels.is_empty(), "{labels:?}");

        // Grades label every version, not only the one that added the capability.
        let sensitive = manifest(&["credentials.provide"], &[]);
        let (labels, _) = review(Some(&sensitive), &sensitive);
        assert_eq!(names(&labels), ["sensitive"]);
    }

    #[test]
    fn unknown_capabilities_are_reviewed_as_sensitive() {
        let (labels, notes) = review(None, &manifest(&["telepathy.read"], &[]));
        assert_eq!(names(&labels), ["sensitive"]);
        assert!(notes[0].contains("telepathy.read is not in"), "{notes:?}");
    }
}
