//! The manifest of a package, parsed without the browser's catalogs.
//!
//! The names those catalogs decide (capabilities, event kinds, menu contexts, hotkeys,
//! pieces) are not part of this tool: the browser checks them when the package is
//! installed. A marketplace lists a package only if its manifest passes every other
//! check, as an install would.

use package::manifest::{self, Manifest, Vocabulary};
use std::cell::RefCell;
use std::collections::BTreeSet;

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
