//! The imports of a WebAssembly module, read from its import section, so that `check`
//! can refuse a module the plugin host would refuse at load: the host links only the
//! functions of the module `nl`. The module is the author's own build output, but the
//! reader still treats it as untrusted bytes: every length is checked before it is used.

/// The functions the plugin host provides, all in the module `nl` (host API, section 1).
pub(crate) const HOST_FUNCTIONS: [&str; 5] = [
    "nl_send",
    "nl_log",
    "nl_monotonic_ms",
    "nl_wall_ms",
    "nl_random",
];

/// The WebAssembly magic number and binary format version 1.
const HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";

/// The id of the import section.
const IMPORT_SECTION: u8 = 2;

/// Every import of `module` as `(module, name)`, in order. Fails on anything that is not
/// a well-formed version 1 module as far as the import section goes.
pub(crate) fn imports(module: &[u8]) -> Result<Vec<(String, String)>, String> {
    if module.get(..HEADER.len()) != Some(HEADER.as_slice()) {
        return Err("it is not a WebAssembly module (binary format version 1)".to_string());
    }
    let mut found = Vec::new();
    let mut at = HEADER.len();
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = usize::try_from(leb(module, &mut at, 5)?)
            .map_err(|_| "a section is too large".to_string())?;
        let end = at
            .checked_add(size)
            .filter(|end| *end <= module.len())
            .ok_or_else(|| format!("section {id} runs past the end of the module"))?;
        if id == IMPORT_SECTION {
            let section = &module[..end];
            let mut p = at;
            let count = leb(section, &mut p, 5)?;
            for _ in 0..count {
                let from = name(section, &mut p)?;
                let field = name(section, &mut p)?;
                skip_description(section, &mut p)?;
                found.push((from, field));
            }
            if p != end {
                return Err("the import section has bytes after its last import".to_string());
            }
        }
        at = end;
    }
    Ok(found)
}

/// Why the plugin host would refuse to link `module`'s imports, if it would.
pub(crate) fn refused_import(module: &[u8]) -> Result<Option<String>, String> {
    Ok(imports(module)?.into_iter().find_map(|(from, field)| {
        (from != "nl" || !HOST_FUNCTIONS.contains(&field.as_str())).then(|| {
            format!(
                "it imports {from}.{field}; the plugin host provides only {}",
                HOST_FUNCTIONS.map(|f| format!("nl.{f}")).join(", ")
            )
        })
    }))
}

/// An unsigned LEB128 number of at most `max_bytes` bytes.
fn leb(bytes: &[u8], at: &mut usize, max_bytes: usize) -> Result<u64, String> {
    let mut value = 0u64;
    for i in 0..max_bytes {
        let byte = *bytes
            .get(*at)
            .ok_or_else(|| "a number runs past the end of its section".to_string())?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(format!("a number is longer than {max_bytes} bytes"))
}

fn byte(bytes: &[u8], at: &mut usize) -> Result<u8, String> {
    let byte = *bytes
        .get(*at)
        .ok_or_else(|| "an import runs past the end of its section".to_string())?;
    *at += 1;
    Ok(byte)
}

fn name(bytes: &[u8], at: &mut usize) -> Result<String, String> {
    let len = usize::try_from(leb(bytes, at, 5)?).map_err(|_| "a name is too long".to_string())?;
    let end = at
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| "a name runs past the end of its section".to_string())?;
    let text = std::str::from_utf8(&bytes[*at..end])
        .map_err(|_| "an import name is not UTF-8".to_string())?;
    *at = end;
    Ok(text.to_string())
}

/// Skips an import's description: a function's type, a table, a memory, a global or a
/// tag.
fn skip_description(bytes: &[u8], at: &mut usize) -> Result<(), String> {
    match byte(bytes, at)? {
        // Function: its type index.
        0 => leb(bytes, at, 5).map(drop),
        // Table: its element type, then its limits.
        1 => {
            byte(bytes, at)?;
            limits(bytes, at)
        }
        // Memory: its limits.
        2 => limits(bytes, at),
        // Global: its value type and mutability.
        3 => {
            byte(bytes, at)?;
            byte(bytes, at).map(drop)
        }
        // Tag: its attribute, then its type index.
        4 => {
            byte(bytes, at)?;
            leb(bytes, at, 5).map(drop)
        }
        kind => Err(format!("an import has the unknown kind {kind}")),
    }
}

/// Limits: flags, the minimum and, when the lowest flag is set, the maximum (64-bit
/// memories write them in up to ten bytes).
fn limits(bytes: &[u8], at: &mut usize) -> Result<(), String> {
    let flags = byte(bytes, at)?;
    leb(bytes, at, 10)?;
    if flags & 1 == 1 {
        leb(bytes, at, 10)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module with only an import section holding `section` (its count and imports).
    fn module(section: &[u8]) -> Vec<u8> {
        let mut bytes = HEADER.to_vec();
        bytes.push(IMPORT_SECTION);
        bytes.push(u8::try_from(section.len()).unwrap());
        bytes.extend_from_slice(section);
        bytes
    }

    /// One function import `from.field` of type 0.
    fn function(from: &str, field: &str) -> Vec<u8> {
        let mut bytes = vec![u8::try_from(from.len()).unwrap()];
        bytes.extend_from_slice(from.as_bytes());
        bytes.push(u8::try_from(field.len()).unwrap());
        bytes.extend_from_slice(field.as_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes
    }

    #[test]
    fn the_end_to_end_fixture_imports_only_host_functions() {
        let fixture = include_bytes!("../../../tools/e2e/fixtures/plugin/logic.wasm");
        assert_eq!(
            imports(fixture).unwrap(),
            [
                ("nl".to_string(), "nl_send".to_string()),
                ("nl".to_string(), "nl_log".to_string())
            ]
        );
        assert_eq!(refused_import(fixture).unwrap(), None);
    }

    #[test]
    fn every_host_function_is_accepted_and_anything_else_refused() {
        for f in HOST_FUNCTIONS {
            let mut section = vec![1];
            section.extend(function("nl", f));
            assert_eq!(refused_import(&module(&section)).unwrap(), None, "{f}");
        }
        for (from, field) in [
            ("env", "abort"),
            ("wasi_snapshot_preview1", "fd_write"),
            ("NL", "nl_log"),
            ("nl", "NL_LOG"),
            ("nl", "nl_log "),
            ("nl", "nl_exec"),
        ] {
            let mut section = vec![1];
            section.extend(function(from, field));
            let refused = refused_import(&module(&section)).unwrap();
            assert!(
                refused.is_some_and(|why| why.contains(&format!("{from}.{field}"))),
                "{from}.{field}"
            );
        }
    }

    #[test]
    fn memories_tables_and_globals_are_skipped_to_the_next_import() {
        // A memory with a maximum, a table without one, a global, then a function.
        let mut section = vec![4];
        section.extend_from_slice(&[3, b'e', b'n', b'v', 3, b'm', b'e', b'm', 2, 1, 1, 2]);
        section.extend_from_slice(&[3, b'e', b'n', b'v', 1, b't', 1, 0x70, 0, 4]);
        section.extend_from_slice(&[3, b'e', b'n', b'v', 1, b'g', 3, 0x7f, 0]);
        section.extend(function("nl", "nl_log"));
        let found = imports(&module(&section)).unwrap();
        let names: Vec<&str> = found.iter().map(|(_, field)| field.as_str()).collect();
        assert_eq!(names, ["mem", "t", "g", "nl_log"]);
        assert!(refused_import(&module(&section)).unwrap().is_some());
    }

    #[test]
    fn malformed_modules_are_refused() {
        assert!(imports(b"").is_err());
        assert!(imports(b"\0asm\x02\0\0\0").is_err());
        assert!(imports(b"\x7fELF\x01\0\0\0").is_err());
        // A section longer than the module.
        let mut long = HEADER.to_vec();
        long.extend_from_slice(&[IMPORT_SECTION, 50, 0]);
        assert!(imports(&long).is_err());
        // A count of two with one import.
        let mut short = vec![2];
        short.extend(function("nl", "nl_log"));
        assert!(imports(&module(&short)).is_err());
        // A name running past its section.
        assert!(imports(&module(&[1, 9, b'n', b'l'])).is_err());
        // A number that never ends.
        assert!(imports(&module(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff])).is_err());
        // An unknown import kind.
        assert!(imports(&module(&[1, 2, b'n', b'l', 1, b'x', 9, 0])).is_err());
        // Not UTF-8.
        assert!(imports(&module(&[1, 2, 0xff, 0xfe, 1, b'x', 0, 0])).is_err());
        // Bytes after the last import.
        let mut extra = vec![1];
        extra.extend(function("nl", "nl_log"));
        extra.push(0);
        assert!(imports(&module(&extra)).is_err());
    }
}
