//! A library keeps no process-wide state: no `static`, `OnceLock`, `LazyLock` or
//! `thread_local!` in `src/` except the items named in `ALLOWED`. Nor does it touch the file system,
//! except in the folder storage.

use std::fs;
use std::path::Path;

/// `(file under src/, the item)` pairs that may hold process-wide state.
const ALLOWED: &[(&str, &str)] = &[
    // A counter that keeps temporary file names unique within the process.
    ("file.rs", "static NEXT"),
];

const MARKERS: &[&str] = &["static ", "OnceLock", "LazyLock", "thread_local!"];

/// The lines of code under `directory` that hold one of `markers`, with their files.
fn scan(root: &Path, directory: &Path, markers: &[&str], found: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(directory).expect("src/ is readable") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            scan(root, &path, markers, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("a source file is UTF-8");
            let relative = path
                .strip_prefix(root)
                .expect("under src/")
                .to_string_lossy()
                .replace('\\', "/");
            for line in text.lines() {
                let code = line.split("//").next().unwrap_or_default();
                if markers.iter().any(|marker| code.contains(marker)) && !code.contains("'static") {
                    found.push((relative.clone(), line.trim().to_owned()));
                }
            }
        }
    }
}

#[test]
fn the_source_holds_no_process_wide_state_but_the_allowed_items() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    scan(&root, &root, MARKERS, &mut found);
    let unexpected: Vec<_> = found
        .iter()
        .filter(|(file, line)| {
            !ALLOWED
                .iter()
                .any(|(allowed, item)| file == allowed && line.contains(item))
        })
        .collect();
    assert!(unexpected.is_empty(), "process-wide state: {unexpected:?}");
    for (allowed, item) in ALLOWED {
        assert!(
            found
                .iter()
                .any(|(file, line)| file == allowed && line.contains(item)),
            "{allowed}: {item} is allowed but absent"
        );
    }
}

#[test]
fn only_the_folder_storage_touches_the_file_system() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let markers = ["fs::", "::fs", "std::path", "std::env", "use std::{"];
    scan(&root, &root, &markers, &mut found);
    let mut files: Vec<_> = found.iter().map(|(file, _)| file.as_str()).collect();
    files.sort_unstable();
    files.dedup();
    assert_eq!(files, ["file.rs", "storage/folder.rs"], "{found:?}");
    // Both are compiled with the feature alone.
    for (parent, module) in [("lib.rs", "file"), ("storage.rs", "folder")] {
        let text = fs::read_to_string(root.join(parent)).expect("a source file is UTF-8");
        let gated = format!("#[cfg(feature = \"folder\")]\nmod {module};\n");
        assert!(text.contains(&gated), "{module} is not behind the feature");
    }
}
