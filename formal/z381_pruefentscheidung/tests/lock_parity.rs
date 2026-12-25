//! Z381: the proof subject is built with the SAME dependency versions and checksums as the
//! verifier. A proof against a different serde_json or ed25519-dalek would be a proof about a
//! different program.

use std::collections::BTreeSet;
use std::path::Path;

fn packages(lock: &str, skip: &str) -> BTreeSet<(String, String, String)> {
    let mut out = BTreeSet::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k} = \"")))
                .map(|v| v.trim_end_matches('"').to_string())
                .unwrap_or_default()
        };
        if field("name") != skip {
            out.insert((field("name"), field("version"), field("checksum")));
        }
    }
    out
}

#[test]
fn same_versions_and_checksums_as_the_verifier() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let ours = std::fs::read_to_string(format!("{dir}/Cargo.lock")).unwrap();
    let theirs =
        std::fs::read_to_string(format!("{dir}/../../tools/pb_verify_rs/Cargo.lock")).unwrap();
    let a = packages(&ours, "z381_pruefentscheidung");
    let b = packages(&theirs, "pb_verify_rs");
    assert!(a.len() > 20, "lock file not parsed");
    assert_eq!(a, b);
}

/// What the harness's manifest carries and the verifier's does not. It builds no binary of the verifier, stands outside any
/// workspace, and its release build panics on an overflow, so that the proof sees one.
const ONLY_HERE: [&str; 11] = [
    "[package] name = \"z381_pruefentscheidung\"",
    "[package] publish = false",
    "[package] build = \"build.rs\"",
    "[workspace] [workspace]",
    "[profile.test] [profile.test]",
    "[profile.test] opt-level = 2",
    "[profile.test] debug-assertions = true",
    "[profile.test] overflow-checks = true",
    "[profile.release] debug-assertions = true",
    "[profile.release] overflow-checks = true",
    "[package] description",
];
const ONLY_THERE: [&str; 5] = [
    "[package] name = \"pb_verify_rs\"",
    "[[bin]] [[bin]]",
    "[[bin]] name = \"pb_verify_rs\"",
    "[[bin]] path = \"src/main.rs\"",
    "[package] description",
];

/// Every line of a manifest with the table it stands in, without comments and blank lines. The text of the description is
/// left out, since it is prose.
fn settings(manifest: &str) -> Vec<String> {
    let mut table = "(before the first table)";
    let mut out = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            table = line;
        }
        let shown = if line.starts_with("description = \"") {
            "description"
        } else {
            line
        };
        out.push(format!("{table} {shown}"));
    }
    out
}

/// The settings without the listed ones, each of which has to stand there exactly once.
fn without(manifest: &str, listed: &[&str]) -> Result<Vec<String>, String> {
    let mut all = settings(manifest);
    for own in listed {
        if all.iter().filter(|s| s == own).count() != 1 {
            return Err(format!("not there exactly once: {own}"));
        }
        all.retain(|s| s != own);
    }
    Ok(all)
}

/// The two manifests say the same, line by line, apart from the two lists above. A lock names no features, no resolver and
/// no profile, so a difference there could change the build while leaving the comparison of the locks green.
fn same_manifest(ours: &str, theirs: &str) -> Result<(), String> {
    let (a, b) = (without(ours, &ONLY_HERE)?, without(theirs, &ONLY_THERE)?);
    if a == b {
        Ok(())
    } else {
        Err(format!("the manifests differ:\n{a:#?}\n{b:#?}"))
    }
}

#[test]
fn both_manifests_say_the_same_apart_from_the_listed_lines() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let ours = std::fs::read_to_string(format!("{dir}/Cargo.toml")).unwrap();
    let theirs =
        std::fs::read_to_string(format!("{dir}/../../tools/pb_verify_rs/Cargo.toml")).unwrap();
    assert_eq!(same_manifest(&ours, &theirs), Ok(()));
    let edits = [
        ("edition = \"2021\"", "edition = \"2018\""),
        ("edition = \"2021\"", "edition = \"2021\"\nresolver = \"1\""),
        ("opt-level = 2", "opt-level = 3"),
        ("features = [\"derive\"]", "features = [\"derive\", \"rc\"]"),
        ("hex = \"0.4\"\n", ""),
        (
            "[dependencies]",
            "[features]\ndefault = [\"serde/rc\"]\n\n[dependencies]",
        ),
        ("[profile.release]", "[profile.release]\npanic = \"abort\""),
        ("[package]", "features.default = []\n[package]"),
        ("[dependencies]", "[dependencies] # a comment"),
    ];
    for (from, to) in edits {
        for (a, b) in [
            (ours.replacen(from, to, 1), theirs.clone()),
            (ours.clone(), theirs.replacen(from, to, 1)),
        ] {
            assert!(a != ours || b != theirs, "not planted: {from}");
            assert!(same_manifest(&a, &b).is_err(), "{to}");
        }
    }
    for table in [
        "[target.'cfg(unix)'.dependencies]\nhex = \"0.4\"\n",
        "[dependencies.serde]\nversion = \"1\"\nfeatures = [\"rc\"]\n",
        "[patch.crates-io]\nhex = { path = \"x\" }\n",
        "[profile.release.package.rsa]\nopt-level = 0\n",
    ] {
        assert!(
            same_manifest(&format!("{ours}\n{table}"), &theirs).is_err(),
            "{table}"
        );
        assert!(
            same_manifest(&ours, &format!("{theirs}\n{table}")).is_err(),
            "{table}"
        );
    }
    // lines only the harness carries
    for (from, to) in [
        ("[workspace]", "[workspace]\nresolver = \"1\""),
        ("overflow-checks = true", "overflow-checks = false"),
        ("publish = false\n", ""),
    ] {
        let a = ours.replacen(from, to, 1);
        assert_ne!(a, ours, "not planted: {from}");
        assert!(same_manifest(&a, &theirs).is_err(), "{to}");
    }
}

/// The files beside the manifests that change a build: a cargo configuration in one of the directories cargo reads on the
/// way up to the root of the repository, an old-style toolchain file, which goes before rust-toolchain.toml, and a manifest
/// above the two crates, which as a workspace root would build the verifier from another lock than the audited one.
fn build_configuration(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for dir in [
        "",
        "formal",
        "formal/z381_pruefentscheidung",
        "tools",
        "tools/pb_verify_rs",
    ] {
        for file in [".cargo/config.toml", ".cargo/config", "rust-toolchain"] {
            if root.join(dir).join(file).exists() {
                found.push(format!("{dir}/{file}"));
            }
        }
    }
    for above in ["Cargo.toml", "formal/Cargo.toml", "tools/Cargo.toml"] {
        if root.join(above).exists() {
            found.push(above.to_string());
        }
    }
    found
}

#[test]
fn nothing_beside_the_manifests_configures_one_of_the_builds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert_eq!(build_configuration(&root), Vec::<String>::new());
    let toolchain = |dir: &str| std::fs::read(root.join(dir).join("rust-toolchain.toml")).unwrap();
    assert_eq!(
        toolchain("formal/z381_pruefentscheidung"),
        toolchain("tools/pb_verify_rs")
    );
    let planted = Path::new(env!("CARGO_TARGET_TMPDIR")).join("build_configuration");
    std::fs::create_dir_all(planted.join("tools/.cargo")).unwrap();
    std::fs::write(planted.join("tools/.cargo/config.toml"), "").unwrap();
    std::fs::write(planted.join("tools/Cargo.toml"), "").unwrap();
    assert_eq!(
        build_configuration(&planted),
        vec!["tools/.cargo/config.toml", "tools/Cargo.toml"]
    );
}

#[test]
fn same_dependency_lines_as_the_verifier() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let deps = |p: &str| -> Vec<String> {
        let s = std::fs::read_to_string(p).unwrap();
        let start = s.find("[dependencies]\n").expect("dependencies");
        s[start..]
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with('['))
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        deps(&format!("{dir}/Cargo.toml")),
        deps(&format!("{dir}/../../tools/pb_verify_rs/Cargo.toml"))
    );
}
