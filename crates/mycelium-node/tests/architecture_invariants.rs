#![forbid(unsafe_code)]
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const EXPECTED_MEMBERS: &[&str] = &[
    "crates/mycelium-sys-enclave", "crates/mycelium-crypto", "crates/mycelium-keystore",
    "crates/mycelium-vault", "crates/mycelium-wire", "crates/mycelium-nat",
    "crates/mycelium-dht", "crates/mycelium-trust", "crates/mycelium-bgp",
    "crates/mycelium-netstack", "crates/mycelium-caps", "crates/mycelium-data",
    "crates/mycelium-wasm", "crates/mycelium-ui", "crates/mycelium-node",
];
const STANDALONE_APP_CRATES: &[&str] = &[
    "apps/android/rust-bridge",
    "apps/apple/rust-ffi",
    "apps/desktop",
];
const UNIFORM_LICENSE: &str = "AGPL-3.0-or-later";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn collect_table_deps(table: &toml::value::Table, out: &mut BTreeSet<String>) {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(toml::Value::Table(deps)) = table.get(section) {
            out.extend(deps.keys().filter(|k| k.starts_with("mycelium-")).cloned());
        }
    }
    if let Some(toml::Value::Table(targets)) = table.get("target") {
        for v in targets.values() {
            if let toml::Value::Table(t) = v { collect_table_deps(t, out); }
        }
    }
}

fn first_code_line(src: &str) -> &str {
    src.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("//")).unwrap_or("")
}

#[test]
fn verify_workspace_topology_licenses_and_unsafe_forbid() {
    let root = workspace_root();
    let root_m: toml::Value = toml::from_str(&fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
    let ws = root_m.get("workspace").and_then(|v| v.as_table()).unwrap();
    assert_eq!(ws.get("resolver").and_then(|v| v.as_str()), Some("2"));
    let members: Vec<&str> = ws.get("members").and_then(|v| v.as_array()).unwrap()
        .iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(members, EXPECTED_MEMBERS);

    let (mut rank_by, mut lic_by, mut deps_by) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (rank, rel) in members.iter().enumerate() {
        let dir = root.join(rel);
        let m: toml::Value = toml::from_str(&fs::read_to_string(dir.join("Cargo.toml")).unwrap()).unwrap();
        let tbl = m.as_table().unwrap();
        let pkg = tbl.get("package").and_then(|v| v.as_table()).unwrap();
        let name = pkg.get("name").and_then(|v| v.as_str()).unwrap().to_string();
        let lic = pkg.get("license").and_then(|v| v.as_str()).unwrap().to_string();
        let mut deps = BTreeSet::new();
        collect_table_deps(tbl, &mut deps);
        rank_by.insert(name.clone(), rank);
        lic_by.insert(name.clone(), lic);
        deps_by.insert(name.clone(), deps);

        let lib_src = fs::read_to_string(dir.join("src/lib.rs")).unwrap();
        if name == "mycelium-sys-enclave" {
            assert!(!lib_src.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]"));
        } else {
            assert_eq!(first_code_line(&lib_src), "#![forbid(unsafe_code)]", "{rel}/src/lib.rs");
        }
        if dir.join("src/main.rs").exists() {
            let main_src = fs::read_to_string(dir.join("src/main.rs")).unwrap();
            assert_eq!(first_code_line(&main_src), "#![forbid(unsafe_code)]", "{rel}/src/main.rs");
        }
    }

    for (pkg, lic) in &lic_by {
        assert_eq!(lic, UNIFORM_LICENSE, "{pkg} must be licensed under {UNIFORM_LICENSE}");
    }
    for rel in STANDALONE_APP_CRATES {
        let m: toml::Value = toml::from_str(&fs::read_to_string(root.join(rel).join("Cargo.toml")).unwrap()).unwrap();
        let lic = m.get("package").and_then(|v| v.get("license")).and_then(|v| v.as_str()).unwrap();
        assert_eq!(lic, UNIFORM_LICENSE, "{rel} must be licensed under {UNIFORM_LICENSE}");
    }
    assert!(root.join("LICENSE").exists(), "root LICENSE (AGPL-3.0-or-later) must exist");
    assert!(!root.join("LICENSE-MIT").exists(), "LICENSE-MIT must not exist");
    assert!(!root.join("LICENSE-APACHE").exists(), "LICENSE-APACHE must not exist");
    for (pkg, deps) in &deps_by {
        for dep in deps {
            assert!(rank_by[dep] < rank_by[pkg], "cycle/rank error: {pkg} -> {dep}");
        }
    }
    for leaf in ["mycelium-sys-enclave", "mycelium-crypto", "mycelium-keystore"] {
        assert!(deps_by[leaf].is_empty(), "{leaf} must have zero internal deps");
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn two_engine_backend_frontend_boundary_is_strictly_decoupled() {
    let root = workspace_root();

    let mut fabric_files = Vec::new();
    collect_rs_files(&root.join("crates/mycelium-ui/src/fabric"), &mut fabric_files);
    assert!(!fabric_files.is_empty(), "expected .rs files in crates/mycelium-ui/src/fabric/");
    let forbidden_in_fabric = [
        "crate::domain",
        "crate::runtime",
        "crate::server",
        "CapsuleBody",
        "PostCapsule",
        "ChatCapsule",
        "ChatReceiptCapsule",
        "GatheringCapsule",
        "GatheringRsvpCapsule",
        "GatheringVenueCapsule",
        "WallPostCapsule",
        "ReactionCapsule",
        "CommentCapsule",
        "ProfileCapsule",
        "IntroductionCapsule",
    ];
    for path in &fabric_files {
        let src = fs::read_to_string(path).unwrap();
        for tok in forbidden_in_fabric {
            assert!(
                !src.contains(tok),
                "backend fabric file {} must not reference frontend symbol `{tok}`",
                path.display()
            );
        }
    }

    let mut frontend_files = vec![
        root.join("crates/mycelium-ui/src/runtime.rs"),
        root.join("crates/mycelium-ui/src/lifecycle.rs"),
    ];
    let mut domain_files = Vec::new();
    collect_rs_files(&root.join("crates/mycelium-ui/src/domain"), &mut domain_files);
    assert!(
        !domain_files.is_empty(),
        "expected .rs files in crates/mycelium-ui/src/domain/"
    );
    frontend_files.extend(domain_files.iter().cloned());
    collect_rs_files(&root.join("crates/mycelium-ui/src/ipc"), &mut frontend_files);
    let forbidden_in_frontend = [
        "MeshSyncFrame",
        "InboundMeshEvent",
        "IncrementalRatelessStore",
        "peel_rateless_difference",
        "CloakedCustodyBundle",
        "ScopeRatchetManager",
        "ApkUpdaterState",
        "Zone0Enclave",
        "Zone1Db",
        "Zone2Cas",
        "Zone3DaemonStore",
    ];
    for path in &frontend_files {
        let src = fs::read_to_string(path).unwrap();
        let prod_src = strip_cfg_test_items(&strip_rust_comments_preserving_strings(&src));
        for tok in forbidden_in_frontend {
            assert!(
                !prod_src.contains(tok),
                "frontend production code in {} must not reference backend symbol `{tok}`",
                path.display()
            );
        }
    }

    let forbidden_in_domain = [
        "crate::runtime",
        "crate::ipc",
        "crate::fabric",
        "crate::transport",
        "crate::live_mesh",
        "crate::server",
    ];
    for path in &domain_files {
        let src = fs::read_to_string(path).unwrap();
        let prod_src = strip_cfg_test_items(&strip_rust_comments_preserving_strings(&src));
        for tok in forbidden_in_domain {
            assert!(
                !prod_src.contains(tok),
                "pure domain module {} must not import or reference `{tok}`",
                path.display()
            );
        }
    }
}

fn strip_rust_comments_preserving_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        if bytes[i] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            while j < n && bytes[j] == b'#' {
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                out.push_str(&src[i..=j]);
                i = j + 1;
                while i < n {
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '"' {
                        let mut matched = 0;
                        while matched < hashes && i + matched < n && bytes[i + matched] == b'#' {
                            matched += 1;
                        }
                        if matched == hashes {
                            for _ in 0..hashes {
                                out.push('#');
                            }
                            i += hashes;
                            break;
                        }
                    }
                }
                continue;
            }
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < n {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < n {
                    let esc = src[i..].chars().next().unwrap();
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_cfg_test_items(code_no_comments: &str) -> String {
    let bytes = code_no_comments.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        if code_no_comments[i..].starts_with("#[cfg(test)]")
            || code_no_comments[i..].starts_with("#[cfg(all(test,")
        {
            while i < n && bytes[i] != b']' {
                i += 1;
            }
            if i < n {
                i += 1;
            }
            loop {
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i + 1 < n && bytes[i] == b'#' && bytes[i + 1] == b'[' {
                    let mut bracket_depth = 0usize;
                    while i < n {
                        if bytes[i] == b'[' {
                            bracket_depth += 1;
                        } else if bytes[i] == b']' {
                            bracket_depth = bracket_depth.saturating_sub(1);
                            i += 1;
                            if bracket_depth == 0 {
                                break;
                            }
                            continue;
                        }
                        i += 1;
                    }
                } else {
                    break;
                }
            }
            let mut brace_depth = 0usize;
            let mut saw_brace = false;
            while i < n {
                if bytes[i] == b'"' {
                    i += 1;
                    while i < n {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        let c = bytes[i];
                        i += 1;
                        if c == b'"' {
                            break;
                        }
                    }
                    continue;
                }
                if bytes[i] == b'{' {
                    brace_depth += 1;
                    saw_brace = true;
                    i += 1;
                } else if bytes[i] == b'}' {
                    brace_depth = brace_depth.saturating_sub(1);
                    i += 1;
                    if saw_brace && brace_depth == 0 {
                        break;
                    }
                } else if bytes[i] == b';' && !saw_brace {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        let ch = code_no_comments[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[test]
fn backend_domain_zero_coupling_and_authz_typestate_boundary_gate() {
    let root = workspace_root();
    let backend_crate_dirs = [
        "crates/mycelium-crypto/src",
        "crates/mycelium-vault/src",
        "crates/mycelium-wire/src",
        "crates/mycelium-bgp/src",
        "crates/mycelium-dht/src",
        "crates/mycelium-nat/src",
        "crates/mycelium-netstack/src",
        "crates/mycelium-data/src",
        "crates/mycelium-ui/src/fabric",
        "crates/mycelium-ui/src/transport",
    ];
    let mut backend_files = Vec::new();
    for rel in backend_crate_dirs {
        collect_rs_files(&root.join(rel), &mut backend_files);
    }
    backend_files.push(root.join("crates/mycelium-ui/src/transport_port.rs"));
    backend_files.sort();
    assert!(
        backend_files.len() >= 40,
        "expected >=40 backend Rust source files, found {}",
        backend_files.len()
    );

    let forbidden_tokens = [
        "crate::domain",
        "domain::",
        "social_schema",
        "crate::runtime",
        "WallPostJson",
        "FeedPostJson",
        "ContentSurface",
        "EventAnchor",
    ];

    let mut violations = Vec::new();
    for path in &backend_files {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let prod = strip_cfg_test_items(&strip_rust_comments_preserving_strings(&raw));
        for tok in forbidden_tokens {
            if prod.contains(tok) {
                violations.push(format!(
                    "{} references forbidden application-layer token `{tok}`",
                    path.display()
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "Backend -> Application zero-coupling boundary VIOLATED:\n{}",
        violations.join("\n")
    );
}

fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        if bytes[i] == b'"' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'"') {
            if bytes[i] == b'b' {
                i += 1;
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str("\"\"");
            continue;
        }
        if bytes[i] == b'r' && i + 1 < len && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"') {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < len && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                out.push_str("\"\"");
                i = j;
                continue;
            }
        }
        if bytes[i] == b'\'' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'') {
            let q = if bytes[i] == b'b' { i + 1 } else { i };
            if q + 2 < len && bytes[q + 1] == b'\\' {
                let k = q + 2;
                if bytes[k] == b'x' && k + 3 < len && bytes[k + 3] == b'\'' {
                    i = k + 4;
                    out.push_str("' '");
                    continue;
                } else if bytes[k] == b'u' {
                    if let Some(rel_end) = src[k..].find('\'') {
                        i = k + rel_end + 1;
                        out.push_str("' '");
                        continue;
                    }
                } else if k + 1 < len && bytes[k + 1] == b'\'' {
                    i = k + 2;
                    out.push_str("' '");
                    continue;
                }
            } else if q + 1 < len {
                let ch = src[q + 1..].chars().next().unwrap();
                let after = q + 1 + ch.len_utf8();
                if after < len && bytes[after] == b'\'' {
                    i = after + 1;
                    out.push_str("' '");
                    continue;
                }
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn normalize_param_type(raw: &str) -> String {
    let mut s = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some(rest) = s.strip_prefix("&'") {
        if let Some((_, after_lt)) = rest.split_once(' ') {
            s = format!("&{after_lt}");
        }
    }
    if let Some(rest) = s.strip_prefix("&mut ") {
        s = format!("&{}", rest.trim_start());
    }
    s.replace(" < ", "<")
        .replace(" <", "<")
        .replace("< ", "<")
        .replace(" >", ">")
        .replace("& ", "&")
}

fn is_forbidden_bare_type(norm_ty: &str) -> bool {
    const FORBIDDEN_EXACT: &[&str] = &[
        "String",
        "&str",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "f32",
        "f64",
        "bool",
        "Vec<u8>",
        "&[u8]",
        "&Path",
        "PathBuf",
        "&std::path::Path",
        "std::path::PathBuf",
    ];
    FORBIDDEN_EXACT.contains(&norm_ty)
        || norm_ty.starts_with("[u8;")
        || norm_ty.starts_with("&[u8;")
}

fn is_excluded_trait_impl_header(header: &str) -> bool {
    header.contains("fmt::Debug")
        || header.contains("fmt::Display")
        || header.contains("serde::Serialize")
        || header.contains("serde::Deserialize")
        || header.contains("impl Debug for")
        || header.contains("impl Display for")
        || header.contains("impl Serialize for")
        || header.contains("impl<'de> Deserialize")
        || header.contains("impl Deserialize for")
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[test]
fn spacetime_backend_enforces_zero_untyped_primitive_parameters() {
    let root = workspace_root();
    let files = [
        "crates/mycelium-ui/src/fabric/port.rs",
        "crates/mycelium-ui/src/fabric/authz.rs",
        "crates/mycelium-ui/src/fabric/session_gate.rs",
        "crates/mycelium-ui/src/fabric/recovery.rs",
        "crates/mycelium-ui/src/fabric/custody_iblt.rs",
        "crates/mycelium-ui/src/fabric/kernel.rs",
        "crates/mycelium-ui/src/fabric/mesh.rs",
        "crates/mycelium-ui/src/fabric/client_server.rs",
        "crates/mycelium-ui/src/fabric/trace.rs",
    ];
    let mut violations = Vec::new();
    for rel in files {
        let src = fs::read_to_string(root.join(rel)).unwrap();
        let (prod_lines, _) = split_prod_and_inline_test_lines(&src);
        let prod: String = src.lines().take(prod_lines).collect::<Vec<_>>().join("\n");
        let clean = strip_comments_and_strings(&prod);
        let bytes = clean.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        let mut brace_depth = 0usize;
        let mut skip_impl_depth: Option<usize> = None;
        let mut scanned_fns = 0usize;

        while i < len {
            let b = bytes[i];
            if b == b'{' {
                brace_depth += 1;
                i += 1;
                continue;
            }
            if b == b'}' {
                if skip_impl_depth == Some(brace_depth) {
                    skip_impl_depth = None;
                }
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            if skip_impl_depth.is_some() {
                i += 1;
                continue;
            }
            // Detect excluded trait `impl ... {`
            if clean[i..].starts_with("impl")
                && (i == 0 || !is_ident_char(bytes[i - 1]))
                && i + 4 < len
                && !is_ident_char(bytes[i + 4])
            {
                if let Some(rel_brace) = clean[i..].find('{') {
                    let header = &clean[i..i + rel_brace];
                    if is_excluded_trait_impl_header(header) {
                        skip_impl_depth = Some(brace_depth + 1);
                        brace_depth += 1;
                        i += rel_brace + 1;
                        continue;
                    }
                }
            }
            // Detect `fn <name>`
            if clean[i..].starts_with("fn")
                && (i == 0 || !is_ident_char(bytes[i - 1]))
                && i + 2 < len
                && bytes[i + 2].is_ascii_whitespace()
            {
                let mut j = i + 2;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let name_start = j;
                while j < len && is_ident_char(bytes[j]) {
                    j += 1;
                }
                let fn_name = &clean[name_start..j];
                if !fn_name.is_empty() {
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'<' {
                        let mut ang = 1usize;
                        j += 1;
                        while j < len && ang > 0 {
                            if bytes[j] == b'<' {
                                ang += 1;
                            } else if bytes[j] == b'>' && bytes[j - 1] != b'-' {
                                ang -= 1;
                            }
                            j += 1;
                        }
                        while j < len && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                    }
                    if j < len && bytes[j] == b'(' {
                        let mut par = 1usize;
                        j += 1;
                        let p_start = j;
                        while j < len && par > 0 {
                            if bytes[j] == b'(' {
                                par += 1;
                            } else if bytes[j] == b')' {
                                par -= 1;
                            }
                            j += 1;
                        }
                        let params_raw = &clean[p_start..j - 1];
                        scanned_fns += 1;
                        let mut depth = 0usize;
                        let mut seg_start = 0usize;
                        let pb = params_raw.as_bytes();
                        for k in 0..=pb.len() {
                            let at_end = k == pb.len();
                            if !at_end {
                                match pb[k] {
                                    b'(' | b'[' | b'<' => depth += 1,
                                    b')' | b']' => depth = depth.saturating_sub(1),
                                    b'>' if k == 0 || pb[k - 1] != b'-' => {
                                        depth = depth.saturating_sub(1);
                                    }
                                    _ => {}
                                }
                            }
                            if at_end || (pb[k] == b',' && depth == 0) {
                                let part = params_raw[seg_start..k].trim();
                                seg_start = k + 1;
                                if let Some((_, ty_raw)) = part.split_once(':') {
                                    let norm_ty = normalize_param_type(ty_raw);
                                    if is_forbidden_bare_type(&norm_ty) {
                                        violations.push(format!(
                                            "{rel}: fn `{fn_name}` has untyped primitive param `{part}` (normalized `{norm_ty}`)"
                                        ));
                                    }
                                }
                            }
                        }
                        i = j;
                        continue;
                    }
                }
            }
            i += 1;
        }
        assert!(scanned_fns > 0, "expected to scan functions in {rel}");
    }
    assert!(
        violations.is_empty(),
        "SpacetimeBackend fabric modules must not accept untyped primitive parameters:\n{}",
        violations.join("\n")
    );
}

#[test]
fn scope_ratchet_manager_enforces_distinct_typed_key_domains() {
    use core::any::TypeId;
    use mycelium_caps::{
        CapsError, DerivedEpochSecret, DeterministicScopeSeed, EpochTag8, LocalScopeUnwrapKey,
        PreimageAnchor24, PreimageMasterSeedBytes, RATCHET_NONCE_BYTES, ScopeRatchetManager,
        SignedScopeEpochCommit, compute_device_scope_preimage_anchor,
        derive_device_scope_preimage_at,
    };

    // Distinct nominal domain types enforced by the Rust type checker.
    assert_ne!(
        TypeId::of::<DeterministicScopeSeed>(),
        TypeId::of::<DerivedEpochSecret>()
    );
    assert_ne!(
        TypeId::of::<PreimageMasterSeedBytes>(),
        TypeId::of::<DeterministicScopeSeed>()
    );
    assert_ne!(
        TypeId::of::<PreimageMasterSeedBytes>(),
        TypeId::of::<DerivedEpochSecret>()
    );
    assert_ne!(TypeId::of::<PreimageAnchor24>(), TypeId::of::<[u8; 24]>());
    assert_ne!(TypeId::of::<EpochTag8>(), TypeId::of::<[u8; 8]>());

    // Compile-time exact function-pointer type assertions on `ScopeRatchetManager` and preimage helpers.
    type CurEpochFn = fn(&ScopeRatchetManager, &[u8; 32]) -> Option<(u64, EpochTag8)>;
    type InitDetScopeFn =
        fn(&mut ScopeRatchetManager, [u8; 32], &DeterministicScopeSeed, Vec<[u8; 32]>) -> EpochTag8;
    let _set_seed: fn(&mut ScopeRatchetManager, PreimageMasterSeedBytes) =
        ScopeRatchetManager::set_local_preimage_seed;
    let _reg_anchor: fn(&mut ScopeRatchetManager, [u8; 32], EpochTag8, [u8; 32], PreimageAnchor24) =
        ScopeRatchetManager::register_device_preimage_anchor;
    let _cur_epoch: CurEpochFn = ScopeRatchetManager::current_epoch;
    let _cur_secret: fn(&ScopeRatchetManager, &[u8; 32]) -> Option<DerivedEpochSecret> =
        ScopeRatchetManager::current_epoch_secret;
    let _init_det: InitDetScopeFn = ScopeRatchetManager::init_deterministic_scope;
    let _grant_det: fn(
        &mut ScopeRatchetManager,
        [u8; 32],
        &DeterministicScopeSeed,
        [u8; 32],
    ) -> EpochTag8 = ScopeRatchetManager::grant_deterministic_writer;
    let _admit_pq: for<'a, 'b, 'c, 'd> fn(
        &'a mut ScopeRatchetManager,
        &'b SignedScopeEpochCommit,
        &'c LocalScopeUnwrapKey<'d>,
    ) -> Result<EpochTag8, CapsError> = ScopeRatchetManager::admit_pq_epoch_commit;
    let _comp_anchor: fn(&PreimageMasterSeedBytes, &[u8; 32], EpochTag8) -> PreimageAnchor24 =
        compute_device_scope_preimage_anchor;
    let _derive_preimage: fn(
        &PreimageMasterSeedBytes,
        &[u8; 32],
        EpochTag8,
        u64,
    ) -> [u8; RATCHET_NONCE_BYTES] = derive_device_scope_preimage_at;
}

#[test]
fn all_six_shipping_manifests_share_identical_version() {
    let root = workspace_root();

    // 1. Root `Cargo.toml` (`[workspace.package].version`)
    let root_toml: toml::Value =
        toml::from_str(&fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
    let root_ver = root_toml["workspace"]["package"]["version"]
        .as_str()
        .expect("Cargo.toml [workspace.package].version");
    assert!(!root_ver.is_empty());

    // 2. `apps/desktop/Cargo.toml` (`[package].version`)
    let desktop_toml: toml::Value =
        toml::from_str(&fs::read_to_string(root.join("apps/desktop/Cargo.toml")).unwrap()).unwrap();
    let desktop_cargo_ver = desktop_toml["package"]["version"]
        .as_str()
        .expect("apps/desktop/Cargo.toml [package].version");
    assert_eq!(desktop_cargo_ver, root_ver, "apps/desktop/Cargo.toml version mismatch");

    // 3. `apps/desktop/tauri.conf.json` (`"version"`)
    let tauri_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("apps/desktop/tauri.conf.json")).unwrap())
            .unwrap();
    let tauri_ver = tauri_json["version"]
        .as_str()
        .expect("apps/desktop/tauri.conf.json version");
    assert_eq!(tauri_ver, root_ver, "apps/desktop/tauri.conf.json version mismatch");

    // 4. `apps/android/app/build.gradle.kts` (`versionName = "..."`)
    let gradle_kts = fs::read_to_string(root.join("apps/android/app/build.gradle.kts")).unwrap();
    let android_ver = gradle_kts
        .lines()
        .find_map(|line| {
            let rest = line.trim().strip_prefix("versionName")?;
            let quoted = rest.trim().strip_prefix('=')?.trim();
            quoted.strip_prefix('"')?.strip_suffix('"')
        })
        .expect("apps/android/app/build.gradle.kts versionName");
    assert_eq!(android_ver, root_ver, "apps/android/app/build.gradle.kts versionName mismatch");

    // 5. `apps/apple/project.yml` (`MARKETING_VERSION: "..."`)
    let apple_yml = fs::read_to_string(root.join("apps/apple/project.yml")).unwrap();
    let apple_ver = apple_yml
        .lines()
        .find_map(|line| {
            let rest = line.trim().strip_prefix("MARKETING_VERSION:")?.trim();
            rest.strip_prefix('"')?.strip_suffix('"')
        })
        .expect("apps/apple/project.yml MARKETING_VERSION");
    assert_eq!(apple_ver, root_ver, "apps/apple/project.yml MARKETING_VERSION mismatch");

    // 6. `scripts/ci/package-installers.sh` (`VERSION="${VERSION:-...}"` & `ANDROID_VERSION="${ANDROID_VERSION:-...}"`)
    let pkg_sh = fs::read_to_string(root.join("scripts/ci/package-installers.sh")).unwrap();
    let sh_ver = pkg_sh
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("VERSION=\"${VERSION:-")?
                .strip_suffix("}\"")
        })
        .expect("scripts/ci/package-installers.sh VERSION fallback");
    let sh_android_ver = pkg_sh
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("ANDROID_VERSION=\"${ANDROID_VERSION:-")?
                .strip_suffix("}\"")
        })
        .expect("scripts/ci/package-installers.sh ANDROID_VERSION fallback");
    assert_eq!(sh_ver, root_ver, "scripts/ci/package-installers.sh VERSION mismatch");
    assert_eq!(
        sh_android_ver, root_ver,
        "scripts/ci/package-installers.sh ANDROID_VERSION mismatch"
    );
}

fn split_prod_and_inline_test_lines(src: &str) -> (usize, usize) {
    let lines: Vec<&str> = src.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("#[cfg(test)]") {
            if trimmed.contains("mod tests") {
                return (idx, lines.len() - idx);
            }
            for look in lines.iter().skip(idx + 1).take(5) {
                if look.contains("mod tests") {
                    return (idx, lines.len() - idx);
                }
            }
        }
    }
    (lines.len(), 0)
}

#[test]
fn spacetime_backend_maintains_at_least_two_to_one_test_to_code_ratio() {
    let root = workspace_root();
    let backend_prod_files = [
        "crates/mycelium-ui/src/fabric/mod.rs",
        "crates/mycelium-ui/src/fabric/types.rs",
        "crates/mycelium-ui/src/fabric/trace.rs",
        "crates/mycelium-ui/src/fabric/port.rs",
        "crates/mycelium-ui/src/fabric/authz.rs",
        "crates/mycelium-ui/src/fabric/session_gate.rs",
        "crates/mycelium-ui/src/fabric/recovery.rs",
        "crates/mycelium-ui/src/fabric/custody_iblt.rs",
        "crates/mycelium-ui/src/fabric/kernel.rs",
        "crates/mycelium-ui/src/fabric/mesh.rs",
        "crates/mycelium-ui/src/fabric/client_server.rs",
        "crates/mycelium-ui/src/fabric/transfer.rs",
        "crates/mycelium-ui/src/transport/mod.rs",
        "crates/mycelium-ui/src/transport/endpoints.rs",
        "crates/mycelium-ui/src/transport/arq_io.rs",
        "crates/mycelium-ui/src/transport/handshake.rs",
        "crates/mycelium-ui/src/transport/relay_bgp.rs",
        "crates/mycelium-ui/src/transport/airshare_wire.rs",
        "crates/mycelium-ui/src/transport_port.rs",
        "crates/mycelium-ui/src/net_chaos.rs",
        "crates/mycelium-ui/src/mycblob.rs",
        "crates/mycelium-ui/src/constellation.rs",
        "crates/mycelium-ui/src/apk_updater.rs",
        "crates/mycelium-caps/src/scope_ratchet.rs",
        "crates/mycelium-data/src/spacetime_capsule.rs",
        "crates/mycelium-data/src/algebraic_consensus.rs",
    ];

    let mut fabric_prod_loc = 0usize;
    let mut fabric_inline_test_loc = 0usize;
    let mut backend_prod_loc = 0usize;
    let mut backend_inline_test_loc = 0usize;

    for rel in backend_prod_files {
        let src = fs::read_to_string(root.join(rel)).unwrap();
        let (prod, inline_test) = split_prod_and_inline_test_lines(&src);
        backend_prod_loc += prod;
        backend_inline_test_loc += inline_test;
        if rel.contains("/fabric/") {
            fabric_prod_loc += prod;
            fabric_inline_test_loc += inline_test;
        }
    }

    let fabric_integration_suites = [
        "crates/mycelium-ui/tests/fabric_typestate_and_vault.rs",
        "crates/mycelium-ui/tests/fabric_osc_custody_and_iblt.rs",
        "crates/mycelium-ui/tests/fabric_apk_dht_and_trace.rs",
        "crates/mycelium-ui/tests/fabric_engine_parity_and_chaos.rs",
        "crates/mycelium-ui/tests/two_engine_replaceability_e2e.rs",
        "crates/mycelium-ui/tests/unified_groups_local_airshare.rs",
        "crates/mycelium-ui/tests/heterogeneous_2000_peer_scaling.rs",
    ];
    let fabric_int_loc: usize = fabric_integration_suites
        .iter()
        .map(|rel| fs::read_to_string(root.join(rel)).unwrap().lines().count())
        .sum();

    let mut all_ui_test_files = Vec::new();
    collect_rs_files(&root.join("crates/mycelium-ui/tests"), &mut all_ui_test_files);
    let ui_int_loc: usize = all_ui_test_files
        .iter()
        .map(|p| fs::read_to_string(p).unwrap().lines().count())
        .sum();

    let lower_seam_suites = [
        "crates/mycelium-crypto/tests/crypto_seams.rs",
        "crates/mycelium-wire/tests/wire_seams.rs",
        "crates/mycelium-vault/tests/vault_seams.rs",
        "crates/mycelium-nat/tests/nat_seams.rs",
        "crates/mycelium-dht/tests/dht_seams.rs",
        "crates/mycelium-trust/tests/trust_seams.rs",
        "crates/mycelium-bgp/tests/bgp_seams.rs",
        "crates/mycelium-netstack/tests/netstack_seams.rs",
    ];
    let lower_seam_loc: usize = lower_seam_suites
        .iter()
        .map(|rel| fs::read_to_string(root.join(rel)).unwrap().lines().count())
        .sum();

    let fabric_total_test_loc = fabric_inline_test_loc + fabric_int_loc;
    let backend_core_test_loc = backend_inline_test_loc + ui_int_loc;
    let backend_full_test_loc = backend_core_test_loc + lower_seam_loc;

    assert!(
        fabric_total_test_loc >= 2 * fabric_prod_loc,
        "fabric test:code ratio below 2:1 (test={fabric_total_test_loc}, prod={fabric_prod_loc}, ratio={:.3}:1)",
        fabric_total_test_loc as f64 / fabric_prod_loc as f64
    );
    assert!(
        backend_core_test_loc >= 2 * backend_prod_loc,
        "Spacetime Backend core test:code ratio below 2:1 (test={backend_core_test_loc}, prod={backend_prod_loc}, ratio={:.3}:1)",
        backend_core_test_loc as f64 / backend_prod_loc as f64
    );
    assert!(
        backend_full_test_loc >= 2 * backend_prod_loc,
        "Spacetime Backend full test:code ratio below 2:1 (test={backend_full_test_loc}, prod={backend_prod_loc}, ratio={:.3}:1)",
        backend_full_test_loc as f64 / backend_prod_loc as f64
    );
}

#[test]
fn mycelium_ui_modules_respect_per_file_prod_loc_ceiling() {
    const MAX_PROD_LOC_PER_FILE: usize = 4_800;
    let root = workspace_root();
    let mut files = vec![
        root.join("crates/mycelium-ui/src/runtime.rs"),
        root.join("crates/mycelium-ui/src/lifecycle.rs"),
    ];
    for dir in [
        "crates/mycelium-ui/src/transport",
        "crates/mycelium-ui/src/fabric",
        "crates/mycelium-ui/src/domain",
        "crates/mycelium-ui/src/ipc",
    ] {
        collect_rs_files(&root.join(dir), &mut files);
    }
    files.sort();
    assert!(
        files.len() >= 42,
        "expected >=42 decomposed mycelium-ui source files, found {}",
        files.len()
    );
    let mut violations = Vec::new();
    for path in &files {
        let src = fs::read_to_string(path).unwrap();
        let (prod_loc, _) = split_prod_and_inline_test_lines(&src);
        if prod_loc > MAX_PROD_LOC_PER_FILE {
            violations.push(format!(
                "{}: {prod_loc} prod LOC exceeds ceiling {MAX_PROD_LOC_PER_FILE}",
                path.display()
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "God-file regression detected (per-file prod LOC ceiling {MAX_PROD_LOC_PER_FILE}):\n{}",
        violations.join("\n")
    );
}
