// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 6 Capability-Sandboxed Wasmtime Runtime for Mycelium (`mycelium-wasm`).

pub mod error;
pub mod host;
pub mod manifest;
pub mod tariffs;
pub mod verified_wasm;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use error::WasmError;
pub use host::{
    AOT_MAC_DOMAIN, AppletHost, AppletStoreState, AppletTurnOutcome, AppletTurnResources,
    CompiledArtifact, EPOCH_DEADLINE_TICKS, EPOCH_TICK_MS, GossipPublishRecord,
    MAX_APPLET_BLOB_HANDLES, MAX_APPLET_PUBLISHED_GOSSIP, MAX_APPLET_UI_DIFFS,
    MAX_EPOCH_DEADLINE_MS, MAX_POOL_INSTANCES, MAX_REGISTERED_APPLETS, MAX_TABLE_SLOTS,
    PrecompiledAotArtifact, StaticKeyLookup, VerifiedBlobHandle, is_valid_pool_params,
    resolve_rel_attr_tag,
};
pub use manifest::{
    APPLET_BUNDLE_SIG_CTX, AppletCapabilities, FORBIDDEN_AMBIENT_KEYS, MAX_APPLET_MEMORY_MIB,
    MIN_APPLET_MEMORY_MIB, SignedAppletBundle, VerifiedAppletPackage, WASM_BAO_CHUNK_LOG,
    check_manifest_key_zero_wasi, compute_wasm_bao_root, decode_hex_32, encode_hex_32,
    is_forbidden_ambient_key, is_forbidden_ambient_key_bytes, is_valid_memory_mib,
    validate_memory_mib,
};
pub use tariffs::{
    MAX_HOST_CALLS_PER_TURN, MAX_HOST_IO_BYTES, MAX_UI_VIEWMODEL_DIFF_BYTES, MIN_HOST_CALL_TARIFF,
    TURN_FUEL_BUDGET, deduct_caller_fuel, deduct_caller_fuel_opt, detect_forbidden_ui_markup,
    is_safe_ui_diff_scalar, linear_tariff_opt, tariff_blake3, tariff_gossip_pub, tariff_mem_copy,
    tariff_rel_read, tariff_ui_diff, validate_ui_diff_bytes_scalar, validate_ui_viewmodel_diff,
};
pub use verified_wasm::{
    HostCallIoPermit, HostCallKind, HostCallReject, HostRegistrationDecision,
    VerifiedAppletBundleWitness, VerifiedAppletHostMachine, VerifiedTurnFuelMachine,
    admit_applet_package_kernel, admit_pool_slot_kernel, checked_add_tariff_opt_kernel,
    compute_host_call_tariff_kernel, deduct_caller_fuel_opt_kernel, host_io_span_within_limit,
    is_valid_memory_mib_kernel, is_valid_pool_params_kernel, linear_tariff_opt_kernel,
    package_gate_passes_kernel, scoped_host_call_authorized_kernel, tariff_blake3_opt_kernel,
    tariff_gossip_pub_opt_kernel, tariff_mem_copy_opt_kernel, tariff_rel_read_opt_kernel,
    tariff_ui_diff_opt_kernel, ui_diff_len_within_limit,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_pre_exec_fuel_tariffs_monotone_and_no_overflow() {
        // Unbounded `nat` monotonicity is proven deductively in `src/verified_wasm.rs`;
        // Kani checks bounded scalar execution + exact `u64` overflow cutoffs without bit-blasting 128-bit multipliers.
        let a = u64::from(kani::any::<u16>());
        let b = u64::from(kani::any::<u16>());
        kani::assume(a <= b);
        let m_a = linear_tariff_opt(a, 2, MIN_HOST_CALL_TARIFF).unwrap();
        let m_b = linear_tariff_opt(b, 2, MIN_HOST_CALL_TARIFF).unwrap();
        assert!(m_a >= MIN_HOST_CALL_TARIFF && m_a <= m_b && m_a == 50 + (a << 1));
        let bl_a = linear_tariff_opt(a, 6, 200).unwrap();
        let bl_b = linear_tariff_opt(b, 6, 200).unwrap();
        assert!(bl_a >= MIN_HOST_CALL_TARIFF && bl_a <= bl_b);
        let cr_a = linear_tariff_opt(a, 25, 500).unwrap();
        let cr_b = linear_tariff_opt(b, 25, 500).unwrap();
        assert!(cr_a >= MIN_HOST_CALL_TARIFF && cr_a <= cr_b);
        let gp_a = linear_tariff_opt(a, 4, 300).unwrap();
        let gp_b = linear_tariff_opt(b, 4, 300).unwrap();
        assert!(gp_a >= MIN_HOST_CALL_TARIFF && gp_a <= gp_b && gp_a == 300 + (a << 2));
        let ui_a = linear_tariff_opt(a, 4, 250).unwrap();
        let ui_b = linear_tariff_opt(b, 4, 250).unwrap();
        assert!(ui_a >= MIN_HOST_CALL_TARIFF && ui_a <= ui_b && ui_a == 250 + (a << 2));
        const OVERFLOW_VECTORS_VERIFIED: bool = {
            linear_tariff_opt(u64::MAX, 2, MIN_HOST_CALL_TARIFF).is_none()
                && linear_tariff_opt(u64::MAX, 6, 200).is_none()
                && linear_tariff_opt(u64::MAX, 25, 500).is_none()
                && linear_tariff_opt(u64::MAX, 4, 300).is_none()
                && linear_tariff_opt(u64::MAX, 4, 250).is_none()
        };
        assert!(OVERFLOW_VECTORS_VERIFIED);
        let fuel: u64 = kani::any();
        let tariff: u64 = kani::any();
        let ded = deduct_caller_fuel_opt(fuel, tariff);
        if fuel >= tariff {
            assert_eq!(ded, Some(fuel - tariff));
        } else {
            assert!(ded.is_none());
        }
        kani::cover!(a < b && ded.is_some());
        kani::cover!(ded.is_none());
    }
    #[kani::proof]
    fn prove_applet_memory_and_pool_bounds_16_to_64_mib() {
        let mem_mib: u32 = kani::any();
        let mem_ok = is_valid_memory_mib(mem_mib);
        assert_eq!(mem_ok, (16..=64).contains(&mem_mib));
        let active: u32 = kani::any();
        let table_slots: usize = kani::any();
        let deadline_ms: u64 = kani::any();
        let pool_ok = is_valid_pool_params(active, mem_mib, table_slots, deadline_ms);
        assert_eq!(pool_ok, active <= 32 && mem_ok && table_slots <= 4_096 && deadline_ms <= 50);
        kani::cover!(pool_ok);
        kani::cover!(!pool_ok && active > 32);
        kani::cover!(!mem_ok);
    }
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_zero_wasi_manifest_gate_rejects_ambient_authority() {
        const AMBIENT_KEYS_TABLE_VERIFIED: bool = {
            is_forbidden_ambient_key("wasi")
                && is_forbidden_ambient_key("WASI")
                && is_forbidden_ambient_key("wasi_snapshot_preview1")
                && is_forbidden_ambient_key("filesystem")
                && is_forbidden_ambient_key("sockets")
                && is_forbidden_ambient_key("env")
                && is_forbidden_ambient_key("clocks")
                && is_forbidden_ambient_key("subprocesses")
                && !is_forbidden_ambient_key("allowed_rel_attrs")
                && !is_forbidden_ambient_key("allowed_bao_roots_hex")
                && !is_forbidden_ambient_key("allowed_gossip_subtopics")
                && !is_forbidden_ambient_key("allow_ui_viewmodel_diff")
        };
        assert!(AMBIENT_KEYS_TABLE_VERIFIED);
        let b: [u8; 4] = kani::any();
        kani::assume(b[0].is_ascii_alphabetic());
        kani::assume(b[1].is_ascii_alphabetic());
        kani::assume(b[2].is_ascii_alphabetic());
        kani::assume(b[3].is_ascii_alphabetic());
        let is_wasi = b.eq_ignore_ascii_case(b"wasi");
        let is_env_x = b.eq_ignore_ascii_case(b"envx");
        if is_wasi { assert!(is_forbidden_ambient_key_bytes(&b)); }
        kani::cover!(is_wasi);
        kani::cover!(!is_wasi && !is_env_x && !is_forbidden_ambient_key_bytes(&b));
    }
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_ui_viewmodel_diff_rejects_script_injection() {
        let buf: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 7);
        let slice = &buf[..len];
        let res = is_safe_ui_diff_scalar(slice);
        if len == 7 && slice[..7].eq_ignore_ascii_case(b"<script") { assert!(res.is_err()); }
        if len == 7 && slice[..7].eq_ignore_ascii_case(b"<iframe") { assert!(res.is_err()); }
        const DETERMINISTIC_INJECTION_VECTORS: bool = {
            is_safe_ui_diff_scalar(b"<script>").is_err() && is_safe_ui_diff_scalar(b"javascript:x").is_err()
                && is_safe_ui_diff_scalar(b"<iframe src=a>").is_err() && is_safe_ui_diff_scalar(b"onclick=1").is_err()
                && is_safe_ui_diff_scalar(b"{\"on\":\"ok\"}").is_ok()
        };
        assert!(DETERMINISTIC_INJECTION_VECTORS);
        kani::cover!(res.is_ok());
        kani::cover!(res.is_err());
    }
    #[kani::proof]
    fn prove_ui_diff_size_bound_32kib() {
        let len: usize = kani::any();
        kani::assume(len <= MAX_UI_VIEWMODEL_DIFF_BYTES + 128);
        assert_eq!(len > MAX_UI_VIEWMODEL_DIFF_BYTES, len > 32 * 1024);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};
    use mycelium_caps::{
        CapChainProof, CapControlLog, CapGrant, CapRevoke, PeerRootId, RIGHT_READ, RIGHT_RESHARE,
        RIGHT_WRITE, derive_resource_id,
    };
    use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2, SuiteId, substrate_for_suite};
    use mycelium_data::{
        AttrTag, REL_LATTICE_LWW_HLC, RelWireFact, SpacetimeRelStore, VerifiedBlobStore,
    };
    use wasm_encoder::{
        CodeSection, ConstExpr, DataSection, EntityType, ExportKind, ExportSection, Function,
        FunctionSection, ImportSection, Instruction, MemorySection, MemoryType, Module as WasmModule,
        TypeSection, ValType,
    };
    use super::*;
    fn make_suite01_author(tag: u8) -> (Vec<u8>, Vec<u8>) {
        let seed = core::array::from_fn(|i| match i {
            0 => tag,
            1 => tag.wrapping_mul(19), 63 => tag.wrapping_add(5),
            _ => 0,
        });
        let (vk, sk) = Suite01Frodo1344SlhSha2.sig_keygen(&seed).unwrap();
        (vk, sk.to_vec())
    }
    fn make_cap_peer(tag: u8) -> (PeerRootId, u8, Vec<u8>, Vec<u8>) {
        let seed = core::array::from_fn(|i| match i { 0 => tag, 2 => tag.wrapping_mul(23), _ => 0 });
        let suite = SuiteId::MlKem1024MlDsa87.as_byte();
        let (vk, sk) = substrate_for_suite(suite).unwrap().sig_keygen(&seed).unwrap();
        (*blake3::hash(&vk).as_bytes(), suite, vk, sk.to_vec())
    }
    fn valid_manifest_toml(bao_hex: &str, allow_ui: bool) -> String {
        format!(
            "applet_id = \"org.mycelium.room-widget\"\nname = \"Room Widget\"\nversion = \"0.1.0\"\n\
             memory_mib = 16\nallowed_rel_attrs = [\"42\"]\nallowed_bao_roots_hex = [\"{bao_hex}\"]\n\
             allowed_gossip_subtopics = [\"room/jam\"]\nallow_ui_viewmodel_diff = {allow_ui}\n"
        )
    }
    fn build_simple_wasm(import: Option<(&str, &str, &[ValType])>, insns: &[Instruction<'_>], data_at0: Option<&[u8]>) -> Vec<u8> {
        let mut m = WasmModule::new();
        let mut types = TypeSection::new();
        if let Some((_, _, params)) = import {
            types.ty().function(params.to_vec(), [ValType::I32]);
            types.ty().function([], [ValType::I32]);
        } else {
            types.ty().function([], [ValType::I32]);
        }
        m.section(&types);
        if let Some((ns, name, _)) = import {
            let mut imports = ImportSection::new();
            imports.import(ns, name, EntityType::Function(0));
            m.section(&imports);
        }
        let mut funcs = FunctionSection::new();
        funcs.function(u32::from(import.is_some()));
        m.section(&funcs);
        if import.is_some() {
            let mut mems = MemorySection::new();
            mems.memory(MemoryType { minimum: 1, maximum: Some(4), memory64: false, shared: false, page_size_log2: None });
            m.section(&mems);
        }
        let mut exports = ExportSection::new();
        if import.is_some() { exports.export("memory", ExportKind::Memory, 0); }
        exports.export("run", ExportKind::Func, u32::from(import.is_some()));
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        for insn in insns {
            f.instruction(insn);
        }
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        if let Some(bytes) = data_at0 {
            let mut data = DataSection::new();
            data.active(0, &ConstExpr::i32_const(0), bytes.iter().copied());
            m.section(&data);
        }
        m.finish()
    }
    fn build_full_host_calls_wasm(container: &[u8], bao_root: &[u8; 32], bao_len: i32, topic: &[u8], gossip: &[u8], ui_json: &[u8]) -> Vec<u8> {
        let mut m = WasmModule::new();
        let mut types = TypeSection::new();
        for p in [
            vec![ValType::I32; 4],
            vec![ValType::I32, ValType::I64, ValType::I32, ValType::I32],
            vec![ValType::I32; 4],
            vec![ValType::I32; 2],
        ] {
            types.ty().function(p, [ValType::I32]);
        }
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut imports = ImportSection::new();
        for (idx, name) in ["rel_read_attr", "bao_read_verified", "gossip_publish", "emit_ui_diff"].into_iter().enumerate() {
            imports.import("myc", name, EntityType::Function(idx as u32));
        }
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(4);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType { minimum: 1, maximum: Some(4), memory64: false, shared: false, page_size_log2: None });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("run", ExportKind::Func, 4);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([(1, ValType::I32)]);
        for insn in [
            Instruction::I32Const(0), Instruction::I32Const(container.len() as i32), Instruction::I32Const(2048), Instruction::I32Const(4096), Instruction::Call(0), Instruction::LocalSet(0),
            Instruction::I32Const(128), Instruction::I64Const(0), Instruction::I32Const(bao_len), Instruction::I32Const(512), Instruction::Call(1), Instruction::Drop,
            Instruction::I32Const(160), Instruction::I32Const(topic.len() as i32), Instruction::I32Const(192), Instruction::I32Const(gossip.len() as i32), Instruction::Call(2), Instruction::Drop,
            Instruction::I32Const(1024), Instruction::I32Const(ui_json.len() as i32), Instruction::Call(3), Instruction::Drop,
            Instruction::LocalGet(0), Instruction::End,
        ] {
            f.instruction(&insn);
        }
        code.function(&f);
        m.section(&code);
        let mut data = DataSection::new();
        for (off, slice) in [(0, container), (128, bao_root.as_slice()), (160, topic), (192, gossip), (1024, ui_json)] {
            data.active(0, &ConstExpr::i32_const(off), slice.iter().copied());
        }
        m.section(&data);
        m.finish()
    }
    #[tokio::test]
    async fn manifest_zero_wasi_aot_and_ui_diff_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let (vk, sk) = make_suite01_author(1);
        let payload = b"hello-wasm";
        let wasm = build_simple_wasm(Some(("myc", "blake3_hash", &[ValType::I32, ValType::I32, ValType::I32])),
            &[Instruction::I32Const(0), Instruction::I32Const(payload.len() as i32), Instruction::I32Const(64), Instruction::Call(0)],
            Some(payload),
        );
        let toml = valid_manifest_toml(&encode_hex_32(&[0x11u8; 32]), true);
        assert_eq!(resolve_rel_attr_tag("42"), AttrTag(42));
        assert_eq!(resolve_rel_attr_tag("bio"), resolve_rel_attr_tag("bio"));
        assert!(matches!(
            AppletCapabilities::from_toml(
                &toml.replace("allowed_rel_attrs = [\"42\"]", "allowed_loro_containers = [\"bio\"]"),
            ),
            Err(WasmError::InvalidManifest(_))
        ));
        let bundle = SignedAppletBundle::sign_with_suite01(toml.clone(), wasm, vk.clone(), &sk).unwrap();
        assert_eq!(bundle.verify().unwrap().capabilities.memory_mib, 16);
        let mut b_wasm = bundle.clone();
        b_wasm.wasm_bytes[0] ^= 1;
        assert!(matches!(b_wasm.verify(), Err(WasmError::BaoRootMismatch { .. })));
        let mut b_sig = bundle.clone();
        b_sig.suite01_signature[10] ^= 1;
        assert!(matches!(b_sig.verify(), Err(WasmError::InvalidSuite01Signature)));
        for bad in ["wasi", "filesystem", "sockets", "env", "clocks", "subprocesses"] {
            assert!(matches!(AppletCapabilities::from_toml(&format!("{toml}\n[{bad}]\nenabled = true\n")), Err(WasmError::AmbientAuthorityForbidden(_))));
        }
        for bad_mem in [0u32, 15, 65] {
            assert!(matches!(AppletCapabilities::from_toml(&toml.replace("memory_mib = 16", &format!("memory_mib = {bad_mem}"))), Err(WasmError::MemoryLimitOutOfBounds { .. })));
        }
        let host = AppletHost::new().unwrap();
        let art = host.verify_and_precompile_aot(&bundle).await.unwrap();
        assert!(host.verify_aot_artifact_mac(&art) && host.is_registered(&art.wasm_bao_root));
        let mut bad_art = art.clone();
        bad_art.cwasm_bytes[0] ^= 0xFF;
        assert!(!host.verify_aot_artifact_mac(&bad_art));
        let wasi_wasm = build_simple_wasm(Some(("wasi_snapshot_preview1", "random_get", &[ValType::I32, ValType::I32])), &[Instruction::I32Const(0)], None);
        let wasi_b = SignedAppletBundle::sign_with_suite01(toml, wasi_wasm, vk, &sk).unwrap();
        assert!(matches!(host.verify_and_precompile_aot(&wasi_b).await, Err(WasmError::AmbientAuthorityForbidden(_))));
        assert!(validate_ui_viewmodel_diff(br#"{"title":"Cozy Room","count":3}"#).is_ok());
        for evil in [br#"{"html":"<script>alert(1)</script>"}"#.as_slice(), br#"{"href":"javascript:alert(1)"}"#, br#"{"btn":"<img src=x onerror=alert(1)>"}"#] {
            assert!(matches!(validate_ui_viewmodel_diff(evil), Err(WasmError::UiDiffForbiddenContent(_))));
        }
        let big = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_UI_VIEWMODEL_DIFF_BYTES));
        assert!(matches!(validate_ui_viewmodel_diff(big.as_bytes()), Err(WasmError::UiDiffTooLarge { .. })));
    }
    #[tokio::test]
    async fn sandboxed_host_calls_revocation_and_fuel_traps_e2e() {
        let host = AppletHost::new().unwrap();
        let (vk, sk) = make_suite01_author(3);
        let (alice, asuite, avk, ask) = make_cap_peer(20);
        let (bob, bsuite, bvk, bsk) = make_cap_peer(21);
        let (cathy, _, _, _) = make_cap_peer(22);
        let keys = BTreeMap::from([(alice, (asuite, avk)), (bob, (bsuite, bvk))]);
        let lookup_ref = |id: &PeerRootId| keys.get(id).cloned();
        let static_lookup: StaticKeyLookup = {
            let kc = keys.clone();
            Arc::new(move |id| kc.get(id).cloned())
        };
        let now = 1_700_000_000u64;
        let rid = derive_resource_id(&alice, &[0x02u8; 32]);
        let mut log = CapControlLog::new(rid, alice);
        let g_ab = CapGrant::issue_root(rid, alice, bob, RIGHT_READ | RIGHT_WRITE | RIGHT_RESHARE, 2, 1, now + 3600, asuite, &ask).unwrap();
        let _h_ab = log.append_grant(g_ab.clone(), &lookup_ref, now).unwrap();
        let g_bc = g_ab.delegate(cathy, RIGHT_READ | RIGHT_WRITE, 2, 1, now + 3600, now, bsuite, &bsk).unwrap();
        let h_bc = log.append_grant(g_bc.clone(), &lookup_ref, now).unwrap();
        let payload = b"cozy-p2p-msg";
        let b3_wasm = build_simple_wasm(Some(("myc", "blake3_hash", &[ValType::I32, ValType::I32, ValType::I32])),
            &[Instruction::I32Const(0), Instruction::I32Const(payload.len() as i32), Instruction::I32Const(64), Instruction::Call(0)],
            Some(payload));
        let b3_art = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(valid_manifest_toml(&encode_hex_32(&[0x33u8; 32]), false), b3_wasm, vk.clone(), &sk).unwrap()).await.unwrap();
        let log_arc = Arc::new(log);
        let out_b3 = host.invoke_turn(&b3_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![g_ab.clone()]), cap_log: Arc::clone(&log_arc),
            key_lookup: Arc::clone(&static_lookup),
            now_unix_s: now,
            room_doc: None,
            blob_store: None,
            blob_handles: HashMap::new(),
        }).unwrap();
        assert_eq!(out_b3.host_fuel_charged, tariff_mem_copy(12).unwrap() + tariff_blake3(12).unwrap());
        let mut rel_store = SpacetimeRelStore::new();
        rel_store.register_attr(AttrTag(42), REL_LATTICE_LWW_HLC);
        let entity_id = *blake3::hash(b"mycelia-jam-entity").as_bytes();
        let fact = RelWireFact::new_cbor(
            AttrTag(42),
            entity_id,
            1,
            vec![],
            &"Modular synth patch notes".to_string(),
        )
        .unwrap();
        let wire = fact.encode_wire().unwrap();
        assert_eq!(&wire[..4], b"MYR5");
        let decoded_fact = RelWireFact::decode_wire(&wire).unwrap();
        let apply = rel_store.apply_record(rid, entity_id, alice, now * 1_000, 0, false, 1, Some(decoded_fact));
        assert!(apply.accepted);
        let rel_handle = Arc::new(Mutex::new(rel_store));
        let mut bstore = VerifiedBlobStore::new();
        let (k_media, media_pt) = ([0x55u8; 32], b"verified-bao-audio-sample");
        let (bao_root, _) = bstore.put_media(&k_media, media_pt).unwrap();
        let bhandles = HashMap::from([(bao_root, VerifiedBlobHandle { k_media, total_plaintext_len: media_pt.len() as u64 })]);
        let bstore_arc = Arc::new(Mutex::new(bstore));
        let (ui_json, gossip_pt) = (br#"{"panel":"synth","bpm":124}"#, b"note-on:60");
        let toml = valid_manifest_toml(&encode_hex_32(&bao_root), true);
        let full_wasm = build_full_host_calls_wasm(b"42", &bao_root, media_pt.len() as i32, b"room/jam", gossip_pt, ui_json);
        let full_art = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(toml.clone(), full_wasm, vk.clone(), &sk).unwrap()).await.unwrap();
        let cathy_proof = CapChainProof::new(rid, alice, vec![g_ab.clone(), g_bc]);
        let out = host.invoke_turn(&full_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: cathy_proof.clone(), cap_log: Arc::clone(&log_arc), key_lookup: Arc::clone(&static_lookup), now_unix_s: now,
            room_doc: Some(Arc::clone(&rel_handle)), blob_store: Some(Arc::clone(&bstore_arc)), blob_handles: bhandles.clone(),
        }).unwrap();
        assert!(out.return_code > 0);
        assert_eq!(out.host_calls_executed, 5);
        assert_eq!(out.ui_diffs[0]["bpm"], 124);
        let mut rev_log = (*log_arc).clone();
        rev_log.append_revoke(CapRevoke::issue(rid, h_bc, bob, 2, now + 5, "revoked", bsuite, &bsk).unwrap(), &lookup_ref).unwrap();
        assert!(matches!(host.invoke_turn(&full_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: cathy_proof, cap_log: Arc::new(rev_log), key_lookup: Arc::clone(&static_lookup), now_unix_s: now + 5,
            room_doc: Some(Arc::clone(&rel_handle)), blob_store: Some(Arc::clone(&bstore_arc)), blob_handles: bhandles.clone(),
        }), Err(WasmError::CapabilityDenied(_))));
        let bad_c_wasm = build_full_host_calls_wasm(b"99", &bao_root, media_pt.len() as i32, b"room/jam", gossip_pt, ui_json);
        let bad_c_art = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(toml.clone(), bad_c_wasm, vk.clone(), &sk).unwrap()).await.unwrap();
        assert!(matches!(host.invoke_turn(&bad_c_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![g_ab.clone()]), cap_log: Arc::clone(&log_arc), key_lookup: Arc::clone(&static_lookup), now_unix_s: now,
            room_doc: Some(rel_handle), blob_store: Some(bstore_arc), blob_handles: bhandles,
        }), Err(WasmError::UnauthorizedRelAttr(ref a)) if a == "99"));
        let loop_wasm = build_simple_wasm(None, &[Instruction::Loop(wasm_encoder::BlockType::Empty), Instruction::Br(0), Instruction::End, Instruction::I32Const(0)], None);
        let loop_art = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(toml.clone(), loop_wasm, vk.clone(), &sk).unwrap()).await.unwrap();
        assert!(matches!(host.invoke_turn(&loop_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![g_ab.clone()]), cap_log: Arc::clone(&log_arc), key_lookup: Arc::clone(&static_lookup), now_unix_s: now,
            room_doc: None, blob_store: None, blob_handles: HashMap::new(),
        }), Err(WasmError::OutOfFuel { .. } | WasmError::EpochDeadlineExceeded)));
        let spam_wasm = build_simple_wasm(Some(("myc", "mem_copy_check", &[ValType::I32, ValType::I32])),
            &[Instruction::Loop(wasm_encoder::BlockType::Empty), Instruction::I32Const(0), Instruction::I32Const(1024), Instruction::Call(0), Instruction::Drop, Instruction::Br(0), Instruction::End, Instruction::I32Const(0)],
            None,
        );
        let spam_art = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(toml, spam_wasm, vk, &sk).unwrap()).await.unwrap();
        assert!(matches!(host.invoke_turn(&spam_art.wasm_bao_root, "run", AppletTurnResources {
            cap_proof: CapChainProof::new(rid, alice, vec![g_ab]), cap_log: log_arc, key_lookup: static_lookup, now_unix_s: now,
            room_doc: None, blob_store: None, blob_handles: HashMap::new(),
        }), Err(WasmError::OutOfFuel { .. })));
    }

    #[test]
    fn manifest_hex_parsing_and_strict_schema_rejection() {
        let digest: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(0x5A));
        let lower = encode_hex_32(&digest);
        assert_eq!(lower.len(), 64);
        assert_eq!(decode_hex_32(&lower).unwrap(), digest);
        let mixed_padded = format!("  {}\n", lower.to_ascii_uppercase());
        assert_eq!(decode_hex_32(&mixed_padded).unwrap(), digest);

        for invalid in [
            "",
            "deadbeef",
            &"aa".repeat(31),
            &"aa".repeat(33),
            &format!("{}zz", "aa".repeat(31)),
        ] {
            assert!(
                matches!(decode_hex_32(invalid), Err(WasmError::InvalidBaoRootHex(_))),
                "expected InvalidBaoRootHex for {invalid:?}"
            );
        }

        let clean_toml = valid_manifest_toml(&format!("  {}  ", lower.to_ascii_uppercase()), false);
        let caps = AppletCapabilities::from_toml(&clean_toml).unwrap();
        assert!(caps.parsed_bao_roots().unwrap().contains(&digest));
        let bad_root_toml = valid_manifest_toml(&format!("{}gg", "00".repeat(31)), false);
        assert!(matches!(
            AppletCapabilities::from_toml(&bad_root_toml),
            Err(WasmError::InvalidBaoRootHex(_))
        ));
    }
}
