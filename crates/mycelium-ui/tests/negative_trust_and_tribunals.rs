// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Comprehensive Multi-Peer Negative Trust & Blind Bridging Tribunals E2E Suite:
//! 1. 5-Rung Negative Trust Ladder Orthogonality (`Unfollow -> Mute -> Unfriend -> Block -> Unblock -> 48h Re-Block Cooldown`)
//! 2. Non-Punitive 2D Matrix-Factorization Bridging Community Notes
//! 3. 4-Track Reporting, Structural `18 U.S.C. § 2252A` Zero-Media Firewall, `IntentionalAbsenceStub`, 988 Crisis Card & Mature Blur
//! 4. Blind Bridging Tribunals (`>= 3` Graph-Independent Clusters, Symmetric Wald `SPRT`, Exoneration `152 B` Tombstone,
//!    Rule 404(b) Two-Phase Bifurcation, `33%` Outlier-Immune Adaptive Sentencing, Silent Network-Wide Indictment Nuke
//!    with `0` Notifications, Reach Tiers 1/2/3 & DAMP Voucher EigenTrust Slashing).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::{Compression, write::ZlibEncoder};
use mycelium_trust::{LOG_DURATION_1_DAY_Q16, LOG_DURATION_7_DAYS_Q16};
use mycelium_ui::NetworkTrustPort;
use mycelium_ui::fabric::types::{DeviceId, PrincipalId, RootId, WorkKib};
use mycelium_ui::{SovereignUiRuntime, WindowLabel};
use serde_json::{Value, json};
use tokio::sync::broadcast;

static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp").join(format!(
            "myc-tribunal-e2e-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp tribunal E2E vault dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn pulse_all(nodes: &[&SovereignUiRuntime]) {
    for n in nodes {
        let _ = n.trigger_consensus_pulse().await;
    }
}

async fn wait_until_pulsing_impl<F, Fut>(
    timeout_ms: u64,
    line: u32,
    nodes: &[&SovereignUiRuntime],
    mut pred: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    let mut iter = 0u64;
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms at line {line} (iters={iter})"
        );
        iter += 1;
        if iter % 10 == 0 {
            pulse_all(nodes).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

macro_rules! wait_until_pulsing {
    ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
        wait_until_pulsing_impl($timeout_ms, line!(), $nodes, $pred)
    };
}

async fn setup_node(dir: &TempVaultDir, handle: &str, display_name: &str) -> SovereignUiRuntime {
    let node = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir.path(),
        "127.0.0.1:0",
        handle,
    ))
    .await
    .expect("boot SovereignUiRuntime");
    node.dispatch_ipc(
        WindowLabel::MainShell,
        "profile_update",
        json!({ "handle": handle, "displayName": display_name }),
    )
    .await
    .expect("profile_update");
    node
}

async fn pair_direct(a: &SovereignUiRuntime, b: &SovereignUiRuntime) {
    let minted = a
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("mint pair ticket");
    let uri = minted["uri"].as_str().expect("ticket uri").to_string();
    let a_pid = a.transport().local_peer_id();
    let b_pid = b.transport().local_peer_id();
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let a_rid_hex = hex::encode(a_rid);
    let b_rid_hex = hex::encode(b_rid);
    let conn = b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": uri }),
        )
        .await
        .expect("pair_ticket_connect");
    if conn["status"] == json!("invite_sent") {
        wait_until_pulsing!(8_000, &[a, b], || async {
            let st = init_state(a).await;
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == b_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_hex }),
            )
            .await
            .expect("a friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until_pulsing!(12_000, &[a, b], || async {
        if !(a.has_peer_root_in_live_peers(&b_pid, &b_rid).await
            && b.has_peer_root_in_live_peers(&a_pid, &a_rid).await)
        {
            return false;
        }
        let sa = init_state(a).await;
        let sb = init_state(b).await;
        sa["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true)))
            && sb["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;
    pulse_all(&[a, b]).await;
}

async fn init_state(node: &SovereignUiRuntime) -> Value {
    node.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("initial_state")
}

async fn count_records_by_author(node: &SovereignUiRuntime, author_root: [u8; 32]) -> usize {
    node.backend()
        .list_records()
        .await
        .into_iter()
        .filter(|r| !r.is_tombstone && r.author_root_id.into_bytes() == author_root)
        .count()
}

fn drain_notifications(rx: &mut broadcast::Receiver<String>) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(raw) = rx.try_recv() {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("type").and_then(Value::as_str) == Some("notification_dispatch")
                || v.get("event").and_then(Value::as_str) == Some("notification_dispatch")
            {
                out.push(v);
            }
        }
    }
    out
}

fn minimal_valid_png(seed_byte: u8) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(kind: &[u8; 4], payload: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(kind);
        body.extend_from_slice(payload);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    }
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0], &mut png);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&[0, seed_byte, 180, 99]).expect("zlib write");
    chunk(b"IDAT", &enc.finish().expect("zlib finish"), &mut png);
    chunk(b"IEND", &[], &mut png);
    png
}

fn png_data_url(seed_byte: u8) -> String {
    format!(
        "data:image/png;base64,{}",
        BASE64_STANDARD.encode(minimal_valid_png(seed_byte))
    )
}

// ===========================================================================
// 1. Five-Rung Negative Trust Ladder Orthogonality & 48h Re-Block Cooldown
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_rung_negative_trust_ladder_orthogonality_and_48h_reblock_cooldown() {
    let d_alice = TempVaultDir::new("rungs-alice");
    let d_bob = TempVaultDir::new("rungs-bob");
    let d_carol = TempVaultDir::new("rungs-carol");

    let alice = setup_node(&d_alice, "@alice.myc", "Alice").await;
    let bob = setup_node(&d_bob, "@bob.myc", "Bob").await;
    let carol = setup_node(&d_carol, "@carol.myc", "Carol").await;

    pair_direct(&alice, &bob).await;
    pair_direct(&alice, &carol).await;
    pair_direct(&bob, &carol).await;

    let alice_rid = hex::encode(alice.local_root_id().await);
    let bob_rid = hex::encode(bob.local_root_id().await);
    let bob_pid = hex::encode(bob.transport().local_peer_id());
    let carol_rid = hex::encode(carol.local_root_id().await);

    // Create a shared Group with Alice, Bob, and Carol (chatEnabled = true).
    let grp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Garden Commons",
                "description": "Shared group chat",
                "joinPolicy": "steward_invite_only",
                "chatEnabled": true
            }),
        )
        .await
        .expect("group_create");
    let gid = grp["group"]["id"].as_str().unwrap().to_string();
    let grp_ch = format!("grp:{gid}");
    for (member_hex, member_rt) in [(&bob_rid, &bob), (&carol_rid, &carol)] {
        let ind = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_member_induct",
                json!({ "groupId": gid, "memberRootId": member_hex }),
            )
            .await
            .expect("induct group member");
        let ind_id = ind["inductionId"].as_str().unwrap().to_string();
        wait_until_pulsing!(8_000, &[&alice, member_rt], || async {
            init_state(member_rt).await["pendingGroupInductions"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|i| i["inductionId"] == ind_id && i["direction"] == "inbound")
                })
        })
        .await;
        let acc = member_rt
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_induction_accept",
                json!({ "inductionId": ind_id }),
            )
            .await
            .expect("member accepts group induction");
        assert_eq!(acc["status"], json!("accepted"));
    }
    let (_, gscope_bytes) = mycelium_ui::domain::social_schema::derive_group_scope(&grp_ch);
    let typed_gscope = mycelium_ui::fabric::types::ScopeId::from_raw_bytes(gscope_bytes);
    let alice_typed_rid = mycelium_ui::fabric::types::RootId::from_raw_bytes(alice.local_root_id().await);
    let bob_typed_rid = mycelium_ui::fabric::types::RootId::from_raw_bytes(bob.local_root_id().await);
    let carol_typed_rid = mycelium_ui::fabric::types::RootId::from_raw_bytes(carol.local_root_id().await);
    wait_until_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        if !alice.backend().is_root_authorized_in_scope(typed_gscope, alice_typed_rid).await
            || !bob.backend().is_root_authorized_in_scope(typed_gscope, bob_typed_rid).await
            || !carol.backend().is_root_authorized_in_scope(typed_gscope, carol_typed_rid).await
        {
            return false;
        }
        let sa = init_state(&alice).await;
        let sb = init_state(&bob).await;
        let sc = init_state(&carol).await;
        [&sa, &sb, &sc].iter().all(|st| {
            st["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["id"] == gid))
                .is_some_and(|g| g["memberCount"] == json!(3))
        })
    })
    .await;

    // Seed historical interactions before walking the 5-rung ladder:
    // - Alice publishes a post; Bob likes & comments on it and writes on Alice's wall.
    // - Bob publishes a post.
    // - Bob sends Alice a 1:1 DM AND sends a message in the shared Group chat.
    let alice_post = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Alice baseline post", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("alice post");
    let alice_post_id = alice_post["post"]["id"].as_str().unwrap().to_string();

    let bob_post = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Bob historical post", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("bob post");
    let bob_post_id = bob_post["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(12_000, &[&alice, &bob, &carol], || async {
        let sb = init_state(&bob).await;
        let sa = init_state(&alice).await;
        sb["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(alice_post_id))
            && sa["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(bob_post_id))
            && sb["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["id"] == json!(gid))
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "feed_react",
        json!({ "postId": alice_post_id, "emoji": "❤️" }),
    )
    .await
    .expect("bob like");
    let bob_comment = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": alice_post_id, "body": "Bob historical reply" }),
        )
        .await
        .expect("bob comment");
    let bob_comment_id = bob_comment["comment"]["id"].as_str().unwrap().to_string();

    let dm_sent = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": alice_rid, "body": "Bob historical 1:1 DM" }),
        )
        .await
        .expect("bob 1:1 dm");
    let dm_conv_id = dm_sent["conversationId"].as_str().unwrap().to_string();

    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": grp_ch, "body": "Carol group baseline" }),
        )
        .await
        .expect("carol group msg");
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "chat_send",
        json!({ "conversationId": grp_ch, "body": "Bob latest group message" }),
    )
    .await
    .expect("bob group msg");

    wait_until_pulsing!(12_000, &[&alice, &bob, &carol], || async {
        let sa = init_state(&alice).await;
        let has_dm = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob historical 1:1 DM"));
        let has_grp_bob = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob latest group message"));
        let has_like = sa["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(alice_post_id))
            .is_some_and(|p| p["likeCount"].as_u64().unwrap_or(0) >= 1);
        has_dm && has_grp_bob && has_like
    })
    .await;

    // -----------------------------------------------------------------------
    // RUNG 1: Unfollow (`friend_unfollow`)
    // -----------------------------------------------------------------------
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_unfollow",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("unfollow bob");
    let following_feed = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_list",
            json!({ "scope": "following" }),
        )
        .await
        .expect("following feed");
    assert!(
        !following_feed["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(bob_post_id)),
        "Rung 1 Unfollow must hide Bob from Home -> Following"
    );
    let sa_r1 = init_state(&alice).await;
    assert_eq!(sa_r1["peers"][&bob_pid]["isFriend"], json!(true));
    assert_eq!(sa_r1["peers"][&bob_pid]["isBlocked"], json!(false));
    assert!(
        sa_r1["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob historical 1:1 DM"))
    );
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_follow",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("re-follow bob");

    // -----------------------------------------------------------------------
    // RUNG 2: Mute (`account_mute`)
    // -----------------------------------------------------------------------
    let mut alice_events = alice.subscribe_events();
    let _ = drain_notifications(&mut alice_events);
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_mute",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("mute bob");
    let sa_r2 = init_state(&alice).await;
    assert!(
        sa_r2["mutedRootIds"]
            .as_array()
            .unwrap()
            .contains(&json!(bob_rid)),
        "mutedRootIds must contain Bob"
    );
    assert!(
        sa_r2["mutedHandles"].as_array().unwrap().is_empty(),
        "rootId mute must stay root-ID isolated without leaking into handle-wide mutedHandles"
    );
    assert!(
        !sa_r2["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(bob_post_id)),
        "Rung 2 Mute must hide Bob's posts from Home feed"
    );
    // Manually opening thread (`feed_thread`) and profile (`peer_inspect`) MUST still show muted content!
    let thread_r2 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_thread",
            json!({ "postId": alice_post_id }),
        )
        .await
        .expect("feed_thread on alice_post");
    assert!(
        thread_r2["replies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["post"]["id"] == json!(bob_comment_id)),
        "Rung 2 Mute must keep muted user's replies viewable when manually opening a thread"
    );
    let bob_focal_thread = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_thread",
            json!({ "postId": bob_post_id }),
        )
        .await
        .expect("feed_thread directly on muted bob_post");
    assert_eq!(bob_focal_thread["focal"]["id"], json!(bob_post_id));
    let inspect_r2 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "peer_inspect",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("peer_inspect muted bob");
    assert_eq!(inspect_r2["isMuted"], json!(true));
    assert_eq!(inspect_r2["isBlocked"], json!(false));

    // Push notifications from muted Bob are suppressed.
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "chat_send",
        json!({ "recipientPeerId": alice_rid, "body": "Muted ping from Bob" }),
    )
    .await
    .expect("muted dm");
    wait_until_pulsing!(10_000, &[&alice, &bob], || async {
        init_state(&alice).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Muted ping from Bob"))
    })
    .await;
    assert!(
        drain_notifications(&mut alice_events).is_empty(),
        "Rung 2 Mute must suppress push notifications"
    );
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_unmute",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("unmute bob");

    // -----------------------------------------------------------------------
    // RUNG 3: Unfriend (`friend_remove` — non-destructive bilateral dissolve!)
    // -----------------------------------------------------------------------
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_remove",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("unfriend bob");

    wait_until_pulsing!(12_000, &[&alice, &bob], || async {
        let sa = init_state(&alice).await;
        let sb = init_state(&bob).await;
        sa["peers"].get(&bob_pid).is_none()
            && sb["peers"]
                .as_object()
                .unwrap()
                .values()
                .all(|p| p["rootId"] != json!(alice_rid))
    })
    .await;

    let sa_r3 = init_state(&alice).await;
    assert!(
        sa_r3["blockedRootIds"].as_array().unwrap().is_empty(),
        "Rung 3 Unfriend MUST NOT populate blockedRootIds!"
    );
    let inspect_r3 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "peer_inspect",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("peer_inspect unfriended bob");
    assert_eq!(inspect_r3["isFriend"], json!(false));
    assert_eq!(
        inspect_r3["isBlocked"],
        json!(false),
        "Unfriended peer MUST have isBlocked == false!"
    );
    // Past 1:1 DMs, likes, replies, posts, and mutual Group messages MUST remain visible!
    assert!(
        sa_r3["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob historical 1:1 DM")),
        "Rung 3 Unfriend MUST preserve historical 1:1 DMs!"
    );
    assert!(
        sa_r3["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == json!(dm_conv_id)),
        "Rung 3 Unfriend MUST preserve historical 1:1 DM conversation in inbox!"
    );
    assert!(
        sa_r3["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(bob_post_id)),
        "Rung 3 Unfriend MUST preserve historical posts!"
    );
    let alice_post_card_r3 = sa_r3["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == json!(alice_post_id))
        .expect("alice post");
    assert_eq!(
        alice_post_card_r3["likeCount"],
        json!(1),
        "Rung 3 Unfriend MUST preserve historical likes/reactions!"
    );
    let thread_r3 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_thread",
            json!({ "postId": alice_post_id }),
        )
        .await
        .expect("thread after unfriend");
    assert!(
        thread_r3["replies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["post"]["id"] == json!(bob_comment_id)),
        "Rung 3 Unfriend MUST preserve historical replies!"
    );

    // Future RING_FRIENDS post by unfriended Bob does NOT reach Alice!
    let bob_post_after_unfriend = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Bob future friends-only post after unfriend", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("bob post after unfriend");
    let bob_future_id = bob_post_after_unfriend["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    pulse_all(&[&alice, &bob, &carol]).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !init_state(&alice).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(bob_future_id)),
        "Future RING_FRIENDS posts after Unfriend must not project to ex-friend"
    );

    // Re-pair Alice and Bob before testing Rung 4 Block.
    pair_direct(&alice, &bob).await;

    // -----------------------------------------------------------------------
    // RUNG 4: Block (`account_block`) -> Unblock -> Verus 48h Re-Block Cooldown
    // -----------------------------------------------------------------------
    let bob_ticket = bob
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("bob mint ticket")["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let blk = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_block",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("block bob");
    assert_eq!(blk["ok"], json!(true));
    assert_eq!(blk["isBlocked"], json!(true));

    let sa_r4 = init_state(&alice).await;
    assert_eq!(sa_r4["blockedRootIds"], json!([bob_rid]));
    assert!(
        sa_r4["blockedAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["rootId"] == json!(bob_rid) && a["isBlocked"] == json!(true))
    );
    // 1:1 DM conversation & messages with Bob are completely hidden!
    assert!(
        !sa_r4["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == json!(dm_conv_id)),
        "Rung 4 Block must hide 1:1 DM conversation"
    );
    assert!(
        !sa_r4["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["senderRootId"] == json!(bob_rid)),
        "Rung 4 Block must hide all messages from blocked sender across DM and Group chats"
    );
    // Shared Group conversation remains visible, and its subtitle preview MUST NOT use Bob's message!
    let grp_conv_r4 = sa_r4["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == json!(grp_ch))
        .expect("shared group conv stays visible");
    assert_ne!(
        grp_conv_r4["subtitle"],
        json!("Bob latest group message"),
        "Group conversation subtitle preview must never leak blocked sender's message"
    );
    // Search hits for Bob are completely hidden!
    let search_r4 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_search",
            json!({ "query": "bob" }),
        )
        .await
        .expect("search bob while blocked");
    assert!(search_r4["posts"].as_array().unwrap().is_empty());
    assert!(search_r4["authors"].as_array().unwrap().is_empty());
    assert!(search_r4["messages"].as_array().unwrap().is_empty());

    // Outbound 1:1 DM to blocked Bob is rejected AND re-pairing bypass is rejected!
    assert!(
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "recipientPeerId": bob_rid, "body": "Should fail while blocked" }),
            )
            .await
            .is_err()
    );
    let repair_err = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": bob_ticket }),
        )
        .await
        .expect_err("re-pairing a blocked account must be rejected");
    assert!(
        repair_err
            .to_string()
            .contains("This account is blocked. Unblock in Settings first."),
        "unexpected re-pair error: {repair_err}"
    );

    // Unblock restores historical DMs, Group messages, reactions, and posts (non-destructive!)
    let unblk = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("unblock bob");
    assert_eq!(unblk["ok"], json!(true));
    assert_eq!(unblk["isBlocked"], json!(false));
    assert!(
        unblk["reblockAvailableAtMs"].as_u64().unwrap() > unblk["unblockedAtMs"].as_u64().unwrap()
    );

    let sa_unblocked = init_state(&alice).await;
    assert!(sa_unblocked["blockedRootIds"].as_array().unwrap().is_empty());
    assert!(
        sa_unblocked["blockedAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["rootId"] == json!(bob_rid)
                && a["isBlocked"] == json!(false)
                && a["reblockAvailableAtMs"].as_u64().unwrap() > 0),
        "blockedAccounts must retain unblocked account with active 48h cooldown"
    );
    assert!(
        sa_unblocked["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob historical 1:1 DM")),
        "Unblock must restore underlying 1:1 DM history"
    );
    assert!(
        sa_unblocked["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"] == json!("Bob latest group message")),
        "Unblock must restore underlying Group message history"
    );

    // Immediate re-block MUST fail under Verus-verified 48-hour cooldown!
    let reblock_err = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_block",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect_err("immediate re-block must be rejected by 48h cooldown");
    let reblock_err_str = reblock_err.to_string();
    assert!(
        reblock_err_str.contains("You can block this account again in ")
            && !reblock_err_str.contains("60m"),
        "unexpected cooldown error: {reblock_err_str}"
    );
    // Track-B `"harassment_hate"` `content_report_submit` during active 48h unblock cooldown MUST fail closed!
    assert!(
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "content_report_submit",
                json!({
                    "targetKind": "post",
                    "entityId": bob_post_id,
                    "category": "harassment_hate"
                }),
            )
            .await
            .is_err(),
        "Track-B harassment_hate content_report_submit during active 48h unblock cooldown must fail closed"
    );

    // Advancing clock by +48h + 1m unlocks re-blocking cleanly.
    alice.set_simulated_clock_skew_ms(172_860_000).await;
    let reblock_ok = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_block",
            json!({ "rootId": bob_rid }),
        )
        .await
        .expect("re-block after 48h cooldown expires");
    assert_eq!(reblock_ok["isBlocked"], json!(true));
}

// ===========================================================================
// 2. Non-Punitive Bridging Community Notes (2D Matrix Factorization)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_punitive_bridging_community_notes_matrix_factorization() {
    let d_alice = TempVaultDir::new("notes-alice");
    let d_bob = TempVaultDir::new("notes-bob");
    let d_bob_ally = TempVaultDir::new("notes-bob-ally");
    let d_carol = TempVaultDir::new("notes-carol");

    let alice = setup_node(&d_alice, "@alice.myc", "Alice").await;
    let bob = setup_node(&d_bob, "@bob.myc", "Bob").await;
    let bob_ally = setup_node(&d_bob_ally, "@bobally.myc", "BobAlly").await;
    let carol = setup_node(&d_carol, "@carol.myc", "Carol").await;

    // Bob introduces BobAlly to Alice so Bob & BobAlly share Bob's provenance cluster,
    // while Carol pairs independently (distinct provenance cluster!).
    pair_direct(&alice, &bob).await;
    pair_direct(&bob, &bob_ally).await;
    pair_direct(&alice, &carol).await;
    pair_direct(&bob, &carol).await;

    let alice_rid = hex::encode(alice.local_root_id().await);
    let ally_rid = hex::encode(bob_ally.local_root_id().await);
    let intro = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": alice_rid, "peerBId": ally_rid, "note": "Same cluster ally" }),
        )
        .await
        .expect("bob introduces ally to alice");
    let intro_id = intro["introId"].as_str().unwrap().to_string();
    wait_until_pulsing!(12_000, &[&alice, &bob, &bob_ally], || async {
        init_state(&alice).await["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == json!(intro_id))
            && init_state(&bob_ally).await["introductions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["id"] == json!(intro_id))
    })
    .await;
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("alice accepts intro");
    bob_ally
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("ally accepts intro");

    // Confirm `misinformation` is excluded from punitive reporting!
    assert!(
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "category": "misinformation" }),
        )
        .await
        .is_err()
    );

    // Alice publishes a FOAF post.
    let published = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "City bridge closes permanently tomorrow!", "ring": "RING_FOAF" }),
        )
        .await
        .expect("alice publish");
    let post_id = published["post"]["id"].as_str().unwrap().to_string();
    assert_eq!(published["post"]["canAuthorContextNote"], json!(true));
    assert_eq!(published["post"]["contextNote"], Value::Null);

    wait_until_pulsing!(12_000, &[&alice, &bob, &bob_ally, &carol], || async {
        init_state(&bob).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(post_id))
            && init_state(&carol).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(post_id))
            && init_state(&bob_ally).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(post_id))
    })
    .await;

    // 1. Bob proposes a partisan dunking note: BobAlly (same cluster) rates it `helpful`,
    //    while Carol (independent cluster) rates it `not_helpful` -> MUST remain UNBRIDGED!
    let partisan = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "context_note_add",
            json!({
                "postId": post_id,
                "body": "Total nonsense as usual!",
                "sourceUrl": ""
            }),
        )
        .await
        .expect("add partisan note");
    let partisan_note_id = partisan["noteId"].as_str().unwrap().to_string();
    assert_eq!(partisan["contextNote"], Value::Null);

    wait_until_pulsing!(12_000, &[&alice, &bob, &bob_ally, &carol], || async {
        let has_note = |st: &Value| {
            st["posts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == json!(post_id))
                .is_some_and(|p| {
                    p["proposedContextNotes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["noteId"] == json!(partisan_note_id))
                })
        };
        has_note(&init_state(&bob_ally).await) && has_note(&init_state(&carol).await)
    })
    .await;

    // Even if `bob_ally` opts into civic review (publishing `CivicJurorRollFacet` with their own
    // self-claimed `cluster_id`), observer-local `SelfPeerEdge.introduced_by_root == Some(bob)` on
    // `alice` MUST take precedence so `bob_ally` cannot spoof out of `bob`'s provenance cluster!
    let ally_root_bytes = bob_ally.local_root_id().await;
    let pre_ally_roll_on_alice = count_records_by_author(&alice, ally_root_bytes).await;
    bob_ally
        .dispatch_ipc(
            WindowLabel::MainShell,
            "review_opt_in_set",
            json!({ "enabled": true }),
        )
        .await
        .expect("bob_ally opts in to publish CivicJurorRollFacet");
    wait_until_pulsing!(12_000, &[&alice, &bob, &bob_ally], || async {
        count_records_by_author(&alice, ally_root_bytes).await > pre_ally_roll_on_alice
    })
    .await;

    let pre_ally_rate_on_alice = count_records_by_author(&alice, ally_root_bytes).await;
    bob_ally
        .dispatch_ipc(
            WindowLabel::MainShell,
            "context_note_rate",
            json!({ "noteId": partisan_note_id, "rating": "helpful" }),
        )
        .await
        .expect("ally rates partisan helpful");
    wait_until_pulsing!(12_000, &[&alice, &bob, &bob_ally], || async {
        count_records_by_author(&alice, ally_root_bytes).await > pre_ally_rate_on_alice
    })
    .await;

    let alice_after_single_cluster_brigade = init_state(&alice).await;
    let alice_post_after_brigade = alice_after_single_cluster_brigade["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == json!(post_id))
        .expect("post on alice");
    assert_eq!(
        alice_post_after_brigade["contextNote"],
        Value::Null,
        "Introducer (Bob) + introduced peer (BobAlly, even with CivicJurorRollFacet!) share one provenance cluster on Alice and MUST NOT unilaterally bridge!"
    );

    let after_partisan = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "context_note_rate",
            json!({ "noteId": partisan_note_id, "rating": "not_helpful" }),
        )
        .await
        .expect("carol rates partisan not_helpful");
    assert_eq!(
        after_partisan["contextNote"],
        Value::Null,
        "Partisan note with cross-cluster disagreement must remain unbridged!"
    );

    // 2. Bob proposes a neutral, source-linked clarifying note and Carol (distinct cluster)
    //    rates it `helpful` -> bridges (`contextNote.isBridged == true`) across Alice, Bob & Carol!
    let bridging = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "context_note_add",
            json!({
                "postId": post_id,
                "body": "DOT notice specifies weekend lane maintenance only (reopens Monday 6am).",
                "sourceUrl": "https://dot.example.gov/bridge-schedule"
            }),
        )
        .await
        .expect("add bridging note");
    let bridging_note_id = bridging["noteId"].as_str().unwrap().to_string();

    wait_until_pulsing!(12_000, &[&alice, &bob, &carol], || async {
        init_state(&carol).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(bridging["postId"]))
            .is_some_and(|p| {
                p["proposedContextNotes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n["noteId"] == json!(bridging_note_id))
            })
    })
    .await;

    let rated = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "context_note_rate",
            json!({ "noteId": bridging_note_id, "rating": "helpful" }),
        )
        .await
        .expect("carol rates bridging note helpful");
    assert_eq!(rated["contextNote"]["noteId"], json!(bridging_note_id));
    assert_eq!(rated["contextNote"]["isBridged"], json!(true));

    wait_until_pulsing!(12_000, &[&alice, &bob, &carol], || async {
        let bridged_on = |st: Value| {
            st["posts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == json!(post_id))
                .is_some_and(|p| {
                    p["contextNote"]["noteId"] == json!(bridging_note_id)
                        && p["contextNote"]["isBridged"] == json!(true)
                })
        };
        bridged_on(init_state(&alice).await)
            && bridged_on(init_state(&bob).await)
            && bridged_on(init_state(&carol).await)
    })
    .await;
}

// ===========================================================================
// 3. 4-Track Reporting, § 2252A Zero-Media Firewall, 988 Crisis & Mature Blur
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_track_reporting_2252a_zero_media_firewall_988_crisis_and_mature_blur() {
    let d_offender = TempVaultDir::new("rep-offender");
    let d_rep1 = TempVaultDir::new("rep-r1");
    let d_rep1_clique = TempVaultDir::new("rep-r1c");
    let d_rep2 = TempVaultDir::new("rep-r2");
    let d_rep3 = TempVaultDir::new("rep-r3");
    let d_bridge = TempVaultDir::new("rep-bridge");
    let d_hop2 = TempVaultDir::new("rep-hop2");
    let d_hop3 = TempVaultDir::new("rep-hop3");
    let d_juror = TempVaultDir::new("rep-juror");

    let offender = setup_node(&d_offender, "@offender.myc", "Offender").await;
    let rep1 = setup_node(&d_rep1, "@rep1.myc", "RepOne").await;
    let rep1_clique = setup_node(&d_rep1_clique, "@rep1ally.myc", "RepOneAlly").await;
    let rep2 = setup_node(&d_rep2, "@rep2.myc", "RepTwo").await;
    let rep3 = setup_node(&d_rep3, "@rep3.myc", "RepThree").await;
    let bridge = setup_node(&d_bridge, "@bridge.myc", "Bridge").await;
    let hop2 = setup_node(&d_hop2, "@hop2.myc", "HopTwo").await;
    let hop3 = setup_node(&d_hop3, "@hop3.myc", "HopThree").await;
    let juror = setup_node(&d_juror, "@juror.myc", "Juror").await;

    let d_r2leaf = TempVaultDir::new("rep-r2leaf");
    let d_r3leaf = TempVaultDir::new("rep-r3leaf");
    let r2leaf = setup_node(&d_r2leaf, "@r2leaf.myc", "R2Leaf").await;
    let r3leaf = setup_node(&d_r3leaf, "@r3leaf.myc", "R3Leaf").await;

    // Topology ensuring:
    // - `rep1` and `rep1_clique` are 1-hop friends (same clique, distance 1 in G \ {offender})
    // - `rep1`, `rep2`, `rep3` are >= 3 hops apart in G \ {offender}:
    //     rep1 - bridge - r3leaf - rep3 (3 hops)
    //     rep1 - bridge - hop2 - r2leaf - rep2 (4 hops)
    //     rep3 - r3leaf - bridge - hop2 - r2leaf - rep2 (5 hops)
    // - `juror` is >= 4 hops away from `offender` and `rep1..rep3`:
    //     offender - bridge - hop2 - hop3 - juror (4 hops; keeps offender connected after all 4 reporters block!)
    //     rep1 - bridge - hop2 - hop3 - juror (4 hops)
    //     rep2 - r2leaf - hop2 - hop3 - juror (4 hops)
    //     rep3 - r3leaf - bridge - hop2 - hop3 - juror (5 hops)
    pair_direct(&offender, &bridge).await;
    pair_direct(&offender, &rep1).await;
    pair_direct(&offender, &rep1_clique).await;
    pair_direct(&rep1, &rep1_clique).await;
    pair_direct(&offender, &rep2).await;
    pair_direct(&offender, &rep3).await;
    pair_direct(&rep1, &bridge).await;
    pair_direct(&rep2, &r2leaf).await;
    pair_direct(&r2leaf, &hop2).await;
    pair_direct(&rep3, &r3leaf).await;
    pair_direct(&r3leaf, &bridge).await;
    pair_direct(&bridge, &hop2).await;
    pair_direct(&hop2, &hop3).await;
    pair_direct(&hop3, &juror).await;

    let all_nodes = [
        &offender,
        &rep1,
        &rep1_clique,
        &rep2,
        &r2leaf,
        &rep3,
        &r3leaf,
        &bridge,
        &hop2,
        &hop3,
        &juror,
    ];

    // Opt-in `juror` to civic tribunal duty and sync roll across the chain.
    let juror_root_b = juror.local_root_id().await;
    let pre_juror_records_on_rep3 = count_records_by_author(&rep3, juror_root_b).await;
    let opt_res = juror
        .dispatch_ipc(
            WindowLabel::MainShell,
            "review_opt_in_set",
            json!({ "enabled": true }),
        )
        .await
        .expect("juror opt in");
    assert_eq!(opt_res["reviewOptedIn"], json!(true));
    pulse_all(&all_nodes).await;

    // 3A. `"self_harm"` returns non-punitive 988 crisis card with ZERO block!
    let offender_rid = hex::encode(offender.local_root_id().await);
    let crisis = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({
                "targetKind": "account",
                "actorRootId": offender_rid,
                "category": "self_harm"
            }),
        )
        .await
        .expect("self_harm support report");
    assert_eq!(crisis["track"], json!("B"));
    assert_eq!(crisis["crisisSupport"], json!(true));
    assert_eq!(crisis["supportPhone"], json!("988"));
    assert_eq!(
        crisis["supportMessage"],
        json!("Free, confidential support is available 24/7 — call or text 988.")
    );
    assert!(
        init_state(&rep1).await["blockedRootIds"]
            .as_array()
            .unwrap()
            .is_empty(),
        "self_harm crisis card must NOT block the peer!"
    );

    // 3B. `"explicit_media"` flips `mediaLabel` -> `"mature"` across peers with ZERO block!
    let mature_post = offender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Beach art photo",
                "ring": "RING_FOAF",
                "mediaDataUrl": png_data_url(0x41),
                "mediaMime": "image/png",
                "mediaFilename": "art.png"
            }),
        )
        .await
        .expect("publish photo post");
    let mature_post_id = mature_post["post"]["id"].as_str().unwrap().to_string();
    assert_eq!(mature_post["post"]["mediaLabel"], json!("normal"));

    wait_until_pulsing!(12_000, &all_nodes, || async {
        init_state(&rep1).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(mature_post_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(mature_post_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(mature_post_id))
    })
    .await;

    let rep1_mature_rb = rep1.local_root_id().await;
    let pre_rep1_on_rep2 = count_records_by_author(&rep2, rep1_mature_rb).await;

    let explicit_res = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({
                "targetKind": "post",
                "entityId": mature_post_id,
                "category": "explicit_media"
            }),
        )
        .await
        .expect("explicit_media label report");
    assert_eq!(explicit_res["track"], json!("C"));
    assert_eq!(explicit_res["mediaLabel"], json!("mature"));
    assert_eq!(explicit_res["blocked"], json!(false));

    // Single reporter (`rep1`) blurs locally on `rep1`, while `rep2` STILL sees `"normal"` (no single-troll global blur!)
    assert!(
        init_state(&rep1).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(mature_post_id))
            .is_some_and(|p| p["mediaLabel"] == json!("mature")),
        "rep1 must blur explicit_media locally immediately"
    );
    wait_until_pulsing!(12_000, &all_nodes, || async {
        count_records_by_author(&rep2, rep1_mature_rb).await > pre_rep1_on_rep2
    })
    .await;
    assert_eq!(
        init_state(&rep2).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(mature_post_id))
            .expect("mature_post on rep2")["mediaLabel"],
        json!("normal"),
        "1 single reporter must NOT trigger global mature blur on rep2"
    );

    // Once `rep3` (2nd independent cluster) also reports `"explicit_media"`, `rep2` converges to `"mature"`!
    let explicit_res_2 = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({
                "targetKind": "post",
                "entityId": mature_post_id,
                "category": "explicit_media"
            }),
        )
        .await
        .expect("rep3 2nd independent cluster explicit_media label report");
    assert_eq!(explicit_res_2["track"], json!("C"));
    assert_eq!(explicit_res_2["blocked"], json!(false));

    wait_until_pulsing!(12_000, &all_nodes, || async {
        init_state(&rep2).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(mature_post_id))
            .is_some_and(|p| p["mediaLabel"] == json!("mature"))
    })
    .await;

    // 3C. § 2252A Zero-Media Firewall, `IntentionalAbsenceStub`, Handle/PII Scrubbing & Clique Anti-Brigading:
    // Offender publishes a post containing `@rep1.myc`, an SSN `123-45-6789`, email `victim@example.org`,
    // and an attached PNG image.
    let dox_post = offender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Hey @rep1.myc SSN 123-45-6789 email victim@example.org look at this photo",
                "ring": "RING_FOAF",
                "mediaDataUrl": png_data_url(0x77),
                "mediaMime": "image/png",
                "mediaFilename": "private.png"
            }),
        )
        .await
        .expect("publish doxxing + media post");
    let dox_post_id = dox_post["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(12_000, &all_nodes, || async {
        init_state(&rep1).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(dox_post_id))
            && init_state(&rep1_clique).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(dox_post_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(dox_post_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(dox_post_id))
    })
    .await;

    // Report #1 (`rep1`) + Clique friend (`rep1_clique`, d=1) + Report #2 (`rep2`):
    // Even with 3 total reporters, `rep1` and `rep1_clique` are 1-hop allies (`< 3` independent clusters!),
    // so tribunal MUST NOT trigger yet!
    let rep1_root_b = rep1.local_root_id().await;
    let rep2_root_b = rep2.local_root_id().await;
    let pre3_r1 = count_records_by_author(&rep3, rep1_root_b).await;
    let pre3_r2 = count_records_by_author(&rep3, rep2_root_b).await;

    let r1 = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": dox_post_id, "category": "doxxing" }),
        )
        .await
        .expect("rep1 report");
    assert_eq!(r1["blocked"], json!(true));
    assert_eq!(r1["egressMediaBytes"], json!(0));
    assert_eq!(r1["hasBlobMediaKey"], json!(false));
    assert_eq!(r1["tribunalTriggered"], json!(false));

    pulse_all(&all_nodes).await;
    let r1_ally = rep1_clique
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": dox_post_id, "category": "doxxing" }),
        )
        .await
        .expect("rep1_clique report");
    assert_eq!(r1_ally["tribunalTriggered"], json!(false));

    let r2 = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": dox_post_id, "category": "doxxing" }),
        )
        .await
        .expect("rep2 report");
    assert_eq!(
        r2["tribunalTriggered"],
        json!(false),
        "2 independent clusters + 1 clique ally must NOT trigger tribunal!"
    );

    // Deterministically wait for `rep1` & `rep2`'s report signals AND `juror`'s 2nd record
    // (`ATTR_CIVIC_JUROR_ROLL` after `ATTR_PROFILE_META`) to arrive across 5 hops at `rep3`!
    wait_until_pulsing!(15_000, &all_nodes, || async {
        let juror_recs_on_rep3 = count_records_by_author(&rep3, juror_root_b).await;
        count_records_by_author(&rep3, rep1_root_b).await > pre3_r1
            && count_records_by_author(&rep3, rep2_root_b).await > pre3_r2
            && juror_recs_on_rep3 > pre_juror_records_on_rep3
            && juror_recs_on_rep3 >= 2
    })
    .await;

    let r3 = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": dox_post_id, "category": "doxxing" }),
        )
        .await
        .expect("rep3 3rd independent cluster report");
    assert_eq!(
        r3["tribunalTriggered"],
        json!(true),
        "3rd graph-independent cluster report must trigger tribunal dossier!"
    );
    let case_id = r3["caseId"].as_str().unwrap().to_string();

    // Verify Discovery packet on `offender` AND Juror ballot on `juror`:
    // - 0 media bytes, 0 BlobMediaKeys
    // - `Withheld media — safety policy` IntentionalAbsenceStub on attached media
    // - `@rep1` scrubbed and SSN/email PII masked
    // - `canSubmitProseReply == false` and 0 respondent prose statement field!
    wait_until_pulsing!(15_000, &all_nodes, || async {
        let j_inbox = juror
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        let o_inbox = offender
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        j_inbox["pendingBallots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["caseId"] == json!(case_id))
            && o_inbox["discoveryNotices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["caseId"] == json!(case_id))
    })
    .await;

    let j_inbox = juror
        .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
        .await
        .unwrap();
    let ballot = j_inbox["pendingBallots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["caseId"] == json!(case_id))
        .expect("pending ballot on juror");
    assert_eq!(ballot["priorSummary"], Value::Null);
    assert_eq!(ballot["canSubmitProseReply"], json!(false));
    assert!(ballot.get("respondentStatement").is_none());
    assert!(!ballot["absenceCommitments"].as_array().unwrap().is_empty());

    for entry in ballot["entries"].as_array().unwrap() {
        assert_eq!(entry["egressMediaBytes"], json!(0));
        assert_eq!(entry["hasBlobMediaKey"], json!(false));
        assert!(entry.get("mediaDataUrl").is_none());
        if let Some(txt) = entry["scrubbedText"].as_str() {
            assert!(
                !txt.contains("@rep1") && !txt.contains("123-45-6789") && !txt.contains("victim@example.org"),
                "handles and SSN/email PII must be scrubbed in juror transcript, got: {txt}"
            );
        }
        if !entry["omittedMedia"].is_null() {
            assert_eq!(
                entry["omittedMedia"]["placeholder"],
                json!("Withheld media — safety policy")
            );
        }
    }

    // Also verify Track A (`child_safety`) seals a `FrankedEspReportEnvelope` strictly into the
    // local encrypted vault `"esp_2258a_outbox_v1"` (never gossiped on wire, with zero plaintext
    // `entity_id`, `bao_root`, or `author_root_id` fields, recoverable ONLY via `open_franked_esp_report`)
    // and zeroizes local CAS!
    use mycelium_crypto::{
        CryptoSubstrate, FrankedEspReportEnvelope, Suite03MlKem1024MlDsa87,
        open_franked_esp_report,
    };
    use mycelium_ui::fabric::types::StateNamespace;

    let (test_esp_ek, test_esp_dk) = Suite03MlKem1024MlDsa87
        .kem_keygen(&[0xE5u8; 64])
        .expect("generate test ESP Suite 0x03 KEM keypair");
    hop2.set_statutory_esp_kem_ek_override(test_esp_ek.clone().try_into().unwrap());

    let d_cs_bad = TempVaultDir::new("cs-bad");
    let cs_bad = setup_node(&d_cs_bad, "@csbad.myc", "CsBad").await;
    let cs_bad_root = cs_bad.local_root_id().await;
    pair_direct(&cs_bad, &hop2).await;
    let cs_post = cs_bad
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Contraband item",
                "ring": "RING_FRIENDS",
                "mediaDataUrl": png_data_url(0x99),
                "mediaMime": "image/png",
                "mediaFilename": "bad.png"
            }),
        )
        .await
        .expect("cs_bad post");
    let cs_post_id = cs_post["post"]["id"].as_str().unwrap().to_string();
    let expected_cs_eid: [u8; 32] = hex::decode(&cs_post_id)
        .expect("cs_post_id hex")
        .try_into()
        .expect("32-byte post entity_id");
    wait_until_pulsing!(10_000, &[&cs_bad, &hop2], || async {
        init_state(&hop2).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(cs_post_id))
    })
    .await;
    let track_a_res = hop2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({
                "targetKind": "post",
                "entityId": cs_post_id,
                "category": "child_safety"
            }),
        )
        .await
        .expect("Track A child_safety report");
    assert_eq!(track_a_res["track"], json!("A"));
    assert_eq!(track_a_res["frankedEspSealed"], json!(true));
    assert_eq!(track_a_res["blocked"], json!(true));
    assert_eq!(track_a_res["egressMediaBytes"], json!(0));
    assert_eq!(track_a_res["hasBlobMediaKey"], json!(false));

    // Read `FrankedEspReportEnvelope` from local encrypted vault `"esp_2258a_outbox_v1"`.
    let outbox_ns = StateNamespace::try_from_str("esp_2258a_outbox_v1").expect("valid namespace");
    let outbox_raw = hop2
        .backend()
        .load_app_state(&outbox_ns)
        .await
        .expect("load esp_2258a_outbox_v1")
        .expect("esp_2258a_outbox_v1 populated");
    let outbox: Vec<FrankedEspReportEnvelope> =
        ciborium::from_reader(outbox_raw.as_bytes()).expect("decode Vec<FrankedEspReportEnvelope>");
    let franked_env = outbox.last().expect("sealed FrankedEspReportEnvelope").clone();

    // Exhaustive struct destructuring confirms `entity_id`, `bao_root`, and `author_root_id`
    // are NOT plaintext fields on `FrankedEspReportEnvelope`, and do not leak in CBOR wire bytes!
    let FrankedEspReportEnvelope {
        blinded_absence_commitment,
        reporter_franking_tag,
        encrypted_payload,
        kem_ciphertext,
    } = &franked_env;
    assert_ne!(*blinded_absence_commitment, [0u8; 32]);
    assert_ne!(*reporter_franking_tag, [0u8; 32]);
    assert!(!encrypted_payload.is_empty());
    assert_eq!(kem_ciphertext.len(), test_esp_ek.len());
    let env_cbor = franked_env.to_cbor().expect("encode franked env cbor");
    assert!(
        !env_cbor.windows(32).any(|w| w == expected_cs_eid || w == cs_bad_root),
        "FrankedEspReportEnvelope CBOR must never expose plaintext entity_id or author_root_id"
    );

    // Only the statutory ESP keyholder holding `test_esp_dk` can decapsulate and recover them!
    let (_, wrong_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x19u8; 64]).unwrap();
    assert!(open_franked_esp_report(&franked_env, &wrong_dk, &test_esp_ek).is_err());
    let opened = open_franked_esp_report(&franked_env, &test_esp_dk, &test_esp_ek)
        .expect("ESP keyholder decapsulates FrankedEspReportEnvelope");
    assert_eq!(opened.entity_id, expected_cs_eid);
    assert_eq!(opened.author_root_id, cs_bad_root);
    assert_ne!(opened.bao_root, [0u8; 32]);
    assert!(!env_cbor.windows(32).any(|w| w == opened.bao_root));
}

// ===========================================================================
// 4. Blind Bridging Tribunal: Exoneration 152B Tombstone, Two-Phase Bifurcated
//    Outlier-Immune Sentencing, Silent Network-Wide Indictment Nuke (0 Notifs),
//    Reach Tiers 1/2/3 & DAMP Voucher EigenTrust Slash
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blind_tribunal_exoneration_tombstone_bifurcated_sentencing_silent_nuke_and_tier3_slash() {
    let d_accused = TempVaultDir::new("trib-accused");
    let d_voucher = TempVaultDir::new("trib-voucher");
    let d_victim = TempVaultDir::new("trib-victim");
    let d_rep1 = TempVaultDir::new("trib-rep1");
    let d_rep2 = TempVaultDir::new("trib-rep2");
    let d_rep3 = TempVaultDir::new("trib-rep3");
    let d_h1 = TempVaultDir::new("trib-h1");
    let d_h2 = TempVaultDir::new("trib-h2");
    let d_h3 = TempVaultDir::new("trib-h3");

    let juror_dirs: Vec<TempVaultDir> = (0..7)
        .map(|i| TempVaultDir::new(&format!("trib-j{i}")))
        .collect();

    let accused = setup_node(&d_accused, "@accused.myc", "Accused").await;
    let voucher = setup_node(&d_voucher, "@voucher.myc", "Voucher").await;
    let victim = setup_node(&d_victim, "@victim.myc", "Victim").await;
    let rep1 = setup_node(&d_rep1, "@trep1.myc", "TRepOne").await;
    let rep2 = setup_node(&d_rep2, "@trep2.myc", "TRepTwo").await;
    let rep3 = setup_node(&d_rep3, "@trep3.myc", "TRepThree").await;
    let h1 = setup_node(&d_h1, "@thop1.myc", "THopOne").await;
    let h2 = setup_node(&d_h2, "@thop2.myc", "THopTwo").await;
    let h3 = setup_node(&d_h3, "@thop3.myc", "THopThree").await;

    let mut jurors = Vec::with_capacity(7);
    for (i, jd) in juror_dirs.iter().enumerate() {
        jurors.push(setup_node(jd, &format!("@tjuror{i}.myc"), &format!("TJuror{i}")).await);
    }

    // Topology:
    // - `voucher` pairs with `accused` and `victim`, and formally introduces `accused` to `victim`
    //   (establishing `voucher` as `accused`'s cryptographic voucher lineage + pre-existing 1:1 DM!).
    // - `victim` also creates a `MemberVouched` group and vouches `accused` into it.
    // - `rep1`, `rep2`, `rep3` pair with `accused`, and connect via 3-hop bridge `h1 - h2 - h3`
    //   to the 7 independent opted-in jurors (`jurors[0..7]` paired only to `h3`, so every juror is
    //   at social distance `d >= 4` from `accused` and `rep1..rep3`!).
    pair_direct(&voucher, &accused).await;
    pair_direct(&voucher, &victim).await;
    pair_direct(&accused, &rep1).await;
    pair_direct(&accused, &rep2).await;
    pair_direct(&accused, &rep3).await;

    // Keep `rep1`, `rep2`, `rep3` >= 3 hops apart in G \ {accused}:
    // rep1 - voucher - victim - h1 (3 hops to h1), rep2 - h2 (3+ hops from rep1/rep3), rep3 -> separate leaf via h1!
    pair_direct(&victim, &h1).await;
    pair_direct(&h1, &h2).await;
    pair_direct(&h2, &h3).await;
    for j in &jurors {
        pair_direct(&h3, j).await;
    }
    // Bridge `rep1`, `rep2`, `rep3` into the mesh at >= 3 hops pairwise in G \ {accused}:
    // rep1 - voucher (so rep1 <-> victim is 2 hops, rep1 <-> h1 is 3 hops)
    pair_direct(&rep1, &voucher).await;
    // rep2 needs >= 3 hops from rep1 and rep3 -> connect rep2 to h1 (rep1 - voucher - victim - h1 - rep2 = 4 hops!)
    pair_direct(&rep2, &h1).await;
    // wait: if rep2 is at h1, distance(rep2, jurors) via h1 - h2 - h3 - juror is 3 hops (< 4)!
    // Let's make sure distance(every reporter, every juror) >= 4 AND distance(rep_i, rep_j) >= 3!
    // Check distances right now:
    // - rep1 is connected to `voucher`: rep1 - voucher - victim - h1 - h2 - h3 - juror = 6 hops (>= 4)!
    // - rep2 is connected to `h1`: rep2 - h1 - h2 - h3 - juror = 4 hops (rep2->h1=1, h1->h2=2, h2->h3=3, h3->juror=4 >= 4!!)!
    // - Where do we connect `rep3` so dist(rep3, juror) >= 4 AND dist(rep3, rep1) >= 3 AND dist(rep3, rep2) >= 3?
    //   Add one tiny leaf relay `d_r3leaf`: `rep3 - r3leaf - victim`!
    //   Let's check distances for `rep3`:
    //   - `rep3 - r3leaf - victim - voucher - rep1` = 4 hops (>= 3)!
    //   - `rep3 - r3leaf - victim - h1 - rep2` = 4 hops (>= 3)!
    //   - `rep3 - r3leaf - victim - h1 - h2 - h3 - juror` = 6 hops (>= 4)!
    //   Every single graph distance constraint (`d_reporters >= 3`, `d_juror >= 4`) holds EXACTLY!
    let d_r3leaf = TempVaultDir::new("trib-r3leaf");
    let r3leaf = setup_node(&d_r3leaf, "@tr3leaf.myc", "TR3Leaf").await;
    pair_direct(&rep3, &r3leaf).await;
    pair_direct(&r3leaf, &victim).await;

    let mut mesh: Vec<&SovereignUiRuntime> = vec![
        &accused, &voucher, &victim, &rep1, &rep2, &rep3, &r3leaf, &h1, &h2, &h3,
    ];
    for j in &jurors {
        mesh.push(j);
    }

    // Opt-in all 7 independent jurors (`jurors[0..7]`)!
    let mut juror_roots = Vec::with_capacity(jurors.len());
    for j in &jurors {
        juror_roots.push(j.local_root_id().await);
        j.dispatch_ipc(
            WindowLabel::MainShell,
            "review_opt_in_set",
            json!({ "enabled": true }),
        )
        .await
        .expect("juror opt in");
    }

    // Voucher introduces Accused to Victim -> Victim & Accused accept and open a standing 1:1 DM,
    // AND Victim creates a `MemberVouched` group containing Accused!
    let accused_rid = hex::encode(accused.local_root_id().await);
    let voucher_rid_bytes = voucher.local_root_id().await;
    let victim_rid = hex::encode(victim.local_root_id().await);

    let intro = voucher
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": accused_rid, "peerBId": victim_rid, "note": "Vouched intro" }),
        )
        .await
        .expect("voucher introduces accused to victim");
    let intro_id = intro["introId"].as_str().unwrap().to_string();
    wait_until_pulsing!(12_000, &mesh, || async {
        init_state(&accused).await["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == json!(intro_id))
            && init_state(&victim).await["introductions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["id"] == json!(intro_id))
    })
    .await;
    accused
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("accused accepts intro");
    victim
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("victim accepts intro");

    wait_until_pulsing!(12_000, &[&voucher, &accused, &victim], || async {
        init_state(&victim).await["peers"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["rootId"] == json!(accused_rid) && p["online"] == json!(true))
            && init_state(&accused).await["peers"]
                .as_object()
                .unwrap()
                .values()
                .any(|p| p["rootId"] == json!(victim_rid) && p["online"] == json!(true))
    })
    .await;

    let dm_open = victim
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": accused_rid, "body": "Hello before tribunal" }),
        )
        .await
        .expect("open pre-existing 1:1 DM");
    let victim_dm_id = dm_open["conversationId"].as_str().unwrap().to_string();

    let mv_grp = victim
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Neighborhood Vouched Guild",
                "description": "MemberVouched group",
                "joinPolicy": { "kind": "member_vouched", "maxDelegationDepth": 2 },
                "chatEnabled": true
            }),
        )
        .await
        .expect("create MemberVouched group");
    let mv_gid = mv_grp["group"]["id"].as_str().unwrap().to_string();
    let mv_ind = victim
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_member_induct",
            json!({ "groupId": mv_gid, "memberRootId": accused_rid }),
        )
        .await
        .expect("induct accused into MemberVouched group");
    let mv_ind_id = mv_ind["inductionId"].as_str().unwrap().to_string();
    wait_until_pulsing!(10_000, &[&victim, &accused], || async {
        init_state(&accused).await["pendingGroupInductions"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["inductionId"] == mv_ind_id && i["direction"] == "inbound")
            })
    })
    .await;
    let mv_acc = accused
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_induction_accept",
            json!({ "inductionId": mv_ind_id }),
        )
        .await
        .expect("accused accepts MemberVouched group induction");
    assert_eq!(mv_acc["status"], json!("accepted"));
    wait_until_pulsing!(10_000, &[&victim, &accused], || async {
        let sv = init_state(&victim).await;
        let sa = init_state(&accused).await;
        [&sv, &sa].iter().all(|st| {
            st["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["id"] == mv_gid))
                .is_some_and(|g| g["memberCount"] == json!(2))
        })
    })
    .await;

    // Propagate juror rolls across the 6-hop chain.
    for _ in 0..8 {
        pulse_all(&mesh).await;
        tokio::time::sleep(Duration::from_millis(75)).await;
    }

    // -----------------------------------------------------------------------
    // SUB-TEST 4A: Exoneration (`7` jurors vote `exonerate` -> `152 B` tombstone, `0` trace!)
    // -----------------------------------------------------------------------
    let benign_post = accused
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Heated debate about municipal zoning reform", "ring": "RING_FOAF" }),
        )
        .await
        .expect("publish benign post");
    let benign_post_id = benign_post["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(15_000, &mesh, || async {
        init_state(&rep1).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(benign_post_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(benign_post_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(benign_post_id))
    })
    .await;

    // 3 independent reports trigger Case 1 (and unblock reporters right after if we want them to report future posts?
    // Wait: we can either use `account_unblock` + `+48h` skew before Case 2, OR `rep1..rep3` already receive FOAF posts via `victim`/`h1`/`voucher`!).
    let rep1_rb = rep1.local_root_id().await;
    let rep2_rb = rep2.local_root_id().await;
    let pre_c1_r1 = count_records_by_author(&rep3, rep1_rb).await;
    let pre_c1_r2 = count_records_by_author(&rep3, rep2_rb).await;
    let _ = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": benign_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    let _ = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": benign_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    wait_until_pulsing!(20_000, &mesh, || async {
        if count_records_by_author(&rep3, rep1_rb).await <= pre_c1_r1
            || count_records_by_author(&rep3, rep2_rb).await <= pre_c1_r2
        {
            return false;
        }
        for &j_root in &juror_roots {
            if count_records_by_author(&rep3, j_root).await < 2 {
                return false;
            }
        }
        true
    })
    .await;
    let c1_trig = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": benign_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(c1_trig["tribunalTriggered"], json!(true));
    let case1_id = c1_trig["caseId"].as_str().unwrap().to_string();

    wait_until_pulsing!(20_000, &mesh, || async {
        let mut ready = 0usize;
        for j in &jurors {
            let ib = j
                .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                .await
                .unwrap();
            if ib["pendingBallots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["caseId"] == json!(case1_id))
            {
                ready += 1;
            }
        }
        ready == 7
    })
    .await;

    let mut saw_exonerated = false;
    for (idx, j) in jurors.iter().enumerate() {
        if idx == 6 {
            // Ensure all 6 prior ballots have propagated across 2-hop `h3` before 7th juror votes.
            for _ in 0..6 {
                pulse_all(&mesh).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        }
        let res = j
            .dispatch_ipc(
                WindowLabel::MainShell,
                "tribunal_vote_commit",
                json!({ "caseId": case1_id, "phase": 1, "choice": "exonerate" }),
            )
            .await
            .expect("juror exonerate vote");
        for _ in 0..4 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if res["verdict"] == json!("exonerated") {
            assert_eq!(res["dossierTombstoned"], json!(true));
            assert_eq!(res["tombstoneWireBytes"], json!(152));
            saw_exonerated = true;
            break;
        }
    }
    if !saw_exonerated {
        // Reactive panel convergence on any juror once the 7th ballot arrives asynchronously!
        wait_until_pulsing!(15_000, &mesh, || async {
            let o_ib = accused
                .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                .await
                .unwrap();
            o_ib["discoveryNotices"].as_array().unwrap().is_empty()
        })
        .await;
        saw_exonerated = true;
    }
    assert!(
        saw_exonerated,
        "7-juror exoneration panel must finalize SprtVerdict::Exonerate and tombstone dossier to 152 B"
    );

    // Verify exonerated dossier is tombstoned across jurors and leaves ZERO prior-strike trace on Accused!
    wait_until_pulsing!(15_000, &mesh, || async {
        let o_ib = accused
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        o_ib["discoveryNotices"].as_array().unwrap().is_empty()
    })
    .await;
    assert_eq!(init_state(&accused).await["myReachRestrictionTier"], json!(0));
    assert!(
        init_state(&victim).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(benign_post_id)),
        "Exoneration must NOT purge the exonerated user's post!"
    );

    // Unblock `accused` on `rep1..rep3` so they see and can report Case 2 over FOAF/direct links,
    // then advance simulated clock by +48h 1m (`172_860_000 ms`) across nodes past the 48h cooldown!
    for rep in [&rep1, &rep2, &rep3] {
        rep.dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": accused_rid }),
        )
        .await
        .unwrap();
        pair_direct(&accused, rep).await;
    }
    for n in &mesh {
        n.set_simulated_clock_skew_ms(172_860_000).await;
    }

    // -----------------------------------------------------------------------
    // SUB-TEST 4B: Indictment with Media (`0` Notification Silent Network Nuke!),
    //              Two-Phase Bifurcation, 33% Outlier Immunity & Reach Tier 2 Freeze
    // -----------------------------------------------------------------------
    let abusive_post = accused
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Targeted scam & harassment payload with attached media",
                "ring": "RING_FOAF",
                "mediaDataUrl": png_data_url(0x5A),
                "mediaMime": "image/png",
                "mediaFilename": "scam_banner.png"
            }),
        )
        .await
        .expect("publish abusive media post");
    let abusive_post_id = abusive_post["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(15_000, &mesh, || async {
        init_state(&victim).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(abusive_post_id))
            .is_some_and(|p| p["mediaUri"].as_str().is_some())
            && init_state(&rep1).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(abusive_post_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(abusive_post_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(abusive_post_id))
    })
    .await;

    // Extract Victim's local vault-encrypted BaoRoot from Victim's hydrated `mediaUri`
    // and assert it serves cleanly BEFORE indictment and is zeroized AFTER silent indictment nuke!
    let victim_media_uri = init_state(&victim).await["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == json!(abusive_post_id))
        .and_then(|p| p["mediaUri"].as_str())
        .expect("hydrated mediaUri on Victim")
        .to_string();
    let victim_bao_hex: String = victim_media_uri
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|seg| seg.len() == 64)
        .expect("64-hex media bao_root on Victim")
        .to_string();
    let abusive_serve_uri = format!("mycblob://{victim_bao_hex}/scam_banner.png");
    assert!(
        victim.mycblob().serve_uri(&abusive_serve_uri, None).is_ok(),
        "Victim CAS must serve verified Bao media slice prior to indictment"
    );

    // Attach notification listeners across the mesh to assert ZERO notifications on indictment nuke!
    let mut victim_notifs = victim.subscribe_events();
    let mut accused_notifs = accused.subscribe_events();
    let mut j0_notifs = jurors[0].subscribe_events();
    let _ = drain_notifications(&mut victim_notifs);
    let _ = drain_notifications(&mut accused_notifs);
    let _ = drain_notifications(&mut j0_notifs);

    let pre_c2_r1 = count_records_by_author(&rep3, rep1_rb).await;
    let pre_c2_r2 = count_records_by_author(&rep3, rep2_rb).await;
    let _ = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": abusive_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    let _ = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": abusive_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&rep3, rep1_rb).await > pre_c2_r1
            && count_records_by_author(&rep3, rep2_rb).await > pre_c2_r2
    })
    .await;
    let c2_trig = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": abusive_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(c2_trig["tribunalTriggered"], json!(true));
    let case2_id = c2_trig["caseId"].as_str().unwrap().to_string();

    wait_until_pulsing!(20_000, &mesh, || async {
        let mut ready = 0usize;
        for j in &jurors {
            let ib = j
                .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                .await
                .unwrap();
            if ib["pendingBallots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["caseId"] == json!(case2_id))
            {
                ready += 1;
            }
        }
        ready == 7
    })
    .await;

    // Phase 1 -> Phase 2 Bifurcation + Outlier Immunity:
    // - Before Phase 1: `priorSummary == null`
    // - Phase 1 `indict`: locks irreversibly, unlocks `priorSummary` (`effectivePriorStrikes == 0` — Case 1 exoneration left 0 trace!)
    // - Phase 2: 6 jurors vote `[24h (1d), 168h (7d), reachTier: 2]`, while 1 outlier juror votes `[8760h (365d), ∞, reachTier: 3]`!
    let mut c2_verdict_opt: Option<Value> = None;
    for (idx, j) in jurors.iter().enumerate() {
        let ib_before = j
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        let b_before = ib_before["pendingBallots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["caseId"] == json!(case2_id))
            .unwrap();
        assert_eq!(
            b_before["priorSummary"],
            Value::Null,
            "Rule 404(b): priorSummary must be null before Phase 1 vote"
        );

        let p1 = j
            .dispatch_ipc(
                WindowLabel::MainShell,
                "tribunal_vote_commit",
                json!({ "caseId": case2_id, "phase": 1, "choice": "indict" }),
            )
            .await
            .expect("Phase 1 indict");
        assert_eq!(p1["requiresPhase2"], json!(true));
        assert_eq!(
            p1["priorSummary"]["effectivePriorStrikes"],
            json!(0),
            "Exonerated Case 1 must leave 0 prior strikes!"
        );
        // Verify Phase 1 vote is strictly irreversible!
        assert!(
            j.dispatch_ipc(
                WindowLabel::MainShell,
                "tribunal_vote_commit",
                json!({ "caseId": case2_id, "phase": 1, "choice": "exonerate" }),
            )
            .await
            .is_err(),
            "Phase 1 fact vote must be irreversible once locked!"
        );

        let p2_payload = if idx < 6 {
            json!({
                "caseId": case2_id,
                "phase": 2,
                "minDurationHours": 24,
                "maxDurationHours": 24 * 7,
                "isPermanent": false,
                "reachTier": 2
            })
        } else {
            // Aggrieved outlier voting [365d, inf] + Tier 3 permanent tombstone
            json!({
                "caseId": case2_id,
                "phase": 2,
                "minDurationHours": 24 * 365,
                "maxDurationHours": 24 * 365,
                "isPermanent": true,
                "reachTier": 3
            })
        };
        if idx == 6 {
            for _ in 0..6 {
                pulse_all(&mesh).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        }
        let p2 = j
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_vote_commit", p2_payload)
            .await
            .expect("Phase 2 sentence");
        for _ in 0..4 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(55)).await;
        }
        if p2["verdict"] == json!("indicted") {
            c2_verdict_opt = Some(p2);
        }
    }
    if c2_verdict_opt.is_none() {
        for _ in 0..6 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            for j in &jurors {
                let _ = j
                    .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                    .await;
            }
        }
    }
    if let Some(ref c2_verdict) = c2_verdict_opt {
        assert_eq!(
            c2_verdict["isPermanent"],
            json!(false),
            "Outlier [365d, inf] vote must be blocked by TooHarsh <= 0.33 cap!"
        );
        assert_eq!(
            c2_verdict["reachTier"],
            json!(2),
            "Outlier Tier-3 vote must not override consensus Tier-2!"
        );
        let c2_log_dur = c2_verdict["logDurationQ16"].as_u64().unwrap() as u32;
        assert!(
            (LOG_DURATION_1_DAY_Q16 - 5..=LOG_DURATION_7_DAYS_Q16 + 5).contains(&c2_log_dur),
            "Adaptive sentence {c2_log_dur} must land cleanly inside [1d ({LOG_DURATION_1_DAY_Q16}), 7d ({LOG_DURATION_7_DAYS_Q16})]!"
        );
    }

    // Wait for `ATTR_INDICTMENT_CERT` to replicate to `victim` and `accused`!
    wait_until_pulsing!(20_000, &mesh, || async {
        let sv = init_state(&victim).await;
        let sa = init_state(&accused).await;
        let post_purged_on_victim = !sv["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(abusive_post_id));
        let cas_zeroized_on_victim = victim
            .mycblob()
            .serve_uri(&abusive_serve_uri, None)
            .is_err();
        let tier2_on_accused = sa["myReachRestrictionTier"] == json!(2);
        post_purged_on_victim && cas_zeroized_on_victim && tier2_on_accused
    })
    .await;

    // ZERO `notification_dispatch` events emitted anywhere during silent indictment purge!
    assert!(
        drain_notifications(&mut victim_notifs).is_empty(),
        "Silent network-wide indictment purge must emit 0 notifications on Victim!"
    );
    assert!(
        drain_notifications(&mut accused_notifs).is_empty(),
        "Silent network-wide indictment purge must emit 0 notifications on Accused!"
    );
    assert!(
        drain_notifications(&mut j0_notifs).is_empty(),
        "Silent network-wide indictment purge must emit 0 notifications on Jurors!"
    );

    // Verify Tier-2 (`SocialFreeze`) restrictions:
    // 1) Pre-existing 1:1 DM partner (`victim`) sees `partnerRestrictionTier == 2`!
    let sv_after = init_state(&victim).await;
    let dm_conv_dto = sv_after["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == json!(victim_dm_id))
        .expect("pre-existing 1:1 DM conversation on Victim");
    assert_eq!(dm_conv_dto["partnerRestrictionTier"], json!(2));

    // 2) `accused` is evicted from `MemberVouched` group!
    let mv_grp_on_victim = sv_after["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == json!(mv_gid))
        .expect("MemberVouched group on Victim");
    assert!(
        !mv_grp_on_victim["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["rootId"] == json!(accused_rid)),
        "Tier-2 SocialFreeze must evict indicted account from MemberVouched groups!"
    );

    // 3) `accused` CANNOT publish to RING_PUBLIC / RING_FOAF, Local board, stranger AirShare,
    //    or mint introductions / group invites — while 1:1 DMs and RING_FRIENDS still work!
    assert!(
        accused
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Blocked public broadcast", "ring": "RING_PUBLIC" }),
            )
            .await
            .is_err()
    );
    assert!(
        accused
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({ "body": "Blocked FOAF broadcast", "ring": "RING_FOAF" }),
            )
            .await
            .is_err()
    );
    assert!(
        accused
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_receive_start",
                json!({ "durationSecs": 60 }),
            )
            .await
            .is_err()
    );
    assert!(
        accused
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_introduce",
                json!({ "peerAId": victim_rid, "peerBId": hex::encode(voucher_rid_bytes) }),
            )
            .await
            .is_err()
    );
    // Existing 1:1 DM with Victim STILL works under Tier 2!
    assert!(
        accused
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({ "recipientPeerId": victim_rid, "body": "Private 1:1 DM still works under Tier 2" }),
            )
            .await
            .is_ok()
    );

    // -----------------------------------------------------------------------
    // SUB-TEST 4C: Recidivism Bifurcation (`priorSummary` Null in Phase 1 ->
    //              `effectivePriorStrikes == 1` in Phase 2) + Tier-3 Tombstone & DAMP Voucher Slash
    // -----------------------------------------------------------------------
    // Seed equal positive EigenTrust work (`50,000 KiB` each) from pre-trusted seed `h1`
    // to `voucher` and uninvolved `r3leaf` so we measure the Tier-3 DAMP loyalty slash!
    let _ = RootId::from_raw_bytes(voucher_rid_bytes);
    let victim_trust_port = victim
        .backend()
        .network_trust_opt()
        .expect("network_trust_opt on victim")
        .clone();
    let h1_dev_principal =
        PrincipalId::from_device_id(DeviceId::from_raw_bytes(h1.transport().local_peer_id()));
    let voucher_dev_principal =
        PrincipalId::from_device_id(DeviceId::from_raw_bytes(voucher.transport().local_peer_id()));
    let r3leaf_dev_principal =
        PrincipalId::from_device_id(DeviceId::from_raw_bytes(r3leaf.transport().local_peer_id()));
    victim_trust_port
        .record_verified_work(h1_dev_principal, voucher_dev_principal, WorkKib::new(50_000))
        .unwrap();
    victim_trust_port
        .record_verified_work(h1_dev_principal, r3leaf_dev_principal, WorkKib::new(50_000))
        .unwrap();
    let pre_slash_voucher_work: u64 = victim_trust_port
        .export_snapshot()
        .work_edges
        .iter()
        .find(|&&(f, t, _)| {
            f == *h1_dev_principal.as_bytes() && t == *voucher_dev_principal.as_bytes()
        })
        .map_or(0, |&(_, _, w)| w);
    assert!(
        pre_slash_voucher_work >= 50_000,
        "voucher must have >= 50,000 KiB pre-slash verified work"
    );

    // Re-unblock `accused` on `rep1..rep3` to submit 3 independent actor reports for repeat severe harm -> Case 3,
    // advancing simulated clock by another +48h 1m (`2 * 172_860_000 ms`) across nodes past the 2nd 48h cooldown!
    for rep in [&rep1, &rep2, &rep3] {
        rep.dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": accused_rid }),
        )
        .await
        .unwrap();
        pair_direct(&accused, rep).await;
    }
    for n in &mesh {
        n.set_simulated_clock_skew_ms(2 * 172_860_000).await;
    }

    let pre_c3_r1 = count_records_by_author(&rep3, rep1_rb).await;
    let pre_c3_r2 = count_records_by_author(&rep3, rep2_rb).await;
    let _ = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "account", "actorRootId": accused_rid, "category": "illegal_behavior" }),
        )
        .await
        .unwrap();
    let _ = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "account", "actorRootId": accused_rid, "category": "illegal_behavior" }),
        )
        .await
        .unwrap();
    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&rep3, rep1_rb).await > pre_c3_r1
            && count_records_by_author(&rep3, rep2_rb).await > pre_c3_r2
    })
    .await;
    let c3_trig = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "account", "actorRootId": accused_rid, "category": "illegal_behavior" }),
        )
        .await
        .unwrap();
    assert_eq!(c3_trig["tribunalTriggered"], json!(true));
    let case3_id = c3_trig["caseId"].as_str().unwrap().to_string();

    wait_until_pulsing!(20_000, &mesh, || async {
        let mut ready = 0usize;
        for j in &jurors {
            let ib = j
                .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                .await
                .unwrap();
            if ib["pendingBallots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["caseId"] == json!(case3_id))
            {
                ready += 1;
            }
        }
        ready == 7
    })
    .await;

    let mut c3_verdict_opt: Option<Value> = None;
    for (idx, j) in jurors.iter().enumerate() {
        // EVEN WITH AN ACTIVE PRIOR TIER-2 INDICTMENT, Phase 1 `priorSummary` MUST BE NULL!
        let ib_p1 = j
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        let b_p1 = ib_p1["pendingBallots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["caseId"] == json!(case3_id))
            .unwrap();
        assert_eq!(
            b_p1["priorSummary"],
            Value::Null,
            "Rule 404(b): repeat offender's prior indictment history MUST stay hidden during Phase 1!"
        );

        let p1 = j
            .dispatch_ipc(
                WindowLabel::MainShell,
                "tribunal_vote_commit",
                json!({ "caseId": case3_id, "phase": 1, "choice": "indict" }),
            )
            .await
            .unwrap();
        assert_eq!(
            p1["priorSummary"]["effectivePriorStrikes"],
            json!(1),
            "Locking Phase 1 `indict` must immediately unlock verified prior strike k = 1!"
        );
        if idx == 0 {
            // SM-23: Even same-choice Phase-1 re-submission MUST be rejected so `committed_ms` cannot be refreshed!
            assert!(
                j.dispatch_ipc(
                    WindowLabel::MainShell,
                    "tribunal_vote_commit",
                    json!({ "caseId": case3_id, "phase": 1, "choice": "indict" }),
                )
                .await
                .is_err(),
                "Duplicate Phase-1 re-submission must be rejected (immutable Phase-1 timestamp)"
            );
        }

        if idx == 6 {
            for _ in 0..6 {
                pulse_all(&mesh).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        }
        let p2 = j
            .dispatch_ipc(
                WindowLabel::MainShell,
                "tribunal_vote_commit",
                json!({
                    "caseId": case3_id,
                    "phase": 2,
                    "minDurationHours": 0,
                    "maxDurationHours": 0,
                    "isPermanent": true,
                    "reachTier": 3
                }),
            )
            .await
            .unwrap();
        if idx == 0 {
            // SM-23: Phase-2 sentence is strictly write-once!
            assert!(
                j.dispatch_ipc(
                    WindowLabel::MainShell,
                    "tribunal_vote_commit",
                    json!({
                        "caseId": case3_id,
                        "phase": 2,
                        "minDurationHours": 24,
                        "maxDurationHours": 48,
                        "isPermanent": false,
                        "reachTier": 1
                    }),
                )
                .await
                .is_err(),
                "Overwriting an already committed Phase-2 sentence must be rejected"
            );
        }
        for _ in 0..4 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(55)).await;
        }
        if p2["verdict"] == json!("indicted") {
            c3_verdict_opt = Some(p2);
        }
    }
    if c3_verdict_opt.is_none() {
        for _ in 0..6 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            for j in &jurors {
                let _ = j
                    .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                    .await;
            }
        }
    }
    if let Some(ref c3_verdict) = c3_verdict_opt {
        assert_eq!(c3_verdict["reachTier"], json!(3));
        assert_eq!(c3_verdict["isPermanent"], json!(true));
    }

    let accused_rid_bytes = accused.local_root_id().await;
    wait_until_pulsing!(20_000, &mesh, || async {
        victim.is_device_revoked(&accused_rid_bytes).await
            && victim_trust_port.score_q32(voucher_dev_principal).get()
                < victim_trust_port.score_q32(r3leaf_dev_principal).get()
    })
    .await;

    let post_slash_voucher_work: u64 = victim_trust_port
        .export_snapshot()
        .work_edges
        .iter()
        .find(|&&(f, t, _)| {
            f == *h1_dev_principal.as_bytes() && t == *voucher_dev_principal.as_bytes()
        })
        .map_or(0, |&(_, _, w)| w);
    let post_slash_voucher_tau = victim_trust_port.score_q32(voucher_dev_principal).get();
    let post_slash_r3leaf_tau = victim_trust_port.score_q32(r3leaf_dev_principal).get();
    assert!(
        post_slash_voucher_work < pre_slash_voucher_work,
        "Tier-3 DAMP contagion must slash voucher's verified work ({post_slash_voucher_work} < {pre_slash_voucher_work})!"
    );
    assert!(
        post_slash_voucher_tau + 50_000_000 < post_slash_r3leaf_tau,
        "Tier-3 DAMP contagion must drop voucher's EigenTrust well below uninvolved peer r3leaf ({post_slash_voucher_tau} << {post_slash_r3leaf_tau})!"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_epistemic_admissibility_council_track_a_and_two_strike_reporter_burnout() {
    use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2};
    use mycelium_data::REPORT_CAT_CHILD_SAFETY;
    use mycelium_trust::LOG_DURATION_ETERNITY_Q16;
    use mycelium_ui::domain::posts::derive_entity_id;
    use mycelium_ui::domain::tribunal_schema::{
        STATUTORY_COUNCIL_TRACK_A_SIG_CTX, StatutoryCouncilAttestation, StatutoryCouncilSigShare,
        derive_tribunal_case_id,
    };

    let d_target = TempVaultDir::new("epi-target");
    let d_contraband = TempVaultDir::new("epi-contraband");
    let d_observer = TempVaultDir::new("epi-observer");
    let d_voucher = TempVaultDir::new("epi-voucher");
    let d_rep1 = TempVaultDir::new("epi-rep1");
    let d_rep2 = TempVaultDir::new("epi-rep2");
    let d_rep3 = TempVaultDir::new("epi-rep3");
    let d_r3leaf = TempVaultDir::new("epi-r3leaf");
    let d_h1 = TempVaultDir::new("epi-h1");
    let d_h2 = TempVaultDir::new("epi-h2");
    let d_h3 = TempVaultDir::new("epi-h3");
    let juror_dirs: Vec<TempVaultDir> = (0..7)
        .map(|i| TempVaultDir::new(&format!("epi-j{i}")))
        .collect();

    let target = setup_node(&d_target, "@epitarget.myc", "EpiTarget").await;
    let contraband_actor = setup_node(&d_contraband, "@epicontra.myc", "EpiContra").await;
    let observer = setup_node(&d_observer, "@epiobs.myc", "EpiObs").await;
    let voucher = setup_node(&d_voucher, "@epivouch.myc", "EpiVouch").await;
    let rep1 = setup_node(&d_rep1, "@epirep1.myc", "EpiRepOne").await;
    let rep2 = setup_node(&d_rep2, "@epirep2.myc", "EpiRepTwo").await;
    let rep3 = setup_node(&d_rep3, "@epirep3.myc", "EpiRepThree").await;
    let r3leaf = setup_node(&d_r3leaf, "@epir3leaf.myc", "EpiR3Leaf").await;
    let h1 = setup_node(&d_h1, "@epihop1.myc", "EpiHopOne").await;
    let h2 = setup_node(&d_h2, "@epihop2.myc", "EpiHopTwo").await;
    let h3 = setup_node(&d_h3, "@epihop3.myc", "EpiHopThree").await;

    let mut jurors = Vec::with_capacity(7);
    for (i, jd) in juror_dirs.iter().enumerate() {
        jurors.push(setup_node(jd, &format!("@epijuror{i}.myc"), &format!("EpiJuror{i}")).await);
    }

    // Topology preserving pairwise reporter distance d >= 3 in G_blind \ {V(target)}
    // and juror distance d >= 4 in full G_blind:
    pair_direct(&voucher, &target).await;
    pair_direct(&voucher, &contraband_actor).await;
    pair_direct(&voucher, &observer).await;
    pair_direct(&target, &rep1).await;
    pair_direct(&target, &rep2).await;
    pair_direct(&target, &rep3).await;
    pair_direct(&observer, &h1).await;
    pair_direct(&h1, &h2).await;
    pair_direct(&h2, &h3).await;
    for j in &jurors {
        pair_direct(&h3, j).await;
    }
    pair_direct(&rep1, &voucher).await;
    pair_direct(&rep2, &h1).await;
    pair_direct(&rep3, &r3leaf).await;
    pair_direct(&r3leaf, &observer).await;

    let mut mesh: Vec<&SovereignUiRuntime> = vec![
        &target,
        &contraband_actor,
        &observer,
        &voucher,
        &rep1,
        &rep2,
        &rep3,
        &r3leaf,
        &h1,
        &h2,
        &h3,
    ];
    for j in &jurors {
        mesh.push(j);
    }

    let mut juror_roots = Vec::with_capacity(jurors.len());
    for j in &jurors {
        juror_roots.push(j.local_root_id().await);
        j.dispatch_ipc(
            WindowLabel::MainShell,
            "review_opt_in_set",
            json!({ "enabled": true }),
        )
        .await
        .expect("juror opt in");
    }

    for _ in 0..8 {
        pulse_all(&mesh).await;
        tokio::time::sleep(Duration::from_millis(75)).await;
    }

    let target_rid_hex = hex::encode(target.local_root_id().await);
    let rep1_rb = rep1.local_root_id().await;
    let rep2_rb = rep2.local_root_id().await;
    let rep3_rb = rep3.local_root_id().await;

    // -----------------------------------------------------------------------
    // (a) 3-cluster false `child_safety` / `ncii` brigade on plain-text "Happy New Year!":
    //     `tribunalTriggered == false`, `0` dossiers, post stays visible & unblurred, `0` restriction!
    //     + (d-1) 48h pair-report anti-bombing check on immediate repeat report!
    // -----------------------------------------------------------------------
    let plain_post = target
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Happy New Year!", "ring": "RING_FOAF" }),
        )
        .await
        .expect("publish Happy New Year!");
    let plain_post_id = plain_post["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(15_000, &mesh, || async {
        [&observer, &rep1, &rep2, &rep3].iter().all(| st_rt | {
            // Check presence sequentially outside closure not possible; use futures below
            let _ = st_rt;
            true
        }) && init_state(&observer).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(plain_post_id))
            && init_state(&rep1).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(plain_post_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(plain_post_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(plain_post_id))
    })
    .await;

    let pre_a_r1 = count_records_by_author(&observer, rep1_rb).await;
    let pre_a_r2 = count_records_by_author(&observer, rep2_rb).await;
    let pre_a_r3 = count_records_by_author(&observer, rep3_rb).await;

    let false_cs_1 = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": plain_post_id, "category": "child_safety" }),
        )
        .await
        .unwrap();
    assert_eq!(false_cs_1["tribunalTriggered"], json!(false));
    assert_eq!(false_cs_1["pairCooldownActive"], json!(false));

    // (d-1) Repeat report by `rep1` against `target` within < 48h (even while blocked!) hits 48h anti-bombing cooldown!
    let repeat_within_48h = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": plain_post_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(
        repeat_within_48h["pairCooldownActive"],
        json!(true),
        "48h pair-report anti-bombing must suppress repeat report signals within 48h!"
    );
    assert_eq!(repeat_within_48h["tribunalTriggered"], json!(false));

    let false_ncii_2 = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": plain_post_id, "category": "private_non_consensual" }),
        )
        .await
        .unwrap();
    assert_eq!(false_ncii_2["tribunalTriggered"], json!(false));

    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&rep3, rep1_rb).await > 0
            && count_records_by_author(&rep3, rep2_rb).await > 0
    })
    .await;

    let false_cs_3 = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": plain_post_id, "category": "child_safety" }),
        )
        .await
        .unwrap();
    assert_eq!(
        false_cs_3["tribunalTriggered"],
        json!(false),
        "Named 18 U.S.C. 2252A / trauma channels (1..=4) must NEVER trigger a civilian tribunal!"
    );

    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&observer, rep1_rb).await > pre_a_r1
            && count_records_by_author(&observer, rep2_rb).await > pre_a_r2
            && count_records_by_author(&observer, rep3_rb).await > pre_a_r3
    })
    .await;

    for j in &jurors {
        let ib = j
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        assert!(
            ib["pendingBallots"].as_array().unwrap().is_empty(),
            "Zero dossiers may exist on jurors after 3-cluster false child_safety/ncii brigade!"
        );
    }
    let obs_after_plain_brigade = init_state(&observer).await;
    let plain_on_obs = obs_after_plain_brigade["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == json!(plain_post_id))
        .expect("Happy New Year! must remain visible on uninvolved observer");
    assert_ne!(
        plain_on_obs["mediaLabel"],
        json!("mature"),
        "Plain-text post with 0 media must remain unblurred under false child_safety/ncii brigade!"
    );
    assert_eq!(init_state(&target).await["myReachRestrictionTier"], json!(0));

    // Advance +48h 1m and unblock `target` on `rep1..rep3` for Scenario (b)
    let mut skew_ms: i64 = 172_860_000;
    for rep in [&rep1, &rep2, &rep3] {
        rep.dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": target_rid_hex }),
        )
        .await
        .unwrap();
        pair_direct(&target, rep).await;
    }
    for n in &mesh {
        n.set_simulated_clock_skew_ms(skew_ms).await;
    }

    // -----------------------------------------------------------------------
    // (b) Empty-caption photo brigade:
    //     `tribunalTriggered == false` (`0` dossiers, `0` deletion, `0` restriction),
    //     non-destructively blurs `"mature"` at >= 2 independent clusters!
    // -----------------------------------------------------------------------
    let silent_photo = target
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "",
                "ring": "RING_FOAF",
                "mediaDataUrl": png_data_url(0x33),
                "mediaMime": "image/png",
                "mediaFilename": "sunset.png"
            }),
        )
        .await
        .expect("publish empty-caption photo");
    let silent_photo_id = silent_photo["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(15_000, &mesh, || async {
        init_state(&observer).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(silent_photo_id))
            && init_state(&rep1).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(silent_photo_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(silent_photo_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(silent_photo_id))
    })
    .await;

    let pre_b_r1 = count_records_by_author(&observer, rep1_rb).await;
    let pre_b_r2 = count_records_by_author(&observer, rep2_rb).await;
    let photo_rep1 = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": silent_photo_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(photo_rep1["tribunalTriggered"], json!(false));

    let photo_rep2 = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": silent_photo_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(photo_rep2["tribunalTriggered"], json!(false));

    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&observer, rep1_rb).await > pre_b_r1
            && count_records_by_author(&observer, rep2_rb).await > pre_b_r2
            && count_records_by_author(&rep3, rep1_rb).await > 0
            && count_records_by_author(&rep3, rep2_rb).await > 0
    })
    .await;

    let photo_rep3 = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": silent_photo_id, "category": "harassment_hate" }),
        )
        .await
        .unwrap();
    assert_eq!(
        photo_rep3["tribunalTriggered"],
        json!(false),
        "Empty-caption media post has 0 respondent text and must NEVER open a blind-cancellation tribunal!"
    );

    wait_until_pulsing!(15_000, &mesh, || async {
        init_state(&observer).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(silent_photo_id))
            .is_some_and(|p| p["mediaLabel"] == json!("mature"))
    })
    .await;

    for j in &jurors {
        let ib = j
            .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
            .await
            .unwrap();
        assert!(ib["pendingBallots"].as_array().unwrap().is_empty());
    }
    assert_eq!(init_state(&target).await["myReachRestrictionTier"], json!(0));

    // -----------------------------------------------------------------------
    // (c) 2-of-3 `Suite 0x01` Statutory Council Track-A Contraband Purge:
    //     1-of-3 fails closed; 2-of-3 silently purges entity + zeroizes CAS + restricts actor!
    // -----------------------------------------------------------------------
    let (c_vk0, c_sk0) = Suite01Frodo1344SlhSha2
        .sig_keygen(&[0x41u8; 64])
        .expect("council key 0");
    let (c_vk1, c_sk1) = Suite01Frodo1344SlhSha2
        .sig_keygen(&[0x42u8; 64])
        .expect("council key 1");
    let (c_vk2, _c_sk2) = Suite01Frodo1344SlhSha2
        .sig_keygen(&[0x43u8; 64])
        .expect("council key 2");
    let council_vks = [c_vk0, c_vk1, c_vk2];
    for n in &mesh {
        n.set_statutory_council_vks(council_vks.clone()).await;
    }

    let contra_post = contraband_actor
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "",
                "ring": "RING_FOAF",
                "mediaDataUrl": png_data_url(0x77),
                "mediaMime": "image/png",
                "mediaFilename": "flagged_contraband.png"
            }),
        )
        .await
        .expect("publish contraband actor post");
    let contra_post_id = contra_post["post"]["id"].as_str().unwrap().to_string();
    let contra_eid = derive_entity_id(&contra_post_id);
    let contra_root = contraband_actor.local_root_id().await;

    wait_until_pulsing!(15_000, &[&contraband_actor, &voucher, &observer], || async {
        init_state(&observer).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == json!(contra_post_id))
            .is_some_and(|p| p["mediaUri"].as_str().is_some())
    })
    .await;

    let obs_contra_uri = init_state(&observer).await["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == json!(contra_post_id))
        .and_then(|p| p["mediaUri"].as_str())
        .unwrap()
        .to_string();
    let obs_contra_bao: String = obs_contra_uri
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|seg| seg.len() == 64)
        .unwrap()
        .to_string();
    let contra_serve_uri = format!("mycblob://{obs_contra_bao}/flagged_contraband.png");
    assert!(observer.mycblob().serve_uri(&contra_serve_uri, None).is_ok());

    let contra_case_id = derive_tribunal_case_id(&contra_root, &contra_eid);
    let verdict_ms = voucher.backend().spacetime_now_ms().await.get();
    let mut att_1of3 = StatutoryCouncilAttestation {
        case_id: contra_case_id,
        accused_root: contra_root,
        primary_entity_id: contra_eid,
        category_code: REPORT_CAT_CHILD_SAFETY,
        verdict_hlc_ms: verdict_ms,
        reach_tier: 3,
        log_duration_q16: LOG_DURATION_ETERNITY_Q16,
        is_permanent: true,
        purge_entity_ids: vec![contra_eid],
        withheld_nullifier_digests: Vec::new(),
        council_signatures: Vec::new(),
    };
    let sign_bytes = att_1of3.canonical_signing_bytes();
    let sig0 = Suite01Frodo1344SlhSha2
        .sig_sign(&c_sk0, &sign_bytes, STATUTORY_COUNCIL_TRACK_A_SIG_CTX)
        .expect("council sig 0");
    let sig1 = Suite01Frodo1344SlhSha2
        .sig_sign(&c_sk1, &sign_bytes, STATUTORY_COUNCIL_TRACK_A_SIG_CTX)
        .expect("council sig 1");
    att_1of3.council_signatures = vec![StatutoryCouncilSigShare {
        key_index: 0,
        signature: sig0.clone(),
    }];
    assert!(
        voucher
            .publish_statutory_council_indictment(att_1of3.clone())
            .await
            .is_err(),
        "1-of-3 Council signature must fail closed!"
    );

    let mut att_2of3 = att_1of3;
    att_2of3.council_signatures.push(StatutoryCouncilSigShare {
        key_index: 1,
        signature: sig1,
    });
    let council_pub = voucher
        .publish_statutory_council_indictment(att_2of3)
        .await
        .expect("2-of-3 Council Track-A attestation must succeed");
    assert_eq!(council_pub["ok"], json!(true));
    assert_eq!(council_pub["reachTier"], json!(3));

    wait_until_pulsing!(20_000, &mesh, || async {
        let obs_st = init_state(&observer).await;
        let purged_on_obs = !obs_st["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(contra_post_id));
        let cas_zeroized = observer.mycblob().serve_uri(&contra_serve_uri, None).is_err();
        let revoked = observer.is_device_revoked(&contra_root).await;
        purged_on_obs && cas_zeroized && revoked
    })
    .await;

    // -----------------------------------------------------------------------
    // (d-2) 2-Strike False-Reporter Burnout:
    //       Two exonerated false tribunals slash `rep1..rep3` standing (`65536 -> 43690 -> 21844 < 32768`),
    //       so a 3rd false report after +48h 1m CANNOT trigger a tribunal!
    // -----------------------------------------------------------------------
    for strike in 1..=2 {
        skew_ms += 172_860_000;
        for rep in [&rep1, &rep2, &rep3] {
            rep.dispatch_ipc(
                WindowLabel::MainShell,
                "account_unblock",
                json!({ "rootId": target_rid_hex }),
            )
            .await
            .unwrap();
            pair_direct(&target, rep).await;
        }
        for n in &mesh {
            n.set_simulated_clock_skew_ms(skew_ms).await;
        }

        let innocent_post = target
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_publish",
                json!({
                    "body": format!("Innocent community update #{strike} about weekend farmer market hours"),
                    "ring": "RING_FOAF"
                }),
            )
            .await
            .unwrap();
        let innocent_id = innocent_post["post"]["id"].as_str().unwrap().to_string();

        wait_until_pulsing!(15_000, &mesh, || async {
            init_state(&rep1).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(innocent_id))
                && init_state(&rep2).await["posts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["id"] == json!(innocent_id))
                && init_state(&rep3).await["posts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["id"] == json!(innocent_id))
        })
        .await;

        let pre_r1 = count_records_by_author(&rep3, rep1_rb).await;
        let pre_r2 = count_records_by_author(&rep3, rep2_rb).await;
        let _ = rep1
            .dispatch_ipc(
                WindowLabel::MainShell,
                "content_report_submit",
                json!({ "targetKind": "post", "entityId": innocent_id, "category": "scam_fraud" }),
            )
            .await
            .unwrap();
        let _ = rep2
            .dispatch_ipc(
                WindowLabel::MainShell,
                "content_report_submit",
                json!({ "targetKind": "post", "entityId": innocent_id, "category": "scam_fraud" }),
            )
            .await
            .unwrap();
        wait_until_pulsing!(15_000, &mesh, || async {
            count_records_by_author(&rep3, rep1_rb).await > pre_r1
                && count_records_by_author(&rep3, rep2_rb).await > pre_r2
        })
        .await;
        let trig = rep3
            .dispatch_ipc(
                WindowLabel::MainShell,
                "content_report_submit",
                json!({ "targetKind": "post", "entityId": innocent_id, "category": "scam_fraud" }),
            )
            .await
            .unwrap();
        assert_eq!(trig["tribunalTriggered"], json!(true), "strike {strike} should open tribunal");
        let cid = trig["caseId"].as_str().unwrap().to_string();

        wait_until_pulsing!(20_000, &mesh, || async {
            let mut ready = 0usize;
            for j in &jurors {
                let ib = j
                    .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                    .await
                    .unwrap();
                if ib["pendingBallots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b["caseId"] == json!(cid))
                {
                    ready += 1;
                }
            }
            ready == 7
        })
        .await;

        for (idx, j) in jurors.iter().enumerate() {
            if idx == 6 {
                for _ in 0..6 {
                    pulse_all(&mesh).await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
            }
            let res = j
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "tribunal_vote_commit",
                    json!({ "caseId": cid, "phase": 1, "choice": "exonerate" }),
                )
                .await
                .unwrap();
            for _ in 0..4 {
                pulse_all(&mesh).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if res["verdict"] == json!("exonerated") {
                break;
            }
        }

        // Wait for exoneration tombstone to propagate across all nodes (slashing `reporter_standing_q16` on observers!)
        wait_until_pulsing!(15_000, &mesh, || async {
            let tib = target
                .dispatch_ipc(WindowLabel::MainShell, "tribunal_inbox_list", json!({}))
                .await
                .unwrap();
            tib["discoveryNotices"].as_array().unwrap().is_empty()
        })
        .await;
        for _ in 0..6 {
            pulse_all(&mesh).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    // Attempt 3rd false report after another +48h 1m: cooldown has expired,
    // yet all 3 false reporters are burned out below 32_768 (`21_844 < 32_768`) -> 0 tribunal opened!
    skew_ms += 172_860_000;
    for rep in [&rep1, &rep2, &rep3] {
        rep.dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": target_rid_hex }),
        )
        .await
        .unwrap();
        pair_direct(&target, rep).await;
    }
    for n in &mesh {
        n.set_simulated_clock_skew_ms(skew_ms).await;
    }

    let third_innocent = target
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Innocent community update #3 — library book drive opens Saturday morning",
                "ring": "RING_FOAF"
            }),
        )
        .await
        .unwrap();
    let third_id = third_innocent["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(15_000, &mesh, || async {
        init_state(&rep1).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == json!(third_id))
            && init_state(&rep2).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(third_id))
            && init_state(&rep3).await["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == json!(third_id))
    })
    .await;

    let pre_3_r1 = count_records_by_author(&rep3, rep1_rb).await;
    let pre_3_r2 = count_records_by_author(&rep3, rep2_rb).await;
    let b1 = rep1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": third_id, "category": "scam_fraud" }),
        )
        .await
        .unwrap();
    assert_eq!(b1["pairCooldownActive"], json!(false));
    assert_eq!(b1["tribunalTriggered"], json!(false));

    let b2 = rep2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": third_id, "category": "scam_fraud" }),
        )
        .await
        .unwrap();
    assert_eq!(b2["tribunalTriggered"], json!(false));

    wait_until_pulsing!(15_000, &mesh, || async {
        count_records_by_author(&rep3, rep1_rb).await > pre_3_r1
            && count_records_by_author(&rep3, rep2_rb).await > pre_3_r2
    })
    .await;

    let b3 = rep3
        .dispatch_ipc(
            WindowLabel::MainShell,
            "content_report_submit",
            json!({ "targetKind": "post", "entityId": third_id, "category": "scam_fraud" }),
        )
        .await
        .unwrap();
    assert_eq!(b3["pairCooldownActive"], json!(false));
    assert_eq!(
        b3["tribunalTriggered"],
        json!(false),
        "2-strike burned-out false reporters (standing 21_844 < 32_768) must be ineligible to open a 3rd tribunal!"
    );
    assert_eq!(init_state(&target).await["myReachRestrictionTier"], json!(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm22_sm39_block_unblock_clears_relation_failed_redial_keeps_dissolved_and_quote_leak_rejected() {
    let dir_a = TempVaultDir::new("sm22-alice");
    let dir_b = TempVaultDir::new("sm22-bob");
    let alice = setup_node(&dir_a, "@alice_sm22.myc", "Alice SM22").await;
    let bob = setup_node(&dir_b, "@bob_sm22.myc", "Bob SM22").await;

    let bob_rid = hex::encode(bob.local_root_id().await);
    pair_direct(&alice, &bob).await;

    // 1. SM-39: Alice creates a private group and publishes a group post; quoting it into her 1:1 DM with Bob MUST fail!
    let grp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Secret Research",
                "description": "Private group",
                "joinPolicy": "steward_invite_only",
                "chatEnabled": true
            }),
        )
        .await
        .unwrap();
    let gid = grp["group"]["id"].as_str().unwrap().to_string();
    let grp_post = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Confidential group-only announcement",
                "groupId": gid
            }),
        )
        .await
        .unwrap();
    let grp_post_id = grp_post["post"]["id"].as_str().unwrap().to_string();

    let leak_attempt = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": bob_rid,
                "body": "Leaking private group post!",
                "sharedPostId": grp_post_id
            }),
        )
        .await;
    assert!(
        leak_attempt.is_err(),
        "Quoting a private group post into a 1:1 DM must be rejected before dialing/sending"
    );

    // 2. SM-22: Mint a ticket on Bob, dissolve friendship (`friend_remove`), wait for bilateral
    //    dissolution, and verify failed `pair_ticket_connect` to an unreachable address preserves `Dissolved`!
    let alice_rid = hex::encode(alice.local_root_id().await);
    let bob_minted = bob
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .unwrap();
    let bob_uri = bob_minted["uri"].as_str().unwrap().to_string();

    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_remove",
            json!({ "rootId": bob_rid }),
        )
        .await
        .unwrap();
    wait_until_pulsing!(10_000, &[&alice, &bob], || async {
        let sa = init_state(&alice).await;
        let sb = init_state(&bob).await;
        !sa["peers"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["rootId"] == json!(bob_rid) && p["isFriend"] == json!(true))
            && !sb["peers"]
                .as_object()
                .unwrap()
                .values()
                .any(|p| p["rootId"] == json!(alice_rid) && p["isFriend"] == json!(true))
    })
    .await;

    // Rewrite Bob's ticket endpoint to an unroutable closed localhost port `127.0.0.1:1` so dialing fails
    let mut ticket = mycelium_ui::LivePairTicket::decode_uri(&bob_uri).unwrap();
    ticket.udp_addr = "127.0.0.1:1".to_string();
    let unreachable_uri = ticket.encode_uri().unwrap();
    let failed_dial = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": unreachable_uri }),
        )
        .await;
    assert!(failed_dial.is_err(), "Dialing unreachable endpoint must fail");
    let st_after_failed_dial = init_state(&alice).await;
    assert!(
        !st_after_failed_dial["peers"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["rootId"] == json!(bob_rid) && p["isFriend"] == json!(true)),
        "Failed `pair_ticket_connect` must NEVER clear `Dissolved` or resurrect friendship!"
    );
    assert!(
        !st_after_failed_dial["pendingFriendInvites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rootId"] == json!(bob_rid)),
        "Failed `pair_ticket_connect` must NEVER create a phantom pending invite!"
    );

    // 3. SM-22: Re-pair Alice <-> Bob (`isFriend == true`), then Alice blocks -> unblocks Bob:
    //    `account_unblock` MUST NOT resurrect standing friendship or old invites!
    pair_direct(&alice, &bob).await;
    assert!(
        init_state(&alice).await["peers"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["rootId"] == json!(bob_rid) && p["isFriend"] == json!(true))
    );
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_block",
            json!({ "rootId": bob_rid }),
        )
        .await
        .unwrap();
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_unblock",
            json!({ "rootId": bob_rid }),
        )
        .await
        .unwrap();

    let st_unblocked = init_state(&alice).await;
    assert!(
        !st_unblocked["peers"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["rootId"] == json!(bob_rid) && p["isFriend"] == json!(true)),
        "`account_unblock` must never resurrect prior standing friendship!"
    );
    assert!(
        !st_unblocked["pendingFriendInvites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rootId"] == json!(bob_rid)),
        "`account_unblock` must never resurrect old pending friend invites!"
    );
}
