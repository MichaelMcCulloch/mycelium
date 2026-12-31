# Mycelium Clear — Cross-Platform Design Language

**Version:** 1.0.0  
**Tokens Source:** [`tokens.json`](./tokens.json)  
**Target Platforms:** Android (Material 3 / Jetpack Compose), iOS (SwiftUI), macOS (SwiftUI / AppKit), Windows (WinUI 3), Web

---

## 1. Core Principles

### 1.1 Invisible Cryptography
Mycelium runs on end-to-end encrypted, local-first, peer-verified infrastructure—and **none of it should ever show up in the user interface**. Users come to share moments, RSVP to dinners, and message friends, not to manage keys or inspect protocols. Security is a silent foundation: identity verification happens when scanning a friend's QR code, private groups work like ordinary group chats, and hardware-backed protection engages automatically without configuration screens or scary banners.

### 1.2 Airy Light First / Dim Navy Dark
Daylight is the default posture of **Mycelium Clear**: crisp `#FFFFFF` canvases (`color.light.canvas`), whisper-thin `#EFF3F4` hairlines (`color.light.hairline`), `#0F1419` high-contrast ink (`color.light.inkPrimary`), and vibrant `#1185FE` brand accents (`color.light.brandPrimary`).  
In dark mode, Mycelium deliberately avoids harsh `#000000` pure black in favor of **Dim Navy** (`#15202B`, `color.dark.canvas`) paired with `#1C2732` subtle surfaces (`color.dark.subtle`), `#2F3B47` hairlines (`color.dark.hairline`), and `#1D9BF0` brand blue (`color.dark.brandPrimary`). Dim Navy eliminates OLED black-smearing during fast feed scrolling and keeps late-night reading calm and legible.

### 1.3 The Unwitting User Test
Every screen, button, empty state, and error message must pass a simple gate before shipping:
> *"Could someone who has never heard of cryptography, decentralization, or peer-to-peer networking use this screen effortlessly on their first try without asking what a word means?"*

If a string, badge, or icon fails this test, rewrite it in everyday social language or remove it.

### 1.4 Platform-Idiomatic Navigation
Mycelium looks unmistakably like Mycelium in palette, typography, and card craft, while obeying the navigation muscle memory of each host OS. Android uses Material 3 bottom navigation and floating action buttons; iOS uses SwiftUI `TabView` and interactive bottom sheets; desktop and web use the classic 3-column reading layout.

### 1.5 Local-First Instant Feedback
Every local user action—liking a post, replying, sending a chat message, tapping **Going** on an event, or muting an account—commits to the local store and updates the UI in **`0ms` (`motion.duration.instant`)**. Never block taps behind network spinners. Background delivery and sync status appear quietly only when useful (e.g., `"Sending..."` -> `"Sent"` in direct messages, never modal loading gates).

---

## 2. Invisible-Crypto Vocabulary Table

No technical, cryptographic, or distributed-systems jargon may appear in user-facing copy, tooltips, accessibility labels, or error dialogs.

| Surface / Action | Forbidden Jargon | Approved Everyday Social Terms | Microcopy Examples |
| :--- | :--- | :--- | :--- |
| **Home** | Gossip feed, CRDT stream, DAG timeline, peer feed, signed posts, sync queue | **Home**, **Feed**, **Posts**, **Following**, **Latest** | `"You're all caught up"`, `"2 new posts from friends"` |
| **Campfires** | Ephemeral encrypted blobs, TTL capsules, MLS media stories, ring keys | **Campfires**, **Stories**, **Shared moments**, **Active now** | `"Share a moment"`, `"24h · Friends only"`, `"Tap to view"` |
| **Messages** | E2EE DM, MLS group, epoch, ratchet, ciphertext, forward secrecy, seal | **Messages**, **Chats**, **Direct messages**, **Group chat** | `"Message Maya..."`, `"Only people in this chat can read this"`, `"Sending..."` / `"Sent"` |
| **Events** | Capability-gated location, encrypted venue blob, RSVP proof, attestation | **Events**, **Plans**, **Going**, **Maybe**, **Can't go**, **Event address** | `"Exact address shown when you RSVP Going"`, `"Address unlocked · Tap for directions"` |
| **Profile** | Public key, `npub`, DID, Ed25519 fingerprint, Keystore tier, node ID | **Profile**, **Name**, **Handle**, **Bio**, **Theme**, **Account settings** | `"Edit profile"`, `"Appearance"`, `"Protected by your device"` (inside settings only) |
| **Import Posts** | Archive re-signing, DAG ingestion, JSON-LD migration, verifiable import | **Import Posts**, **Bring your posts**, **From X / Instagram / Bluesky** | `"Bring your old posts with you"`, `"Select your archive file (.zip)"`, `"Imported 412 posts"` |
| **Add a Friend** | Key exchange, QR public-key handshake, trust-on-first-use, peer pairing | **Add a Friend**, **Scan code**, **Show my code**, **Connected** | `"Scan a friend's code in person"`, `"You and Maya are now friends"` |
| **Muted Accounts** | Peer blocklist, gossip filter, local drop rule, key revocation | **Muted Accounts**, **Mute**, **Unmute**, **Hide posts from** | `"Mute Maya? You won't see their posts in Home."`, `"Muted accounts"` |
| **Unfollow** | Unsubscribe peer, prune sync edge, drop replication | **Unfollow**, **Remove friend**, **Stop following** | `"Unfollow Maya?"`, `"You'll stop seeing their posts in your feed."` |

---

## 3. Adaptive Breakpoints & Navigation Architecture

### 3.1 Breakpoint Classes
| Class | Viewport Width | Layout Posture |
| :--- | :--- | :--- |
| **Compact** | `< 600px` / `< 600dp` | Single-column stream, bottom navigation bar, full-width modal/bottom sheets |
| **Medium** | `600px – 1023px` / `600dp – 839dp` | Collapsed icon rail (`80dp`/`80px`) + centered feed column (`max-width: 600px`) |
| **Expanded** | `>= 1024px` / `>= 840dp` | Full 3-column desktop/tablet layout (`240px` nav rail + `600px` feed + `320px` contextual rail) |

### 3.2 Platform Navigation Specs

#### Android (`minSdk 24`, Material 3 / Jetpack Compose)
- **Phones (Compact):**
  - Material 3 `NavigationBar` pinned at bottom with 4 primary destinations: **Home**, **Campfires** (or integrated at top of Home + **Events** tab), **Events**, **Messages**, and **Profile** (recommended 4–5 tabs: `Home`, `Events`, `Messages`, `Profile`, with Campfires pinned at the top of `Home` and accessible via its ring strip).
  - Floating Action Button (`FloatingActionButton` in `brandPrimary`, `radius.lg` 16dp) in the bottom-right corner on `Home` for **New Post**, and on `Events` for **Create Event**.
  - Edge-to-edge drawing (`enableEdgeToEdge()`) with translucent system bars matching `canvas`.
- **Tablets & Foldables (Medium / Expanded):**
  - Transition from `NavigationBar` to Material 3 `NavigationRail` on the left (`80dp` compact rail, expanding to `PermanentNavigationDrawer` at `>= 1024dp`), placing the compose button at the top of the rail.
- **Touch Targets:** Minimum **`48dp × 48dp`** (`touchTargets.androidDp`) on every icon button, action chip, and card tap area.

#### iOS (SwiftUI)
- **iPhone (Compact):**
  - Native SwiftUI `TabView` with translucent system tab bar (`Home`, `Events`, `Messages`, `Profile`), keeping **Campfires** as the horizontal story ring strip above the `Home` feed.
  - Primary **New Post** compose trigger in the top-right navigation bar (or floating pill above tab bar) so thumb reach and iOS platform conventions remain natural.
  - All secondary flows (**QR Add-Friend**, **Create Event**, **Import Posts**, **Going-Gated Details**) use native SwiftUI `.sheet` with `.presentationDetents([.medium, .large])` and `.presentationDragIndicator(.visible)`.
- **iPad (Medium / Expanded):**
  - SwiftUI `NavigationSplitView` / sidebar adaptation when horizontal size class is `.regular`.
- **Touch Targets:** Minimum **`44pt × 44pt`** (`touchTargets.iosPt`) across all interactive controls.

#### macOS / Windows / Web (Desktop 3-Column Layout)
Inspired by the clean clarity of modern microblogging clients:
- **Left Column (`240px`, collapses to `72px` icon rail on Medium viewports):**
  - Mycelium wordmark, primary nav links (**Home**, **Campfires**, **Events**, **Messages**, **Profile**), **Add a Friend** quick action, and prominent pill-shaped **New Post** CTA (`brandPrimary`, `radius.pill`).
- **Center Column (`max-width: 600px`, bounded by `1px` `hairline` vertical borders):**
  - Sticky translucent header (`canvas` at 92% opacity + backdrop blur), Campfires story strip, and primary feed / conversation / event stream.
- **Right Column (`320px`, hidden below `1024px`):**
  - Search input (`subtle` fill, `radius.pill`), **Active Campfires** mini-list, **Upcoming Events** preview, and **Quick Add Friends** card.
- **Pointer Targets:** Minimum **`36px × 36px`** (`touchTargets.desktopPx`) with subtle `subtle` hover states (`120ms`).

---

## 4. Polymorphic Hardware Security UX Contract

Mycelium binds each device's identity silently to the strongest hardware security boundary available on that operating system—**never exposing key tiers, algorithms, or fallback warnings to the user during onboarding or everyday use**.

### 4.1 Platform Trust Tier Hierarchy

| Platform | Tier 1 (Highest Hardware) | Tier 2 (OS Hardware / Platform) | Tier 3 (Silent Software Fallback) |
| :--- | :--- | :--- | :--- |
| **Android (`minSdk 24`)** | **StrongBox Keymaster** (`API 28+`, dedicated HSM chip via `setIsStrongBoxBacked(true)`) | **Hardware-Backed TEE** (`API 24+`, Android Keystore inside TrustZone/TEE) | **Software Keystore / Missing-Self Fallback** (for devices on API 24–27 or budget hardware without hardware-backed Keystore, stored in app-private encrypted storage) |
| **iOS** | **Secure Enclave** (`SecAccessControl` non-exportable hardware key + Keychain metadata) | **iOS Keychain** (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for simulator/legacy edge cases) | *Not needed on shipping iOS hardware; Keychain handles simulator cleanly* |
| **macOS** | **Apple Silicon Secure Enclave** (Hardware-bound key via CryptoKit / Keychain) | **macOS Data Protection Keychain** (T2 / Intel Macs & VMs) | **Local File Keychain Fallback** (headless/unprivileged sessions) |
| **Windows** | **TPM 2.0 via CNG** (`Microsoft Platform Crypto Provider`) | **Windows Hello / DPAPI + CNG** (`Microsoft Software Key Storage Provider` protected by user credentials) | **DPAPI-Encrypted Local Vault** (VMs/devices with TPM disabled) |

### 4.2 Silent Operation Rules (UX Contract)
1. **Zero Friction Onboarding:** When a user creates their profile (`"What's your name?"`), Mycelium probes Tier 1 -> Tier 2 -> Tier 3 in `< 50ms` silently. The user never clicks `"Generate Keys"` or `"Select Security Provider"`.
2. **Never Scare the User:** Devices on Android Tier 3 (e.g., an older API 24 phone without StrongBox or TEE, or a Windows VM without TPM 2.0) must **never** display red badges, warning triangles, or `"Insecure Device"` alerts. Every tier provides functional protection seamlessly.
3. **Calm Settings Transparency Only:** Only if a user intentionally navigates to **Profile → Settings → Account Safety**, show a single calm, jargon-free status row:
   - Tier 1 / Tier 2: *"Device Protection: Hardware-protected on this phone"* (or *"this Mac"*, *"this PC"*)
   - Tier 3: *"Device Protection: Standard device protection"*
4. **Human Recovery & Multi-Device Continuity:** Never ask users to `"Back up your 24-word mnemonic"` or `"Export private key"`. Instead, offer:
   - **Link Another Device:** Scan a temporary QR code between your existing phone and new laptop (`"Approve this device"`).
   - **Save a Recovery Code:** Optional printable/password-manager passcard (`"Save a backup code in case you lose your phone"`).

---

## 5. Component Specifications

All dimensions, colors, radii, typography, and motion curves map directly to [`tokens.json`](./tokens.json).

### 5.1 Feed Card
- **Container:** Full width of the center column (`max-width: 600px`), `canvas` background, bottom border `1px` `hairline`, horizontal padding `spacing.16` (`16px`), vertical padding `spacing.12` (`12px`).
- **Layout:** Left `40px` circular avatar (`radius.pill`, fallback fill from `avatars.*` with `#FFFFFF` bold initials) + `spacing.12` gutter to right content column.
- **Header Row:** Author display name (`typography.subhead`, `inkPrimary`) + optional handle/timestamp (`typography.caption`, `inkSecondary`, separated by `·`, e.g., `Maya Lin · 14m`).
- **Body:** `typography.body` (`15px` / `21px` line height), `inkPrimary`. Optional rounded media attachment (`radius.lg` `16px`, `1px` `hairline` stroke).
- **Action Row:** 4 evenly spaced interactive targets (`>= touchTargets` per platform):
  - **Reply** (speech bubble icon + count in `inkSecondary`; hover `brandPrimary`)
  - **Repost** (arrows icon; active state uses `repostEmerald` `#00BA7C` with `motion.spring.snappy`)
  - **Like** (heart icon; active state uses `likeRose` `#F91880` with `motion.spring.snappy` scale pulse)
  - **Share / Save** (bookmark or share sheet icon in `inkSecondary`)
- **Local-First Rule:** Tapping Like or Repost toggles immediately (`0ms`) before any background propagation.

### 5.2 Campfires Story Ring & Viewer
- **Horizontal Strip:** Pinned directly below the Home header on Compact/Medium, and also surfaced in the Desktop right rail. `spacing.12` gap between `64px` circular avatar tiles.
- **Story Ring:**
  - **Unseen:** `2.5px` gradient stroke using `gradients.storyRing` (`#1185FE` -> `#7C3AED` -> `#F91880`) separated from the avatar by a `2px` `canvas` gap.
  - **Seen:** `1.5px` `hairline` stroke.
  - **Add Story ("Your Campfire"):** User's avatar with a `20px` `brandPrimary` `+` badge at bottom-right with a `2px` `canvas` ring.
- **Full-Screen Viewer:**
  - Supports photo stories and text-only stories backed by `gradients.storyCards` (`sunset`, `sky`, `berry`, `emerald`).
  - Top segmented progress bar (`2px` height, `radius.pill`, `#FFFFFF` fill over `rgba(255,255,255,0.3)` track).
  - Tap right 70% to advance, left 30% to go back, press-and-hold to pause, swipe down (`motion.spring.gentle`) to dismiss.
  - **Reduced Motion:** When OS reduced motion is active (`motion.reducedMotion.crossfadeOnly`), replace zoom/slide transitions with a `150ms` opacity crossfade.

### 5.3 Chat Bubbles (Messages)
- **Conversation List:** Avatar (`48px`) with `12px` `onlineGreen` dot (`2px` `canvas` border) when active, `subhead` name, `caption` preview & timestamp, and unread pill in `brandPrimary`.
- **Bubble Styling:**
  - **Incoming:** `subtle` background (`#F7F9FB` light / `#1C2732` dark), `inkPrimary` text, `radius.lg` (`16px`) with tighter `4px` inner corner on consecutive grouped messages.
  - **Outgoing:** `brandPrimary` background (`#1185FE` light / `#1D9BF0` dark), `#FFFFFF` text, `radius.lg` (`16px`).
- **Status Indicator:** Calm, single-word delivery indicators under the latest outgoing bubble (`Sending...`, `Sent`, `Delivered`) in `typography.micro` (`inkSecondary`). Zero lock icons or key-verification clutter inside message bubbles.

### 5.4 Going-Gated Event Card
- **Card Shell:** `elevated` surface, `1px` `hairline` border, `radius.lg` (`16px`), overflow clipped.
- **Header Banner:** `120px` tall cover photo or fallback gradient from `gradients.eventBanners` (`indigo`, `coral`, `emerald`, `amber`) with date badge overlay (`elevated` pill, `typography.micro`).
- **Content:**
  - Event Title (`typography.title` / `headline`, `inkPrimary`)
  - Host attribution (`Hosted by Maya Lin`) + date/time (`Sat, Dec 19 · 7:00 PM`) in `inkSecondary`.
- **RSVP Pill Bar:** Three `radius.pill` chips (`Going`, `Maybe`, `Can't go`). Selected `Going` chip uses `brandPrimary` fill (`#FFFFFF` ink) or `brandTint` with `brandPrimary` ink.
- **Going-Gated Address Reveal:**
  - **Before RSVP `Going`:** `subtle` surface banner (`radius.md` `12px`, `spacing.12` padding) with pin icon and calm copy: `"Exact address shown when you RSVP Going"`.
  - **Upon Tapping `Going`:** Immediately (`200ms` `motion.easing.standard` cross-reveal) transforms into the unlocked banner using `addressUnlockedBg` (`#E7F7EF` light / `#103326` dark) and `addressUnlockedInk` (`#0F7A4A` light / `#4ADE80` dark) displaying the full street address and a `"Directions"` link. No mention of capability tokens or decryption.

### 5.5 Profile Header & Theme Swatches
- **Header:** `140px` cover banner (solid or `gradients.eventBanners`), overlapping `80px` circular avatar (`4px` `canvas` border), top-right action cluster (`Edit profile` pill, `Add a Friend` icon button, `Settings` overflow).
- **Identity Block:** `typography.display` / `title` display name, `@handle` in `inkSecondary`, concise bio (`typography.body`), and friendly counts (`48 Friends · 124 Posts`).
- **Management Shortcuts:** Clean grouped rows in Settings/Profile for **Import Posts**, **Muted Accounts**, and **Appearance**.
- **Theme Swatches:** Three visual mini-card swatches side by side (`spacing.12` gap, `radius.md`):
  1. **Light** (`#FFFFFF` mini card + `#1185FE` accent bar)
  2. **Dim Navy** (`#15202B` mini card + `#1D9BF0` accent bar)
  3. **System** (split 50/50 Light & Dim Navy preview)
  Active swatch displays a `2px` `brandPrimary` border and checkmark pill.

### 5.6 QR Add-Friend Sheet
- **Presentation:** Bottom sheet on iOS/Android (`radius.xl` `20px` top corners), centered dialog on Desktop/Web (`420px` max width).
- **Segmented Switcher:** Two equal-width pills inside a `subtle` track: **My Code** and **Scan Code**.
- **My Code Tab:**
  - Always renders the QR code inside a pure `#FFFFFF` card (`radius.lg`, `spacing.20` padding) **even in Dim Navy Dark mode** to guarantee camera contrast and fast scanning.
  - Shows user's avatar, display name, and simple instruction: `"Ask your friend to point their camera here"` + secondary `"Share invite link"` button.
  - **Never** display hex key strings or fingerprints on this card.
- **Scan Code Tab:**
  - Native camera viewfinder with `240px` rounded square reticle (`radius.xl`).
  - On successful scan: haptic tick + `motion.spring.bouncy` confirmation card: `"You and Maya Lin are now friends"` with a single `"Done"` pill button.

### 5.7 Archive Importer ("Import Posts")
- **Entry Point:** **Profile → Settings → Import Posts** (and optional gentle prompt during onboarding).
- **Flow (3 Simple Steps):**
  1. **Choose Source:** Clean selectable tiles for **X / Twitter**, **Instagram**, **Bluesky**, or **Local JSON** (`subtle` cards, `radius.md`, `1px` `hairline`).
  2. **Select Archive File:** Native OS file picker (`.zip` / `.json`). Copy: `"Everything stays on your device while we read your archive."`
  3. **Preview & Import:** Shows a friendly summary (`"Found 412 posts and 86 photos from 2021–2026"`) with checkboxes (`Include replies`, `Include media`) and a single `brandPrimary` pill button: **"Import 412 posts"**.
- **Progress & Completion:** Smooth determinate progress bar (`brandPrimary` over `brandTint`) finishing with `"All 412 posts are now on your profile"` and a `"View Profile"` button. Zero mention of DAG nodes, re-signing, or local database compaction.
