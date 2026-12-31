# Mycelium Third-Party Notices & Corresponding Source

## Mycelium
Copyright (c) 2026 Michael McCulloch and Mycelium Contributors

Mycelium is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version (`AGPL-3.0-or-later`).

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the bundled `LICENSE` file or
<https://www.gnu.org/licenses/agpl-3.0.html> for details.

**Corresponding Source (AGPL-3.0 §6 & §13):**
<https://gitlab.semanticallyinvalid.net/mycelium/mycelium>

---

## Bundled Native Media Toolchain

### FFmpeg 7.1.1 (`LGPL-2.1-or-later`)
Copyright (c) 2000-2025 the FFmpeg developers

Mycelium bundles a minimal, audio-free static `ffmpeg` binary built **without**
`--enable-gpl` and **without** `--enable-nonfree`, governed by the GNU Lesser
General Public License, Version 2.1 or (at your option) any later version
(<https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html>).

- Upstream source archive: <https://ffmpeg.org/releases/ffmpeg-7.1.1.tar.xz>
- SHA-256: `733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1`
- Exact build configuration and flags: `scripts/ci/build-native-ffmpeg.sh` in the
  Mycelium source repository above.

### libwebp 1.5.0 (`BSD-3-Clause`)
Copyright (c) 2010-2024 Google Inc. All rights reserved.
- Upstream source archive: <https://storage.googleapis.com/downloads.webmproject.org/releases/webp/libwebp-1.5.0.tar.gz>
- SHA-256: `7d6fab70cf844bf6769077bd5d7a74893f8ffd4dfb42861745750c63c2a5c92c`

### zlib 1.3.1 (`Zlib`)
Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
- Upstream source archive: <https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz>
- SHA-256: `9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23`

---

## Rust Crate Dependencies

All third-party Rust crates linked into Mycelium binaries are pinned in
`Cargo.lock` (across the root workspace, `apps/desktop`,
`apps/android/rust-bridge`, and `apps/apple/rust-ffi`) and are licensed under
AGPL-3.0-compatible open-source licenses (`MIT`, `Apache-2.0`,
`Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`,
`Zlib`, `0BSD`, `CC0-1.0`, `Unlicense`, `Unicode-3.0`).
