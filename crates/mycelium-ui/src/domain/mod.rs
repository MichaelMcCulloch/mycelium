// SPDX-License-Identifier: AGPL-3.0-or-later
//! Acyclic Domain-Driven Design (DDD) Bounded Contexts for `mycelium-ui`.
//!
//! Dependency DAG (verified by `cyclecheck`):
//! `ipc::*` / `runtime` / `lib` -> `domain::*` -> (`error`, `verified_kernels`, `aura`, `constellation`, `mycblob`, `media_webp`).
//! No module in `domain::*` may import `fabric`, `transport`, `ipc`, `runtime`, or `server`.

pub mod admission;
pub mod contacts_view;
pub mod conversations;
pub mod gatherings;
pub mod notifications;
pub mod posts;
pub mod rel_codec;
pub mod social_graph;
pub mod social_schema;
pub mod tribunal_panel;
pub mod tribunal_schema;
pub mod visibility;

pub use gatherings::*;
pub use social_schema::*;
pub use tribunal_panel::*;
pub use tribunal_schema::*;
