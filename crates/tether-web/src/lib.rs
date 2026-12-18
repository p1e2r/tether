//! Tether's web client. Natively this crate is the session's state machine
//! (`machine`) and key mapping (`keys`), tested with `cargo test`; built for
//! `wasm32-unknown-unknown` it also has the browser glue (`app`), which the
//! server's `/web/` page loads.

pub mod keys;
pub mod machine;
pub mod zip;

#[cfg(target_arch = "wasm32")]
mod app;
