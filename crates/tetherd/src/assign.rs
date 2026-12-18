//! `tether assign`: a device files itself under a user, strategy, device
//! group and address book with an admin's API token (RustDesk's `--assign`),
//! for mass deployment scripts.

use tether_proto::book::{BookEntry, BookOp};
use tether_proto::rendezvous::Assign;

use crate::actions::Actor;
use crate::db::TokenKind;
use crate::{auth, policy, AppState};

/// Run the assignment for device `id`; the answer says what changed.
pub fn assign(st: &AppState, ip: &str, id: &str, req: &Assign) -> Result<String, String> {
    let token = req.token.trim();
    if !token.starts_with(auth::API_PREFIX) {
        return Err("that isn't an API token (they start with tth_)".into());
    }
    let (tok, user) = st
        .db
        .check_token(&auth::hash_token(token), TokenKind::Api)
        .map_err(|e| e.to_string())?
        .ok_or("invalid, expired or revoked token")?;
    let allows = |path: &str| crate::scopes::allows(tok.scopes.as_deref(), path, true);
    let a = Actor { user: &user, ip, via: "assign" };
    let ids = [id.to_string()];
    let mut done = Vec::new();

    let any = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
    if any(&req.user) || any(&req.strategy) || any(&req.device_group) || req.note.is_some() {
        if !allows(&format!("/api/devices/{id}")) {
            return Err("this token's permissions don't include devices".into());
        }
    }
    if let Some(u) = req.user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        crate::actions::device_owner(st, &a, id, Some(u))?;
        done.push(format!("user {u}"));
    }
    if let Some(name) = req.strategy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let s = st.db.strategies().map_err(|e| e.to_string())?.into_iter().find(|s| s.name.eq_ignore_ascii_case(name)).ok_or_else(|| format!("no such strategy on the server: {name}"))?;
        policy::device_strategy(st, &a, &ids, Some(s.id))?;
        done.push(format!("strategy {}", s.name));
    }
    if let Some(name) = req.device_group.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let g = st.db.device_groups().map_err(|e| e.to_string())?.into_iter().find(|g| g.name.eq_ignore_ascii_case(name)).ok_or_else(|| format!("no such device group on the server: {name}"))?;
        policy::move_devices(st, &a, &ids, g.id)?;
        done.push(format!("device group {}", g.name));
    }
    if let Some(note) = &req.note {
        let d = crate::actions::device(st, &a, id)?;
        crate::actions::device_info(st, &a, id, &d.alias, note)?;
        done.push("note".into());
    }
    if let Some(name) = req.book.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let (b, _) = policy::books(st, &user)?.into_iter().find(|(b, _)| b.name.eq_ignore_ascii_case(name)).ok_or_else(|| format!("no such address book on the server: {name}"))?;
        if !allows(&format!("/api/books/{}/entries", b.id)) {
            return Err("this token's permissions don't include address books".into());
        }
        let entry = BookEntry {
            id: id.to_string(),
            alias: req.book_alias.clone().unwrap_or_default(),
            tags: req.book_tag.iter().filter(|t| !t.trim().is_empty()).map(|t| t.trim().to_string()).collect(),
            note: String::new(),
        };
        policy::edit_book(st, &a, b.id, &[BookOp::Upsert(entry)])?;
        done.push(format!("address book {}", b.name));
    }
    if done.is_empty() {
        return Err("nothing to assign: give --user, --strategy, --device-group, --address-book or --note".into());
    }
    Ok(done.join(", "))
}
