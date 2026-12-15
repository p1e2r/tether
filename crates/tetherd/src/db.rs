//! SQLite storage. Round 1 keeps devices only; later rounds add users,
//! groups, address books, strategies and audit logs.

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Mutex};

pub struct Db(Mutex<Connection>);

#[derive(Debug, Clone)]
pub struct Device {
    pub id: String,
    pub pubkey: Vec<u8>,
}

fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub enum RegisterOutcome {
    Ok(Device),
    BadSecret,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let c = Connection::open(path)?;
        c.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS devices (
               id TEXT PRIMARY KEY,
               uuid TEXT UNIQUE NOT NULL,
               secret_hash TEXT NOT NULL,
               pubkey BLOB NOT NULL,
               hostname TEXT NOT NULL DEFAULT '',
               os TEXT NOT NULL DEFAULT '',
               username TEXT NOT NULL DEFAULT '',
               version TEXT NOT NULL DEFAULT '',
               last_ip TEXT NOT NULL DEFAULT '',
               created INTEGER NOT NULL,
               last_seen INTEGER NOT NULL
             );",
        )?;
        Ok(Db(Mutex::new(c)))
    }

    /// Find or create the device for `uuid`, checking its secret.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &self,
        uuid: &str,
        secret: &str,
        pubkey: &[u8],
        hostname: &str,
        os: &str,
        username: &str,
        version: &str,
        ip: &str,
    ) -> Result<RegisterOutcome> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let existing: Option<(String, String)> = c
            .query_row("SELECT id, secret_hash FROM devices WHERE uuid=?1", [uuid], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let id = match existing {
            Some((id, sh)) => {
                if !tether_proto::crypto::ct_eq(sh.as_bytes(), hash(secret).as_bytes()) {
                    return Ok(RegisterOutcome::BadSecret);
                }
                c.execute(
                    "UPDATE devices SET pubkey=?2, hostname=?3, os=?4, username=?5, version=?6, last_ip=?7, last_seen=?8 WHERE id=?1",
                    params![id, pubkey, hostname, os, username, version, ip, now],
                )?;
                id
            }
            None => loop {
                let id = tether_proto::id::random_id();
                let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)", [&id], |r| r.get(0))?;
                if taken {
                    continue;
                }
                c.execute(
                    "INSERT INTO devices (id, uuid, secret_hash, pubkey, hostname, os, username, version, last_ip, created, last_seen)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)",
                    params![id, uuid, hash(secret), pubkey, hostname, os, username, version, ip, now],
                )?;
                break id;
            },
        };
        Ok(RegisterOutcome::Ok(Device { id, pubkey: pubkey.to_vec() }))
    }

    pub fn exists(&self, id: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)", [id], |r| r.get(0))?)
    }
}
