//! Address books: the one in this computer's config, and the ones on the
//! server while the app is logged in to an account there (the account's
//! "My address book" and the books shared with it). The window reads and
//! changes either kind through the same calls.

use crate::core::{Core, CoreRef};
use anyhow::{anyhow, Result};
use std::{collections::HashMap, sync::atomic::Ordering, time::Duration};
use tether_proto::{
    book::{Book, BookInfo, BookOp, BookReply, MAX_ENTRIES},
    rendezvous::ToServer,
};
use tokio::sync::oneshot;
use tracing::{info, warn};

/// Which address book.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Which {
    /// The one kept on this computer.
    #[default]
    Local,
    Server(i64),
}

/// What the app knows of the server's books.
#[derive(Clone, Debug, Default)]
pub struct Books {
    pub list: Vec<BookInfo>,
    pub content: HashMap<i64, Book>,
    /// Why the last refresh or change failed.
    pub error: Option<String>,
    /// Something to tell the person once (the window shows it as a toast).
    pub notice: Option<String>,
}

impl Books {
    pub fn info(&self, id: i64) -> Option<&BookInfo> {
        self.list.iter().find(|b| b.id == id)
    }

    pub fn personal(&self) -> Option<&BookInfo> {
        self.list.iter().find(|b| b.personal)
    }
}

impl Core {
    /// A book's contents and whether it can be changed here. `None` when a
    /// server book isn't loaded (or isn't there any more).
    pub fn book(&self, w: Which) -> Option<(Book, bool)> {
        let st = self.state.lock().unwrap();
        match w {
            Which::Local => Some((st.cfg.local_book(), true)),
            Which::Server(id) => {
                let info = st.books.info(id)?;
                Some((st.books.content.get(&id).cloned().unwrap_or_default(), info.writable))
            }
        }
    }

    /// Change a book. Server books change here at once and then on the
    /// server; if the server refuses, the book is loaded again.
    pub fn book_apply(self: &CoreRef, w: Which, ops: Vec<BookOp>) -> Result<(), String> {
        match w {
            Which::Local => {
                self.update_cfg(|c| {
                    for op in &ops {
                        c.apply_local(op);
                    }
                });
                Ok(())
            }
            Which::Server(id) => {
                {
                    let mut st = self.state.lock().unwrap();
                    if !st.books.info(id).is_some_and(|b| b.writable) {
                        return Err("This address book is read-only for you".into());
                    }
                    let b = st.books.content.entry(id).or_default();
                    let mut next = b.clone();
                    for op in &ops {
                        next.apply(op).map_err(|e| e.to_string())?;
                    }
                    *b = next;
                }
                self.changed();
                let core = self.clone();
                self.rt.spawn(async move {
                    match core.book_call(|req| ToServer::BookEdit { req, book: id, ops }).await {
                        Ok(BookReply::Book { info, book }) => core.store_book(info, book),
                        Ok(BookReply::Failed(e)) => {
                            warn!("address book change refused: {e}");
                            core.state.lock().unwrap().books.error = Some(e);
                            core.refresh_books();
                        }
                        Ok(_) => {}
                        Err(e) => {
                            core.state.lock().unwrap().books.error = Some(format!("{e:#}"));
                            core.changed();
                        }
                    }
                });
                Ok(())
            }
        }
    }

    /// Load the server's books now and wait (the command line).
    pub async fn books_now(self: &CoreRef) -> Result<()> {
        self.load_books().await
    }

    /// Change a server book and wait for the server's answer (the command line).
    pub async fn book_edit_now(&self, id: i64, ops: Vec<BookOp>) -> Result<Book> {
        match self.book_call(|req| ToServer::BookEdit { req, book: id, ops }).await? {
            BookReply::Book { info, book } => {
                self.store_book(info, book.clone());
                Ok(book)
            }
            BookReply::Failed(e) => Err(anyhow!(e)),
            _ => Err(anyhow!("unexpected answer")),
        }
    }

    fn store_book(&self, info: BookInfo, book: Book) {
        let mut st = self.state.lock().unwrap();
        if let Some(i) = st.books.list.iter_mut().find(|b| b.id == info.id) {
            *i = info.clone();
        }
        st.books.content.insert(info.id, book);
        drop(st);
        self.changed();
    }

    /// Send a book request and wait for its answer.
    async fn book_call(&self, make: impl FnOnce(u32) -> ToServer) -> Result<BookReply> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.book_reqs.lock().unwrap().insert(req, tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s.send(make(req)).is_ok(),
            None => false,
        };
        if !sent {
            self.book_reqs.lock().unwrap().remove(&req);
            return Err(anyhow!("not connected to the server"));
        }
        match tokio::time::timeout(Duration::from_secs(20), rx).await {
            Ok(Ok(r)) => Ok(r),
            _ => {
                self.book_reqs.lock().unwrap().remove(&req);
                Err(anyhow!("the server did not answer"))
            }
        }
    }

    pub(crate) fn book_reply(&self, req: u32, reply: BookReply) {
        if let Some(tx) = self.book_reqs.lock().unwrap().remove(&req) {
            let _ = tx.send(reply);
        }
    }

    /// Load the server's books again (in the background). Several calls in a
    /// row make one more load after the running one.
    pub fn refresh_books(self: &CoreRef) {
        if self.books_loading.swap(true, Ordering::AcqRel) {
            self.books_again.store(true, Ordering::Release);
            return;
        }
        let core = self.clone();
        self.rt.spawn(async move {
            loop {
                if let Err(e) = core.load_books().await {
                    warn!("address books: {e:#}");
                    core.state.lock().unwrap().books.error = Some(format!("{e:#}"));
                    core.changed();
                }
                if !core.books_again.swap(false, Ordering::AcqRel) {
                    break;
                }
            }
            core.books_loading.store(false, Ordering::Release);
        });
    }

    /// Forget the server's books (logged out).
    pub fn clear_books(&self) {
        self.state.lock().unwrap().books = Default::default();
        self.changed();
    }

    async fn load_books(self: &CoreRef) -> Result<()> {
        if self.state.lock().unwrap().account.is_none() {
            return Ok(());
        }
        let list = match self.book_call(|req| ToServer::BookList { req }).await? {
            BookReply::List(l) => l,
            BookReply::Failed(e) => return Err(anyhow!(e)),
            _ => return Err(anyhow!("unexpected answer")),
        };
        let mut content = HashMap::new();
        for b in &list {
            match self.book_call(|req| ToServer::BookGet { req, book: b.id }).await? {
                BookReply::Book { book, .. } => {
                    content.insert(b.id, book);
                }
                BookReply::Failed(e) => warn!("address book {}: {e}", b.name),
                _ => {}
            }
        }
        info!("address books from the server: {}", list.iter().map(|b| format!("{} ({})", b.name, content.get(&b.id).map_or(0, |c| c.entries.len()))).collect::<Vec<_>>().join(", "));
        {
            let mut st = self.state.lock().unwrap();
            st.books.list = list;
            st.books.content = content;
            st.books.error = None;
        }
        self.changed();
        self.merge_local_book().await;
        Ok(())
    }

    /// The first time an account is used here, copy this computer's address
    /// book into the account's "My address book" (once per account).
    async fn merge_local_book(self: &CoreRef) {
        let (account, local, personal, already) = {
            let st = self.state.lock().unwrap();
            let Some(account) = st.account.clone() else { return };
            let Some(p) = st.books.personal().cloned() else { return };
            let have = st.books.content.get(&p.id).cloned().unwrap_or_default();
            (account.clone(), st.cfg.local_book(), (p, have), st.cfg.book_merged.contains(&account))
        };
        if already {
            return;
        }
        let (info, have) = personal;
        let mut ops: Vec<BookOp> = local.tags.iter().filter(|t| !have.tags.contains(t)).map(|t| BookOp::AddTag(t.clone())).collect();
        let mut n = 0;
        for e in &local.entries {
            if have.entry(&e.id).is_none() {
                ops.push(BookOp::Upsert(e.clone()));
                n += 1;
            }
        }
        ops.truncate(MAX_ENTRIES);
        if !ops.is_empty() {
            match self.book_call(|req| ToServer::BookEdit { req, book: info.id, ops }).await {
                Ok(BookReply::Book { info, book }) => self.store_book(info, book),
                Ok(BookReply::Failed(e)) => {
                    warn!("copying the address book to the server: {e}");
                    return;
                }
                _ => return,
            }
        }
        self.update_cfg(|c| c.book_merged.push(account.clone()));
        if n > 0 {
            let msg = format!(
                "Copied {n} computer{} from this computer's address book into \"My address book\" on the server",
                if n == 1 { "" } else { "s" }
            );
            info!("{msg}");
            self.state.lock().unwrap().books.notice = Some(msg);
            self.changed();
        }
    }
}
