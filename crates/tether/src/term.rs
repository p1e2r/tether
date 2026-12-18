//! Terminal sessions: a shell on this computer behind a pseudo-terminal
//! (host side), and the screen it draws (controller side).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc;

/// What the shell did.
pub enum Ev {
    /// It printed these bytes.
    Data(Vec<u8>),
    /// It ended, with its exit code if it has one.
    Exit(Option<i32>),
}

/// A shell running in a pseudo-terminal. Dropping it ends the shell.
pub struct Shell {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    killer: Box<dyn ChildKiller + Send + Sync>,
}

fn size(cols: u16, rows: u16) -> PtySize {
    PtySize { rows: rows.clamp(2, 500), cols: cols.clamp(2, 1000), pixel_width: 0, pixel_height: 0 }
}

impl Shell {
    /// Start the person's usual shell ($SHELL, or cmd on Windows) in their
    /// home folder, `cols` wide and `rows` high.
    pub fn spawn(cols: u16, rows: u16, tx: mpsc::Sender<Ev>) -> Result<Shell> {
        let pty = native_pty_system().openpty(size(cols, rows)).context("can't open a terminal")?;
        let mut cmd = CommandBuilder::new_default_prog();
        cmd.env("TERM", "xterm-256color");
        if let Some(home) = dirs::home_dir() {
            cmd.cwd(home);
        }
        let mut child = pty.slave.spawn_command(cmd).context("can't start the shell")?;
        drop(pty.slave);
        let killer = child.clone_killer();
        let mut reader = pty.master.try_clone_reader().context("can't read the terminal")?;
        let writer = pty.master.take_writer().context("can't write to the terminal")?;
        let done = Arc::new(AtomicBool::new(false));
        {
            let (tx, done) = (tx.clone(), done.clone());
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.blocking_send(Ev::Data(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                    }
                }
                done.store(true, Ordering::Release);
            });
        }
        std::thread::spawn(move || {
            let code = child.wait().ok().map(|s| s.exit_code() as i32);
            // Let the last of its output through first.
            for _ in 0..50 {
                if done.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = tx.blocking_send(Ev::Exit(code));
        });
        Ok(Shell { master: pty.master, writer, killer })
    }

    /// Keys typed over there.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes)?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.master.resize(size(cols, rows));
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.killer.kill();
    }
}

/// The bytes a key sends to a terminal, for a key GPUI names `key` with
/// these modifiers, or None for keys the terminal doesn't take.
/// `app_cursor` is the terminal's "application cursor keys" mode.
pub fn key_bytes(key: &str, ctrl: bool, alt: bool, shift: bool, app_cursor: bool) -> Option<Vec<u8>> {
    let arrow = |c: u8| if app_cursor { vec![0x1b, b'O', c] } else { vec![0x1b, b'[', c] };
    let tilde = |n: &str| format!("\x1b[{n}~").into_bytes();
    let mut out = match key {
        "enter" => vec![b'\r'],
        "tab" if shift => b"\x1b[Z".to_vec(),
        "tab" => vec![b'\t'],
        "backspace" => vec![0x7f],
        "escape" => vec![0x1b],
        "up" => arrow(b'A'),
        "down" => arrow(b'B'),
        "right" => arrow(b'C'),
        "left" => arrow(b'D'),
        "home" => arrow(b'H'),
        "end" => arrow(b'F'),
        "insert" => tilde("2"),
        "delete" => tilde("3"),
        "pageup" => tilde("5"),
        "pagedown" => tilde("6"),
        "f1" => b"\x1bOP".to_vec(),
        "f2" => b"\x1bOQ".to_vec(),
        "f3" => b"\x1bOR".to_vec(),
        "f4" => b"\x1bOS".to_vec(),
        "f5" => tilde("15"),
        "f6" => tilde("17"),
        "f7" => tilde("18"),
        "f8" => tilde("19"),
        "f9" => tilde("20"),
        "f10" => tilde("21"),
        "f11" => tilde("23"),
        "f12" => tilde("24"),
        "space" if ctrl => vec![0],
        "space" => vec![b' '],
        k if ctrl && k.len() == 1 => {
            let c = k.as_bytes()[0].to_ascii_lowercase();
            match c {
                b'a'..=b'z' => vec![c - b'a' + 1],
                b'[' => vec![0x1b],
                b'\\' => vec![0x1c],
                b']' => vec![0x1d],
                b'^' | b'6' => vec![0x1e],
                b'_' | b'-' => vec![0x1f],
                b'@' | b'2' => vec![0],
                _ => return None,
            }
        }
        _ => return None,
    };
    if alt {
        out.insert(0, 0x1b);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_become_terminal_bytes() {
        assert_eq!(key_bytes("c", true, false, false, false), Some(vec![3]));
        assert_eq!(key_bytes("up", false, false, false, false), Some(b"\x1b[A".to_vec()));
        assert_eq!(key_bytes("up", false, false, false, true), Some(b"\x1bOA".to_vec()));
        assert_eq!(key_bytes("b", false, true, false, false), None);
        assert_eq!(key_bytes("enter", false, true, false, false), Some(vec![0x1b, b'\r']));
        assert_eq!(key_bytes("delete", false, false, false, false), Some(b"\x1b[3~".to_vec()));
    }

    #[cfg(unix)]
    #[test]
    fn runs_a_shell() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(64);
            std::env::set_var("SHELL", "/bin/sh");
            let mut sh = Shell::spawn(80, 24, tx).unwrap();
            sh.write(b"echo tether-$((6*7)); exit 3\r").unwrap();
            let mut seen = Vec::new();
            let code = loop {
                match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap() {
                    Some(Ev::Data(d)) => seen.extend(d),
                    Some(Ev::Exit(c)) => break c,
                    None => panic!("no exit"),
                }
            };
            assert!(String::from_utf8_lossy(&seen).contains("tether-42"));
            assert_eq!(code, Some(3));
        });
    }
}
