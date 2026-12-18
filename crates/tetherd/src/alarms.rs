//! RustDesk Pro's alarm rules (many wrong passwords on a device, many failed
//! console logins) and alarm emails.

use crate::{db::NewAudit, AppState};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Wrong passwords or logins in a row that raise an alarm.
pub const STREAK: u32 = 30;
/// Attempts within one minute that raise an alarm.
pub const PER_MINUTE: usize = 5;
/// Failed logins within one hour that raise an alarm.
pub const PER_HOUR: usize = 20;
/// The same alarm is emailed at most once in this many seconds.
const MAIL_GAP: u64 = 600;
/// Setting: addresses (comma-separated) that get alarm emails.
pub const MAIL_KEY: &str = "alarm_emails";

#[derive(Default)]
struct Counter {
    streak: u32,
    hits: VecDeque<u64>,
}

impl Counter {
    /// Count one failure at `now`; the counts after it.
    fn fail(&mut self, now: u64) -> (u32, usize, usize) {
        self.streak += 1;
        self.hits.push_back(now);
        while self.hits.front().is_some_and(|t| now.saturating_sub(*t) >= 3600) {
            self.hits.pop_front();
        }
        let minute = self.hits.iter().filter(|t| now.saturating_sub(**t) < 60).count();
        (self.streak, minute, self.hits.len())
    }
}

#[derive(Default)]
pub struct Alarms {
    counts: Mutex<HashMap<String, Counter>>,
    mailed: Mutex<HashMap<String, u64>>,
}

fn alarm(action: &str, base: &NewAudit, detail: String) -> NewAudit {
    NewAudit { category: "alarm", action: action.into(), device_id: base.device_id.clone(), user: base.user.clone(), ip: base.ip.clone(), detail, ..Default::default() }
}

impl Alarms {
    fn fail(&self, key: String, now: u64) -> (u32, usize, usize) {
        let mut m = self.counts.lock().unwrap();
        if m.len() > 20_000 {
            m.retain(|_, c| c.hits.back().is_some_and(|t| now.saturating_sub(*t) < 3600));
        }
        m.entry(key).or_default().fail(now)
    }

    fn reset(&self, key: &str) {
        if let Some(c) = self.counts.lock().unwrap().get_mut(key) {
            c.streak = 0;
        }
    }

    /// The alarms a new audit record raises (none for most).
    pub fn derive(&self, a: &NewAudit, now: u64) -> Vec<NewAudit> {
        let mut out = Vec::new();
        match (a.category, a.action.as_str()) {
            ("alarm", "wrong_password" | "wrong_2fa_code") if !a.device_id.is_empty() => {
                let (streak, minute, _) = self.fail(format!("access:{}", a.device_id), now);
                if streak == STREAK {
                    out.push(alarm("access_attempts_streak", a, format!("{STREAK} wrong passwords or codes in a row on this device")));
                }
                if minute == PER_MINUTE {
                    out.push(alarm("access_attempts_minute", a, format!("{PER_MINUTE} wrong passwords or codes within one minute")));
                }
            }
            ("conn", "start") if !a.device_id.is_empty() => self.reset(&format!("access:{}", a.device_id)),
            ("console", "login_failed") => {
                for key in [format!("login:user:{}", a.user.to_ascii_lowercase()), format!("login:ip:{}", a.ip)] {
                    let by = if key.starts_with("login:user:") { "for this user" } else { "from this address" };
                    let (streak, minute, hour) = self.fail(key, now);
                    if streak == STREAK {
                        out.push(alarm("login_attempts_streak", a, format!("{STREAK} failed logins in a row {by}")));
                    }
                    if minute == PER_MINUTE {
                        out.push(alarm("login_attempts_minute", a, format!("{PER_MINUTE} failed logins within one minute {by}")));
                    }
                    if hour == PER_HOUR {
                        out.push(alarm("login_attempts_hour", a, format!("{PER_HOUR} failed logins within one hour {by}")));
                    }
                }
            }
            ("console", "login") => {
                self.reset(&format!("login:user:{}", a.user.to_ascii_lowercase()));
                self.reset(&format!("login:ip:{}", a.ip));
            }
            _ => {}
        }
        out
    }

    /// Should this alarm be emailed now (at most once per kind and device or
    /// user every ten minutes)?
    fn mail_now(&self, a: &NewAudit, now: u64) -> bool {
        let key = format!("{}:{}:{}", a.action, a.device_id, a.user);
        let mut m = self.mailed.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, t| now.saturating_sub(*t) < MAIL_GAP);
        }
        match m.get(&key) {
            Some(t) if now.saturating_sub(*t) < MAIL_GAP => false,
            _ => {
                m.insert(key, now);
                true
            }
        }
    }
}

/// The alarm email addresses, cleaned.
pub fn recipients(st: &AppState) -> Vec<String> {
    let v = st.db.setting(MAIL_KEY).ok().flatten().unwrap_or_default();
    v.split([',', ';', ' ', '\n']).filter_map(crate::idp::mail::normalize_email).take(20).collect()
}

/// Email an alarm to the addresses in the settings, if any and if email is set up.
pub fn mail(st: &AppState, a: &NewAudit) {
    let to = recipients(st);
    if to.is_empty() || !st.alarms.mail_now(a, crate::now()) {
        return;
    }
    let cfg = crate::idp::smtp_config(st);
    if !cfg.usable() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    let subject = format!("Tether alarm: {}", a.action.replace('_', " "));
    let mut body = format!("The Tether server raised an alarm.\n\nAlarm: {}\n", a.action.replace('_', " "));
    for (k, v) in [("Device", &a.device_id), ("User", &a.user), ("IP address", &a.ip), ("Details", &a.detail)] {
        if !v.is_empty() {
            body.push_str(&format!("{k}: {v}\n"));
        }
    }
    body.push_str("\nThe audit log's Alarms tab in the web console has the full list.\n");
    rt.spawn(async move {
        for addr in to {
            if let Err(e) = crate::idp::mail::send(&cfg, &addr, &subject, &body).await {
                tracing::warn!("alarm email to {addr}: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaks_and_bursts() {
        let al = Alarms::default();
        let wrong = NewAudit { category: "alarm", action: "wrong_password".into(), device_id: "111".into(), ..Default::default() };
        let mut raised = Vec::new();
        for i in 0..STREAK as u64 {
            raised.extend(al.derive(&wrong, 1000 + i * 120).into_iter().map(|a| a.action));
        }
        assert_eq!(raised, vec!["access_attempts_streak"], "spread out: only the streak");
        let ok = NewAudit { category: "conn", action: "start".into(), device_id: "111".into(), ..Default::default() };
        al.derive(&ok, 99_999);
        let burst: Vec<String> = (0..PER_MINUTE as u64).flat_map(|i| al.derive(&wrong, 100_000 + i)).map(|a| a.action).collect();
        assert_eq!(burst, vec!["access_attempts_minute"]);

        let fail = NewAudit { category: "console", action: "login_failed".into(), user: "bob".into(), ip: "1.2.3.4".into(), ..Default::default() };
        let n: Vec<String> = (0..PER_MINUTE as u64).flat_map(|i| al.derive(&fail, 5000 + i)).map(|a| a.action).collect();
        assert_eq!(n, vec!["login_attempts_minute", "login_attempts_minute"], "once for the user, once for the address");
    }

    #[test]
    fn mails_once_per_ten_minutes() {
        let al = Alarms::default();
        let a = NewAudit { category: "alarm", action: "ip_whitelist".into(), device_id: "1".into(), ..Default::default() };
        assert!(al.mail_now(&a, 100));
        assert!(!al.mail_now(&a, 200));
        assert!(al.mail_now(&a, 100 + MAIL_GAP));
    }
}
