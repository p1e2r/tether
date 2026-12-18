//! Access control: who may connect to which device, with what control role,
//! and who may read or change which address book. Pure functions over facts
//! loaded from the database (`store`), so every rule has a unit test.
//!
//! The rules, checked in this order when a controller asks for a session:
//! 1. A disabled device, or one whose strategy turns incoming sessions off,
//!    is refused for everybody.
//! 2. Not logged in: allowed only when the device's strategy doesn't set
//!    `require_login`; the device's own password rules apply as before.
//! 3. A disabled account is refused.
//! 4. Admins may reach every device, with full control.
//! 5. The owner of a device has full control of it.
//! 6. Users of a user group with "members reach each other's devices" on may
//!    reach the devices owned by the group's other members, with the group's
//!    member role.
//! 7. Access rules: "user group A may reach user group B" (devices owned by
//!    B's members) or "device group X", each with a control role. When
//!    several grants match, the controller gets everything any of them allows.
//! 8. A logged-in user with no grant is refused on a managed device (one with
//!    an owner or in a device group other than the default). An unmanaged
//!    device is reached with its password, as before round 4.

use tether_proto::{
    msg::{Permissions, SessionKind},
    rendezvous::Strategy,
};

/// The logged-in controller.
#[derive(Debug, Clone)]
pub struct Who {
    pub user_id: i64,
    pub admin: bool,
    pub disabled: bool,
    /// User group (resolved: the default group's id when unset).
    pub group: i64,
}

/// The device being reached.
#[derive(Debug, Clone)]
pub struct Dev {
    pub disabled: bool,
    pub owner: Option<i64>,
    /// The owner's user group.
    pub owner_group: Option<i64>,
    /// Device group (resolved).
    pub group: i64,
    /// `group` is the default device group.
    pub default_group: bool,
}

impl Dev {
    /// Managed by the organisation: it has an owner or was put in a group.
    pub fn managed(&self) -> bool {
        self.owner.is_some() || !self.default_group
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Devices owned by the members of this user group.
    UserGroup(i64),
    DeviceGroup(i64),
}

/// What the controller's user group grants.
#[derive(Debug, Clone, Default)]
pub struct Grants {
    /// Members reach each other's devices...
    pub same_group: bool,
    /// ...with this role.
    pub member_role: Option<Permissions>,
    /// The access rules of the controller's user group, with their roles.
    pub rules: Vec<(Target, Permissions)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow {
        /// The control role's permissions (before the device's strategy).
        perms: Permissions,
        /// Access control let them in (admin, owner, group or rule), as
        /// opposed to "anyone with the password".
        granted: bool,
        /// Why, for the audit log.
        why: String,
    },
    Deny(String),
}

/// The decision for one connection request. `require_login` and
/// `allow_incoming` come from the device's effective strategy.
pub fn decide(who: Option<&Who>, dev: &Dev, require_login: bool, allow_incoming: bool, g: &Grants) -> Decision {
    if dev.disabled {
        return Decision::Deny("that device is disabled".into());
    }
    if !allow_incoming {
        return Decision::Deny("that device doesn't accept incoming sessions (set by the server's admin)".into());
    }
    let Some(who) = who else {
        if require_login {
            return Decision::Deny("that device only lets in people logged in to this server; log in under Settings › Account".into());
        }
        return Decision::Allow { perms: Permissions::ALL, granted: false, why: "not logged in; the device's password".into() };
    };
    if who.disabled {
        return Decision::Deny("your account is disabled".into());
    }
    if who.admin {
        return Decision::Allow { perms: Permissions::ALL, granted: true, why: "admin".into() };
    }
    if dev.owner == Some(who.user_id) {
        return Decision::Allow { perms: Permissions::ALL, granted: true, why: "owner".into() };
    }
    let mut perms = Permissions::NONE;
    let mut why: Vec<&str> = Vec::new();
    if g.same_group && dev.owner.is_some() && dev.owner_group == Some(who.group) {
        perms = perms.union(g.member_role.unwrap_or(Permissions::ALL));
        why.push("same user group");
    }
    for (t, role) in &g.rules {
        let hit = match *t {
            Target::UserGroup(ug) => dev.owner.is_some() && dev.owner_group == Some(ug),
            Target::DeviceGroup(dg) => dev.group == dg,
        };
        if hit {
            perms = perms.union(*role);
            if !why.contains(&"access rule") {
                why.push("access rule");
            }
        }
    }
    if !why.is_empty() {
        return Decision::Allow { perms, granted: true, why: why.join(", ") };
    }
    if dev.managed() {
        return Decision::Deny("your account has no access to that device (ask an admin for an access rule)".into());
    }
    Decision::Allow { perms: Permissions::ALL, granted: false, why: "unmanaged device; its password".into() }
}

/// A session kind the role doesn't allow at all is refused up front rather
/// than opened empty. Control without input still opens (as view only).
pub fn kind_refused(kind: SessionKind, p: Permissions) -> Option<&'static str> {
    match kind {
        SessionKind::Control | SessionKind::View if !p.view => Some("your control role doesn't allow seeing the screen"),
        SessionKind::FileTransfer if !p.file_transfer => Some("your control role doesn't allow file transfer"),
        SessionKind::Tunnel if !p.tunnel => Some("your control role doesn't allow TCP tunnels"),
        SessionKind::Terminal if !p.terminal => Some("your control role doesn't allow the terminal"),
        SessionKind::Camera if !p.camera => Some("your control role doesn't allow the camera"),
        _ => None,
    }
}

/// A device's effective strategy from its layers, lowest first: the server's
/// default, its owner's user group, its device group, the device itself. A
/// field set in a higher layer wins; the name is the highest named layer's.
pub fn layer(layers: &[Option<Strategy>]) -> Strategy {
    layers.iter().flatten().fold(Strategy::default(), |acc, s| acc.merge(s))
}

// --- address books ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BookRight {
    Read,
    Write,
    /// Edit, rename, share and delete (the owner, and admins for shared books).
    Manage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareTo {
    User(i64),
    Group(i64),
    /// Every user of the server, as RustDesk's "Everyone".
    Everyone,
}

impl BookRight {
    /// The stored share level: 0 read only, 1 read and write, 2 full control.
    pub fn from_level(l: i64) -> BookRight {
        match l {
            i64::MIN..=0 => BookRight::Read,
            1 => BookRight::Write,
            _ => BookRight::Manage,
        }
    }

    pub fn level(self) -> i64 {
        match self {
            BookRight::Read => 0,
            BookRight::Write => 1,
            BookRight::Manage => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            BookRight::Read => "Read only",
            BookRight::Write => "Read and write",
            BookRight::Manage => "Full control",
        }
    }
}

/// What a user may do with a book. Personal books are their owner's alone,
/// admins included: nobody else sees them. As in RustDesk, a share to the
/// user wins over one to their group, which wins over one to everyone, so a
/// narrower share can also lower the right.
pub fn book_right(user_id: i64, admin: bool, group: i64, owner: i64, personal: bool, shares: &[(ShareTo, BookRight)]) -> Option<BookRight> {
    if owner == user_id {
        return Some(BookRight::Manage);
    }
    if personal {
        return None;
    }
    if admin {
        return Some(BookRight::Manage);
    }
    let find = |want: ShareTo| shares.iter().find(|(to, _)| *to == want).map(|(_, r)| *r);
    find(ShareTo::User(user_id)).or_else(|| find(ShareTo::Group(group))).or_else(|| find(ShareTo::Everyone))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_DG: i64 = 1;
    const VIEW: Permissions = Permissions { view: true, ..Permissions::NONE };
    const NO_FILES: Permissions = Permissions { file_transfer: false, tunnel: false, ..Permissions::ALL };

    fn who(id: i64, group: i64) -> Who {
        Who { user_id: id, admin: false, disabled: false, group }
    }
    fn dev(owner: Option<(i64, i64)>, group: i64) -> Dev {
        Dev { disabled: false, owner: owner.map(|o| o.0), owner_group: owner.map(|o| o.1), group, default_group: group == DEFAULT_DG }
    }
    fn allowed(d: &Decision) -> Option<(Permissions, bool)> {
        match d {
            Decision::Allow { perms, granted, .. } => Some((*perms, *granted)),
            Decision::Deny(_) => None,
        }
    }

    #[test]
    fn decisions() {
        let none = Grants::default();
        let support = Grants { rules: vec![(Target::DeviceGroup(5), VIEW), (Target::UserGroup(7), NO_FILES)], ..Default::default() };
        let team = Grants { same_group: true, member_role: Some(VIEW), rules: vec![] };
        // (case, controller, device, require_login, grants, expected)
        let cases: Vec<(&str, Option<Who>, Dev, bool, &Grants, Option<(Permissions, bool)>)> = vec![
            ("anonymous, unmanaged", None, dev(None, DEFAULT_DG), false, &none, Some((Permissions::ALL, false))),
            ("anonymous, managed, no require_login", None, dev(Some((2, 7)), 5), false, &none, Some((Permissions::ALL, false))),
            ("anonymous, require_login", None, dev(Some((2, 7)), 5), true, &none, None),
            ("admin anywhere", Some(Who { admin: true, ..who(9, 3) }), dev(Some((2, 7)), 5), true, &none, Some((Permissions::ALL, true))),
            ("owner", Some(who(2, 7)), dev(Some((2, 7)), 5), true, &none, Some((Permissions::ALL, true))),
            ("same group, switch off", Some(who(3, 7)), dev(Some((2, 7)), DEFAULT_DG), false, &none, None),
            ("same group, switch on", Some(who(3, 7)), dev(Some((2, 7)), DEFAULT_DG), false, &team, Some((VIEW, true))),
            ("same group needs an owner", Some(who(3, 7)), dev(None, 5), false, &team, None),
            ("rule to device group", Some(who(4, 8)), dev(None, 5), true, &support, Some((VIEW, true))),
            ("rule to user group", Some(who(4, 8)), dev(Some((2, 7)), DEFAULT_DG), true, &support, Some((NO_FILES, true))),
            ("both rules: union", Some(who(4, 8)), dev(Some((2, 7)), 5), true, &support, Some((NO_FILES.union(VIEW), true))),
            ("logged in, no grant, managed", Some(who(4, 8)), dev(Some((2, 6)), 4), false, &support, None),
            ("logged in, no grant, unmanaged", Some(who(4, 8)), dev(None, DEFAULT_DG), false, &none, Some((Permissions::ALL, false))),
            ("logged in, no grant, unmanaged, require_login", Some(who(4, 8)), dev(None, DEFAULT_DG), true, &none, Some((Permissions::ALL, false))),
            ("disabled user", Some(Who { disabled: true, ..who(2, 7) }), dev(Some((2, 7)), 5), false, &none, None),
            ("disabled admin", Some(Who { disabled: true, admin: true, ..who(2, 7) }), dev(None, DEFAULT_DG), false, &none, None),
            ("disabled device, admin", Some(Who { admin: true, ..who(9, 3) }), Dev { disabled: true, ..dev(None, DEFAULT_DG) }, false, &none, None),
            ("disabled device, owner", Some(who(2, 7)), Dev { disabled: true, ..dev(Some((2, 7)), 5) }, false, &none, None),
        ];
        for (name, w, d, req, g, want) in cases {
            let got = decide(w.as_ref(), &d, req, true, g);
            assert_eq!(allowed(&got), want, "{name}: {got:?}");
        }
        // allow_incoming off refuses even admins and owners.
        let admin = Who { admin: true, ..who(9, 3) };
        assert_eq!(allowed(&decide(Some(&admin), &dev(None, DEFAULT_DG), false, false, &none)), None);
        assert_eq!(allowed(&decide(Some(&who(2, 7)), &dev(Some((2, 7)), 5), false, false, &none)), None);
        // Denials say why.
        match decide(Some(&who(4, 8)), &dev(Some((2, 6)), 4), false, true, &none) {
            Decision::Deny(r) => assert!(r.contains("no access")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn kinds() {
        assert!(kind_refused(SessionKind::Tunnel, VIEW).is_some());
        assert!(kind_refused(SessionKind::FileTransfer, NO_FILES).is_some());
        assert!(kind_refused(SessionKind::Control, VIEW).is_none(), "opens as view only");
        assert!(kind_refused(SessionKind::View, Permissions::NONE).is_some());
        assert!(kind_refused(SessionKind::Tunnel, Permissions::ALL).is_none());
    }

    #[test]
    fn permission_intersection() {
        // What the host ends up allowing: role ∩ strategy ∩ host settings ∩ session kind.
        let role = NO_FILES;
        let strategy = Permissions { clipboard: false, ..Permissions::ALL };
        let host = Permissions { tunnel: true, ..Permissions::ALL };
        let p = role.intersect(strategy).intersect(host).for_kind(SessionKind::Control);
        assert!(p.view && p.input && !p.clipboard && !p.file_transfer && !p.tunnel);
        let v = VIEW.intersect(Permissions::ALL).for_kind(SessionKind::Control);
        assert!(v.view && !v.input && !v.file_transfer && !v.tunnel && !v.clipboard);
        // A role can never be widened by the other side.
        assert_eq!(VIEW.intersect(Permissions::ALL), VIEW);
        assert_eq!(Permissions::NONE.union(VIEW), VIEW);
    }

    #[test]
    fn strategy_precedence() {
        let s = |f: fn(&mut Strategy)| {
            let mut x = Strategy::default();
            f(&mut x);
            Some(x)
        };
        let default = s(|x| {
            x.name = Some("Base".into());
            x.allow_incoming = Some(true);
            x.otp_length = Some(8);
            x.require_login = Some(false);
        });
        let user_group = s(|x| {
            x.otp_length = Some(6);
            x.require_login = Some(true);
            x.perms = Some(VIEW);
        });
        let device_group = s(|x| x.require_login = Some(false));
        let device = s(|x| {
            x.name = Some("Kiosk".into());
            x.max_fps = Some(10);
        });
        let all = layer(&[default.clone(), user_group.clone(), device_group.clone(), device.clone()]);
        assert_eq!(all.allow_incoming, Some(true), "from the default");
        assert_eq!(all.otp_length, Some(6), "user group over default");
        assert_eq!(all.require_login, Some(false), "device group over user group");
        assert_eq!(all.perms, Some(VIEW));
        assert_eq!(all.max_fps, Some(10));
        assert_eq!(all.name.as_deref(), Some("Kiosk"));
        // Missing layers are skipped; nothing set leaves everything unset.
        let some = layer(&[None, user_group, None, None]);
        assert_eq!((some.otp_length, some.allow_incoming, some.name), (Some(6), None, None));
        assert!(layer(&[None, None, None, None]).is_empty());
    }

    #[test]
    fn books() {
        use BookRight::*;
        let shares = [(ShareTo::User(5), Read), (ShareTo::Group(3), Write), (ShareTo::User(6), Write)];
        // Personal: only the owner, admins too are kept out.
        assert_eq!(book_right(1, false, 3, 1, true, &[]), Some(Manage));
        assert_eq!(book_right(2, true, 3, 1, true, &shares), None);
        // Shared books.
        assert_eq!(book_right(2, true, 9, 1, false, &[]), Some(Manage), "admins manage shared books");
        assert_eq!(book_right(5, false, 9, 1, false, &shares), Some(Read));
        assert_eq!(book_right(5, false, 3, 1, false, &shares), Some(Read), "the user's share wins over the group's");
        assert_eq!(book_right(6, false, 9, 1, false, &shares), Some(Write));
        assert_eq!(book_right(7, false, 9, 1, false, &shares), None);
        assert_eq!(book_right(7, false, 3, 1, false, &shares), Some(Write));
        let all = [(ShareTo::Everyone, Manage), (ShareTo::Group(3), Read)];
        assert_eq!(book_right(7, false, 9, 1, false, &all), Some(Manage), "everyone");
        assert_eq!(book_right(7, false, 3, 1, false, &all), Some(Read), "the group's share wins over everyone's");
    }
}
