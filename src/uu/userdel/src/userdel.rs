// This file is part of the shadow-rs package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.
// spell-checker:ignore userdel

//! `userdel` — delete a user account and related files.
//!
//! Drop-in replacement for upstream shadow `userdel(8)`.

use std::fmt;
use std::io::Write as _;
use std::path::Path;

use clap::{Arg, ArgAction, Command};
use uucore::error::{UError, UResult};

use shadow_core::audit;
use shadow_core::cli::AlreadyPrinted;
use shadow_core::error::ShadowError;
use shadow_core::group::GroupEntry;
use shadow_core::gshadow::GshadowEntry;
use shadow_core::nscd;
use shadow_core::passwd::{self, PasswdEntry};
use shadow_core::shadow::ShadowEntry;
use shadow_core::sysroot::SysRoot;
use shadow_core::transaction::{self, Commit, LockedFile, Record, RemoveWhenEmpty};

mod options {
    pub const FORCE: &str = "force";
    pub const SELINUX_USER: &str = "selinux-user";
    pub const REMOVE: &str = "remove";
    pub const ROOT: &str = "root";
    pub const PREFIX: &str = "prefix";
    pub const LOGIN: &str = "LOGIN";
}

mod exit_codes {
    pub const CANT_UPDATE_PASSWD: i32 = 1;
    pub const INVALID_SYNTAX: i32 = 2;
    pub const CANT_UPDATE_GROUP: i32 = 10;
    pub const CANT_REMOVE_HOME: i32 = 12;
}

mod extra_exit_codes {
    pub const USER_NOT_FOUND: i32 = 6;
}

#[derive(Debug)]
enum UserdelError {
    CantUpdatePasswd(String),
    CantUpdateGroup(String),
    CantRemoveHome(String),
    UserNotFound(String),
    BadArgument(String),
}

impl fmt::Display for UserdelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CantUpdatePasswd(msg)
            | Self::CantUpdateGroup(msg)
            | Self::CantRemoveHome(msg)
            | Self::UserNotFound(msg)
            | Self::BadArgument(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for UserdelError {}

impl UError for UserdelError {
    fn code(&self) -> i32 {
        match self {
            Self::CantUpdatePasswd(_) => exit_codes::CANT_UPDATE_PASSWD,
            Self::CantUpdateGroup(_) => exit_codes::CANT_UPDATE_GROUP,
            Self::CantRemoveHome(_) => exit_codes::CANT_REMOVE_HOME,
            Self::UserNotFound(_) => extra_exit_codes::USER_NOT_FOUND,
            Self::BadArgument(_) => 3,
        }
    }
}

#[uucore::main]
pub fn uumain(args: impl uucore::Args) -> UResult<()> {
    shadow_core::hardening::harden_process();

    let Some(matches) =
        shadow_core::cli::parse_args(uu_app(), args, |_| exit_codes::INVALID_SYNTAX)?
    else {
        return Ok(());
    };

    let Some(login) = matches.get_one::<String>(options::LOGIN) else {
        return Err(shadow_core::cli::AlreadyPrinted(exit_codes::INVALID_SYNTAX).into());
    };
    let selinux_user = matches.get_flag(options::SELINUX_USER);
    if selinux_user && !shadow_core::selinux::kernel_enabled() {
        return Err(UserdelError::BadArgument("-Z requires SELinux enabled kernel".into()).into());
    }
    if selinux_user && matches.contains_id(options::PREFIX) {
        return Err(shadow_core::cli::AlreadyPrinted(exit_codes::INVALID_SYNTAX).into());
    }
    let remove_home = matches.get_flag(options::REMOVE);
    let force = matches.get_flag(options::FORCE);
    // --root DIR is a real chroot: the account files come from the new root,
    // and so does every absolute path read out of them. Done before anything
    // else, so nothing has resolved a path against the old root yet.
    if let Some(chroot_dir) = matches.get_one::<String>(options::ROOT) {
        shadow_core::hardening::chroot_into(std::path::Path::new(chroot_dir))
            .map_err(|e| UserdelError::CantUpdatePasswd(e.to_string()))?;
    }

    let prefix = matches.get_one::<String>(options::PREFIX).map(Path::new);
    let root = SysRoot::new(prefix);

    // Must be root.
    if !rustix::process::getuid().is_root() {
        return Err(
            UserdelError::CantUpdatePasswd(shadow_core::os_error::permission_denied()).into(),
        );
    }

    // Read the account BEFORE removing it: home, uid and primary gid are
    // needed for home removal, the private-group cleanup and the audit event.
    let passwd_path = root.passwd_path();
    // A passwd file that is not there has no users in it: upstream says the user
    // does not exist, exit 6, for a prefix with no /etc/passwd. One that is there
    // and cannot be read is still exit 1.
    let pre_entries = match passwd::read_passwd_file(&passwd_path) {
        Err(ShadowError::Io(e) | ShadowError::IoPath(e, _))
            if e.kind() == std::io::ErrorKind::NotFound =>
        {
            Vec::new()
        }
        read => {
            read.map_err(|e| UserdelError::CantUpdatePasswd(format!("cannot read passwd: {e}")))?
        }
    };

    // userdel(8): exit 6 when the user does not exist, with -f too.
    let Some(target) = pre_entries.iter().find(|e| e.name == *login) else {
        return Err(UserdelError::UserNotFound(format!("user '{login}' does not exist")).into());
    };

    let saved_uid = target.uid;
    let primary_gid = target.gid;
    let saved_home = target.home.as_str();
    // A home shared with another still-present account must not be deleted
    // unless forced (userdel(8): -r removes it "even if another user uses the
    // same home directory" only with -f).
    let home_shared_by_other = !saved_home.is_empty()
        && pre_entries
            .iter()
            .any(|e| e.name != *login && e.home == saved_home);

    // USERGROUPS_ENAB defaults to "yes" when unset or the file is absent.
    let usergroups_enab = shadow_core::login_defs::LoginDefs::load(&root.login_defs_path())
        .ok()
        .and_then(|d| d.get("USERGROUPS_ENAB").map(|v| v == "yes"))
        .unwrap_or(true);

    // Block signals for the file-modification critical section only.
    // Dropped before home removal so long-running deletions remain interruptible.
    let signals = shadow_core::hardening::SignalBlocker::block_critical()
        .map_err(|e| UserdelError::CantUpdatePasswd(format!("cannot block signals: {e}")))?;

    // 1. Remove from /etc/passwd.
    remove_entry_from_file::<PasswdEntry>(&passwd_path, login, "passwd")
        .map_err(UserdelError::CantUpdatePasswd)?;

    // 2. Remove from /etc/shadow (a missing entry is not an error).
    let shadow_path = root.shadow_path();
    if shadow_path.exists() {
        let _ = remove_entry_from_file::<ShadowEntry>(&shadow_path, login, "shadow");
    }

    // 3. Remove from /etc/group membership lists.
    let group_path = root.group_path();
    if group_path.exists() {
        remove_from_group_members(&group_path, login).map_err(UserdelError::CantUpdateGroup)?;
    }

    // 4. Remove from /etc/gshadow membership lists.
    let gshadow_path = root.gshadow_path();
    if gshadow_path.exists() {
        let _ = remove_from_gshadow_members(&gshadow_path, login);
    }

    // 5. Remove the user's private group (USERGROUPS_ENAB), the counterpart of
    //    what useradd creates.
    if usergroups_enab {
        remove_user_private_group(&root, login, primary_gid, &pre_entries, force)
            .map_err(UserdelError::CantUpdateGroup)?;
    }

    // 6. Remove any subordinate UID/GID ranges owned by the user, so a later
    //    user of the same name does not inherit them.
    remove_subid_rows(&root.subuid_path(), login);
    remove_subid_rows(&root.subgid_path(), login);

    // Restore signals before potentially long-running home removal.
    drop(signals);

    // 7. Optionally remove the mail spool and home directory. The account is
    //    already gone, so a spool or home that was kept is exit 12 only after
    //    the steps below have run.
    let removal = if remove_home {
        remove_spool_and_home(
            &root,
            login,
            saved_home,
            saved_uid,
            force,
            home_shared_by_other,
        )
    } else {
        Ok(())
    };

    if selinux_user {
        shadow_core::selinux::remove_login(login)
            .map_err(|e| UserdelError::CantUpdatePasswd(e.to_string()))?;
    }

    nscd::invalidate_cache("passwd");
    nscd::invalidate_cache("group");

    audit::log_user_event("DEL_USER", login, saved_uid, true);

    removal.map_err(Into::into)
}

#[must_use]
pub fn uu_app() -> Command {
    Command::new("userdel")
        .about("Remove a user account (and optionally its files)")
        .override_usage("userdel [options] LOGIN")
        .version(shadow_core::cli::VERSION)
        .after_help(shadow_core::cli::AFTER_HELP)
        .arg(
            Arg::new(options::FORCE)
                .short('f')
                .long("force")
                .help(
                    "With -r, remove the home directory even if it is not owned by the user \
                     or is shared",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new(options::SELINUX_USER)
                .short('Z')
                .long("selinux-user")
                .help("Remove the SELinux user mapping of the account")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new(options::REMOVE)
                .short('r')
                .long("remove")
                .help("Also delete the home directory and mail spool")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new(options::ROOT)
                .short('R')
                .long("root")
                .value_name("ROOT_DIR")
                .help("Locate the system files under ROOT_DIR instead of /"),
        )
        .arg(
            Arg::new(options::PREFIX)
                .short('P')
                .long("prefix")
                .value_name("PREFIX_DIR")
                .help("Directory prefix"),
        )
        .arg(
            Arg::new(options::LOGIN)
                .required(true)
                .index(1)
                .help("Account to remove"),
        )
}

// ---------------------------------------------------------------------------
// Mail spool and home removal
// ---------------------------------------------------------------------------

/// Remove the mail spool and the home of the account being deleted, for `-r`.
///
/// Either one missing is said on stderr and is not a failure, spool first, as
/// upstream does. A spool the user does not own is kept unless `force`; the
/// home is still removed. Whatever is kept is said here, in that order, and
/// the error only carries `CANT_REMOVE_HOME` for the caller to return last.
fn remove_spool_and_home(
    root: &SysRoot,
    login: &str,
    home: &str,
    uid: u32,
    force: bool,
    shared_by_other: bool,
) -> Result<(), AlreadyPrinted> {
    let mut kept = false;
    let mail = root.resolve(&format!("/var/mail/{login}"));
    match remove_mail_spool(&mail, uid, force) {
        Spool::Removed => {}
        Spool::Missing => {
            uucore::show_error!("{login} mail spool ({}) not found", mail.display());
        }
        Spool::NotOwned => {
            uucore::show_error!("{} not owned by {login}, not removing", mail.display());
            kept = true;
        }
    }

    if home.is_empty() {
        // Nothing to remove; upstream names the empty path all the same.
        uucore::show_error!("{login} home directory () not found");
    } else {
        let home = root.resolve(home);
        // `exists()` follows a symlink on purpose: Ubuntu 26.04's `userdel -r`
        // reports a dangling link as not found, exit 0, and leaves it in place.
        if home.exists() {
            if let Err(e) = safe_remove_home(&home, uid, force, shared_by_other) {
                uucore::show_error!("{e}");
                kept = true;
            }
        } else {
            uucore::show_error!("{login} home directory ({}) not found", home.display());
        }
    }

    if kept {
        return Err(AlreadyPrinted(exit_codes::CANT_REMOVE_HOME));
    }
    Ok(())
}

/// What `-r` did with the mail spool.
enum Spool {
    Removed,
    Missing,
    NotOwned,
}

/// Remove the mail spool at `mail` unless it belongs to someone other than
/// `uid` and `force` is not given.
///
/// Ownership is that of the file the entry leads to: Ubuntu 26.04's `userdel
/// -r` keeps a symlink to another user's file, removes a symlink to the
/// user's own, and reports a dangling one as not found and leaves it. The
/// entry is looked up once through a descriptor on its directory, and the
/// unlink goes through that same descriptor, so the directory cannot be
/// swapped for another between the ownership check and the removal.
fn remove_mail_spool(mail: &Path, uid: u32, force: bool) -> Spool {
    use rustix::fs::{AtFlags, Mode, OFlags};

    let (Some(parent), Some(name)) = (mail.parent(), mail.file_name()) else {
        return Spool::Missing;
    };
    let Ok(dir) = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Spool::Missing;
    };
    let Ok(target) = rustix::fs::statat(&dir, name, AtFlags::empty()) else {
        return Spool::Missing;
    };
    if !force && target.st_uid != uid {
        return Spool::NotOwned;
    }
    // A failed unlink has never been reported here; that is not this check's to change.
    let _ = rustix::fs::unlinkat(&dir, name, AtFlags::empty());
    Spool::Removed
}

// ---------------------------------------------------------------------------
// Safe home directory removal
// ---------------------------------------------------------------------------

/// Directories that must never be removed, even if listed as a user's home.
const PROTECTED_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
    "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
];

/// Safely remove a home directory that exists, with multiple safeguards:
/// - Refuse a home shared with another account, or not owned by the user,
///   unless `force` (userdel(8) ties both to `-f`).
/// - Refuse to remove protected system directories.
/// - Refuse to follow symlinks at the top level.
/// - Refuse to remove a mount point (different device than parent).
fn safe_remove_home(
    home: &Path,
    owner_uid: u32,
    force: bool,
    shared_by_other: bool,
) -> Result<(), UserdelError> {
    if shared_by_other && !force {
        return Err(UserdelError::CantRemoveHome(format!(
            "not removing '{}': it is used by another user (use -f to force)",
            home.display()
        )));
    }

    // Resolve symlinks and relative components so tricks like
    // `/home/../etc` cannot bypass the protected-directory check.
    let canonical = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_owned());
    let canonical_str = canonical.to_string_lossy();
    for &protected in PROTECTED_DIRS {
        if canonical_str == protected {
            return Err(UserdelError::CantRemoveHome(format!(
                "refusing to remove protected directory '{}'",
                home.display()
            )));
        }
    }

    // Refuse to follow symlinks at the top level.
    let meta = std::fs::symlink_metadata(home).map_err(|e| {
        UserdelError::CantRemoveHome(format!("cannot stat '{}': {e}", home.display()))
    })?;

    if meta.file_type().is_symlink() {
        return Err(UserdelError::CantRemoveHome(format!(
            "refusing to follow symlink at '{}'",
            home.display()
        )));
    }

    // Refuse a directory the user does not own, unless forced: it may be a
    // shared or system path the account merely pointed at.
    {
        use std::os::unix::fs::MetadataExt;
        if !force && meta.uid() != owner_uid {
            return Err(UserdelError::CantRemoveHome(format!(
                "not removing '{}': owned by uid {} not {owner_uid} (use -f to force)",
                home.display(),
                meta.uid()
            )));
        }
    }

    // Refuse to remove a mount point (device ID differs from parent). A btrfs
    // subvolume made with useradd --btrfs-subvolume-home looks the same from here
    // and is not one; root can remove it like a directory.
    if let Some(parent) = home.parent()
        && parent.exists()
    {
        use std::os::unix::fs::MetadataExt;
        let parent_meta = std::fs::metadata(parent).map_err(|e| {
            UserdelError::CantRemoveHome(format!("cannot stat parent of '{}': {e}", home.display()))
        })?;
        if meta.dev() != parent_meta.dev() && !shadow_core::home::is_btrfs_subvolume(&canonical) {
            return Err(UserdelError::CantRemoveHome(format!(
                "refusing to remove mount point at '{}'",
                home.display()
            )));
        }
    }

    // Upstream removes a subvolume with `btrfs subvolume delete -C`, which waits
    // for the deletion to be committed and says so on standard output.
    let subvolume = shadow_core::home::is_btrfs_subvolume(&canonical)
        .then(|| shadow_core::home::btrfs_subvolume_id(&canonical));

    std::fs::remove_dir_all(&canonical).map_err(|e| {
        UserdelError::CantRemoveHome(format!("cannot remove '{}': {e}", canonical.display()))
    })?;

    if let Some(id) = subvolume {
        if let Some(parent) = canonical.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = rustix::fs::syncfs(&dir);
        }
        // A kernel older than 6.10 does not tell the ID, and the line is not
        // made up without it.
        if let Some(id) = id {
            let _ = writeln!(
                std::io::stdout(),
                "Delete subvolume {id} (commit): '{}'",
                home.display()
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Remove an entry by name from a record file.
///
/// This used to be a hand-rolled line filter with its own idea of which lines
/// were comments, next to the parser that already knows. The transaction locks
/// first, parses properly, and puts the preserved lines back where they were.
fn remove_entry_from_file<T>(path: &Path, login: &str, file_label: &str) -> Result<(), String>
where
    T: Record,
{
    let mut file =
        LockedFile::<T>::open(path).map_err(|e| format!("cannot open {file_label}: {e}"))?;

    let before = file.entries().len();
    file.entries_mut().retain(|e| e.name() != login);
    if file.entries().len() == before {
        // Dropping releases the lock with the file untouched.
        return Err(format!("user '{login}' does not exist in {file_label}"));
    }

    file.commit()
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Remove a username from all group membership lists in /etc/group.
fn remove_from_group_members(path: &Path, login: &str) -> Result<(), String> {
    let mut file =
        LockedFile::<GroupEntry>::open(path).map_err(|e| format!("cannot open group file: {e}"))?;

    let mut changed = false;
    for entry in file.entries_mut() {
        let before = entry.members.len();
        entry.members.retain(|m| m != login);
        changed |= entry.members.len() != before;
    }

    if !changed {
        return Ok(());
    }
    file.commit()
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Remove a username from all gshadow membership and admin lists.
fn remove_from_gshadow_members(path: &Path, login: &str) -> Result<(), String> {
    let mut file = LockedFile::<GshadowEntry>::open(path)
        .map_err(|e| format!("cannot open gshadow file: {e}"))?;

    let mut changed = false;
    for entry in file.entries_mut() {
        let before = (entry.members.len(), entry.admins.len());
        entry.members.retain(|m| m != login);
        entry.admins.retain(|a| a != login);
        changed |= (entry.members.len(), entry.admins.len()) != before;
    }

    if !changed {
        return Ok(());
    }
    file.commit()
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Remove the user's private group — the group named after the login that
/// `useradd` creates under `USERGROUPS_ENAB`.
///
/// It is removed only when it has no members left; and, unless `force`, only
/// when it is not another user's primary group (userdel(8): `-f` removes it
/// "even if it is the primary group of another user"). Membership stripping
/// has already run, so `members` holds only supplementary members.
fn remove_user_private_group(
    root: &SysRoot,
    login: &str,
    saved_gid: u32,
    pre_entries: &[PasswdEntry],
    force: bool,
) -> Result<(), String> {
    let group_path = root.group_path();
    if !group_path.exists() {
        return Ok(());
    }

    // Every early return below drops the transaction, releasing the lock with
    // the file untouched.
    let mut groups = LockedFile::<GroupEntry>::open(&group_path)
        .map_err(|e| format!("cannot open group file: {e}"))?;

    let Some(idx) = groups.entries().iter().position(|g| g.name == login) else {
        return Ok(());
    };
    // Keep it if other users still belong to it.
    if !groups.entries()[idx].members.is_empty() {
        return Ok(());
    }
    let gid = groups.entries()[idx].gid;
    // Keep it if it is a private group whose GID is not the user's primary
    // one (then it is not really this user's), or another user's primary
    // group, unless forced.
    if saved_gid != gid && !force {
        return Ok(());
    }
    if !force && pre_entries.iter().any(|e| e.name != login && e.gid == gid) {
        return Ok(());
    }

    groups.entries_mut().remove(idx);

    // The group and its gshadow row are removed together: a group in one file
    // and not the other is a broken system, and validating both before writing
    // either keeps a bad value from leaving them out of step.
    let gshadow_path = root.gshadow_path();
    // The last group going leaves nothing to write, and an absent group or
    // gshadow file means no groups, as groupdel has it.
    let mut files: Vec<Box<dyn Commit>> = vec![Box::new(RemoveWhenEmpty(groups))];
    if gshadow_path.exists() {
        let mut gshadow = LockedFile::<GshadowEntry>::open(&gshadow_path)
            .map_err(|e| format!("cannot open gshadow: {e}"))?;
        let before = gshadow.entries().len();
        gshadow.entries_mut().retain(|g| g.name != login);
        if gshadow.entries().len() != before {
            files.push(Box::new(RemoveWhenEmpty(gshadow)));
        }
    }

    transaction::commit_all(files).map_err(|e| format!("cannot write: {e}"))
}

/// Remove every subordinate-ID row owned by `login` from a subuid/subgid file.
///
/// Best-effort: a missing file is nothing to do, and if the user held the only
/// rows the now-empty file is unlinked (an absent file means "no ranges",
/// which the atomic writer's zero-length guard would otherwise forbid).
fn remove_subid_rows(path: &Path, login: &str) {
    use shadow_core::subid;

    if !path.exists() {
        return;
    }
    let Ok(mut file) = LockedFile::<subid::SubIdEntry>::open(path) else {
        return;
    };
    let before = file.entries().len();
    file.entries_mut().retain(|e| e.name != login);
    if file.entries().len() != before {
        // An absent subid file means "no ranges", so the last row going leaves
        // nothing to write.
        let _ = file.commit_or_remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_builds() {
        uu_app().debug_assert();
    }

    #[test]
    fn test_login_required() {
        let result = uu_app().try_get_matches_from(["userdel"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_remove_flag() {
        let m = uu_app()
            .try_get_matches_from(["userdel", "-r", "testuser"])
            .unwrap();
        assert!(m.get_flag(options::REMOVE));
    }

    #[test]
    fn test_force_flag() {
        let m = uu_app()
            .try_get_matches_from(["userdel", "-f", "testuser"])
            .unwrap();
        assert!(m.get_flag(options::FORCE));
    }

    // Duplicated from tests/common/mod.rs — unit tests inside the crate
    // cannot import from the workspace-level tests directory.
    fn skip_unless_root() -> bool {
        !rustix::process::geteuid().is_root()
    }

    #[test]
    fn test_delete_user_from_passwd() {
        if skip_unless_root() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/bash\ntestuser:x:1000:1000::/home/testuser:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("shadow"),
            "root:$6$hash:19000:0:99999:7:::\ntestuser:$6$hash:19000:0:99999:7:::\n",
        )
        .unwrap();

        let args: Vec<std::ffi::OsString> = vec![
            "userdel".into(),
            "-P".into(),
            dir.path().as_os_str().to_owned(),
            "testuser".into(),
        ];
        let code = uumain(args.into_iter());
        assert_eq!(code, 0);

        let passwd = std::fs::read_to_string(etc.join("passwd")).unwrap();
        assert!(!passwd.contains("testuser"));
        assert!(passwd.contains("root"));
    }

    #[test]
    fn test_delete_nonexistent_user() {
        if skip_unless_root() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        std::fs::write(etc.join("shadow"), "root:$6$hash:19000:0:99999:7:::\n").unwrap();

        let args: Vec<std::ffi::OsString> = vec![
            "userdel".into(),
            "-P".into(),
            dir.path().as_os_str().to_owned(),
            "nouser".into(),
        ];
        let code = uumain(args.into_iter());
        assert_ne!(code, 0);
    }

    #[test]
    fn test_remove_from_group_members_list() {
        if skip_unless_root() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group");
        std::fs::write(
            &path,
            "sudo:x:27:alice,testuser,bob\nusers:x:100:testuser\n",
        )
        .unwrap();

        remove_from_group_members(&path, "testuser").unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("sudo:x:27:alice,bob"));
        assert!(content.contains("users:x:100:"));
        assert!(!content.contains("testuser"));
    }
}
