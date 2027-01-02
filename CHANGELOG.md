# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `chage LOGIN` prompts for each field, as upstream does. An empty answer or the end
  of input keeps a value, `-1` empties a field, and an answer that does not parse is
  exit 1 with nothing written

- `usermod -o` allows a UID in use with `-u`, `usermod -b` and `useradd --badname`
  accept a bad name, `pwck -b` does not report one, and `grpck -S` does not report
  members who differ between the two files

- `useradd -F` adds subordinate IDs for a system account

- `useradd --btrfs-subvolume-home` with `-m` makes the home a btrfs subvolume. Off
  btrfs it is exit 12 with the account written, as upstream

- `useradd -Z`, `usermod -Z` and `userdel -Z` change the SELinux login mapping by
  running `semanage login`, with `--selinux-range` for the first two. Without SELinux
  in the kernel they exit 3 before anything else, as upstream

- A release now publishes the workspace to crates.io by itself. Once dist has
  built the archives and created the GitHub release, it calls a reusable
  workflow that publishes every crate whose version is not on crates.io yet,
  in dependency order, authenticated through crates.io Trusted Publishing --
  no token stored anywhere. Each crate has to trust the repository in its
  crates.io settings first. The same script publishes by hand when the
  pipeline cannot (see CONTRIBUTING)

- `usermod -m`/`--move-home` moves the home to the path `-d` gives: a rename,
  or across filesystems a copy keeping owners, modes, times, the access ACL,
  hard links, symlinks, fifos and device nodes. With `-u` or `-g` the moved home
  is re-owned. The user controls the tree being copied, so every entry on both
  sides is reached from its parent's descriptor, and no path below either home
  is resolved. Exit 12 if the move cannot be completed, with the account files
  written, as upstream does. Two deliberate differences, in `usermod(8)`: a
  cross-filesystem move with `-u` or `-g` clears the set-user-ID and set-group-ID
  bits of what changes hands, and a home the user does not own is moved but not
  walked (#350, fixes #348)

- `usermod -r`/`--remove` takes the user out of the groups listed with `-G` and
  leaves the others, in `/etc/group` and `/etc/gshadow`. It needs `-G` and cannot
  be used with `-a` (#370)

- `chage -i`/`--iso8601` prints the dates of `chage -l` as `YYYY-MM-DD` (#355)

### Changed

- Releases no longer carry `source.tar.gz`: it had the same content as the
  tarball GitHub generates for the tag (#405)

- `pwck` prints nothing when the files are clean, and `pwck: no changes` on
  standard output after an error, with `-q` as well. It no longer warns about a
  UID or GID above 60000, which flagged `nobody` (65534) on every Debian and
  Ubuntu system (#366)

- `passwd -l`, `-u`, `-d`, `-e` and the aging options print
  `passwd: password changed.` on standard output, like upstream. They printed a
  line of their own on standard error. `-q` still prints nothing (#356)

- `chfn` and `chsh` print nothing after a successful change, like upstream (#357)

- `useradd -r`, `groupadd -r` and `newusers -r` hand out system IDs from the top
  of the range down, like upstream: one below the lowest system ID in use,
  starting at `SYS_UID_MAX` or `SYS_GID_MAX`, and the highest free one when that
  reaches the bottom. They counted up from the bottom of the range (#344)

### Fixed

- `chage -E`/`-d`, `usermod -e` and `useradd -e` take the date forms upstream reads
  with its date parser, not only `YYYY-MM-DD`: `01/02/2030`, `2030/01/02`, `1/2/30`,
  `2 Jan 2030`, `January 2, 2030`, `tomorrow`, with any time of day dropped. They are
  read with `parse_datetime`, a new dependency of `shadow-core`. `YYYY-MM-DD`, a day
  count and `-1` behave as before, and an impossible `YYYY-MM-DD` such as
  `2023-02-29` is still refused where upstream rolls it over (#365)

- `useradd`, `usermod -l`, `groupadd`, `groupmod -n` and `newusers` take the names
  upstream takes: a name may start with a digit or a dot, end with a dot, and a user
  name may run to 255 characters. They refused `0abc`, `.abc`, `a.` and anything
  over 32. A name that reads as a number (`123`, `0x1a`, `0o7`), a leading `-`, `.`
  and `..` stay refused, now with upstream's message, and `groupmod -n -x` is exit 3,
  not a usage error. `newusers` refuses to create a group over 32 characters, as
  upstream does (#391)

- `userdel -r` keeps a mail spool that the user does not own, or a symlink to a
  file they do not own, says `SPOOL not owned by LOGIN, not removing` and exits 12
  after removing the home, as upstream does; `-f` removes it. It unlinked the
  spool whoever owned it (#400)

- `userdel -r` says `LOGIN mail spool (PATH) not found` and `LOGIN home directory
  (PATH) not found` on standard error when either is missing, mail spool first, as
  upstream does, with exit 0. It said nothing (#392)

- `chfn` writes the "other" GECOS sub-field, and the comma before it, only when it is
  not empty, as upstream does. `chfn -f NewName` on an empty GECOS wrote
  `NewName,,,,` instead of `NewName,,,`, so every change left a trailing empty field
  that tools splitting on commas would count (#362)

- `gpasswd -a`, `-A` and `-M` accept a user that only the name service knows, such
  as one from LDAP or SSSD, as upstream does. They refused anyone missing from
  /etc/passwd, exit 3 (#381)

- `usermod` checks option values in the order of the command line, before the login
  is looked up and before the options are checked against one another, as upstream
  does: `usermod -g nogrp -a u` is 6 and `usermod -l a:b -a u` is 3, where both were
  2. `-G` naming a group that does not exist no longer writes /etc/passwd before it
  fails (#382)

- `userdel -P DIR` with no /etc/passwd under DIR says the user does not exist, exit
  6, as upstream does. It was exit 1 (#383)

- `grpck` reports a line in /etc/gshadow that starts with `+` or `-`, exit 2, as
  upstream does. Such a line is an NIS entry in /etc/group, where it stays accepted,
  but gshadow has none (#384)

- `useradd --btrfs-subvolume-home` prints `Create subvolume 'HOME'` and `userdel -r`
  prints `Delete subvolume ID (commit): 'HOME'` for such a home, the lines upstream
  shows, and off btrfs the refusal uses upstream's words (#386)

- `chage LOGIN` takes a line of blanks as an answer that does not parse, exit 1 with
  nothing written, as upstream does; only an empty line keeps a value (#387)

- `userdel` removes a user whose private group is the last entry in /etc/gshadow.
  It exited 10 with the account already gone from /etc/passwd

- `pwck` adds upstream's `use --badname to ignore` to an invalid user name

- `passwd -d`, `-l` and `-u` can be combined, as upstream's can, and `-e` with them.
  They are applied as delete, unlock, lock, whatever the order on the command line,
  so `-d -l` removes the hash and leaves the account locked. They were refused,
  exit 2. Who may run them has not changed: root, and anyone else gets exit 1

- `passwd -r` with anything but `files` exits 6, as upstream does, before anything
  else is looked at. It was accepted and ignored, so a change meant for another
  repository was made to the local files

- `passwd -d` with no login exits 2, as upstream does, and so do `-l`, `-u`, `-e` and
  the aging options. They acted on the account of whoever ran them, so root typing
  `passwd -d` deleted root's password

- `passwd` refuses more of what upstream refuses, exit 2: `-S` or `-k` with an option
  that changes the account, `-a` with one or with a login, and more than one login

- `pwck` and `grpck` report on standard output, as upstream does, in upstream's
  words where it uses one line: `user 'alice': no group 1000`. They used standard
  error. A file that cannot be opened stays on standard error

- `pwck -q` is what upstream's is: a primary group, a home or a shell that does not
  exist, a password field other than `x` and a last change in the future are not
  problems with it, exit 0 and nothing printed. It reported a missing primary group
  and a bad password field, exit 2

- `pwck` without `-q` exits 2 for a password field other than `x` on an account in
  `shadow`, for a last change in the future, and, with `-q` too, for a name it
  should not accept. All three were warnings, exit 0. The name rule is the one
  upstream's tool was seen to use, wider than the one for a new account: `1abc`
  passes, `a@b` and `123` do not. A line in `shadow` that cannot be parsed is a bad
  entry, exit 2, and the other checks still run. It was exit 3

- `grpck` prints `grpck: no changes` after a problem, as upstream does, and `-q`
  no longer hides any of them. It also reports what it missed: a duplicate entry in
  `gshadow`, a member or administrator in `gshadow` that does not exist, a group
  password field other than `x`, and a group name it should not accept, all exit 2.
  A member in one file and not the other gets a line, with exit 0

- `pwck` and `grpck` count a group or a user that only the name service knows. A
  directory account in a member list or a primary group was reported as missing

- `usermod LOGIN` with no option is refused with `no options`, exit 2, as upstream
  does, and exit 6 if the login does not exist. It exited 0. With only `-P` or `-R`
  it stays exit 0

- `usermod` prints `usermod: no changes` on standard output when every value it was
  given is what the account already has, as upstream does

- `usermod` looks the login up before it complains about `-a` or `-r` without `-G`,
  `-m` without `-d`, or `-L` with `-U`: a login that does not exist is exit 6. `-p`
  with `-L` or `-U` is refused too, exit 2, and a value that does not parse is exit
  3, not 2, all as upstream does. `-a` without `-G` stays exit 2

- `usermod -U` on a field that would come out empty warns and exits 0, as upstream
  does, and whatever else was asked for still happens. It exited 3. The account
  stays locked either way

- `usermod -p` with a colon or a newline exits 1, as upstream does. It exited 3.
  Nothing is written; upstream has written `/etc/passwd` by then

- `usermod -U` and `passwd -u` take off one `!` at a time, and leave a field with
  none as it is with exit 0, as upstream does: `!!` becomes `!`. They exited 3 for
  `!!`, for an empty field, for `*` and for an account that was not locked. A field
  that would come out empty still stays locked

- `groupdel -f` and `userdel -f` on a name that does not exist exit 6, as upstream
  does. They exited 0, and `userdel -f` also cleaned the name out of `shadow`, the
  group lists and the subordinate ID files, which upstream leaves alone

- `groupmod -U` and `groupadd -U` check their names, as upstream does: a name
  that is not a user is exit 10 and changes nothing, where it was written to the
  member list. Users from the name service count, and with `-P` the ones under
  the prefix. An empty name is not a user, so `-U ''` no longer clears the list
  and a stray comma is refused; a name listed twice is kept once. The checks come
  after the group, the name and the GID, in upstream's order

- `groupmod -a` without `-U` is accepted and does nothing, as upstream does. It
  was exit 2

- `groupmod -p` and `groupadd -p` with a colon or a newline in the password exit
  10, as upstream does, and write nothing. They exited 3

- The pinned Rust toolchains now apply. A `rust-toolchain.toml` asking for
  the `stable` channel overrode them: every run in the Debian and Alpine
  images downloaded the latest stable over the image's own toolchain, and
  the MSRV job installed 1.94 and then checked the runner's stable. The file
  is gone, the workspace was checked on 1.94.0 and builds, and CI now fails
  if a job is not running the toolchain it names

- A variable whose name or value is not valid UTF-8 no longer makes every
  tool abort. The environment was read in a way that panics on the first
  such entry, before arguments were parsed, so one stray export broke all
  of them, `--help` included. Such an entry is now dropped; with `login -p`
  it is not carried into the session (#346)

- `useradd` and `usermod` accept `-1` for `-f` and `-e`, which blanks the field.
  It was refused as an unknown argument (#339)

- `useradd` exits 19 on an invalid user name, as upstream does. It exited 3 (#341)

- `useradd -U` creates the user group even with `USERGROUPS_ENAB no`, and `-U`
  with `-g` is refused with exit 2, both as upstream does (#345)

- `usermod -g` moves the files in the home from the old primary group to the new
  one, as `-u` already did for the owner. Like upstream, `-u` and `-g` now walk
  the home only when it is a real directory owned by the user; `-u` used to
  re-own files under a root-owned or symlinked home (#349)

- `groupmod -U`, with or without `-a`, sets the members in `/etc/gshadow` as well
  as `/etc/group`. It left `/etc/gshadow` as it was (#369)

- `groupadd -g 4294967295` and `usermod -u 4294967295` are refused with exit 3, as
  upstream does. That value is `(gid_t)-1` and `(uid_t)-1`, which `chown` and
  `setresuid` take as "no change", and it was written to the account files (#372)

- `usermod -u` and `-g` exit 12 with "Failed to change ownership of the home
  directory" when the home is the user's but is a symlink or not a
  directory, as upstream does, after writing the account files. They exited
  0 (#351). They now also exit 12 when part of the home could not be
  re-owned: a file that refuses the change, a directory that cannot be opened
  or read, running out of descriptors on a very deep tree. The walk carries on
  and re-owns the rest first, where upstream stops at the first failure. An
  entry the user deletes during the walk is not a failure, where upstream
  exits 12 (#359)

- `usermod` records `res=failed` in the audit log and syslog when it exits 12
  over the home, rather than logging success and then failing (#359)

- `usermod -d` with `-u` or `-g` re-owns the home it gives, as upstream does,
  where it used to skip the re-own whenever `-d` was there, even with the same
  value as the current home. The previous home is left as it is. A relative
  path for `-d` is refused with exit 3, as upstream does; it was written to
  `/etc/passwd`. One trailing slash on `-d` is dropped, as upstream does: `/x/`
  is stored as `/x` (#373)

- A home written with a trailing slash in `/etc/passwd` is treated like the
  same home without one: a symlinked `/home/bob/` is now exit 12 with nothing
  walked, as `/home/bob` already was. upstream exits 0 and re-owns the target
  of the link (#359)

### Security

- `usermod -u` and `usermod -g` re-own the home directory without resolving
  a path inside it. The walk checked each entry by path and then opened it by
  path, so the user, who owns the tree, could swap a directory for a symlink
  in between and have root re-own files outside the home that carried the
  user's old UID or old primary group. Each directory is now opened from its
  parent's descriptor with `O_NOFOLLOW`, and each entry is checked and
  re-owned through one descriptor. A test swaps directories and symlinks
  for the whole run; the old walk re-owned a file outside the home within
  two rounds (#359)

- `usermod -g` no longer regroups a hard link in the home to a file the user
  does not own. It is one inode, so the file changed group where its owner
  keeps it too, and a user could arrange that for any file they can write and
  link. upstream does regroup it; this is a deliberate difference. The user's
  own hard links change as before (#359)

## [0.6.0] - 2026-10-13

### Changed

- CI's Format and Clippy jobs run in the pinned Debian image rather than on
  the runner's own toolchain, so the lints CI applies are the ones `make
  check` applies. The runner lags the images by a release or two; the move
  to Rust 1.99 passed every CI job while `make check` in the rebuilt image
  failed on a lint new in 1.99

- Every tool that calls `harden_process` now replaces its own environment
  before anything else runs, not only the environment of what it spawns. The
  PAM stack, the NSS modules and the crypt library run inside the tool and
  read the environment themselves, and until now they read the caller's.
  What stays: `TERM`, `NO_COLOR`, `LANG`, `LANGUAGE`, `LC_*`, `VISUAL`,
  `EDITOR`, and `TZ` when it names a zone rather than a file; `PATH` is
  fixed. The deployment suite runs a `pam_exec` probe inside a real password
  change and checks that a variable the caller exported is not there (#314)

- The documentation no longer calls the upstream suite "GNU shadow-utils" nor
  says it is GPL-2.0+. shadow-maint/shadow is not a GNU project, and its tree
  is mostly BSD-3-Clause with GPL-2.0-or-later files among it, as Debian's
  copyright file and Fedora's package licence both record. The clean-room
  policy stands on the accurate ground: an independent MIT implementation
  that copies from neither part. `make test-gnu-compat` is
  `make test-upstream-compat`, and the man pages' section is *Differences
  from upstream shadow*. Reported in #320

- The shared library crate is named `uu_shadow_core` in its manifest, which is
  the name it was published under (0.2.1) and the only one it can be published
  under: `shadow-core` on crates.io belongs to an unrelated project. Its Rust
  name stays `shadow_core`, so no code changes; `cargo test -p` and the like
  take the new package name

### Fixed

- Two Alpine nightly runs crashed with `SIGSEGV` inside unit tests that call
  a tool's entry point in-process. Since the tool replaces its environment
  first thing, that meant `clearenv(3)` on a process whose other threads
  were reading the environment, and musl's `clearenv` frees the entries it
  once allocated while a `getenv(3)` on another thread may still be walking
  them. The environment is now replaced by pointing `environ` at a fresh
  array and leaving the old one intact and unfreed: one pointer store, and
  a concurrent reader sees one array or the other. What the tool ends up
  with is unchanged; the deployment suite's PAM probe still proves it

## [0.5.1] - 2026-09-15

### Fixed

- `chage -l` did not work for a user on their own account, the one mode the
  tool allows them: `make install` put `chage` at `0755`, which cannot read
  `/etc/shadow`, and the multicall binary dropped its privilege before running
  it. Debian ships `chage` setgid `shadow`, Fedora and Arch setuid root; it
  now follows `expiry` -- setgid `shadow`, or setuid root where the group is
  absent, and an applet that keeps euid 0 in the multicall binary. What the
  caller may do is still decided from the real uid, so a user gets their own
  line and nothing else; the deployment suite now checks both halves of that

- `make install` failed on any system without a `shadow` group -- Fedora,
  Arch, or a packager's chroot -- because `expiry` was installed setgid to a
  group that was not there. On such systems `/etc/shadow` is readable by root
  alone and the GNU tool that reads it on a user's behalf, `chage`, is setuid
  root; `expiry` now follows that convention where the group is absent, and
  `SHADOW_GROUP=` names one that goes by another name. Reported by the Arch
  packager (#306)

### Added

- `make verify-release TAG=<version>` runs the three published archives of a
  release the way a user will: digests checked, then each archive in a
  container of its own kind -- Debian 12 for the glibc build, Alpine for the
  static musl one, qemu for arm64 -- installed setuid root and called by an
  unprivileged user through a symlink, with a spoofed `argv[0]` still refused.
  The static archives of 0.2.2 to 0.4.0 all failed exactly there and nothing
  ran them that way; run against 0.4.0, this reports it

## [0.5.0] - 2026-09-07

### Added

- `expiry`, the twenty-eighth tool: it judges the caller's own shadow line as
  `login` would -- silent when all is well, a warning inside `warn_days`, a
  forced change through PAM when the password has expired, and a refusal when
  the account has -- so a session that did not come through `login` still
  meets the policy. Installed setgid `shadow`, as the GNU suite ships it.
  Under `--prefix` it reports and never changes anything. The aging rules
  live in `shadow_core::shadow::Aging`, with checked arithmetic over fields
  anyone who can write `/etc/shadow` chooses

- `usermod` gained `-v/--add-subuids`, `-V/--del-subuids`, `-w/--add-subgids`
  and `-W/--del-subgids`, each repeatable. A range the user already holds is
  not added twice; a removal trims, splits or deletes the entries it touches
  and ignores a range never held; an invalid range is exit 3 before anything
  is written. `-V` is GNU's letter, so clap's own `-V` gave way and
  `--version` stays

- `newuidmap` and `newgidmap`, tools twenty-six and twenty-seven: the setuid
  helpers that write a user namespace's `uid_map` and `gid_map`, which is what
  Podman and rootless Docker call for every container they start. The caller
  must own the target process and every requested range must lie inside a
  range granted to them in `/etc/subuid` or `/etc/subgid` -- by login name or
  by numeric uid -- except their own id mapped once, which the kernel already
  allows an unprivileged process; root is exempt from neither, as
  newuidmap(1) says. Ranges that overlap are refused by name rather than left
  to the kernel's bare `EINVAL`. The map file is opened through a descriptor
  held on `/proc/<pid>`, so a pid recycled between the check and the write
  cannot redirect it; the `fd:N` form takes such a descriptor from the caller.
  The tests write into a real namespace and read the kernel's map back

- `login`, the twenty-fifth tool and the one `uutils/login` was archived
  towards: what getty runs on a terminal. It prompts for a name and, through
  the `login` PAM service, a password; refuses after `LOGIN_RETRIES` failures
  or `LOGIN_TIMEOUT` seconds, answering a wrong password and an unknown name
  with the same words; opens the PAM session and takes its environment;
  records the login in utmp and wtmp; hands the terminal to the user
  (`TTYGROUP`, `TTYPERM`); and runs the login shell as the user, in the home
  or in `/` with a notice when `DEFAULT_HOME` allows. When the shell exits it
  closes the session and records the logout. `-p`, `-f`, `-h` are shadow's;
  `-H` and `--help` are util-linux's, which Debian 13 and Ubuntu 25.10 ship.
  `-r`, the rlogin protocol, is refused. Needs the `pam` feature; without it
  the applet says so and exits, since a login that cannot authenticate is not
  a login. The shell runs as a child, not in place, so the session can be
  closed afterwards; it gets a clean signal mask and login keeps its own

- `pwconv`, `pwunconv`, `grpconv` and `grpunconv`, tools twenty-one to
  twenty-four, which complete the set both Debian and Fedora ship. `pwconv`
  moves password hashes out of the world-readable `/etc/passwd` into
  `/etc/shadow`, creating it `0640 root:shadow` when it does not exist, and
  reconciles the two: a passwd line with no shadow line gets one dated today
  with the aging from login.defs, a shadow line with no passwd line is
  dropped, and a hash found in passwd beside an existing shadow line replaces
  it as the newer of the two. The shadow file is written before passwd, so a
  failure between the two writes leaves the hashes where they were rather than
  nowhere; `pwunconv` writes passwd before it removes shadow for the same
  reason. `grpconv` and `grpunconv` do the same for the group files, with a
  new gshadow line inheriting the membership `/etc/group` records. All four are
  one engine; the other three crates name which tool they are

- `vipw` and `vigr`, the nineteenth and twentieth tools: they hand
  `/etc/passwd`, `/etc/shadow`, `/etc/group` or `/etc/gshadow` to the
  administrator's editor under the same lock every other tool takes, so a hand
  edit cannot interleave with a `useradd` running at the same moment, and they
  install the result atomically. Two deliberate departures from GNU: the edited
  file is parsed before it is installed — GNU installs whatever was saved, a
  line with no colons included — and when it is refused the edit is kept
  beside the file rather than thrown away; and changes are detected by content,
  where GNU compares timestamps in whole seconds and discards an edit saved
  within the same second. `vigr` is `vipw` with the group file as its default,
  which is how the GNU suite ships it, as a symlink

- `newusers`, the eighteenth tool: it creates or updates accounts in batch
  from stdin, writing the passwd record, the hashed shadow record, a group and
  the home directory for each line. Every line is parsed, every group resolved
  and every password hashed before anything is written, so a batch with one bad
  line leaves the system exactly as it was rather than half provisioned. An
  empty password field is refused before anything is written -- GNU hands it to
  PAM, which refuses it after creating the account -- and a `pw_gid` naming a
  group that does not exist is refused rather than silently leaving the account
  pointing at a GID that is not there

- `chgpasswd`, the seventeenth tool: it sets group passwords in batch from
  stdin, the counterpart of `chpasswd` for groups. Every line is resolved and
  hashed before any file is written, so a batch naming one group that does not
  exist changes nothing. The hash goes to `/etc/gshadow` where that file
  exists, with `x` left in `/etc/group`, and into `/etc/group` where it does
  not — without creating a gshadow file, which would change how the rest of the
  host reads group passwords. `-c NONE`, which GNU honours by storing the
  password as clear text, is refused; `-e` already writes a field verbatim when
  that is genuinely wanted

- `sg`, the sixteenth tool: it runs a single command with a different primary
  group. `sg` and `newgrp` decide who may enter a group by the same rules and
  enter it the same way — on a GNU system they are one binary reached through a
  symlink — so the shared half now lives in `shadow_core::group_switch` and both
  tools call it. `sg` execs the command rather than forking and waiting for it,
  which is what lets the command's own exit status reach the caller unaltered

### Changed

- The README states the project's scope: the binary set of the upstream
  suite as the distributions package it, established from package metadata and
  man pages rather than source; which tools remain; and the three boundaries
  within the organisation -- `login` is this project's, `nologin` is
  `uutils/util-linux`'s, `su` is `sudo-rs`'s. It also lists every place this
  project deliberately departs from GNU shadow, with the rule behind them

- `shadow_core::pam::PamContext` gained `setcred`, `open_session`,
  `close_session`, `user` and `environment`; `shadow_core::process` gained
  utmp/wtmp recording, `getpwnam`, a getty-style `spawn_with_controlling_tty`,
  a `spawn_as_user` that drops groups, gid and uid in that order, and a
  watchdog `exit_after` -- everything `login` needs and nothing else had

- `shadow_core::process::spawn_with_signals_unblocked` starts a child with a
  clean signal mask. A tool that blocks `SIGINT` while it holds a lock passes
  that mask to every child, and an editor started under it could not be
  interrupted at all

- Home directory creation moved to `shadow_core::home`, shared by `useradd`
  and `newusers`. The care it takes -- forcing the umask so the mode is exact,
  and handing over ownership through a descriptor opened `O_NOFOLLOW` rather
  than by path -- is exactly the kind of thing a second copy gets wrong
  silently

- `make check` also runs the suite as an unprivileged user, through the new
  `make test-unprivileged`. Every container in `docker-compose.yml` runs as
  root, so a test that silently assumed root passed locally and failed only in
  CI -- and a test asserting a failure exit code passed there for the wrong
  reason, since "permission denied" is a failure too

- `newgrp` no longer refuses a passwordless group before prompting. It asked
  for a password only when the group had one, so whether a prompt appeared told
  any caller which groups have passwords set — a list of the ones worth
  attacking. Both tools now prompt either way

### Fixed

- The static musl archive aborted every setuid invocation with *argv[0] does
  not match executed binary*, so on a host that deployed it as `make
  install-multicall` does, no user could run `passwd`, `chfn`, `chsh`,
  `newgrp`, `sg` or `gpasswd` at all; root, for whom the check does not run,
  saw nothing wrong. The check read `AT_EXECFN` through rustix, which looks
  getauxval(3) up by name at run time; in a static link nothing had pulled
  that symbol into the binary, the lookup found nothing, and the tool's name
  was compared against an empty string. getauxval is now called directly,
  which links it in. Every static archive published so far, 0.2.2 through
  0.4.0, has this defect; the glibc archives never did. CI now runs the
  static archive setuid, through a symlink, as an unprivileged user

- Two tools working on different account files at the same time could
  deadlock until both timed out. `FileLock` took the per-file `.lock` first
  and `/etc/.pwd.lock` second, so a tool holding `passwd.lock` and waiting for
  `.pwd.lock` could meet one holding `shadow.lock` and waiting for the first to
  let go -- fifteen seconds of nothing, then two failures, on a system that was
  merely busy. `.pwd.lock` now comes first, the order lckpwdf(3) and the GNU
  tools use; whoever holds it never waits for anyone who is waiting for it.
  Found by running the whole suite under load

- `useradd` could leave an account half made. It wrote `/etc/passwd` and the
  group files in one transaction, then opened `/etc/shadow` on its own; a
  shadow lock that timed out at that point left a passwd line with no shadow
  line, which a second `useradd` reported as already existing. The shadow file
  is now locked with the others before anything is written, and written first,
  so a failure between the writes leaves no passwd line whose hash is nowhere

- `newgrp` dropped the caller's original primary group when it rebuilt the
  supplementary group list. `initgroups()` builds that list from the member
  lists in `/etc/group`, where a primary group never appears, so `newgrp staff`
  cost the caller access to their own files until they left the new shell. The
  group they started in is now added back, matching the GNU tools

## [0.4.0] - 2026-09-06

### Added

- `gpasswd`, the fifteenth tool: it administers `/etc/group` and
  `/etc/gshadow`. A group administrator named in gshadow may add and remove
  members and set the group password without being root, which is why the tool
  is installed setuid; the superuser may additionally set the administrator and
  member lists with `-A` and `-M`. Contributed by @jlesage (#282)

### Changed

- `docs/PLATFORM-SUPPORT.md` accounts for `gpasswd` in the three static-musl
  gaps: like `newgrp` it authenticates against the group password through
  crypt(3) rather than PAM, so it keeps working for a group administrator
  there; it resolves the caller through `getpwuid_r`, so it does not see
  directory users; and it can neither verify nor set a yescrypt group password

## [0.3.1] - 2026-09-05

### Fixed

- The glibc archives run again on Debian 12, Ubuntu 22.04 and RHEL 9. 0.3.0
  required `GLIBC_2.39` and would not start on any of them, where 0.2.2 did:
  pinning the release runner to Ubuntu 24.04 let Rust's `std` link
  `pidfd_spawnp` and `pidfd_getpid`, the only two symbols above 2.34 in the
  binary. The build now happens inside an `ubuntu:22.04` container on that
  runner, which puts the floor back at `GLIBC_2.34` -- what 0.2.2 required.
  The image is `buildpack-deps:22.04` rather than a bare `ubuntu:22.04`,
  because the release workflow runs `git` and `curl` before installing
  anything. The static musl archive was never affected

## [0.3.0] - 2026-09-05

### Added

- `aarch64-unknown-linux-gnu` release archive, published next to the x86-64
  one. It is built on a native arm64 runner rather than cross-compiled:
  `shadow-core::crypt` links crypt(3) and the `pam` feature links libpam, so a
  cross build would need an arm64 sysroot carrying both (#222)
- `chfn` and `chsh` prompt when no field option is given, showing the current
  value in brackets, as their man pages describe. Pressing ENTER keeps the
  value, and an all-ENTER run exits 0 without writing (#247)
- `chsh -s ''` selects the system default shell. passwd(5) gives the field no
  meaning of its own and `login` falls back to `/bin/sh`, so an empty field is
  the default rather than a program that does not exist (#247)
- `newgrp -` reinitializes the environment as at login, which newgrp(1)
  documents and which previously looked for a group named `-` (#248)
- `--prefix` on `chage` and `chpasswd`, so their behaviour can be exercised
  without touching the live files (#248)
- `make check` runs everything CI gates on, so the README, CONTRIBUTING, the
  git hooks and `ci.yml` stop each carrying their own copy of the command
  list (#250)
- Static musl release archive,
  `uu_shadow-x86_64-unknown-linux-musl-static.tar.gz`, published next to the
  glibc one. It is a self-contained binary for minimal containers and embedded
  images, built without `pam`, and it is not a substitute for the glibc
  archive: no PAM (no interactive `passwd`; `chfn`/`chsh` root-only), no NSS,
  no yescrypt. `make dist-musl` reproduces it and CI builds it on every pull
  request. The trade-off is documented in
  [docs/PLATFORM-SUPPORT.md](docs/PLATFORM-SUPPORT.md), shipped inside the
  archive (#224)

### Fixed

- `--root DIR` performs a real `chroot(2)` in every tool. Five did; the other
  eight folded it into the same resolver `--prefix` uses, so it only prefixed
  the files the tool itself opened. `useradd -R /mnt/target -m alice` created
  the home on the **host**, at `/home/alice`, and copied the skeleton from the
  host's `/etc/skel`; `userdel -r -R` resolved the home to delete against `/`
  (#270)
- `passwd -l` is idempotent. Locking twice left `!!`, and since `passwd -u`
  refuses to unlock an account that would stay locked, an account locked twice
  could not be unlocked with the tool at all (#250)
- `chage -l` prints what chage(1) prints. A last change of 0 is `passwd -e`'s
  "must change at next login" marker, not a date, so all three password lines
  read *password must be changed*; and expiry is disabled at a maximum age of
  10000 days, not 99999 (#248)
- `chage` and `passwd` exit 1 for an unknown login. chage(1) reserves 15 for
  "can't find the shadow password file" and 3 is an unexpected failure; a
  login the caller named that does not exist is neither (#248)
- `chage` exits 2 for a malformed date, the code for a bad option argument,
  rather than 3 (#248)
- `chpasswd` takes its default hashing scheme from `ENCRYPT_METHOD` in
  login.defs. It was hard-coded SHA-512, so on a distribution that sets
  YESCRYPT every password set through this tool was weaker than the one the
  same user would get from `passwd` (#248)
- `chpasswd` rejects the two flag pairs chpasswd(8) forbids: `-s` without `-c`
  and `-e` with `-c`. Both were accepted and silently did nothing (#248)
- `chpasswd` resolves every account in a batch before writing any, so an
  unknown login in the middle of a list no longer leaves the first half
  applied (#248)
- `login.defs` numbers are read in the radices login.defs(5) documents.
  Parsing decimal only was not a rejection but a misreading: `UID_MIN 01000`
  means 512 and came back as 1000, so `useradd` allocated from a range the
  administrator had reserved (#249)
- The aging arithmetic is checked. `chage -l` sums `lastchg + max + inactive`,
  three values read from a file anyone who can write `/etc/shadow` chooses;
  plain addition wraps in release builds and panics in debug ones (#248)
- Every tool takes the lock before reading the file it is about to rewrite.
  The order was written out by hand at thirty-odd call sites and `pwck -s` had
  it wrong, sorting entries read beforehand and so reverting a change another
  process made in between (#249)
- Rewriting an account file no longer deletes its comments, blank lines and
  NIS compatibility lines. Every tool dropped them on read, so the first
  `useradd`, `usermod`, `groupadd`… erased every comment in `/etc/passwd` and
  `/etc/group`; and because `+user`, `+@netgroup` and `-user` do not parse as
  records, on a host using `compat` in `nsswitch.conf` every tool failed
  outright. Those lines are now preserved and each one stays anchored to the
  entry it preceded, so a comment follows its account even when `pwck -s`
  reorders the file (#241)
- The lock loop no longer spins at 100% CPU when a stale `.lock` cannot be
  removed (e.g. made immutable), and a filesystem without hard links now fails
  immediately instead of waiting out the full 15-second timeout (#240)
- `passwd` can change a password again. The 0.2.2 build applied its Landlock
  sandbox before `pam_start`, which stopped Linux-PAM from loading
  `pam_unix.so` (*"Module is unknown"*, exit 10) for every caller, and the
  privilege drop for the PAM conversation spanned `pam_chauthtok`, so
  `pam_unix` could not rewrite `/etc/shadow` for a non-root caller either.
  The sandbox now covers only the direct-file paths (`-S`, lock/unlock/
  delete/expire, aging) with rules that also let NSS, `nscd` and `logger`
  work, and privileges are dropped for `pam_authenticate` alone
- The end-to-end image builds again (`make install` had stopped producing the
  multicall binary it installed) and its suite runs in CI on every pull
  request. It now changes a password through PAM as an unprivileged user and
  verifies the result by authenticating — root's `su` never asks for a
  password, so the previous PAM checks proved nothing
- A `..` in a `--prefix`, `-d` or `-k` argument, or in a home directory read
  from `/etc/passwd`, no longer aborts the tool (`unreachable!` in the path
  resolver); `useradd -d /home/../x` had written the account and then died
  before creating the home. `useradd` now rejects a relative or climbing
  `-d`/`-k` with exit 3
- Writes to account files go through a buffer instead of one `write(2)` per
  field
- Cross-building for `x86_64-unknown-linux-musl` no longer fails at link time.
  `shadow-core` asked for `-lcrypt` unconditionally; musl implements crypt(3)
  inside libc and has no libcrypt, so the linker fell through to the host's
  glibc libxcrypt (#224)

### Security

- `chsh` tests `/etc/shells` membership before existence for a non-root
  caller. Installed setuid-root, its existence check answers with root's view
  of the filesystem, so a distinct "does not exist" reply made the tool an
  oracle for paths the caller cannot stat, one probe at a time. Membership is
  checked first and discloses nothing, `/etc/shells` being world-readable
  (#247)
- `chfn` and `chsh` validate the new value before the PAM conversation, so a
  refused value no longer costs the caller a password prompt (#247)
- No tool calls `setuid(0)` before writing. euid 0 is all the lock and the
  atomic write need; raising the *real* uid made `caller_is_root()` — which is
  deliberately real-uid based — answer true for every caller for the rest of
  the process (#247)
- Ctrl-C at a password prompt no longer leaves the terminal with echo off. The
  signal terminates without unwinding, so the guard's destructor never ran;
  the shared reader blocks `SIGINT`, `SIGQUIT` and `SIGTSTP` for the duration,
  which is what `readpassphrase(3)` does (#248)
- The copy of the password crypt(3) requires as a C string is owned in a
  zeroizing buffer. `CString::new` made it on the heap and freed it without
  zeroing, and the caller's `Zeroizing<String>` never learned about it (#248)
- The PAM response scrub uses volatile writes. Zeroing with `ptr::write_bytes`
  immediately before `free()` is a dead store the optimiser may delete,
  leaving the password in the heap (#248)
- `PAM_TTY` and `PAM_RUSER` are set on every PAM handle, so `pam_unix` and
  `pam_faillock` can record which terminal and which caller a failed
  authentication came from instead of logging `tty=?` (#248)
- UID and GID allocation asks the name service as well as the file, so an ID
  belonging to an LDAP, SSSD or systemd-homed account is never handed out
  locally — two accounts with one ID are indistinguishable to the kernel. A
  `--prefix` run deliberately does not ask: those files describe another
  system (#249)
- GitHub Actions are pinned by commit digest. A tag is a moving pointer, and
  whoever controls an action's repository can repoint it at any commit that
  then runs here with write access to the checkout (#250)
- `useradd` changes the ownership of a new home directory through a descriptor
  opened with `O_NOFOLLOW` rather than by path. Between the `mkdir` and the
  `chown`, anyone able to write the parent — a home under `/tmp`, or a shared
  base directory — could swap the directory for a symlink and be given its
  target (#244)
- `chpasswd` refuses an empty plaintext password. `alice:` on stdin hashed the
  empty string into a perfectly valid hash, so the account then logged in with
  a bare Enter; only `-e`, which takes a pre-computed field, may carry an
  empty value. It also stops trimming the line, so a password with trailing
  whitespace is stored as supplied rather than silently changed (#248)
- `chfn` now honours `CHFN_RESTRICT` from login.defs: a non-root user may
  change only the GECOS sub-fields it lists (unset means none, per
  login.defs(5)), instead of any field. GECOS values are also rejected if they
  contain `=` or control characters, not only `:` and commas (#247)
- `chsh` refuses to change the shell of a restricted account — one whose
  current shell is not listed in `/etc/shells` — for a non-root caller, so a
  deliberately confined login cannot escape by pointing itself at a normal
  shell (#247)
- `pwck -s` and `grpck -s` no longer rewrite the files when a line failed to
  parse. Sorting works on the entries that parsed, so the write silently
  dropped every line the tool had just reported as invalid, along with all
  comments. They now report the errors and exit 2 without writing. `-r` and
  `-s` are also rejected together, as the man pages require (#246)
- `userdel -r` no longer deletes a home directory that the user does not own
  or that another account shares, unless `-f` is given (`userdel(8)` ties both
  to `-f`). It could previously erase a service account's root-owned
  `/srv/data`, or one of two accounts' shared home (#243)
- The account tools now take `/etc/.pwd.lock` (the `lckpwdf(3)` lock) in
  addition to the `.lock` files, so they exclude the rest of the system —
  `vipw`, `systemd-sysusers`, `libuser` and `pam_unix`'s own `passwd`. Before
  this, a password change racing a `useradd` could be silently lost. The lock
  is reference-counted per tree, so the several files one tool locks share one
  `fcntl` lock (#240)
- In the multicall layout, applets other than `passwd`, `chfn`, `chsh` and
  `newgrp` drop to the caller's uid before running. The setuid binary let any
  local user run `pwck -s` or `grpck -s` with euid 0 and rewrite
  `/etc/passwd`, `/etc/shadow`, `/etc/group` and `/etc/gshadow`. The two
  install layouts now have the same privilege model
- Rewritten account files keep their owner, group and SELinux label. The
  atomic writer created the replacement file as `root:<effective gid>`, so
  any administrative change turned `/etc/shadow` from `root:shadow` into
  `root:root` — breaking every sgid-`shadow` authenticator such as
  `unix_chkpwd` — and a rewrite performed by a setuid tool handed the file to
  the caller's group
- Every text field written to `passwd`, `shadow`, `group`, `gshadow`, `subuid`
  or `subgid` is validated: `:`, newlines and other control characters are
  refused by `useradd`, `usermod`, `groupadd` and `groupmod` (exit 3) and,
  as a last line of defence, by the `shadow-core` writers. `useradd -c` with
  a newline in the value could previously append an arbitrary `/etc/passwd`
  record
- `passwd --prefix` is root-only, like `--root`: it pointed a setuid binary
  at account files of the caller's choosing
- Core dumps are disabled with `PR_SET_DUMPABLE` in addition to
  `RLIMIT_CORE`; the limit alone is ignored when cores are piped to
  `systemd-coredump` or `apport`
- `chfn` and `chsh` now authenticate the caller before applying a change.
  Both are installed setuid-root and restricted non-root callers to their own
  account, but never verified who was asking — anyone with access to an
  unlocked session could change that user's login shell or GECOS field.
  Distributions already ship `/etc/pam.d/chfn` and `/etc/pam.d/chsh` for this
  (#226)

### Changed

- `make install` puts `passwd`, `chage`, `chfn`, `chsh` and `newgrp` in
  `bin` and the rest in `sbin`, the split the GNU package uses. All fourteen
  went to `sbin`, which is not on a normal user's PATH, so `passwd` was
  *command not found* for exactly the people it is setuid for (#250)
- Only the Cargo features that change linkage remain: `pam`, `crypt` and
  `landlock`. The five that gated dependency-free parsers made
  `cargo test -p shadow-core` compile a fraction of the crate and report a
  pass for it — it runs 181 tests now where it ran 20. Asking for `pam` no
  longer force-enables the three applets that can use it (#249)
- Audit records go straight to `/dev/log` instead of forking `/usr/bin/logger`
  for every event, and carry the terminal they came from (#249)
- The Docker base images and the GitHub Actions are pinned, so a new toolchain
  or distro release arrives as a reviewable pull request rather than landing
  on `main` unannounced (#250)
- The licence allow list in `deny.toml` is exactly what the dependency graph
  uses. A list wider than the graph means a crate arriving under a new licence
  passes silently (#250)
- The integration suite is one test binary rather than fourteen, and it spawns
  the real binary instead of calling `uumain` in-process, so it can assert on
  output and cannot leak process state between tests (#250)
- The pre-push hook runs the tests once, on Debian, and skips entirely for a
  push carrying no new commits. Reproducing CI took minutes on every push, so
  every push used `--no-verify` (#231)
- `grpck -q` reports errors again: every error print was suppressed along with
  the warnings, so `-q` hid exactly what `grpck(8)` says it keeps. A malformed
  or unreadable `/etc/gshadow` is now an error rather than "nothing to check",
  and members and administrators are checked against `/etc/passwd` (#246)
- `pwck` reports a relative home directory or login shell instead of resolving
  it against its own working directory and reporting on whatever was there,
  and a sort that cannot be written exits 6 as `pwck(8)` documents (#246)
- `groupadd` takes the group lock *before* reading `/etc/group`. The name
  check and the GID allocation ran on a snapshot taken beforehand, so two
  concurrent `groupadd -r` calls could allocate the same GID and two
  `groupadd www` could both decide the name was free (#245)
- `groupadd -U` and `groupmod -U`/`-a` set a group's member list, and
  `groupdel -f` removes a group that is a user's primary group and succeeds
  when the group does not exist — all four documented and all four previously
  a usage error (#245)
- `groupmod -p` writes the password into `/etc/group` when there is no
  `/etc/gshadow`, instead of silently doing nothing (#245)
- `groupdel` no longer leaves the deleted group behind in `/etc/gshadow` when
  it was the only entry there, and can delete the last group in `/etc/group`
  (#245)
- `usermod -g` takes a group name as well as a GID, and requires the group to
  exist (exit 6). A numeric GID naming no group was written through, leaving a
  primary group that does not exist (#242)
- `usermod -G ""` clears every supplementary membership, as `usermod(8)`
  documents, instead of reporting a group named `''` that does not exist;
  `-G` accepts GIDs as well as names, `-a` requires `-G`, and `/etc/gshadow`
  is kept in step with `/etc/group` on both `-G` and `-l` — leaving it behind
  is what `grpck` reports as "members differ" (#242)
- `usermod -l` combined with `-G` adds the **new** login to the groups; it
  used to add the old one, which no longer names an account (#242)
- `usermod -L` no longer prepends a second `!` to an already-locked password
  (a single `-U` could not undo that), and `-U` refuses to leave an account
  with no password at all instead of silently doing nothing (#242)
- Group errors from `usermod` report the codes `usermod(8)` documents: 6 for a
  group that does not exist, 10 for a failure to update the group file (#242)
- `useradd` reads `/etc/default/useradd`, and `useradd -D` with a value now
  saves it there instead of printing the defaults and changing nothing.
  `HOME`, `SHELL` and `SKEL` from that file take precedence over login.defs,
  so a site's configured shell is finally used (#244)
- `useradd` gains `-b/--base-dir` and `-P/--prefix`, and rejects UID
  `4294967295` (`(uid_t)-1`) (#244)
- `useradd -r` now matches `useradd(8)`: a system account gets no home
  directory (regardless of `CREATE_HOME`), no aging information in
  `/etc/shadow`, and no subordinate UID/GID ranges (#244)
- `useradd -g` and `-G` require the group to exist, named or numbered, and
  exit 6 when it does not. A numeric GID naming no group was accepted, leaving
  the account pointing at a group that did not exist; `-G` also rejected the
  numeric form the man page allows (#244)
- UIDs and GIDs are allocated past the highest already in use rather than in
  the first gap, so a new account no longer inherits a deleted one's ID — and
  its leftover files. The first free ID is still used once the range top is
  taken (#244)
- `useradd` honours `HOME_MODE` from login.defs and creates missing parent
  directories of the home, instead of always using `0700` and failing when the
  base directory does not exist (#244)
- Usernames and group names may contain upper case and end with `$`, both of
  which shadow-utils accepts — the latter is how Samba names machine accounts.
  Refusing them meant refusing accounts that exist on real systems (#244)
- The password-aging fields reject a negative day count other than `-1`.
  `chage -M -5` and `passwd -x -5` stored the value verbatim and left a
  nonsensical policy behind; they now exit 2 and 6 respectively, the codes
  their man pages give for an invalid option argument. `passwd -n/-x/-w/-i`
  also accept `-1` at last (clap rejected the leading hyphen) and treat it as
  "clear the field", the way `chage` already did (#248)
- `chpasswd` hashes before taking the `/etc/shadow` lock. A batch of yescrypt
  or high-`rounds=` hashes held the lock, with signals blocked, for the whole
  run (#248)
- `usermod -l` refuses a login name that already exists (exit 9). Renaming
  onto an existing account produced two entries with the same name in
  `/etc/passwd` and `/etc/shadow` — `usermod -l root alice` gave a second
  `root` (#242)
- `usermod -e` accepts the `YYYY-MM-DD` form its man page documents, not only
  days since the epoch, so `usermod -e 2030-01-01` (what Ansible and most
  scripts pass) works. The date is parsed before anything is written, so an
  invalid one no longer leaves an already-committed passwd change behind.
  `useradd` and `usermod` now share one calendar implementation in
  `shadow-core::date` (#242)
- `userdel` now removes the user's private group (the `USERGROUPS_ENAB` group
  named after the login) when it has no other members, purges the user's
  `/etc/subuid` and `/etc/subgid` ranges so a later same-named user does not
  inherit them, and exits 6 (not 1) for a user that does not exist — with `-f`
  it tolerates the absence and cleans up whatever remains (#243)
- `groupmod -g` now updates `/etc/passwd`: users whose primary group is the
  one being renumbered follow it, instead of being left with a primary GID
  that no longer names a group. It also rejects GID `4294967295`
  (`(gid_t)-1`, the "no change" sentinel), and takes the passwd lock before
  the group lock so its lock order stays acyclic with `useradd`/`usermod`
  (#245)
- `groupadd -K` now honours any login.defs key, not only the four GID-range
  ones, and rejects malformed pairs the same way `useradd -K` does; both tools
  share one parser in `shadow-core` (#223)
- Without the `pam` feature, `chfn` and `chsh` refuse non-root invocations
  rather than applying an unauthenticated change. Every install path enables
  the feature; a static musl build would not — see
  [docs/PLATFORM-SUPPORT.md](docs/PLATFORM-SUPPORT.md)
- `PrivDrop`, the guard that lowers privileges for a PAM conversation, moved
  from `passwd` into `shadow-core` so every setuid tool uses one implementation
- CI lints and tests the `pam` code path, which the release binaries use but
  no job previously exercised
- Requesting the `pam` feature in a statically linked musl build is now a
  compile-time error instead of a binary whose authentication path can never
  work: Linux-PAM loads its modules with `dlopen`, which static musl lacks

### Removed

- The RPM spec and the `debian/` directory. Neither could build: `debian/` has
  no changelog at all, so `dpkg-buildpackage` stops before it starts, and the
  spec pinned an old version, the pre-transfer repository URL and a `%files`
  layout `make install` does not produce (#250)
- An unused, unpinned `cargo-nextest` download from every Docker image.
  Nothing in the repository runs it (#250)
- `shadow-core`'s `selinux` module and feature flag. Nothing compiled it; the
  atomic writer now preserves the label itself

## [0.2.2] - 2026-09-03

First release to ship prebuilt binaries.

### Added

- Release binaries. Tagging a version now builds and uploads
  `uu_shadow-x86_64-unknown-linux-gnu.tar.gz` (the `shadow-rs` multicall
  binary) with a `.sha256` checksum, via `dist` (#207)
- README section on deploying a release archive: symlinks and the setuid
  bit, neither of which extracting the tarball sets up
- CI rejects AI tooling artifacts in pull requests

### Fixed

- `passwd` could not change a password. `pam` is not a default cargo
  feature, so the release archive, `make install` and
  `make install-multicall` all compiled the interactive change path out;
  only the end-to-end image enabled it. Account status and locking were
  unaffected, which is why it went unnoticed (#220)

### Changed

- Dropped the deprecated `authors` field from the package manifests (#213)
- Renovate no longer edits `.github/workflows/release.yml`, which `dist`
  generates and validates (#227)

## [0.2.1] - 2026-08-05

First release published on crates.io, as `uu_shadow` and `uu_shadow_core`
(both plain names were already taken).

### Added

- `audit.yml` workflow for daily `cargo-audit` security advisory checks (#155)
- AT_EXECFN validation in multicall binary: rejects spoofed `argv[0]` in
  setuid context by comparing against the kernel-recorded executable path (#154)
- Tools identify themselves as part of uutils: `--version` prints
  `<tool> (uutils shadow-rs) <version>` and `--help` carries a project
  footer, including the multicall front-end (#161)
- `.pre-commit-config.yaml` (#164)

### Changed

- AT_EXECFN check uses `rustix::param::linux_execfn()` instead of unsafe
  `libc::getauxval` — zero new unsafe for this feature
- Packages renamed to `uu_shadow` / `uu_shadow_core` for crates.io
- All workspace crate versions aligned
- "Permission denied" for the root-required guards is now taken from the OS
  via `strerror(EACCES)` rather than a hardcoded literal, so it matches the
  host and is localized by glibc (#159)
- Clap-error handling de-duplicated: the `AlreadyPrinted` sentinel and the
  `try_get_matches_from` boilerplate moved from 12 tool error enums into
  `shadow_core::cli` (#181)
- `uucore` 0.8 → 0.9 (#179)
- Random bytes come from `rustix` instead of a separate `getrandom` dependency
  (#165)
- 118 clap `--help`/`--about` strings rewritten from in-tree behavior; `--root`
  no longer claims a `chroot(2)` in the tools that only prefix paths (#161)
- Docker test matrix no longer fails on transient registry timeouts:
  `fail-fast: false`, image-build retry, and `CARGO_NET_RETRY` (#172)
- Dev images install `cargo-deny` as a pinned, checksum-verified prebuilt
  binary instead of compiling it (#175)

### Fixed

- `Cargo.lock` is committed, so the `cargo-audit` job actually runs — it had
  been failing on every invocation, silently masking advisories (#167)
- Removed an `unreachable!()` from `validate.rs` (#156)
- Removed the unused `show_error` / `show_warning` macros from `shadow-core`
  (#182)
- `shadow-core` carries an explicit version in workspace dependencies, needed
  for `cargo publish`

### Security

- `useradd` creates the home directory with its final mode atomically,
  closing a window in which it was world-writable (#157)

## [0.2.0] - 2026-04-22

### Added

- `usermod -p/--password` flag for setting pre-hashed passwords (#114)
- End-to-end deployment tests in Docker: 117 assertions covering symlink
  dispatch, setuid, PAM, Landlock, nscd, and Ansible interop (#102, #115)
- Docker multi-distro CI in GitHub Actions (debian, alpine, fedora)
- Shell completion generation for bash, zsh, fish (#106)
- Renovate for automated dependency updates
- `rust-toolchain.toml` for contributor convenience
- `feat_common_core` feature alias (all 14 tools)

### Changed

- Cargo.toml metadata aligned with uutils ecosystem conventions
- Tool crate descriptions normalized to `"tool ~ (shadow-rs) verb phrase"` format
- Edition 2024 consistently applied across root and workspace packages
- `make install` now defaults to 14 standalone per-tool binaries with
  least-privilege setuid layout matching GNU shadow-utils (#138). Only
  `passwd`/`chfn`/`chsh`/`newgrp` are setuid-root; the other 10 are `0755`.
  The previous multicall install is available as `make install-multicall`.
- `nix` crate fully replaced by `rustix` (raw syscalls, no libc overhead).
  `libc` kept only for PAM FFI, crypt(3) FFI, and process-wide POSIX
  wrappers (setuid/sigprocmask/getpwuid_r) (#140)
- `uucore` upgraded from 0.7 to 0.8 (#150)
- Repo transferred from `shadow-utils-rs/shadow-rs` to `uutils/shadow-rs`

### Security

- PAM password buffers zeroed immediately after use (`zeroize`)
- `initgroups()` called in newgrp before exec (prevents supplementary group leak)
- `SignalBlocker` scoped to file-mutation critical sections only; dropped before
  long-running operations (home deletion, recursive chown, skel copy)
- `UmaskGuard` marked `!Send`/`!Sync` via `PhantomData<Rc<()>>` (thread-safety)
- `newgrp` uses targeted hardening (`suppress_core_dumps` + `sanitized_env`)
  instead of `harden_process()` to avoid leaking `RLIMIT_FSIZE` to exec'd shell
- `atomic_write` retries once on stale temp file from prior crash
- `crypt(3)` wrapper documented as non-thread-safe (uses global state)
- Centralized hardening utilities in `shadow_core::hardening` (deduplicated
  from per-tool copies)
- `println!`/`eprintln!` replaced with non-panicking writes (#141)
- Unwind tables suppressed via `-C force-unwind-tables=no` (#143)

### Fixed

- Password hash validation rejects `:`, `\n`, `\r` (field injection prevention)
- Error on missing shadow entry in usermod (was silent no-op)
- `days_since_epoch()` centralized in shadow-core (was duplicated)

## [0.1.0] - 2026-03-24

### Added

- All 14 shadow-utils tools implemented as drop-in replacements:
  `passwd`, `useradd`, `userdel`, `usermod`, `groupadd`, `groupdel`,
  `groupmod`, `pwck`, `grpck`, `chage`, `chpasswd`, `chfn`, `chsh`, `newgrp`
- Single multicall binary with symlink dispatch (894 KB stripped)
- PAM integration for password authentication and changes
- Atomic file writes with lock-via-hard-link pattern (TOCTOU resistant)
- Stale lock detection via ESRCH-only PID checking
- Password zeroing via `zeroize` crate
- Core dump suppression and file size limit hardening
- Environment sanitization (safe for setuid-root context)
- Signal blocking during critical file operations
- SELinux file context support (best-effort via external tools)
- Audit logging to syslog and auditd
- subuid/subgid allocation for rootless containers (useradd)
- Recursive chown on UID change (usermod)
- Proper date validation with leap year and month-length rules
- GNU-compatible output and exit codes for all tools
- 580+ unit tests, property-based tests (proptest), 6 fuzz targets
- Integration tests for 14 tools
- Docker test matrix: Debian (glibc), Alpine (musl), Fedora (SELinux)
- CI gates: fmt, clippy, test, MSRV (1.94.0), cargo-deny
- Debian and RPM packaging
- Man pages for all 14 tools
- GNU compatibility test suite and PAM end-to-end test

### Security

- `unsafe_code = "deny"` enforced at workspace level (only PAM/crypt FFI exempted)
- `dead_code = "deny"` enforced at workspace level
- O_EXCL temp files (symlink attack prevention)
- Umask guard (RAII) for restrictive file permissions
- GPL clean-room development (MIT license, no GPL source referenced)
- 20+ security findings addressed across 4 review rounds
