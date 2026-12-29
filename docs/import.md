# Importing a library from another client

How to move torrents another client is seeding into torrentd's pool, without
re-downloading anything and without seeding bytes nobody checked: torrentd
hashes every adopted torrent itself, except a complete, unchanged torrent whose
previous client's `.fastresume` marks it complete, which seeds at once on the
strength of that client's own check (the fast path, §3 and §5; see the README's
[Managed pool](../README.md#managed-pool) section). This expands
[`running.md` §10](running.md#10-migrating-a-pool-from-another-client), and
assumes the daemon already runs as §4–§9 describe. Each step names the
failure that skipping it causes.

The pool does not run the old client. It reads a directory of `.torrent`
files (`[pool] library_dir`), indexes the payload under your managed roots
(`[pool] roots`), matches the two, and adopts matched torrents into one
profile's session. What it takes from the old client's state is what those
`.torrent` files say, plus, for qBittorrent only, the hints in each
`<hash>.fastresume` beside them.

## 1. Before you start

**Stop the old client, and keep it stopped until §8 is done.** While it runs,
it rewrites its `.torrent` and resume files under the scan, and it may write
payload. A file rewritten at the same size after the scan is only caught by a
drift check (§4), and a qBittorrent fast-path adopt trusts the old client's
completion claim for anything the drift check does not catch.

**Copy its state directory somewhere scratch** and point `library_dir` at the
copy, not at the live directory:

```bash
sudo install -d -o torrentd -g torrentd -m0750 /var/lib/torrentd-import
sudo cp -a ~olduser/.local/share/qBittorrent/BT_backup /var/lib/torrentd-import/
sudo chown -R torrentd:torrentd /var/lib/torrentd-import
```

The copy must sit **outside every `[pool] roots` entry**. The config is
refused otherwise (`[pool] library_dir (…) is inside the managed root …`):
nothing in the library claims those files, so they would be reported as
orphans, and a delete plan could remove them. The same check covers
`resume_dir`, `torrent_dir`, `db_path` and `registry_path`.

`library_dir` is walked recursively for files ending in `.torrent`.
Everything else in it is ignored, so copying the whole state directory works,
but copying only the part named in §3 keeps the scan short.

## 2. Ownership and paths

The shipped unit runs the daemon as `torrentd` with `ProtectSystem=strict`
and `ProtectHome=yes` ([`deploy/torrentd.service`](../deploy/torrentd.service)).

- **Payload must be readable by `torrentd`.** The scan counts an unreadable
  directory under `errors` (and `torrentd_pool_scan_errors_total{kind="walk"}`
  or `"stat"`). An unreadable subdirectory of a root keeps the rows from its
  last readable scan, so the torrents over it keep their previous state, and
  the rest of the root is re-indexed. An unreadable or missing root keeps the
  index from its last readable scan, so the torrents over it keep their
  previous state; a root that was never read has no index, and its torrents
  read `missing`. If you will use `allow_mutations` (plans
  that move or delete payload, or `DELETE … ?delete_files=true`), it must be
  writable too.
- **Every root and `library_dir` goes in `ReadWritePaths=`.** A path the unit
  does not list is read-only, and one that does not exist stops the unit from
  starting. Payload under `/home` is invisible to the daemon whatever the
  permissions, because of `ProtectHome=yes`: move it, or bind-mount it
  elsewhere.
- **Payload must sit under a configured root.** Matching only looks under
  `[pool] roots`. A torrent whose payload is anywhere else reads `missing`.
- **Roots must not nest.** `[pool] roots must not nest: … and …` is a config
  error. Two sibling directories are two roots; a parent and its child are
  one root, the parent. `[pool] roots alias the same files: …` is the same
  error for two roots that reach one tree through a bind mount; a FUSE union
  view (unRAID's `/mnt/user`, mergerfs) must not be listed beside its
  branches either (operations.md, "If a path has to change").
- **`[pool]` is not reloadable.** Any change to it, `max_concurrent_verify`
  included, needs a restart. The verify queue picks up again after it (§7),
  and adopted torrents come back with their metadata (§8).

Run every CLI command below as `torrentd`, with `sudo -u torrentd`. A `pool
scan` run as root creates `pool.db` owned by root, and, with
`import_legacy_registry` set, `registry.db` too. The daemon opens both at
boot, cannot write a root-owned one, and fails to start. The CLI also runs outside the unit's sandbox, so it can see
paths the daemon cannot (anything under `/home`). Where that matters, scan
through the daemon instead, with `POST /v1/pool/scan`, which sees exactly what
the daemon sees.

**Configure it.** Add the section to `/etc/torrentd/torrentd.toml`, with
your payload's directories as roots and the copy from §1 as the library:

```toml
[pool]
roots                 = ["/srv/media/movies", "/srv/media/tv"]   # siblings, never nested
library_dir           = "/var/lib/torrentd-import/BT_backup"
max_concurrent_verify = 4          # §5, "Sizing the hashing"
# allow_mutations     = false      # leave off for an import: adoption needs none
```

Then let the unit write there, with a drop-in rather than an edit to the
shipped file. `ReadWritePaths=` in a drop-in adds to the unit's list:

```bash
sudo systemctl edit torrentd
```

```ini
[Service]
ReadWritePaths=/srv/media/movies /srv/media/tv /var/lib/torrentd-import
```

Check the file as the daemon's user, then restart: `[pool]` takes a restart,
and a `SIGHUP` or `POST /v1/config/reload` only warns that it was ignored. A
config with a `vpn` profile or `network_kill_switch = true` needs the
`systemd-run` form of [running.md §8](running.md#8-start-it) instead, since
`sudo -u` lacks the unit's `CAP_NET_ADMIN` and that check exits 78 without it.

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml --check-config
sudo systemctl restart torrentd      # skip while the daemon stays stopped for §4's CLI scan
```

**Map each tracker to its profile first.** A `vpn` profile adopts only a
torrent whose every tracker is on its `allowed_tracker_domains` (and, where
two accounts share a tracker, under its `allowed_tracker_urls`): the rest are
refused, one by one, in §6. List the trackers the old client announces to,
decide which account each belongs to, and put each domain on that account's
profile before the first adopt
([Account isolation](running.md#account-isolation)). Those keys take a
restart too, so set them with `[pool]`. A torrent whose trackers belong to no
`vpn` profile goes into a host profile, or stays out.

## 3. Per client

The scan reads each `.torrent` for its info-hash and file list, and looks for
one sidecar: a file with the same name and the extension `.fastresume`
(`foo.torrent` → `foo.fastresume`). Only that sidecar gives a torrent the fast
path and the save-path hint. File names otherwise do not matter: a torrent is
identified by the info-hash parsed from its contents.

| Client | Point `library_dir` at | What torrentd reads | Adoption |
| --- | --- | --- | --- |
| qBittorrent | `BT_backup/` (under qBittorrent's data directory) | `<hash>.torrent` and `<hash>.fastresume` | Fast path where the resume data marks every piece had and is not in `seed_mode` (skip hash check); otherwise hashed |
| Deluge | `state/` (under Deluge's config directory) | `<hash>.torrent` only | Every torrent hashed |
| Transmission | `torrents/` (under Transmission's config directory) | the `.torrent` files only | Every torrent hashed |
| rTorrent | the session directory (`session.path`) | `<HASH>.torrent` only | Every torrent hashed |

**qBittorrent.** From each `<hash>.fastresume`, torrentd reads:

- the save path (`qBt-savePath`, else `save_path`), tried first when matching;
- the category (`qBt-category`) and tags (`qBt-tags`), shown on
  `GET /v1/pool/torrents` and nothing else;
- completion, from the `pieces` bitfield: one entry for each of the
  `.torrent`'s pieces, every one had, or not. A bitfield of any other length
  claims nothing, and its torrent is hashed. So is a torrent whose resume
  data has `seed_mode` set, whatever its bitfield says: qBittorrent's "Skip
  hash check" adds a torrent that way, and libtorrent then writes every piece
  as had before checking any;
- renamed files (`mapped_files`) and the content layout
  (`qBt-contentLayout`), so payload qBittorrent renamed or laid out without
  its top folder is matched where it actually is;
- the tracker list (`trackers`). qBittorrent 4.4 and later may write the
  `.torrent` without trackers and keep them only here. Both adoption paths
  announce to this list in place of the `.torrent`'s, so a tracker-less
  `.torrent` still adopts. The list is kept beside the adopted torrent's
  `.torrent` in the profile's `torrent_dir`, so a restart that finds no
  resume file for it (a crash before its first resume save) still re-adds
  it with these trackers.

A `.fastresume` that cannot be read, or is not bencode (a copy cut short, for
example), is logged and counted as a scan error of kind `read` or `parse`.
Its torrent stays in the index: a torrent indexed before keeps what an
earlier scan read from the sidecar, renamed file paths included, and a new
one is indexed from its `.torrent` alone. Adopting it hashes it, or, where
the index holds its files anywhere but the `.torrent`'s own paths, is
refused until the sidecar is recopied and the library rescanned.

A magnet-only entry is not imported. qBittorrent keeps a torrent added from a
magnet link whose metadata never arrived as a `<hash>.fastresume` with no
`<hash>.torrent`, and without the `.torrent` nothing names the torrent's
files. The scan logs each `.fastresume` it finds with no `.torrent` beside it
at info, with its path, and counts it (`unpaired_fastresume` in the scan's
stats, and `unpaired_fastresume_count` on the `library scan complete` line);
it is not an error. Let qBittorrent fetch the metadata first, or add the
magnet to torrentd yourself, if you want the torrent.

Check that `BT_backup` actually holds `.fastresume` files before you count on
the fast path (`GET /v1/pool/torrents` shows `has_fastresume` per torrent).
Where there are none, for example because qBittorrent keeps its resume data
somewhere else, every torrent is hashed.

**Deluge.** `state/` holds one `<hash>.torrent` per torrent. Its resume data
is a single file, `torrents.fastresume`, which pairs with no `.torrent` and is
not read; the scan logs and counts it as an unpaired `.fastresume`, as above. Every torrent is hashed, matching has no save-path hint, and a file
renamed inside Deluge is looked for at its original name.

**Transmission.** `torrents/` holds the `.torrent` files. The resume files in
`resume/` (`*.resume`) are not read. Every torrent is hashed, with no
save-path hint, and a file renamed inside Transmission is looked for at its
original name.

**rTorrent.** The session directory holds `<HASH>.torrent` beside
`<HASH>.torrent.rtorrent` and `<HASH>.torrent.libtorrent_resume`. Neither
sidecar is read: their names do not pair with `<HASH>.fastresume`. Every
torrent is hashed, with no save-path hint.

For every client but qBittorrent, the announce list is the `.torrent`'s own.
A tracker or passkey you changed inside the old client is not carried over.

Without a save-path hint, matching still finds the payload: it tries the root
itself, a directory named after the torrent, and every directory where a file
of the torrent's largest size sits. A save path that does not lie under a
root as torrentd sees it (a client that ran in a container with other mount
paths, say) is simply skipped.

## 4. Index and check

Scan, then read the counts:

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool scan
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool status
```

`pool scan` is for a stopped daemon. It holds `pool.db`'s write lock for the
whole scan, an hour on a large pool, and every write the daemon made in that
time would fail, a plan's step journal among them. So it refuses with `… is
open in another process` while the daemon runs, idle or not, and a daemon
started during the scan fails to start, with `the pool index is locked by
another process`, until the scan ends. With the
daemon up, `POST /v1/pool/scan` does the same scan through the daemon and
returns the same counts. Nothing scans on its own: the daemon does not scan
at boot. So there are two orders, and either works:

```bash
# The daemon stopped for the scan:
sudo systemctl stop torrentd
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool scan
sudo systemctl start torrentd

# Or the daemon running, scanning through it. The request answers when the
# scan ends, which on a large pool is many minutes:
curl -sX POST localhost:8080/v1/pool/scan -H "Authorization: Bearer $TOKEN"
```

The second sees exactly what the sandboxed daemon sees (§2). `$TOKEN` is any
`write` credential, as §5 says.

| State | Meaning | Adopts |
| --- | --- | --- |
| `matched` | Every file found, at the size the torrent declares, under one base directory | Yes |
| `shared` | Every file found, and every other torrent claiming any of them claims exactly the same set (cross-seeds) | Yes, each into the profile you name |
| `partial` | Some files found, others not | No |
| `missing` | No file found under any root | No |
| `overlap` | Another torrent claims some of the same files but not the same set | No |
| `drifted` | A claimed file changed or vanished since it was indexed | Only by hashing |
| `adopted` | Already loaded into a session. A rescan keeps it while a session holds the torrent or a profile owns it, even where its files are now partial or gone (an unmounted root, say); the scan's counts then report it under `partial` or `missing` | No |

Before trusting the counts:

- **`errors` above 0.** Entries the scan could not read, or symlinks it did
  not follow (below); the log names each. Usually a permissions problem (§2),
  and it hides payload.
- **`partial` or `missing` you did not expect.** Payload outside every root,
  a file renamed in the old client (Deluge, Transmission, rTorrent), or a
  torrent the old client never finished. An adopted torrent never downloads,
  not even in a profile with a `download_dir`, so a `partial` one is not
  adopted.
- **Symlinks under a root.** The scan does not follow them, so nothing a
  symlink points at is indexed, whether a file or a directory, and a torrent
  over it reads `partial` or `missing`. Each one counts in `errors`, as
  `torrentd_pool_scan_errors_total{kind="symlink"}`, and the log names its
  path. Add the symlink's target as a root of its own, or replace the
  symlink with the real file or directory, then rescan.
- **`overlap`.** Two torrents disagree about the same bytes. Neither adopts,
  and no plan touches those files, until one torrent leaves the library.

Every adopt, dry run included, runs a drift check over the torrents it
selected before it plans any of them. It re-stats each file a `matched` or
`shared` torrent claims and marks a torrent whose files changed or vanished
since the scan `drifted`, which the adopt then hashes instead of trusting. A
qBittorrent torrent rewritten at the same size between the scan and the adopt
is therefore queued for verification, not fast-pathed. A file counts as
changed when its size or its mtime differs from the scan's, to the
nanosecond. Its device and inode numbers are not compared: a reboot or a
remount renumbers them on many storage layouts (disk enumeration order, md
and dm, btrfs and zfs subvolumes, NFS, mergerfs and other FUSE layers)
without touching a byte, so a reboot between the scan and the adopt, or
before a `pool check`, drifts nothing. The cost is that a file replaced
at the same size by something that copies the old mtime onto the new file
to the nanosecond reads as unchanged; the adopt's fast path then trusts
the previous client's completion claim for it. A file counts as
vanished only when it is not found under a root that is present, listable and
not empty; a root that is missing, unreadable, or empty (an unmounted mount
point) is logged as unreadable and no torrent over it changes state. A file not
found whose nearest remaining directory is on another filesystem than the scan
recorded the file on (a disk mounted inside a root, now unmounted) is logged
the same way and is not drift. A reboot that renumbered the filesystem is
told apart from an unmounted disk by the files the check found unchanged
beside it, which show what the recorded device reads as now; a file
deleted after such a reboot, from a filesystem on which the check found no
unchanged claimed file at all, cannot be told apart and is logged as under
an unmounted directory rather than counted as drift. The last-moment check
before a delete plan's step or `DELETE … ?delete_files=true` moves a file
into the trash compares the same two fields, so a reboot that renumbered the
disk does not refuse a delete either, and needs no rescan first; a file whose
size or mtime changed is still refused. A file that cannot be stated for another
reason (permission, I/O) is logged and is not drift. The adopt refuses a
torrent the check could not see for any of these reasons, rather than trust
payload nobody looked at. To check the whole pool,
adopted torrents included, run one yourself:

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool check
```

(or `POST /v1/pool/drift-check`). Do not rescan in place of either. A rescan
records the rewritten file as the new truth. Both report what the check could
not see beside what drifted: the unreadable roots, the directories that look
unmounted, how many files could not be stated, and the torrents left
unchecked (`unreadable_roots`, `unmounted_dirs`, `files_unreadable` and
`unchecked` in the API's response). A check that drifted nothing but names an
unreadable root has not checked that root.

Then see what no torrent claims:

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool orphans
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool orphans --limit 500
```

It lists at most 40 entries per root; `--limit` raises that. A large
unclaimed directory is usually payload whose `.torrent` you did not
copy, or payload for torrents that read `partial`.

## 5. Adopt

**Credentials.** Every call below takes a `write` credential as `$TOKEN`.
With `[auth]` configured, that is a session token from the operator
password, or a static token with the `write` scope
([running.md §6](running.md#6-authentication--required-one-way-or-the-other)):

```bash
TOKEN=$(curl -s -X POST localhost:8080/v1/sessions \
             -H 'content-type: application/json' \
             -d '{"password":"…"}' | jq -r .token)
```

A session token lasts `[auth] session_ttl_secs`, 12 hours by default, which a
large import outlives: a `401` from a token that worked earlier means it
expired, so sign in again. Without
`[auth]`, drop the header. On a unix-socket daemon, replace `localhost:8080`
with `--unix-socket /run/torrentd/api.sock http://localhost`.

**From the terminal client.** `torrentctl`'s Pool screen does the same
adoption with the dry run built in: mark torrents in the library view with
`space` and press `a`, or press `A` on a directory in the tree view, pick
the profile, and the dialog shows the dry run's buckets, `verify_bytes`
included. A second `Enter` sends the same request for real.

Adopt into an explicit profile, always as a dry run first. Find the root's
`root_id` with `GET /v1/pool`, then name a subtree of it:

```bash
curl -sX POST localhost:8080/v1/pool/adoptions \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"profile_id":"acct_a","dry_run":true,"selector":{"kind":"subtree","root_id":1,"path":"movies"}}'
```

`path` is relative to the root, and `""` is the whole root. Or name torrents
directly, between 1 and 1000 at a time:
`{"kind":"infohashes","infohashes":["…"]}`. `GET
/v1/pool/torrents?state=matched` lists candidates.

The dry run goes as far as the add, the tracker check included, and changes
nothing. It does not claim the info-hash in the profile registry, so an
`info-hash already loaded in profile …` refusal (§6) shows up only on the real
run. Read:

- **`fast_path`**: added in seed mode on the strength of the qBittorrent
  resume data; these seed at once.
- **`queued_for_verification`**: added without seed mode; libtorrent hashes
  each before it seeds.
- **`verify_bytes`**: what the queued set has to read. This decides whether
  the batch takes minutes or days.
- **`refused`**: not adopted, each with a `reason` (§6).

Then run it for real with `"dry_run": false`, in batches you can watch: one
subtree at a time, or 1000 info-hashes at most. The response lists the same
buckets for what happened. Every target is claimed and added inside the
request, so a large subtree holds the request open while it runs, and so does
a scan in progress, which it waits for. The work has no deadline: the
request answers when the last target is adopted or refused, whatever that
takes.
A queued torrent is hashed after the request answers, so its hashing adds
nothing to the wait.

**How long a request takes.** What a target costs inside the request is
writes that must reach the disk before it is reported adopted: its pool
index records (the owner, and either the adoption or the verify queue's
row), and for a fast-path torrent its `.torrent` and save path in the
profile's `torrent_dir`. Each waits on an fsync, so the rate is set by how
fast the disk holding the state directory and `pool.db` flushes, not by the
payload's size. The daemon works on 8 targets of one request at once, and
the index records of the targets in flight share one commit. A target whose
index records do not commit is refused rather than reported adopted (§6):
none of its records stay in the index, it is not queued, its registry claim
is released, and a fast-path torrent the session already accepted is taken
back out of it. Measured with
`mise run bench -- pool-adopt` (release build, half the torrents on each
path) on a volume where one fsync takes 10 to 30 ms: 8 to 28 ms a torrent
for 500 torrents in one request, 35 to 125 torrents a second, and 33 ms a
torrent for 5,000 in five requests of 1000, the slowest answering in 36
seconds. The same runs took 46 to 145 ms a torrent before the work was
overlapped. So a 1000-torrent request answers in well under a minute there,
and a 10,000-torrent library adopts in about six minutes of requests; a
disk that flushes faster shortens both. `crates/torrentd-bench/budgets.toml`
holds the budget CI keeps it to.

A torrent the index plans for the fast path can still end up hashed: when its
resume data turns out unreadable, unparseable or keyed by another info-hash,
or libtorrent rejects its add, the adopt falls back to the verify queue and
logs `falling back to verification`. The response lists it where it went,
under `queued_for_verification`, with its bytes in `verify_bytes`; a dry run
reports the fallbacks it can see before the add, every one but the rejected
add.

**Batches by account.** Where one root holds several accounts' torrents, a
subtree does not separate them, but the qBittorrent category often does
(`GET /v1/pool/torrents` reports it). Collect one account's matched torrents,
a page of up to 1000 at a time, and adopt them 1000 at most per request:

```bash
cursor=
: > acct_a.hashes
while :; do
  page=$(curl -sG localhost:8080/v1/pool/torrents -H "Authorization: Bearer $TOKEN" \
              --data-urlencode state=matched --data-urlencode limit=1000 \
              ${cursor:+--data-urlencode "cursor=$cursor"})
  jq -r '.items[] | select(.category == "tracker-a") | .infohash' <<<"$page" >> acct_a.hashes
  cursor=$(jq -r '.next_cursor // empty' <<<"$page")
  [ -n "$cursor" ] || break
done
rm -f acct_a.batch.*
if [ -s acct_a.hashes ]; then
  split -l 1000 acct_a.hashes acct_a.batch.
  for b in acct_a.batch.*; do
    jq -Rn --arg p acct_a '{profile_id: $p, dry_run: true,
          selector: {kind: "infohashes", infohashes: [inputs]}}' < "$b" \
      | curl -sX POST localhost:8080/v1/pool/adoptions -H "Authorization: Bearer $TOKEN" \
             -H 'content-type: application/json' -d @- \
      | jq '{fast_path: (.fast_path | length), queued: (.queued_for_verification | length), verify_bytes, refused}'
  done
fi
```

The `rm -f` clears the previous run's batch files, so a re-run that splits
into fewer files does not post leftovers; with no matching hashes nothing is
posted. Run it again with `state=shared` for cross-seeds, and with
`dry_run: false` once every batch's dry run reads as expected.

**Sizing the hashing.** Every queued torrent is read in full once, so
`verify_bytes` divided by what the disks holding the payload sustain in
sequential reads is the least time the batch takes: 20 TB at 400 MB/s is
about 14 hours, at 150 MB/s about 37. Seeding keeps reading from the same
disks meanwhile. `max_concurrent_verify` (default `4`) is how many torrents
hash at once. More helps only where the payload spans independent disks
that can each serve one: on a single disk, or one parity array, more
concurrent checks turn sequential reads into seeks and slow the batch and
the seeding alike. A queue that takes days is still bounded, and survives
restarts (§7). To seed sooner, adopt the infohashes a dry run lists under
`fast_path` first, which seed at once, then the hashed ones a batch at a
time. The value is read at startup (§2).

## 6. Refusals

A refusal changes nothing for that torrent; the rest of the batch goes on.
Fix the cause and adopt it again. The `reason` in each `refused[]` entry
starts with one of these, unless the pool index itself could not be read, in
which case it is that error's message:

| Reason starts with | Meaning | What to do |
| --- | --- | --- |
| `already adopted` | The index records it adopted | It is in a session already, or left one since the last scan (a daemon rescan, `POST /v1/pool/scan`, demotes an adopted torrent no session holds and that neither the assignment registry nor the verify queue gives to a profile; the CLI `pool scan` runs without a session and keeps every `adopted` verdict). To move it to another profile, `DELETE /v1/torrents/{infohash}` without `delete_files` first, which resets the entry ([Retiring a torrent](operations.md#retiring-a-torrent)). If that `DELETE` answered while a scan held the index and the daemon stopped before the scan ended, the reset was lost; `DELETE` now answers `404`, and the next daemon start clears it instead, logging `the pool index named an owner for this torrent that no registry assignment, session or verify-queue item backs` |
| `payload is incomplete` | `partial` | Put the missing files under a root and rescan. An adopted torrent never downloads, so torrentd does not fetch them |
| `no payload found under any managed root` | `missing` | Add the root it lives under, or move it under one, and rescan |
| `another torrent claims some of the same files` | `overlap` | Remove one of the two `.torrent` files from the library, rescan |
| `payload could not be checked for changes since the scan` | The drift check before the adopt (§4) found its root unreadable or unmounted, a disk under the root unmounted, or a file it could not stat; the log names which | Mount the disk or fix the permission, then adopt again |
| `the previous client renamed these files…`, `…content layout moved these files…`, `…resume data maps a file outside…` | qBittorrent moved or renamed files in a way only its resume data describes, and that resume data cannot be used here | Rename the files back to the `.torrent`'s own paths in the old client, recopy `BT_backup`, rescan |
| `resume data unreadable: …`, `resume data unparseable: …`, `resume add rejected: …`, each ending `…and the previous client renamed this torrent's files…` | A fast-path torrent whose resume data failed, for a torrent whose files qBittorrent renamed. A torrent without renamed files falls back to the verify queue instead (§5), but this one cannot: verifying from the `.torrent` looks for the files at paths where they are not | Recopy that torrent's `.fastresume` from `BT_backup` and rescan, or rename the files back to the `.torrent`'s own paths in the old client |
| `cannot read the .torrent to check its trackers: …` | The profile has `allowed_tracker_domains`, and the `.torrent` in `library_dir` could not be read to check them | Fix the file's permissions (§2) or recopy it, rescan |
| `refused by the profile's allowed_tracker_domains` | The torrent announces to a tracker outside the profile's list | Wrong profile, or the list is missing a domain. Never widen the list to fit another account's tracker. The list compares hosts only, so it never refuses a torrent of another account on the same tracker; that is the next row's |
| `refused by the profile's allowed_tracker_urls` | Every tracker is on the profile's domains, but an announce URL is under none of its account prefixes: it carries another account's passkey | Wrong profile: adopt it into the account whose passkey it carries. Never add another account's passkey to the list |
| `refused: the torrent announces to no tracker at all` | No tracker in the `.torrent` or the resume data | Supply a `.torrent` that carries its trackers |
| `info-hash already loaded in profile …` | Another profile (or this one) already holds it | Adopt it into that profile, or `DELETE` it there first |
| `infohash … already assigned to profile …` | The assignment registry gives it to another profile in a row the daemon had not seen yet | Adopt it into that profile, or `DELETE` it there first |
| `assignment registry database …` | The assignment registry could not be written, or holds a row with an unusable profile id. Another process holding the database for longer than the 5-second busy timeout gives `database is locked` | Adopt again once the other writer finishes. For any other cause, the message names the database and what is wrong with it |
| `the pool index assigns this torrent to profile …` | The index records another profile as its owner, even with no session holding it | Adopt into that profile, or `DELETE` it first, which clears the owner. Where `DELETE` answers `404`, the torrent was already deleted and the owner record outlived it (a release lost to a restart, or a failed index write): restart the daemon, whose boot clears every owner record no registry assignment, session or verify-queue item backs, and logs each one |
| `the pool index could not record the adoption: …` | Writing the torrent's records to `pool.db` failed. A full disk or an I/O error makes SQLite roll back the whole transaction the torrent's records share with the other torrents being adopted at that moment, and the message is then `a failed statement rolled back the shared transaction`, for each of them; for any other failure it is SQLite's own. Nothing was adopted, and a fast-path torrent the session had accepted was removed from it again, keeping its files. Where the session refused that removal too, the torrent is instead reported under `fast_path` without its index records, and the log says `the session refused to remove the torrent` | Free space on, or fix, the volume holding `pool.db`, then adopt again |
| `profile … is not live`, `profile failed to start: …` | The session is not running | Fix the profile, then adopt |
| `unknown profile_id` | The profile stopped being configured while the batch ran (an unknown id up front is a `404` for the whole request) | Check the `profile_id` against the configuration, then adopt |
| `matched against a root that is no longer configured`, `matched but no base directory was recorded`, `torrent is not in the library` | The index is stale | Rescan |

A profile that is fenced (`vpn_down`), set offline, or failed refuses the
whole request with `409 profile-unavailable` before any torrent is
considered, rather than a per-torrent refusal.

A tracker-less torrent adopted into a profile **without**
`allowed_tracker_domains` (a host profile) is not refused: it loads, never
announces, and seeds to nobody.

## 7. Monitoring the queue

The verify queue bounds hashing at `[pool] max_concurrent_verify` (default
`4`) checks at once, so a bulk adopt cannot saturate the disk and starve what
already seeds. It is the daemon's one bound on hash checks, and every check
the daemon starts takes a slot from it, the queue taking adoptions, re-hashes
and `.torrent` adds in turn:

- `POST /v1/pool/verifications` and `POST /v1/torrents/{infohash}/recheck`
  only queue their re-hashes.
- A `.torrent` added by `POST /v1/torrents`, or found in a profile's
  `torrent_dir` at boot with no resume file beside it, is added `paused`, and
  the queue resumes it, which starts its first check, once a slot is free.
  Dropping thousands of `.torrent` files into `torrent_dir` before a restart
  therefore checks them a slot at a time. Name each one
  `<infohash>.torrent`, with the info-hash in 40 lower-case hex
  digits: a boot skips any other name with a warning and loads nothing from
  it ([operations.md](operations.md#what-is-in-the-state-directory)).
- The disk-error retry takes a slot before it resumes or re-checks a torrent,
  and where none is free looks again a minute later. It starts at most 12
  checks of a torrent that goes on failing, the first a minute after the error
  and each wait twice the last, up to a day. A check can read the whole payload
  before it fails, so a broken disk is read at most 12 times over. Then it logs
  an error (`disk-error retry: the disk error outlasted every check …`) and
  leaves the torrent to you, its `phase` staying `disk_error`. Once its storage
  is repaired, recheck it and then resume it: a failed check left it paused,
  and a paused torrent is not hashed until it is resumed. (One that failed only
  on a peer's read is still running, and the resume changes nothing.) While the
  retry still has checks to start, a torrent that a failed check paused reads
  `paused`. The retry starts afresh after a restart, or for an error that comes
  a day or more after a check that completed. An error sooner than that is
  logged as given up again.

The daemon runs the queue without `[pool]` too, at the default of `4`.
Raise the limit only before the first adopt (§2: changing it needs a
restart).

Three checks start outside the bound:

- A recheck of a paused torrent, or of one with no metadata yet: it starts
  no disk work until the torrent is resumed or its metadata arrives, so it is
  passed to libtorrent at once, and its check runs whenever that happens.
- A magnet's check of its files once its metadata arrives: libtorrent starts
  it on its own thread as the metadata lands, and the daemon cannot hold it
  back. `torrentd_checks_started_total{source="magnet_metadata"}` counts them.
- A waiting `.torrent` resumed by hand (`POST /v1/torrents/{infohash}/resume`)
  starts its check at once, and takes its slot over the limit; one resumed by
  a resume-all runs unbounded until the queue reaches it. Pausing a waiting
  `.torrent`, alone or by a pause-all, takes it out of the queue, and it stays
  paused until it is resumed.

A waiting `.torrent` reads `paused` in `GET /v1/torrents` until the queue
starts its check.

The `torrentd_pool_verify_*`, `torrentd_pool_recheck_dropped_total` and
`torrentd_checks_started_total` series that track this queue are described in
[`deploy/metrics.md`](../deploy/metrics.md). `GET /v1/pool` reports the queue
as `verify_queue_depth` and `verify_in_flight`.

- **A failed verification** pauses the torrent, records it `drifted` (the
  reason is kept in the pool database's `adoption.last_error`, and
  `GET /v1/pool/torrents` returns it as the torrent's `note`), and counts it
  in `torrentd_pool_verify_failed_total`. The log says `verification did not
  leave the torrent seeding; pausing it`, and its `reason` field says which
  of these it was:
  - `payload failed verification against the piece hashes`: the check
    finished and the payload does not match.
  - `hashing ended without a torrent_checked report and the torrent is not
    seeding`: the torrent showed a finished check's phase (`incomplete` or
    `idle`) for 5 seconds, but its `torrent_checked` alert was lost (alert
    overflow does not replay it). The payload most likely does not match.
  - `libtorrent reported an unrecoverable error`.
  - `libtorrent paused the torrent on an error before its check finished`:
    the check hit an error, most often a disk read error, and libtorrent
    paused the torrent with it before any verdict. Recorded at once, so the
    adoption gives up its verify slot. Any failed verification disarms the
    disk-error retry the error armed, which would otherwise resume the
    torrent this pause left paused.
  - `no verification verdict within the check expiry`: for 24 hours the
    adoption showed neither a running check (`checking`) nor a held one
    (`paused`), and no verdict came. Either it never appeared in the session,
    or it was stuck in a phase no check leads to, such as a disk error that
    did not clear. A check that runs longer than a day, or an adoption held
    paused (behind the held-add queue, or by a fenced profile), is never
    expired this way: it keeps its slot until it ends, is removed, or is
    paused on an error.

  None of these is final. Once the cause is fixed, resume the torrent with
  `POST /v1/torrents/{infohash}/resume`, then re-verify it with `POST
  /v1/pool/verifications`, and `drifted` clears if the payload is good. Resume
  it first: the failure left it paused, and `POST /v1/pool/verifications`
  skips a paused torrent, because libtorrent does not hash one. Resuming has
  a cost: it puts the payload the piece hashes rejected back on the network
  until the check ends. Fix the cause before you resume, and decide whether
  that window is acceptable; nothing resumes the torrent for you.
- **A dropped item** never reached a session: its `.torrent` could not be
  read from `library_dir`, its profile is no longer configured, the tracker
  check failed at admission, or libtorrent rejected the add. Its registry claim is released,
  so it adopts again once the cause is fixed. The log line ends `dropping
  verify`, or reads `verify dropped: …` or `verify add failed`.
- **A fenced or offline profile** holds its own items: nothing is admitted
  for it until it is back, and the items behind them, for other profiles,
  are admitted meanwhile (`verify held: profile is off the network`, or
  `re-hash held: …` for a queued re-hash, logged once per profile each
  second). A configured profile with no session, one whose tunnel failed at
  boot, holds its queued adoptions the same way (the `verify held` line's
  `reason` reads `no_session`): each keeps its row, owner record and
  registry claim, and is admitted once a restart brings the profile up. A
  queued re-hash also waits while the profile's fence is lifted, until the
  lift's paced resume reaches its torrent.
- **A running scan** holds the pool index until it commits. Meanwhile no
  waiting adoption is admitted and no adoption's or re-hash's verdict is
  recorded; each keeps its place and its slot, and goes on once the scan
  ends. Re-hashes and `.torrent` adds waiting for a slot are started as
  usual.
- **A re-hash paused while it checks** keeps its slot until the check ends,
  because libtorrent goes on with it once the torrent is resumed. Resume or
  remove the torrent to free the slot; otherwise it is freed after 24 hours.
  One whose check fails on a disk error frees its slot at once: the torrent
  is left paused with the error, and the disk-error retry checks it again
  once it has a slot of its own.
- **A dropped re-hash** never started: by the time a slot was free its
  torrent had been removed, paused, or had no metadata, or libtorrent refused
  the request. The log reads `re-hash dropped: …`, or ends `dropping the
  re-hash` or `dropping it`, and `torrentd_pool_recheck_dropped_total`
  counts it by `reason`. Verify it again once the cause is fixed.

**The adoption queue survives a restart.** It is kept in `pool.db`, and the boot
queues every torrent still waiting in it again, in order, so
`torrentd_pool_verify_queue_depth` goes on draining after a restart or crash.
A torrent that was still hashing comes back from its `.torrent`, is hashed
again, and has that check's verdict recorded: a failure is paused and marked
`drifted` exactly as without the restart. Queued re-hashes are held only in
memory: a restart drops the ones not yet recorded, and those
`POST /v1/torrents/{infohash}/recheck` queued that had not started, so send
`POST /v1/pool/verifications` again for those still `drifted`. A `.torrent`
add waiting for its first check, or still checking, is recorded in
`check_holds.json` in the state directory: the boot loads it paused and
queues it again, so a restart never leaves one paused for good. One the
record cannot be read for comes back paused; resume it by hand.
[After a crash](operations.md#after-a-crash) covers the rare claim a crash
can still leave with nothing behind it.

## 8. Afterwards

**Keep `library_dir`.** Each torrent's `source_path` in the index points into
it, and the verify queue reads each `.torrent` from it when the torrent's turn
comes. Once a torrent is adopted, the profile's `torrent_dir` holds its own
copy of the `.torrent`, the save path it was adopted at, and the trackers
taken from the previous client's resume data, where it had any.

**A restart keeps adopted torrents.** Adoption writes each torrent's `.torrent`
into the profile's `torrent_dir`, so it comes back from a restart with its
metadata, at the path it was adopted at, announcing to the trackers it was
adopted with. A torrent whose `.torrent` is not in the store (adopted by an
earlier build that did not write it), or whose stored `.torrent` cannot be
read, is repaired at boot from the library `.torrent` the index names, which
is then copied into the store; the unreadable read is still logged and
counted under `torrentd_boot_torrent_load_failures{source="torrent_read"}`.
Restart once after the queue drains, and confirm every adopted torrent comes
back seeding:

```bash
curl -s localhost:8080/v1/pool -H "Authorization: Bearer $TOKEN" \
  | jq '{states, verify_queue_depth, verify_in_flight}'
```

**Keep the old client's state** until that check passes. It is how you go
back.

**Back up `pool.db`** as [Backing up](operations.md#backing-up) describes. A
rescan rebuilds matches, but not `adopted` verdicts, owners, or drift
markers.
