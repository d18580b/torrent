# Operating torrentd

Runbooks for a daemon that is already installed and running.
[`running.md`](running.md) covers getting it there. The paths below are the
shipped unit's: the state directory is `/var/lib/torrentd` (the parent of
`resume_dir`), and the API listens on `localhost:8080`. Substitute your own.

## Archive, retire, back up

### What is in the state directory

Every file below sits in the state directory unless its config key moves it.
The small state files are described in full in
[`running.md` §4](running.md#4-service-user-binary-directories).

| Path | What it holds | Lost without it | Rebuilt by |
| --- | --- | --- | --- |
| `registry.db`, plus `registry.db-wal` and `registry.db-shm` while the daemon runs (`registry_path`) | Which profile owns each info-hash. This is the authority: the pool index's owner column defers to it. | Ownership of every torrent. | The next boot. Its resume and torrent-dir scans re-assign every info-hash they load to the profile whose directory holds it. Claims whose files are gone are not rebuilt, and do not need to be. |
| `pool.db`, plus `pool.db-wal` and `pool.db-shm` (`[pool] db_path`) | The library index (roots, files, torrents, matches, claims) and the mutation journal (`plan` and `plan_step`). | The index, each torrent's adoption state and owner, and every plan with its steps. | A rescan (`POST /v1/pool/scan`) rebuilds the file index and the matches. It does **not** rebuild the plan journal, `adopted` verdicts, owners, or drift markers. |
| `pool.db.lock` (beside `pool.db`) | Nothing. Every process that writes the index holds an advisory lock on it: shared for the daemon and `pool check`, exclusive for a CLI `pool scan`, which is how that scan refuses to run beside the daemon. It is made readable by every user, so a `pool scan` run as root leaves one the daemon's user can still lock; one a process cannot read at all is skipped with a warning, and the index opens without the lock. | Nothing. The lock is the kernel's and goes with the process. | Every open of the index for writing. |
| `resume/<profile>/<infohash>.resume` (`resume_dir`, or a profile's own `resume_dir`) | libtorrent resume data: save path, piece state, and settings. | Piece state and settings. A torrent whose `.torrent` survives is re-added at the save path recorded beside it and hashed there, or, with no such record, at `default_save_path`, which is logged and counted in `torrentd_boot_save_path_fallbacks_total`. | Nothing. Pool torrents can be re-adopted after a rescan. |
| `torrents/<profile>/<infohash>.torrent` (`torrent_dir`, or a profile's own `torrent_dir`) | The metainfo of every torrent the profile holds. | Metadata. A resume entry with no `.torrent` relies on peers to supply it, which a private tracker's torrent usually cannot. | Nothing, except the copy in `library_dir` for pool torrents. |
| `library/` (`[pool] library_dir`; the sample config puts it here, though it can sit anywhere outside a managed root) | The `.torrent` files the pool index is built from: each scan indexes every torrent in it and matches it against the roots. | The pool's metainfo, including the only remaining copy of a pool torrent whose `torrents/<profile>/` file is gone. A scan of a missing `library_dir` logs `torrent library directory does not exist` and changes nothing; a scan of an empty one drops from the index every torrent no session is serving. | Nothing. Whatever filled it: you, or the client whose state directory it was copied from. |
| `torrents/<profile>/<infohash>.save_path` (beside the `.torrent`) | The save path a torrent was added at through `POST /v1/torrents` or adopted at from the pool, as UTF-8 text. | Where a torrent with no resume file is re-added: without it, `default_save_path`. | Nothing. Each API add and each adoption writes it, and a pool relocation of a loaded torrent rewrites it. |
| `torrents/<profile>/<infohash>.trackers` (beside the `.torrent`) | The trackers an adoption announces to in place of the `.torrent`'s own, taken from the previous client's resume data (qBittorrent 4.4 and later may write a `.torrent` with none): one announce URL per line, a blank line between tiers. | A torrent with no resume file is re-added with its `.torrent`'s own trackers: for a tracker-less one, none, so a profile with `allowed_tracker_domains` refuses it and any other never announces. | Nothing. Each adoption with such trackers writes it, and one without removes it. It is read only where no resume file loaded the torrent, and deleted with the `.torrent`. |
| `torrents/<profile>/<infohash>.magnet` (beside the `.torrent`) | The magnet URI a torrent was added from through `POST /v1/torrents`, as UTF-8 text. | A magnet stopped before its metadata arrived and before its first resume save: the boot has nothing to re-add it from, and its claim stays as an unloaded claim. | Nothing. Each magnet add writes it. It is read only where no resume file loaded the torrent and no `.torrent` is filed beside it, and deleted with the `.torrent`. |
| `session_state-<profile>.dat` | That profile's DHT routing table. | A few minutes of DHT bootstrap. | The session, on its own. |
| `profile_state.json` | The operator's online/offline choices: the profiles set offline through `PATCH /v1/profiles/{id}`, and whether `offline_all` is on. Rewritten whole before each change takes effect, and read at boot before any torrent is loaded. | Every profile comes up online at the next boot, including one you held offline. A file that exists but cannot be parsed holds every profile offline instead, until `POST /v1/profiles/online-all` rewrites it. | Nothing. Each `PATCH` or `offline-all`/`online-all` writes it again. |
| `paced_holds.json` | The torrents a boot, or a profile set online, paused itself and has not started again yet. Both pause every torrent that is to run, then start them 100 a second; this names them, so a boot in the middle loads them unpaused rather than as paused as their resume data says. Written before those pauses, again once the last has started and its resume data is saved, as you pause one of them, and once one you resume by hand has its resume data saved. | Where the daemon stopped before that last write, those torrents come back paused after the restart, like ones you paused yourself. `POST /v1/profiles/{id}/resume-all` starts them, and any you paused on purpose with them. | Nothing. Each boot and each set-online writes it again. |
| `last_shutdown.json` | The last exit's unsaved-resume count and kill-switch-removal result. The next boot exports it as the `torrentd_last_shutdown_*` gauges, then deletes it. | One boot's report. | Every graceful exit writes a new one. |
| `torrentd.lock` | The single-instance lock for this state directory, holding the running daemon's pid. The kill switch's table is per uid, so a second daemon of the same uid is kept off it by the abstract socket `@torrentd_ks_<uid>`, which is not a file and is not here (running.md §11). | Nothing while the daemon is stopped. | Every start. |
| `wireguard-<iface>.raised` | A note that this boot of this host raised the WireGuard link standing under that name, with the public key it carried. | For every profile: shutdown leaves the daemon's own link standing instead of removing it, because teardown removes only a link this record names by the key it carries. A config that carries its private key is still adopted by that key at the next start. For a config the daemon derives no key from (no `PrivateKey` line, or a file it cannot read; the `PostUp = wg set %i private-key …` pattern that once kept the key out of the file is refused, running.md §11.6) the record is the only ground for adoption, so a restart finds the link still standing, after an unclean exit or after that shutdown, and cannot adopt it: that profile stays dark until you remove the link by hand and restart. | Every WireGuard bring-up. |
| `openvpn-<iface>.pid` | The pid of that profile's `openvpn` process. It is the teardown's only handle on it. | The `openvpn` process keeps running past the next shutdown, and you must stop it by hand. | Every OpenVPN bring-up. |
| `openvpn-<iface>.table` | The routing table that profile's source-address `ip rule` entries point at. | If that `openvpn` process dies on its own, its `ip rule` entries stay behind, and you must delete them by hand. | Every OpenVPN bring-up. |
| `openvpn-<iface>.mgmt` | The unix socket on which that profile's `openvpn` answers the health monitor's `state` query: whether it is connected to its server. It is a socket, not a file to back up. | The monitor cannot tell whether `openvpn` is connected, and after 3 polls in a row it fences the profile `probe_unavailable`. | Every OpenVPN bring-up, which replaces one left behind. |

The `<infohash>` in a `.resume`, `.torrent`, `.save_path`, `.trackers` or
`.magnet` name is the info-hash in exactly 40 lower-case hex digits, the
spelling the daemon writes. A boot skips a `.resume`, `.torrent` or `.magnet` named any other way,
`ABCD….torrent` for `abcd….torrent` included, logging `skipping torrent file
whose name is not a lower-case hex info-hash` (`resume file` for a `.resume`,
`magnet file` for a `.magnet`), and loads nothing from it. A `.save_path` or
`.trackers` is only ever read under the lower-case name, so one spelled
otherwise is never found. Rename such a file to the lower-case spelling
before you restart.

The plan journal is the one record here that a rescan cannot reconstruct.
Losing it loses the trail of what each delete plan moved where, and with it the
mapping from `<root>/.torrentd-trash/<plan id>-<created_at>/` back to the plan
that filled that directory.

### Backing up

Both databases run in WAL mode. A committed write sits in the `-wal` file until
a checkpoint folds it into the main file. A plain `cp` or `rsync` of `registry.db`
or `pool.db` while the daemon runs can miss committed data. It can also copy the
main file and the `-wal` file at different moments, giving a pair that does not
belong together.

**Online.** Use SQLite's backup API, which takes a consistent snapshot while the
daemon keeps writing:

```bash
dest=/backup/torrentd/$(date +%F)
# Create it as root and hand it to torrentd, which cannot write to /backup.
sudo install -d -o torrentd -g torrentd -m0750 "$dest"
sudo -u torrentd sqlite3 /var/lib/torrentd/registry.db ".backup '$dest/registry.db'"
sudo -u torrentd sqlite3 /var/lib/torrentd/pool.db     ".backup '$dest/pool.db'"
# The stores after the databases, and the pool's library with them.
sudo rsync -a /var/lib/torrentd/resume /var/lib/torrentd/torrents \
              /var/lib/torrentd/library "$dest/"
```

`library` is the sample config's `[pool] library_dir`. Where yours points
outside the state directory, copy that directory into `$dest/library` instead;
where there is no `[pool]` section, leave it out.

Copy `resume/` and `torrents/` **after** the databases. A torrent added between
the two copies then has its files in the backup but no claim in it. The next
boot's scans assign it from those files. The reverse order would leave claims
for torrents whose files the backup never got, and the boot reports these as
`profile_unloaded_registry_torrents`.

Each database snapshot is consistent with itself, but the two are taken at
different moments. That costs little: `registry.db` is the authority, and a
rescan brings the index's matches back in line. The plan journal is the
exception. A plan applied between the two snapshots shows its earlier state in
the backup.

**Offline.** For one consistent set, stop the daemon first. A stopped daemon
writes nothing, so a plain copy of the whole directory is consistent:

```bash
sudo systemctl stop torrentd
sudo rsync -a /var/lib/torrentd/ /backup/torrentd/$(date +%F)/
sudo systemctl start torrentd
```

This holds the library only when `[pool] library_dir` is inside the state
directory, as in the sample config; copy one that is elsewhere on its own.

Copy the `-wal` and `-shm` files along with their databases if they are
present. Do not delete them: a `-wal` can still hold committed data that has
not yet been folded into its database.

Neither method backs up payload, which lives under `default_save_path`, the
`[pool] roots` and each profile's `download_dir`. Back that up on its own terms, if at all: most of it can be
re-downloaded, and what cannot is what your own backups are for.

### Retiring a torrent

```bash
curl -sX DELETE "localhost:8080/v1/torrents/$IH" -H "Authorization: Bearer $TOKEN"
```

Without `delete_files`, this removes the torrent from its session and deletes
its resume and `.torrent` files. It clears its registry claim and clears the
index's owner for it, so the info-hash can be added again. The payload stays
where it is. When the torrent's profile has no running session, the delete
removes the two store files itself. When the boot left the torrent unloaded
while its session runs, the delete clears the claim and the owner only when
the profile's stores hold no resume file and no `.torrent` for it, as after a
crash between an add's claim and its first record, and deletes them as well
for an adoption the pool index records `drifted` with no resume file, which
no boot loads. Where either file is still there otherwise, the boot's add of
it failed or was refused, and those files are what the next boot loads it
from: the delete is refused with `409`
[`torrent-unloaded`](api/problems.md#torrent-unloaded), changing nothing, and
names them. Fix the cause and restart, as
[After a crash](#after-a-crash) describes; to retire the torrent anyway, move
the named files out of the profile's resume and torrent directories and
delete again.

The daemon stops tracking the removed torrent when libtorrent reports the
removal. If the alert queue overflows and drops that report (the log shows
"libtorrent alert queue overflowed; alerts dropped"), the daemon settles every
removal it asked for whose torrent the session no longer holds, as the report
would have: it drops the torrent and deletes its files. It leaves the
tombstone, because the report may be only late and a resume save can still
land before it; the late report, or the next boot, settles it. It logs how many
it settled and counts them in `torrentd_removals_reconciled_total`, which also
counts a report that was only late, and that report is then counted again in
`torrentd_torrents_removed_total`.

What stays behind:

- **The index entry.** The delete resets an adopted torrent's `adopted`
  state to `matched` (or `drifted`, `shared` or `overlap`, as a rescan would
  label it), so it can be adopted again, into this profile or another. It
  keeps its claims while its `.torrent` remains in `library_dir`. Once the
  `.torrent` leaves and a rescan drops it, its payload is offered as
  orphaned like any other unclaimed file. The exception is a torrent the
  delete leaves `drifted`: a rescan never drops a `drifted` torrent, so its
  files stay claimed and are never offered as orphaned. A rescan also demotes an `adopted`
  torrent that no session holds and no profile owns.
- **The payload,** which you remove by archiving it (next section), or by hand
  where it lies outside every managed root.

`delete_files=true&confirm=$IH` moves the payload to the trash as well:

```bash
curl -sX DELETE "localhost:8080/v1/torrents/$IH?delete_files=true&confirm=$IH" \
  -H "Authorization: Bearer $TOKEN"
```

It needs `[pool] allow_mutations` and `confirm` repeating the info-hash. It is
refused, changing nothing, unless every file of the torrent lies under a
managed root, is claimed by this torrent and no other in the pool index, and
still matches what the scan recorded; rescan first if the torrent was added
since. The torrent then leaves its session with its files untouched, and each
file is moved to `<root>/.torrentd-trash/torrent-<info-hash>-<unix seconds>/`
under its own path. Move a file back to restore it. Emptying the trash is up
to you.

It is refused for a torrent with no running session (`profile-unavailable`),
because only the session knows where the payload is.

With `delete_files=true`, an adopted torrent's index entry reads `missing`
until a rescan, since its payload is gone.

A payload outside every managed root, such as one under `default_save_path`,
has no trash, so `delete_files` refuses it (`payload-untrashable`). Remove the
torrent with a plain `DELETE` and the files by hand.

### Archiving payload

Payload under a managed root is moved and deleted through mutation plans. Both
kinds need `[pool] allow_mutations`, and both are built as a `draft` that
touches nothing until it is applied.

- **`relocate`** moves one `matched` or `adopted` torrent's payload to a
  directory under a managed root. An adopted torrent moves through its
  session. A torrent no session holds is moved by the daemon only when
  nothing owns it: one the registry assigns, the verify queue holds, or the
  index records an owner for is refused until its profile loads it. Its
  directory is renamed whole, so it is also not moved while any loaded
  torrent serves a file from under that directory, such as a cross-seed added
  through `POST /v1/torrents` with a `save_path` over the same files, which
  the index holds no claims for. A loaded torrent with no metadata yet whose
  save path is at, above, or below that directory counts too, and so does one
  whose session cannot be read. A cross-device move of an unloaded torrent's
  directory is refused: move the data yourself and rescan. libtorrent's
  `.<info-hash>.parts` file, directly in the directory being moved, is the
  torrent's own and moves with it. The plan is refused where the destination
  already has one.

  An adopted torrent's move that libtorrent reports it could not make, onto
  a full target for one, fails the step. libtorrent renames back what it had
  renamed, and the step removes from the destination each file shown to be
  what libtorrent copied there: a regular file other than the source's, no
  longer than it, whose bytes are the source's up to some point and zero past
  it. With every copy gone and the payload still at the source, the plan can
  be applied again. A copy is kept all the same where another torrent claims
  it, as a rescan while the move ran can place one there, or where it has
  another name, a hard link elsewhere. Last before each removal the step
  looks at the source again: still at its path, the same file, with the size
  and the modification and change times it had when the comparison began. A
  source removed, replaced, written, truncated or touched since then keeps
  the copy. A file there that is not shown to be a copy, or that a stop cut
  off before it was compared, is kept too. The step's error counts the
  files kept, names the first 20 with why each was kept, and the log names
  every one. Remove them before applying the plan again, which otherwise
  refuses a destination that already contains them. Where a file that was
  at the source before the move is missing from it afterwards, nothing is
  removed and the outcome is unknown: the step stays `in_progress`, its
  error names the file, and the plan cannot be applied again. Find which of
  the source and the destination holds the complete payload, as for
  [a relocate the boot cannot settle](#after-a-crash), then rescan, discard
  the plan, and build a new one.

  The step's looks at the source and at each copy are by path, and so is
  each removal, and no look can be made one atomic step with the removal
  after it. What another process does in the instants between the last look
  and the removal is not seen: a source changed then, or a file swapped in
  at the copy's name after the step last looked at it, which is removed in
  its place. Nor, on a kernel without fine-grained file timestamps, is a
  write to the source that keeps its size and lands within a clock tick of
  the comparison's start. Keep other writers off a relocate's source and
  destination until its plan has ended.
- **`delete_orphans`** moves every unclaimed file under a root, or a subtree of
  one, into the trash. The `.<info-hash>.parts` file of a torrent in the
  library is not one of them: it is kept, wherever it is. Applying it is refused while a torrent the daemon owns
  may hold a file under that root unaccounted for: one the index holds no
  claims for, or a claimed one whose session saves it somewhere other than
  where the index places it, such as a torrent still downloading into this
  root while the matcher placed it at a complete copy under another.

```bash
# Rescan first: the planner reasons from the index as it stands.
curl -sX POST localhost:8080/v1/pool/scan -H "Authorization: Bearer $TOKEN"

# Plan, and read what it would do. Note its id and confirm_token.
curl -sX POST localhost:8080/v1/pool/plans \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"kind":"delete_orphans","root_id":1,"prefix":"movies/old"}'
curl -s localhost:8080/v1/pool/plans/$PLAN -H "Authorization: Bearer $TOKEN"

# Apply it with that token.
curl -sX POST localhost:8080/v1/pool/plans/$PLAN/apply \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d "{\"confirm_token\":\"$TOKEN_FROM_PLAN\"}"
```

The planner refuses with `409 plan-refused` when the change is unsafe as the
index stands. A plan that deletes data applies only with its `confirm_token`.
The token changes when a rescan moves the index under the plan. Re-read the
plan for its current token rather than reusing one you noted earlier. Applying stops at the first failed step and
answers `status: failed`, with the steps saying which one failed and why. A
step is recorded `in_progress` before it runs, and one the index cannot record
that way is not run: it fails with `not started: the plan journal could not
record the step`, and nothing it would have moved is touched. A
`failed` plan can be applied again.

Applying also stops, as `failed`, when the index refuses to record a batch's
outcomes, even if every step succeeded. Each outcome is then written again on
its own. If all of them land, applying the plan again resumes it; if not, the
steps still `in_progress` are unknown, as [after a crash](#after-a-crash).

The journal is written a batch at a time. Every journal write is a commit
of the index under `synchronous=FULL`, a WAL fsync each, and writing two per
step cost a 200,000-file delete 400,000 fsyncs before any of its own. Up to
64 consecutive `delete_file` steps are marked `in_progress` in one commit,
run, and their outcomes recorded in one more; a `move_torrent` step is a
batch of its own. A step a stop or a failure kept the batch from reaching
goes back to `pending`. A process killed inside a batch leaves every step
of it `in_progress`, see [After a crash](#after-a-crash).

A plan's body carries how many steps stand in each status (`step_counts`)
and its first 100 steps; poll it for progress. Page through every step with
`GET /v1/pool/plans/$PLAN/steps`, which the script below does.

**The trash.** A deleted file is moved, never unlinked, to
`<root>/.torrentd-trash/<plan id>-<created_at>/<its path relative to the root>`,
on the same filesystem, where `created_at` is the second the plan was created,
in unix seconds. The scanner never indexes the trash, so trashed files never
read as orphans again and never match a torrent. Nothing ever empties it. That
is left to you, and until you do, the bytes still take up space on the root.

The creation second is in the name because a plan id alone can come back.
A discarded plan's id is never handed out again, but restoring an older
`pool.db` ([Restoring from backup](#restoring-from-backup)) takes the id
sequence back with it, and the next plan then repeats an id whose trash may
still be on disk. A plan applied by a build older than pool schema v7 filed
into `<root>/.torrentd-trash/<plan id>/`; one that build left part-way and this
one finishes has files in both directories.

Before emptying a plan's trash directory:

1. Check that the plan is `applied`, and work out its directory from the
   plan itself:

   ```bash
   ROOT=/data/torrents
   plan=$(curl -s localhost:8080/v1/pool/plans/$PLAN -H "Authorization: Bearer $TOKEN")
   jq -r .status <<<"$plan"
   BUCKET=$(jq -r '"\(.id)-\(.created_at | fromdateiso8601)"' <<<"$plan")
   ```

   A plan in `applying` is still running, or was interrupted and is re-driven
   at the next boot. A `failed` plan stopped part-way, and applying it again
   finishes the rest, unless a step is still `in_progress`: that step's
   outcome is unknown, nothing marks it resolved, and applying again always
   refuses. Look at its path, rescan, discard the plan and build a new one
   ([After a crash](#after-a-crash)).
2. Check that the directory holds that plan's files and nothing else. This
   prints nothing when every file in it is one of the plan's done
   `delete_file` steps and every such step's file is in it:

   ```bash
   # Every step of the plan, one JSON object per line, a page at a time.
   steps() {
     local cursor= page
     while :; do
       page=$(curl -s "localhost:8080/v1/pool/plans/$PLAN/steps?limit=1000${cursor:+&cursor=$cursor}" \
                   -H "Authorization: Bearer $TOKEN")
       jq -c '.items[]' <<<"$page"
       cursor=$(jq -r '.next_cursor // empty' <<<"$page")
       [ -n "$cursor" ] || break
     done
   }
   diff <(sudo -u torrentd find "$ROOT/.torrentd-trash/$BUCKET" -type f -printf '%P\n' | sort) \
        <(steps | jq -r --arg root "$ROOT/" '
            select(.op == "delete_file" and .status == "done")
            | .src | ltrimstr($root)' | sort)
   ```

   A line marked `<` is a file the plan did not put there: leave the
   directory alone until you know whose it is. A line marked `>` is a file
   the plan moved that is no longer in its trash, which someone has already
   moved back or removed.
3. Check that everything that should still seed is seeding. To undo a
   deletion, move the file back to its original path and rescan.
4. Then remove the directory, as a user that can write to the root:
   `sudo -u torrentd rm -rf -- "$ROOT/.torrentd-trash/$BUCKET"`.

Discarding a plan (`DELETE /v1/pool/plans/{plan_id}`) removes its record and
leaves the disk unchanged. It neither restores nor empties that plan's trash.
Empty the trash first if you also want the record gone, because the plan's
steps are the only record of which files its trash directory should hold.

### Moving a finished download into the library

A profile with a `download_dir` ([running.md](running.md)) writes its
downloads there, outside every managed root. **Until a download completes, the
pool leaves it alone.** libtorrent gives a file its full size at its first
write, so by size alone a download 1% done looks complete. The daemon knows
which torrents are downloading and which files they write, by device and
inode, so a hard link of one under a root is recognised too:

- A scan reads the download as `missing`, noted as still downloading, even
  where a root holds a complete copy. A file it is writing reads as absent, so
  a cross-seed over a hard link of one is `missing` or `partial`.
- Adopting or relocating either is refused, no plan or `delete_files` trashes
  such a file, and a drift check does not mark either `drifted`.
- `POST /v1/pool/verifications` skips a download. One checked through
  `POST /v1/torrents/{infohash}/recheck` records no failure and is not paused.

Where the daemon cannot tell which files a download writes, because its
`download_dir` is missing for one, it refuses **every** adoption, plan and
`delete_files` until it can, and queued adoptions wait. A drift check then
leaves a torrent with a changed file unchecked, and gives the reason as
`downloads_unknown`. For the rest it is in the refusal or the log. Bring the
disk back, or remove the download with `DELETE /v1/torrents/{infohash}`.

The delete refuses a download the boot left unloaded, as it does one whose disk
was missing then, while its `.torrent` or `.resume` file is in the profile's
stores: the next boot would load it from them. If the disk is not coming back,
move those files out first, then delete it. Until both are done, everything
above stays refused:

```bash
IH=…                                 # the download's info-hash, from the refusal
PROFILE=public
sudo -u torrentd mkdir -p /var/lib/torrentd/retired
sudo -u torrentd find "/var/lib/torrentd/torrents/$PROFILE" "/var/lib/torrentd/resume/$PROFILE" \
     -maxdepth 1 \( -name "$IH.torrent" -o -name "$IH.resume" \) \
     -exec mv -t /var/lib/torrentd/retired {} +
curl -sX DELETE "localhost:8080/v1/torrents/$IH" -H "Authorization: Bearer $TOKEN"
```

A finished download goes on seeding from `download_dir`, in the same session.
Moving it into the library is up to you:

```bash
IH=…                                 # the torrent's info-hash
PROFILE=public
NAME=…                               # its file or directory in download_dir
DOWNLOADS=/srv/downloads/public      # the profile's download_dir
ROOT=/data/torrents                  # a managed root
LIBRARY=/data/library                # [pool] library_dir

# 1. It has completed: the phase is "seeding", and no record of a download is left.
curl -s "localhost:8080/v1/torrents/$IH" -H "Authorization: Bearer $TOKEN" | jq -r .phase
sudo -u torrentd ls "/var/lib/torrentd/torrents/$PROFILE/$IH.download"   # no such file

# 2. Put the payload under a root: hard links on one filesystem, else a copy.
sudo -u torrentd cp -al "$DOWNLOADS/$NAME" "$ROOT/"      # or: cp -a

# 3. Keep its .torrent, which step 4 deletes from the profile's own store.
sudo -u torrentd cp "/var/lib/torrentd/torrents/$PROFILE/$IH.torrent" "$LIBRARY/"

# 4. Take it out of its session. Without delete_files, the payload stays.
curl -sX DELETE "localhost:8080/v1/torrents/$IH" -H "Authorization: Bearer $TOKEN"

# 5. Index it, and check that it reads "matched" ("shared" beside a cross-seed).
curl -sX POST localhost:8080/v1/pool/scan -H "Authorization: Bearer $TOKEN"
curl -s "localhost:8080/v1/pool/torrents?limit=1000" -H "Authorization: Bearer $TOKEN" \
  | jq --arg ih "$IH" '.items[] | select(.infohash == $ih) | {state, note}'

# 6. Adopt it. It is hashed in full before it seeds.
curl -sX POST localhost:8080/v1/pool/adoptions \
     -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d "{\"profile_id\":\"$PROFILE\",\"selector\":{\"kind\":\"infohashes\",\"infohashes\":[\"$IH\"]}}"
```

Once it is `seeding` again, delete the copy in `download_dir` by hand. Copy or
link the payload rather than move it: until step 4 the session is still
serving it from `download_dir`. In a library of more than 1,000 torrents, page
through step 5's listing with `next_cursor`.

**An adopted torrent never downloads.** One whose payload fails a hash, at its
adoption or in a later re-hash, is paused and marked `drifted`, and resuming it
does not fetch the bytes it lacks. Restore them yourself and verify it again.

### Retiring a profile

Removing a `[[profile]]` table while the registry still assigns torrents to it
stops the daemon from starting. Boot refuses a registry that names an
unconfigured profile, because those torrents could not be loaded, re-added or
deleted. Clear the profile's torrents first, while it is still configured:

```bash
# Every torrent the profile holds (repeat with ?cursor= while next_cursor is set).
curl -s "localhost:8080/v1/torrents?profile_id=acct_old&limit=1000" \
     -H "Authorization: Bearer $TOKEN" | jq -r '.items[].infohash' > retire.txt

while read -r ih; do
  curl -sfX DELETE "localhost:8080/v1/torrents/$ih" -H "Authorization: Bearer $TOKEN" \
    || echo "failed: $ih"
done < retire.txt
```

This works the same when the profile's session failed to come up: each `DELETE`
clears the claim and deletes the resume and `.torrent` files. Only
`delete_files` is refused (`profile-unavailable`), because no session can reach
the payload. Everything [Retiring a torrent](#retiring-a-torrent) says stays
behind applies to each of these: an adopted torrent's index entry is reset
from `adopted`, so it can be adopted again into another profile.

Then:

1. Stop the daemon: `sudo systemctl stop torrentd`. A graceful stop takes the
   profile's tunnel down and removes the kill switch.
2. Remove the `[[profile]]` table from the config.
3. Remove the profile's store directories, `resume/<id>/` and `torrents/<id>/`,
   or its own `resume_dir` and `torrent_dir` overrides if it had them. Remove
   its `session_state-<id>.dat` as well.
4. Start the daemon.

If the profile is already gone from the config, the boot refusal names the
profile and prints the exact `sqlite3 … "DELETE FROM assignment WHERE profile_id
IN (…)"` statement that clears its claims. Run it with the daemon stopped. That
clears the claims and nothing else. Remove the store directories yourself as in
step 3, and expect the index caveat above.

**Network state.** A `kill -9`, an OOM kill or a panic abort skips the
daemon's own teardown, and its tunnel links, their `ip rule` entries and the
kill-switch table stay up. The packaged unit's `ExecStopPost=` runs
`torrentd net-cleanup` after every exit, which removes the kill-switch table
and every WireGuard link the daemon raised, with its rules, and runs the
retired-OpenVPN-profile teardown described below. Run it by hand
(`sudo torrentd --config /etc/torrentd/torrentd.toml net-cleanup`) after an
unclean exit outside that unit; it refuses while a daemon holds the state
directory's `torrentd.lock`, and while a daemon of the table's uid on any
state directory holds the kill-switch table lock `@torrentd_ks_<uid>`
(running.md §11), since that table is then the running daemon's. Each
boot also removes a WireGuard link a raised-interface record vouches for once
no configured profile names it, and with `network_kill_switch = false` removes
a leftover kill-switch table. For a retired OpenVPN profile, whose interface
no configured profile names, each boot runs the same teardown a shutdown
would: it stops the `openvpn` process the profile's `openvpn-<iface>.pid`
record names, once `/proc` shows it is an `openvpn` on that interface; it
removes the rules whose table the `openvpn-<iface>.table` record names, if that
record was written since the host last booted; and it deletes both records.
`net-cleanup` runs the same teardown for the same profiles, and fails naming
the interface if an `openvpn` is still running after it. A configured OpenVPN
profile's records are left to its next bring-up.

A link the daemon adopted rather than raised is left standing, as a graceful
shutdown leaves it: remove it with `ip link delete <iface>`.

A `last_shutdown.json` that reported `kill_switch_removal_failed` is a
different case. The exit was graceful and its tunnels were already down; only
the removal of the nftables kill-switch table failed. The next boot replaces
the table with `network_kill_switch = true` and removes it with the kill switch
off. To remove it now: `sudo nft delete table inet torrentd_ks_$(id -u torrentd)`.

### Housekeeping

- **Trash.** Watch the disk use of every `<root>/.torrentd-trash/`. It only
  grows. `du -sh /data/torrents/.torrentd-trash/*` shows it per plan.
- **The stores.** `registry.db` grows with the number of torrents, and
  `pool.db` with the number of files under the roots and the plans it keeps.
  Discard plans you no longer need, after their trash is emptied. The `-wal`
  files are checkpointed back as the daemon runs. A `-wal` that keeps growing
  means a reader is holding a snapshot open, such as a long `sqlite3` session
  against the live file.

## Storage the daemon runs on

The boot checks the filesystems under the state and the pool before it takes
the single-instance lock or opens anything.

**The state directories.** The directories of `resume_dir`, `registry_path`
and `[pool] db_path` (the state directory and wherever those keys move the
databases) must be on a local filesystem: ext4, xfs, btrfs, zfs, or tmpfs for
a scratch daemon. The boot `statfs`es each, or its nearest existing ancestor
where it is still to be made, and refuses with exit `78` for:

| Filesystem | Why |
| --- | --- |
| overlayfs | A container's writable layer: no volume is mounted there, so the registry, the pool index and the resume data are lost when the container is. |
| NFS, CIFS/SMB, FUSE | SQLite runs both databases in WAL mode, which is unsafe over a network filesystem, and the instance `flock` becomes a lease that may not keep a second daemon out. |

The refusal names each directory and its filesystem. Mount a volume with a
local filesystem at the state directory (on Kubernetes, a `PersistentVolumeClaim`
backed by block storage, not an NFS or SMB share), or point those keys at one.
For a setup known to be safe anyway (a FUSE filesystem that honours POSIX
locking and `fsync`, a single-writer NFS export you accept the risk of),
`allow_unsupported_state_fs = true` starts the daemon. It then logs a WARN for
each such directory, and `torrentd_state_fs_unsupported` is 1. The key is read
at startup only.

**The pool roots.** With `[pool] allow_mutations = true`, each root is probed
at boot in a scratch directory, `.torrentd-mutation-probe`, which is removed
again: a `renameat2(RENAME_NOREPLACE)`, one that must refuse to replace an
existing name, and an `fsync` of the directory. Every relocate and delete
step is built on those calls. A root that fails has its mutations disabled,
alone:

- a plan with a step inside it is refused when it is created
  (`409 plan-refused`) and when it is applied, naming the root and the
  failed call; a plan a crash left `applying` there stays `applying` and is
  re-driven by the first boot after the root is fixed;
- the boot logs a WARN naming the root and the reason;
- `torrentd_pool_root_mutations_disabled{root,reason}` is 1, which
  `TorrentdPoolRootMutationsDisabled` alerts on. Its `reason` is
  `scratch_dir` (the probe directory could not be made, written in or
  removed: a read-only mount, or one the daemon's user cannot write),
  `rename_noreplace` (NFS, CIFS and many FUSE filesystems) or `dir_fsync`.

The other roots keep taking plans. Move the root to a local filesystem, or
set it back to read-only use, and restart. Read-only use of a root is allowed
on any filesystem: with `allow_mutations = false` nothing is probed, and a
root on NFS is scanned, matched and seeded from as before.

## Restart, recover, migrate

### Planned restart

```bash
sudo systemctl restart torrentd
```

A stop runs four stages, each with its own bound:

1. **The HTTP drain,** 10 s. A client still connected after that is cut off,
   and the exit is still `0`.
2. **Pool work,** up to 20 s. An apply between steps stops at its next step
   boundary and stays `applying`, and the next boot re-drives it from that
   step. A relocate whose move libtorrent is still copying is not at a
   boundary: it gets 15 s more to land, and one still copying then is cut
   off. Its step stays `in_progress`, the plan stays `applying`, and the
   journal line `shutting down while libtorrent is still moving the payload`
   names the torrent and its destination. The cut-off ends only the wait:
   libtorrent goes on moving the payload through the resume drain, so the move
   may still finish and delete the source before the sessions close, or stop
   part way with a partial copy at the destination. Leave both as they are:
   the next boot settles the step by where the payload is
   ([After a crash](#after-a-crash)). A scan or
   drift check still running at the bound is cut off: run it again after the
   boot.
3. **The resume drain,** `shutdown_drain_secs` (default 60). It saves resume
   data for every torrent whose state changed since its last save.
4. **Teardown.** The sessions close, the tunnels go down, and the kill switch
   is removed last.

That is about 95 s at the defaults. The shipped unit's `TimeoutStopSec=120s`
covers it. While it drains, the daemon asks systemd for more time
(`EXTEND_TIMEOUT_USEC`), capped at the stages' sum, so a larger
`shutdown_drain_secs` is covered too. Raise `TimeoutStopSec` along with it
anyway, so the stop stays bounded where those extensions do not arrive.

A restart takes every profile off the network, not just one. Every torrent
stops seeding for the length of the stop and the boot. Every `vpn` profile's
tunnel is torn down and raised again, taking up to 30 s each. A
`port_forward = "natpmp"` profile negotiates its port again, and the gateway
may hand out a different one.

No torrent announces or seeds until the boot has loaded every profile's
torrents. Each profile then starts 100 of its torrents a second, over HTTP and
UDP trackers alike, so its trackers do not see the whole library announce at
once: 10,000 torrents take about 100 seconds, during which `/readyz` already
answers 200 and the torrents still waiting read `paused`. Each profile keeps
its own pace, so two profiles start 200 a second between them. Stopping or
killing the daemon part-way is safe: the next boot starts the rest as well, as
recorded in `paced_holds.json`, and a torrent you paused stays paused. A
`.torrent` whose first check had not ended is started by the check queue as it
gets to it, not by this pace.

Once it is back, read what the previous exit left behind:

```bash
curl -s -H "Authorization: Bearer $METRICS_TOKEN" localhost:8080/metrics \
  | grep -E '^torrentd_(last_shutdown_|profile_unloaded_registry_torrents|boot_torrent_load_failures)'
```

- **`torrentd_last_shutdown_unsaved_resumes` above 0.** The resume drain ran
  out of time with that many saves queued or still waiting on libtorrent's
  answer. Each is a torrent whose state at the stop may not be on disk. One
  that already had a resume file came back from that file, missing whatever
  changed since it was written. One that was still waiting on its first save,
  because it was added shortly before the stop, came back with none (see
  [After a crash](#after-a-crash)). The drain asks for every torrent, but one
  unchanged since its last save is answered "not modified" without a write,
  and most of a large count is torrents that changed, or were added, before
  the stop. Raise `shutdown_drain_secs`.
- **`torrentd_last_shutdown_kill_switch_removal_failed` is 1.** The tunnels
  went down, but the nftables table stayed. A boot with
  `network_kill_switch = true` replaces it, and one with the kill switch off
  removes it and warns `removed a stale network kill-switch table left by an
  earlier run`. Remove it by hand, as
  [After a crash](#after-a-crash) shows, only when that boot logged that it
  could not remove the table or `nft` is not installed.
- **`torrentd_profile_unloaded_registry_torrents` above 0.** The registry
  claims torrents that no boot scan loaded. See
  [After a crash](#after-a-crash).

Both `last_shutdown_*` gauges read 0 when the previous run wrote no report,
which is exactly what a crash leaves. A 0 does not prove the last exit was
graceful. `journalctl -u torrentd -b -1` (or without `-b -1` if the host did
not reboot) shows how it ended.

Adopted torrents come back with their metadata after a restart: adoption
writes each one's `.torrent` and its save path into the profile's
`torrent_dir`, as `POST /v1/torrents` does. For a torrent adopted by a build
that predates that, the boot falls back to the library `.torrent` the pool
index names, when it still describes the torrent, and copies it into the
store. One with neither comes back in `awaiting_metadata`, and the boot warns
`resume entries with no .torrent on disk`.

### After a crash

A crash here is any exit that skipped the stop sequence: `kill -9`, an OOM
kill, a panic abort, or a power cut. `Restart=on-failure` starts the daemon
again after 5 s. Work through these in order once it is up.

**Network state.** The daemon's own teardown did not run. A power cut takes
the links, rules and table down with the host. After any other crash under the
packaged unit, `ExecStopPost=` ran `torrentd net-cleanup` once the process was
gone, before `Restart=` started it again, as the network-state paragraph of
[Retiring a profile](#retiring-a-profile) describes: the kill-switch table and
every WireGuard link the daemon raised, with its `ip rule` entries, are
already removed, and so is a retired OpenVPN
profile's process, rules and records. What is left is a link the daemon
adopted rather than raised, a configured OpenVPN profile's records and rules,
and whatever the cleanup could not remove: it logs that to the journal, and
without `CAP_NET_ADMIN` it removes nothing. Run outside that unit, nothing
cleans up after the crash, and the kill-switch table, the tunnels and their
`ip rule` entries are all still in place until you run `net-cleanup` by hand
or the daemon boots. Either way the boot cleans up what it has a record of:

- A WireGuard link for a profile that is still configured is adopted, by the
  private key in its config or, for a keyless config, by its
  `wireguard-<iface>.raised` record. After a host reboot the links are gone
  anyway.
- An OpenVPN profile's bring-up clears the rules its `openvpn-<iface>.table`
  record names, as long as the host has not rebooted.
- The daemon's `torrentd_ks_<uid>` table is replaced when `network_kill_switch = true`. When
  it is `false`, for instance because you turned it off to debug, the boot
  removes the stale table before any session opens a socket and warns
  `removed a stale network kill-switch table left by an earlier run`. Left in
  place it would go on dropping every packet the daemon's uid sends outside
  the tunnels, and trackers would time out with no other sign. The removal can
  fail: listing the tables needs `CAP_NET_ADMIN`, and a failure is logged at
  `info` as `could not check for, or remove, a network kill-switch table`.
  When `nft` is not installed the boot does not look at all. In either case,
  check for the table and remove it by hand:

  ```bash
  sudo nft list table inet torrentd_ks_$(id -u torrentd)
  sudo nft delete table inet torrentd_ks_$(id -u torrentd)
  ```

  Only the daemon's own uid's table is removed: another uid's
  `torrentd_ks_<uid>` is another daemon's kill switch, in force (running.md
  §11, "Two daemons in one network namespace need separate uids").

- A profile no longer in the config is taken down: a WireGuard link its
  `wireguard-<iface>.raised` record vouches for, and an OpenVPN profile's
  `openvpn` process, the rules of a table recorded since the host booted, and
  its records. Anything else stays up. Remove it as
  [Retiring a profile](#retiring-a-profile) describes.

**Adoptions.** An adoption writes its registry claim
before the add. The verify queue is kept in `pool.db`, and the boot queues
again every adoption that was still waiting in it, in its old order, once the
scans have run: the boot logs `queued the adoptions left waiting for
verification again`, and nothing needs clearing.
`torrentd_pool_verify_queue_depth` shows them draining. An adoption keeps its
entry until its verdict is recorded, not only until it is added, so a crash
or a graceful restart while one is still hashing loses nothing: the scans
load it, libtorrent hashes it again, and the boot logs `an adoption was added
before the restart and is loaded; waiting for its verification`. It counts
in `torrentd_pool_verify_in_flight` until that check ends, and its verdict is
recorded as it would have been without the restart: a pass marks it
`adopted`, and a failure pauses it and marks it `drifted`. An entry whose
claim no longer names its profile is dropped.

A torrent the session had added comes back from the `.torrent` and save path
the add recorded, even with no resume file. What is left is a crash in the
instant between an adoption's claim and that record, or its queue entry.
That leaves a claim with nothing behind it, so no scan loads the torrent, and
adopting it again is refused with `info-hash already loaded in profile …`.
The boot counts these per profile in
`torrentd_profile_unloaded_registry_torrents`, which does not count the
adoptions it queued again.

That gauge also counts every claimed torrent whose add failed at boot, and
those are not crash leftovers. Check `torrentd_boot_torrent_load_failures`
first, and the boot's `resume add failed` and `torrent-dir add failed`
warnings, which name each torrent. A save path on a disk that had not mounted
yet, or a resume file libtorrent refused, fails the add and keeps the claim,
the resume file and the `.torrent`, which is what the next boot loads the
torrent from. Fix the cause and restart the daemon for those; do not delete
them. The `DELETE` below refuses them anyway, with `409`
[`torrent-unloaded`](api/problems.md#torrent-unloaded) naming the files, so
running it over the whole list changes nothing for them.

Where the gauge is still above 0, list the claims: the registry lists them,
and their phase is `unknown` because no session holds them.

```bash
# Repeat with ?cursor= while next_cursor is set.
curl -s "localhost:8080/v1/torrents?profile_id=acct_a&phase=unknown&limit=1000" \
     -H "Authorization: Bearer $TOKEN" | jq -r '.items[].infohash' > unloaded.txt
```

Run this once the boot has finished. A torrent still being added also reads
`unknown` until its first state update arrives, and so does an adoption the
boot queued again, until the queue adds it. The `DELETE` below refuses both
with 409 and prints `failed:`; leave those, and the load failures it refuses
the same way. Then clear each claim with a plain `DELETE` (no
`delete_files`), which succeeds only for a claim with no resume file and no
`.torrent` behind it, and adopt the torrent again
(`POST /v1/pool/adoptions`):

```bash
while read -r ih; do
  curl -sfX DELETE "localhost:8080/v1/torrents/$ih" -H "Authorization: Bearer $TOKEN" \
    || echo "failed: $ih"
done < unloaded.txt
```

A fast-path adoption that had already recorded `adopted` in the pool index
before the crash adopts again normally: the `DELETE` resets that state.

**Plans.** The boot re-drives every plan left `applying`. It first waits up
to 10 minutes for every torrent it loaded to reach the state map. Check that
none is left:

```bash
curl -s "localhost:8080/v1/pool/plans?status=applying" -H "Authorization: Bearer $TOKEN"
```

- A plan stopped between steps resumes from its next step and ends
  `applied`, or `failed` at a step that fails.
- A relocate killed inside its step, or cut off by a stop, is settled by
  where its payload is, and the journal line `settled an interrupted
  relocate by where its payload is` names it. Where every file is at the
  destination at its full size and none is at the source, the move landed:
  the step is recorded `done`, the payload fsynced, and a session still
  holding the torrent at the source is moved onto the destination, where it
  rechecks the files. Where the source is whole and nothing is at the
  destination, the move never started, and the step runs again. The plan
  then resumes as one stopped between steps.
- Any other plan killed inside a step cannot be resumed. Whether that step
  happened is unknown, so the boot parks it as `failed` with that step still
  `in_progress`. A delete plan is journalled up to 64 steps at a time, so a
  kill anywhere in a batch leaves all of its steps `in_progress`, those that
  ran and those that had not started alike. The journal line `resume failed`
  names the first step and its path and counts the others, which
  `GET /v1/pool/plans/$PLAN/steps` lists, and applying it again fails the same
  way, since nothing marks a step resolved. Look at those paths, rescan,
  discard the plan, and build a new one: the rescan finds which files are
  still there, and the new plan deletes only those.
- A relocate the boot cannot settle is parked the same way, and the journal
  line `could not settle an interrupted relocate` says why. For example, its
  payload is not whole in exactly one of the source and the destination, as
  after a kill while a failed move was removing its copies from the
  destination: the source is whole, and the copies not yet removed are still
  at the destination. Or there is another torrent based at the source, a
  destination outside every managed root, a torrent file list that could not
  be read, a torrent whose profile did not load, a session that holds it
  somewhere else, a `move_storage` or part-file carry that failed, or an
  fsync that failed after the payload landed. Look at both and find which
  holds the complete payload before removing anything: the destination may
  hold the only whole copy, or a partial one. A new plan refuses to move
  onto a file already there (`destination … already contains`), so once you
  know which copy is complete, remove only the other before building it.
- There is no time limit on a move. One libtorrent has not reported on is
  waited for until it lands, a stop, or the torrent's removal, and every 10
  minutes the journal warns `libtorrent has reported no outcome of the
  move`. If nothing is being written to the destination by then, restart
  the daemon, and the boot settles the step as above. A move whose torrent
  is removed while it runs is parked at once, with its step `in_progress`.
- With `[pool] allow_mutations` off, nothing is re-driven. The plan stays
  `applying` until a boot that allows mutations.

**Resume data.** A torrent's first resume file is saved as soon
as the session adds it, unless the profile already holds one for it, as it
does for every torrent the boot loads from its resume file. It is saved
again at once when a recheck finishes (`POST /v1/torrents/{ih}/recheck`, the
verify queue's, the disk-error retry's), when a pool relocation's move
completes, and when `POST /v1/torrents/{ih}/pause`,
`POST /v1/profiles/{id}/pause-all`, `POST /v1/torrents/pause-all` or a failed
verification pauses the torrent. Otherwise resume data is saved every 30
minutes and by the shutdown drain, so a crash loses whatever else changed
since the last save, such as the pauses of a VPN fence. A torrent whose
resume file still names the directory a relocation moved it from, because the crash came before that
save landed, is re-added where its `.save_path` record and the pool index
both say it went. A torrent killed before its first save landed has no
resume file at all:

- **Added through `POST /v1/torrents` or adopted from the pool.** The boot
  finds its `.torrent` and re-adds it at the save path recorded beside it
  (the `save_path` it was added with, or the library path it was adopted
  at). It is hashed before it seeds, as `POST /v1/torrents` adds, so it shows
  `checking` first. An adoption still waiting in the verify queue is
  added by the queue after the scans instead, hashed. One the pool index
  records `drifted` stays unloaded, because its verification failed or its
  files changed: it is one of the unloaded claims above, so `DELETE` it and
  adopt it again to verify it. Where that record is missing, because its write
  failed (`torrentd_torrent_file_persist_errors_total`) or the torrent
  predates it, the boot re-adds it at `default_save_path` instead, logs a
  warning, and counts it in `torrentd_boot_save_path_fallbacks_total`. If its
  payload is elsewhere, the torrent finds nothing there and never seeds.
  `DELETE` it without `delete_files`, then add or adopt it again. The add may
  follow the `204` at once: the session settles the removal afterwards, and
  keeps the `.torrent` and save path the new add wrote. An adopted
  torrent whose `.torrent` write failed too has neither file in the stores,
  so it is one of the unloaded claims above.
- **A magnet added through `POST /v1/torrents` whose metadata had not
  arrived.** It has no `.torrent` yet either. The boot re-adds it from the
  `.magnet` record beside its save path, at that save path, with DHT, PEX and
  LSD off until its metadata arrives, as the API added it, and after the
  same tracker guard; it keeps its claim. A record that cannot be read counts
  in `torrentd_boot_torrent_load_failures{source="torrent_file"}`, and one
  naming another infohash than its file name, or one its session refuses, in
  `source="torrent_dir_add"`. Where that record is missing, because its write
  failed (`torrentd_torrent_file_persist_errors_total`) or the magnet predates
  it, nothing is re-added and the claim is one of the unloaded claims above:
  `DELETE` it, then add the magnet again.

### Recovering a fenced profile

A profile the VPN monitor fenced (`vpn_down`) stays fenced. The fence paused
every torrent in it, the monitor no longer probes it, `resume-all` refuses
it, and adds into it answer `409 profile-unavailable`. Setting the profile
online lifts the fence without a restart, and the other profiles stay on the
network throughout.

Nothing restarts the daemon for a fence on its own. With every profile
fenced, `/readyz` (and `/healthz`) answers 503 `all_profiles_fenced`, which
takes the daemon out of rotation, while `/livez` and the systemd watchdog
stay healthy, so neither a kubelet's `livenessProbe` nor systemd restarts it
(running.md §9, "Probes: Kubernetes and the systemd watchdog"). A liveness
probe pointed at `/readyz` would restart it, with the costs the last
paragraph of this section describes.

1. Find out why its tunnel failed. The reason is on
   `torrentd_profile_vpn_fenced_total` and in the `VPN tunnel unhealthy` log
   line. Fix the cause, whether that is the provider, the endpoint, the
   `ip rule` entries or the config, and bring the tunnel back up on the
   address the profile's session is bound to.
2. Set the profile online, from `torrentctl`'s Profiles screen or:

   ```bash
   curl -sX PATCH localhost:8080/v1/profiles/acct_b \
        -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
        -d '{"state": "online"}'
   ```

   With `network_kill_switch` on, the request first asks whether the kill
   switch is in force. While the kill switch's watch has the vpn profiles
   fenced, because a check found its nftables table gone or changed, or too
   many checks in a row could not run, and no check has found the table in
   force since, the answer is `409 kill-switch-not-in-force`: the profile
   stays fenced with its state unchanged, and the tunnel is not checked.
   The watch reinstalls the table itself while it stays lost: the next
   check after a reinstall that did not take, then 2, 4 and 8 checks on,
   then every 10 checks (five minutes), counting only checks `nft` can run,
   each failure logged at `error` with its cause. If those keep failing, fix
   what removes the table or breaks the reinstall, or restore the table
   yourself; fix whatever keeps `nft` from running. Send the
   request again once a check finds the table in force, which the daemon
   logs at `warn` as `the network kill switch is in force as installed
   again; lifting the fence it put on the vpn profiles` (or `reinstalled
   the network kill switch and verified it; lifting the fence`). A restart
   also installs the table again, with the costs the last paragraph of this
   section describes.

   The request then re-runs two checks: the tunnel interface holds the
   session's address, and a packet from that address routes by the tunnel.
   The handshake is not checked, because a fenced profile sends nothing. If
   either check fails, the answer is `409 profile-unavailable` naming the
   check, and the profile stays fenced with its state unchanged. Fix that
   and send the request again. If both pass, and the kill switch is in
   force or off, the fence is lifted, every
   torrent in the profile is resumed, and the monitor watches the profile
   again from its next poll, handshake included. A handshake that never
   follows fences it again. Whether an OpenVPN profile's `openvpn` is
   connected to its server is not checked here either: the monitor asks
   again from its next poll, and if `openvpn` is still reconnecting, it
   fences the profile `disconnected` again once `vpn_handshake_max_age_secs`
   has passed. Before you lift a `disconnected` fence, ask `openvpn` what
   the monitor asks it, as the daemon's user, and lift it once the second
   field of the answer is `CONNECTED`:

   ```sh
   printf 'state\nquit\n' | nc -U /var/lib/torrentd/openvpn-<iface>.mgmt
   ```

Lifting the fence resumes **every** torrent in the profile, including any you
had paused on purpose before the fence, because the fence did not record which
ones it paused. Pause those again afterwards. The torrents are resumed 100 a
second after the request returns, since each one announces to its trackers,
so a profile of 20,000 takes over three minutes; a fence that lands meanwhile
stops it. `resume-all` is paced the same way and answers once its last torrent
is resumed. So is setting a profile online that you had set offline, by
`PATCH` or by `online-all`: the torrents that were running when it went
offline are started again 100 a second after the request returns, and a
torrent you had paused stays paused. Setting it offline again meanwhile stops
that, and the next set-online starts the rest; a restart meanwhile loads the
rest running, as recorded in `paced_holds.json`. While `offline_all` is on, the
lifted profile stays offline, its session paused, until
`POST /v1/profiles/online-all`.

The session's address cannot change under it. A tunnel that comes back on a
different address fails the first check for good, and only a restart, which
binds a new session to the new address, brings that profile back. As
[Planned restart](#planned-restart) describes, a restart takes **every**
profile off the network for the length of the stop and the boot, and a
tunnel that fails again at that boot leaves the profile `failed`, with
nothing loaded. After such a restart the fenced profile's torrents come back
**paused**: the fence's pause was saved in their resume data, and the boot
does not clear a saved pause, because it cannot tell an operator's pause from
the fence's. Resume them with
`POST /v1/profiles/acct_b/resume-all`, which also resumes any torrent you
had paused on purpose.

### The NAT-PMP lease margin

A `port_forward = "natpmp"` profile is reachable for as long as the gateway
keeps its mapping, and the mapping lapses when its lease ends unless a renewal
is answered first. The first renewal goes out at half the lease, counted from
before the last one was sent. A renewal gets a quarter of the lease left for
its whole exchange, TCP and then UDP (500 ms to 7.5 s), and TCP at most half
of that. When it fails, the next one follows after an eighth of the lease then
left (250 ms to 5 s). Each failure is one
`torrentd_profile_port_forward_failures_total{stage="renew"}`.

| Lease granted | First renewal | Renewals in a row that can fail | Gateway silence it outlasts |
| --- | --- | --- | --- |
| 60 s (Proton) | 30 s | 8 | 29.4 s |
| 40 s | 20 s | 7 | 19.4 s |
| 20 s | 10 s | 5 | 9.4 s |
| 10 s | 5 s | 4 | 4.4 s |
| 4 s | 2 s | 2 | 1.5 s |
| 2 s | 1 s | 0 | 0.5 s |

The last column is the one to plan with: from the first renewal to the last TCP
request sent before the lease ends. A gateway or tunnel silent for all of that
loses the mapping, however many attempts fall in between. It allows each
attempt to run up to 50 ms late. The column before it charges every failure
the whole exchange; against silence an attempt ends with TCP's half, so more of
them fit. What narrows the margin further:

- **Latency.** The last attempts before a lease ends, and every attempt on a
  lease of 4 s or less, wait 250 ms for each answer. A tunnel slower than
  that has fewer than the table says.
- **A failed rebind.** When the gateway answers with a new port and the
  session cannot listen on it, confirming that takes up to 5 s and putting the
  old port back up to 5 s more. The retry is timed from the new lease, so a
  lease under about 10 s can lapse meanwhile. Nothing listens on that port
  yet, so what is lost is the port.
- **UDP alone unanswered.** TCP is renewed and the UDP mapping runs on to the
  end of its own, earlier lease. The renewal is retried on that lease's
  timing; after it ends a failed one is retried on TCP's, and
  `torrentd_profile_port_forward_udp_mapped` stays 0 until a renewal maps UDP
  again.
- **The boot.** Between a profile's bring-up and the monitor's start its
  lease is renewed only before each later profile's bring-up. One that waits
  out a tunnel (up to 30 s) and then a gateway that answers on the last attempt
  (up to 31.5 s) can outlast a 60 s lease.

A lease of 1 s is not held between renewals: they are never less than a
second apart. Once a lease has lapsed, the attempts are up to 7.5 s long and
5 s apart until one is answered. A renewal waits for UDP no longer than half
the TCP lease it was granted, or 250 ms where less is left; one whose TCP answer
took longer than that lease waits for UDP as if it had none. The boot's
negotiation and `vpn check` end their own, longer wait (15.75 s) the same way: on
a 4 s lease they wait about 2 s for UDP, and a gateway slower than that is taken
to have mapped TCP alone. A lost mapping never pauses anything: it
stops new inbound peers, and a later renewal may be given another port.

`torrentd_profile_port_forward_up` reads 0 from a failed renewal, and at the
latest from 250 ms before the TCP lease ends, even while a renewal is waiting
for its answer. A profile whose tunnel is fenced is not renewed, and so reads
0 once its lease ends. `torrentd_profile_port_forward_udp_mapped` reads 0
whenever it does, so a UDP mapping missing on its own is the two reading 0 and
1, which `TorrentdPortForwardUdpUnmapped` fires on after 5 minutes.

A gateway that restarts has lost every mapping. The daemon tells by the
gateway's epoch, as RFC 6886 §3.6 says: one more than two seconds behind what
7/8 of the time since the last answer allows. That time runs from when the
last answer arrived to when the current request was first sent, so that an
answer seconds late is not read as a restart; a restart that such an answer
hides goes uncounted. The renewal that sees one has already asked for the
mapping again, as every renewal does, and counts one
`torrentd_profile_vpn_gateway_reboots_total`.

### Restoring from backup

Restore one backup set, taken as [Backing up](#backing-up) describes. Mixing
a `registry.db` from one set with a `pool.db` or stores from another leaves
claims, index rows and store files that disagree.

```bash
sudo systemctl stop torrentd
# Keep what was there until the restore is known good.
sudo mv /var/lib/torrentd /var/lib/torrentd.before-restore
sudo install -d -o torrentd -g torrentd -m0750 /var/lib/torrentd

src=/backup/torrentd/2026-10-01
sudo rsync -a "$src/registry.db" "$src/pool.db" "$src/resume" "$src/torrents" \
              "$src/library" /var/lib/torrentd/
# An offline backup may also hold registry.db-wal or pool.db-wal and -shm.
# Restore those with their databases, never on their own.
# The online/offline choices: the current ones, else the backup's.
for f in /var/lib/torrentd.before-restore/profile_state.json "$src/profile_state.json"; do
  if sudo test -f "$f"; then sudo cp "$f" /var/lib/torrentd/; break; fi
done
sudo chown -R torrentd:torrentd /var/lib/torrentd
sudo systemctl start torrentd
```

`$src/library` is the `[pool] library_dir` the backup copied. Where yours is
outside the state directory, the `mv` leaves it where it is: drop
`"$src/library"` from the copy, and restore it to its own path only if it was
lost with the state.

A restore keeps `profile_state.json`. It records which profiles you hold
offline now, not anything the databases depend on, so the copy from the
state directory being replaced wins over the backup's. The backup's is the
fallback, and only an offline backup holds one: the online method copies the
databases and stores alone. With neither, every profile boots online,
including one you meant to keep off the network. To hold one offline from the
first boot, write the file before starting, for example
`{"offline_all": false, "offline": ["acct_b"]}`, owned by `torrentd`.

Leave out the rest of the state directory, even when an offline backup holds
it. `wireguard-*.raised`, `openvpn-*.pid` and `openvpn-*.table` describe
tunnels of a run that is gone. `torrentd.lock` and `last_shutdown.json`
describe that run's process and its exit. `session_state-*.dat` is optional.

Once it is up:

1. **Read the boot's reconciliation.** Check
   `torrentd_profile_unloaded_registry_torrents`,
   `torrentd_boot_torrent_load_failures` and
   `torrentd_pool_index_profile_disagreements`, and the boot warnings that
   go with them. With the copy order of [Backing up](#backing-up), unloaded
   claims should be 0. Clear any there are as in
   [After a crash](#after-a-crash).
2. **Rescan.** The index describes the disk as it was when the backup was
   taken. Run `POST /v1/pool/scan` before any plan or drift check.
3. **Read the plans.** A plan applied after the backup appears in its
   earlier state. A plan the backup shows as `applying` was re-driven at
   boot. Each step re-checks its file against the index before it acts, so a
   step whose file is already gone or changed fails instead of acting twice.
   Expect such a plan to end `failed`, then read it and discard it. A trash
   directory left by a plan the backup never recorded has no plan to tie it
   to. Its contents are what that plan deleted. The next plan may repeat
   that plan's id, because the backup holds the id sequence as it stood, but
   not its directory: the directory is named by the id and the second the
   plan was created ([Archiving payload](#archiving-payload)).

What changed after the backup is lost. A torrent added since then is gone
from the stores, while its payload stays on disk, so add or adopt it again. A
torrent removed since then comes back.

### Moving to a new host

Paths are the thing to keep. `pool.db` stores absolute paths: each root's
path, each torrent's `source_path`, `fastresume_path` and
`declared_save_path`. It also stores every indexed file's
`(size, mtime, inode, device)`. Each torrent's resume data names its absolute
`save_path`.

**Before you start.** Install the new host as `running.md` §§1-4 and 7
describe: packages, binary, the `torrentd` user and sysctls. Create the
`torrentd` user **before** copying anything, so `rsync -a` run as root
maps ownership onto it by name. Keep its old uid if anything outside the
daemon refers to it by number, such as an NFS export, a backup job or a
host firewall rule.

**Copy.**

1. Stop the daemon on the old host, and disable it there:
   `sudo systemctl disable --now torrentd`. Two daemons seeding the same
   accounts from two hosts announce each passkey twice.
2. Copy, with the daemon stopped so the databases are consistent:

   ```bash
   # The state directory, without the records bound to the old host's boot.
   sudo rsync -aH --exclude='wireguard-*.raised' --exclude='openvpn-*' \
        --exclude=torrentd.lock /var/lib/torrentd/ new:/var/lib/torrentd/
   # Payload: every [pool] root, library_dir and default_save_path.
   sudo rsync -aH /data/torrents/ new:/data/torrents/
   # Configuration: the daemon's, and each vpn profile's tunnel config.
   sudo rsync -a /etc/torrentd/ new:/etc/torrentd/
   sudo rsync -a /etc/wireguard/ new:/etc/wireguard/
   # The installed unit, with its ReadWritePaths and capability lines.
   sudo rsync -a /etc/systemd/system/torrentd.service new:/etc/systemd/system/
   ```

   `-a` keeps mtimes, permissions and ownership. `-H` keeps hard links, so a
   payload shared between torrents is not copied twice. Copy an OpenVPN
   profile's config from wherever its `vpn_config` points.

**Rescan before anything compares.** Inode and device numbers never survive a
copy, so every claimed file now differs from its index row. A drift check
(`torrentd pool check` or `POST /v1/pool/drift-check`) run now marks every
claimed torrent `drifted`. Only a verification clears that, so the whole
library would have to be re-hashed. Run a scan first, which records the new
numbers:

```bash
sudo -u torrentd torrentd --config /etc/torrentd/torrentd.toml pool scan
sudo systemctl daemon-reload
sudo systemctl enable --now torrentd
```

If a drift check already ran, the drifted torrents need
`POST /v1/pool/verifications` with their info-hashes, at most 1000 to a
request. The request only queues the re-hashes and answers `202` at once; the
verify queue runs them `[pool] max_concurrent_verify` at a time, sharing
that bound with adoptions, `POST /v1/torrents/{ih}/recheck`, the first
checks of `.torrent`s added or found in `torrent_dir` with no resume file,
and the disk-error retry's checks, so sending the whole library in batches
does not start every check at once
([import.md §7](import.md#7-monitoring-the-queue)). Each re-hash disconnects
the torrent's peers until it ends. `torrentd_pool_verify_queue_depth` shows the backlog draining and
`torrentd_pool_verify_in_flight` the checks running. The queue is held in
memory, so after a restart send the requests again for what is still
`drifted`.

Then run the checks in [Planned restart](#planned-restart) and `running.md`
§9, and `torrentd vpn check --profile <id>` for each `vpn` profile.

`profile_state.json` is copied with the rest of the state directory, so a
profile held offline on the old host, or `offline_all`, stays offline on the
new one until you set it online.

**What does not carry over.**

- `wireguard-<iface>.raised` and `openvpn-<iface>.table` hold the old host's
  boot ID and are never believed on the new one. That is why they are
  excluded above. Each tunnel is raised fresh.
- `session_state-<profile>.dat` is optional. Without it, the DHT spends a few
  minutes bootstrapping.
- NAT-PMP ports are negotiated at each bring-up. A `natpmp` profile gets
  whatever port the gateway hands out, and announces it. One with
  `port_forward_mapping = "listen_port"` asks for its `listen_port` and
  refuses any other: it is disabled unless the gateway grants that port.

**If a path has to change.** Mount the disks at the old paths if you can, for
example with a bind mount, and list them in `ReadWritePaths`. List the bind
mount as a root in place of the directory it shows, never beside it: two roots
that reach the same files index them twice, and the copy no torrent claims
reads as an orphan that a delete plan would move into the trash. The daemon
refuses to start on two roots that alias one tree through a bind mount
(`[pool] roots alias the same files`). It cannot see through a FUSE union
view such as unRAID's `/mnt/user` (shfs) or a mergerfs pool, which has its own
device and inode numbers, so never list a union view beside one of its
branches (`/mnt/user/media` with `/mnt/disk3/media`): list the view, or the
branches, not both. A delete plan leaves out, and a delete step refuses, a
file that is a hard link to a claimed file, but neither catches an alias
through a union view: the view's device number never matches the branch's.
Nothing re-points stored paths. If a path changes anyway:

- **A `[pool] roots` entry.** The next scan drops the old root from the
  index, with every claim under it. It indexes the new path as a new root and
  matches torrents against it, and `adopted` torrents stay `adopted`. Their
  resume data still names the old `save_path`, though, so each one loads
  there, finds no files, and does not seed. Plans in the journal name the old
  paths too, and their steps fail.
- **`default_save_path`.** The same applies to the resume data of every
  torrent saved under it.
- **`library_dir`.** A rescan re-reads the library and records each torrent's
  new `source_path`.
- **The state directory.** Point `resume_dir`, `torrent_dir`,
  `registry_path` and `[pool] db_path` at the new place, and update
  `ReadWritePaths`. The files under it hold no path to themselves.
