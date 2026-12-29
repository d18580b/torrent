# Problem types

Every `4xx` and `5xx` response from the `/v1` API is an [RFC 9457] problem
document, `application/problem+json`:

```json
{
  "type": "https://github.com/d18580b/torrent/blob/master/docs/api/problems.md#profile-unavailable",
  "title": "The profile is unavailable",
  "status": 409,
  "detail": "profile vpn_down: the VPN monitor fenced it after its tunnel failed. Once the tunnel is back, set the profile online to lift the fence.",
  "profile_status": "vpn_down"
}
```

- **`type`** identifies the failure. It is stable for the life of `/v1`, and it
  resolves to the heading for it below. Branch on `type`, never on `detail`.
- **`title`** is a short, fixed summary of the type.
- **`status`** repeats the HTTP status.
- **`detail`** explains this occurrence, in prose meant for an operator. Its
  wording may change.
- **Extension members** such as `profile_status` are listed under the type
  that carries them.

The published document narrows each response's `type` to the values that
operation can produce, so a generated client knows exactly which failures to
expect from each call.

Every problem a handler or the framework's validation returns also carries
`X-Request-Id`. The daemon's trace line for the response carries it; quote
it when reporting a failure.

## Failures the framework reports

A few failures are detected before any handler runs, and are reported with
`"type": "about:blank"`. RFC 9457 defines that value as meaning the HTTP status
says everything there is to say:

| Status | When |
| --- | --- |
| `400` | A path parameter, a query parameter or a JSON body that does not parse, or a request body that did not arrive whole: the client closed the connection mid-message, its stream was reset, or it sent less than its `Content-Length` declared. Adopting (`POST /v1/pool/adoptions`), creating a plan (`POST /v1/pool/plans`) and applying one refuse such a body before anything is started, even where what did arrive would parse. |
| `401` | No bearer token, or one that is unknown, expired or revoked. `WWW-Authenticate: Bearer` accompanies it. |
| `403` | A daemon without `[auth]` refused a request a browser sent on another site's behalf: a `Host` that is not loopback or in `allowed_hosts`, or a state change whose `Sec-Fetch-Site`, `Origin` or `Content-Type` marks it cross-site. See [the README](README.md#authentication). |
| `404` | No route matches the path. |
| `405` | The route exists, but not for this method. |
| `408` | An operation that takes a body did not receive it and answer within its deadline (30 seconds, or 300 for `POST /v1/torrents`). Effects already started are not undone: an add may still complete, and a pool verification's rechecks may still start. Adopting (`POST /v1/pool/adoptions`), creating a plan (`POST /v1/pool/plans`) and applying one put no deadline on their work: their 30 seconds bound only the body's arrival, so their `408` means the body stalled and nothing was started. |
| `413` | The request body is over the operation's limit (64 KiB, or 96 MiB for `POST /v1/torrents`). |
| `415` | A body whose `Content-Type` is not `application/json`, or, for `POST /v1/oidc/backchannel-logout`, not `application/x-www-form-urlencoded`. |
| `422` | A JSON body of the wrong shape: a missing field, an unknown field, or a value of the wrong type. |

A `400` or `422` for input that does not match its schema also carries an
`errors` member, `[{ "pointer": …, "detail": … }]`, which the document
declares. Each `pointer` is an RFC 6901 JSON Pointer into the input the
`detail` names (the body, or the query or path parameters), such as `/limit`;
unlike [`validation-failed`](#validation-failed)'s, it has no `#/query/`
prefix.

A body that parses but breaks a documented constraint, such as a value out of
range, is a [`validation-failed`](#validation-failed) instead, which says which
constraint and where.

## `insufficient-scope`

**403.** The credential is valid, but it was not issued the scope this
operation needs. The response carries
`WWW-Authenticate: Bearer error="insufficient_scope"`, per RFC 6750 §3.1.
Every operation names its scope in its `security` requirement:

- **`read`** covers every safe operation.
- **`write`** covers every operation that changes state, and implies `read`.
- **`metrics`** covers `GET /metrics` and nothing else.

A session token from the operator password carries `read` and `write`, and one
from an OpenID Connect sign-in what the person's roles map to. A static token
carries whatever the config grants it.

## `auth-not-configured`

**409**, from `POST /v1/sessions`. The daemon runs with
`allow_unauthenticated = true` and no `[auth]`, so there is no password to
check and no session to create. Every operation already admits the request
without a credential.

## `invalid-credentials`

**401**, from `POST /v1/sessions`. The password is wrong. Nothing more is
said.

## `login-throttled`

**429**, from `POST /v1/sessions`. There are two causes: too many failed
attempts from this client, or a spent daemon-wide budget for the memory-hard
password hash. Either way, wait before trying again.

Also from `POST /v1/oidc/authorizations` and
`POST /v1/oidc/device-authorizations`, when this client, or everyone together,
began too many sign-ins without finishing them. The two throttles are
separate: neither counts against the other.

The wait is sent twice: in `Retry-After`, and in the `retry_after_secs`
extension member.

## `password-sign-in-disabled`

**403**, from `POST /v1/sessions`. The daemon runs with
`[auth] password_sign_in = false`, so no password is accepted, the right one
included. Sign in with the provider `GET /v1/sign-in` names.

## `oidc-not-configured`

**409**, from the operations under `/v1/oidc` that sign in. The daemon has no
`[auth.oidc]`. `GET /v1/sign-in` says which ways to sign in are on.

## `device-sign-in-unsupported`

**409**, from `POST /v1/oidc/device-authorizations`. The provider's discovery
document names no device authorization endpoint. Sign in with a browser, or
use a static token.

## `identity-provider-unavailable`

**503**, from the operations under `/v1/oidc` that sign in. The daemon could
not reach the provider, or the provider's answer was not usable: it refused
the daemon's own client, for instance, or its discovery document names
another issuer. The daemon's log has the cause. Sessions already issued and
static tokens keep working. A device sign-in under way survives this, and may
be asked for again; a browser one has to begin again.

## `sign-in-pending`

**409**, from `POST /v1/oidc/sessions` with `"kind": "device"`. The person has
not finished at the provider's page. Ask again after `retry_after_secs`, an
extension member. Asking sooner is answered the same without asking the
provider.

## `sign-in-not-found`

**404**, from `POST /v1/oidc/sessions`. No such sign-in is under way: it was
never begun, it was already finished or tried, it ran out of time, or the
daemon restarted. Begin another.

## `oidc-sign-in-refused`

**403**, from `POST /v1/oidc/sessions`. The provider refused the sign-in, the
person declined it, the redirect's `state` was not this sign-in's, or the ID
token failed a check: its signature, algorithm, issuer, audience, lifetime or
nonce. The daemon's log says which. Begin another.

## `no-mapped-role`

**403**, from `POST /v1/oidc/sessions`. The provider vouched for the person,
but none of their roles is in `[auth.oidc] roles`, or the ID token's roles
claim is missing or not an array of strings. The daemon's log says which, with
the person's `sub`. The operator maps a role, or the provider assigns one.

## `backchannel-logout-not-configured`

**409**, from `POST /v1/oidc/backchannel-logout`. The daemon has no
`[auth.oidc]`, or its `backchannel_logout` is not `true`.

## `logout-token-refused`

**400**, from `POST /v1/oidc/backchannel-logout`. The logout token is not a
valid one from the configured provider, or the provider's keys could not be
fetched to check it. No session was ended. `detail` and the daemon's log say
why.

## `not-a-session`

**409**, from `DELETE /v1/sessions/current`. The presented credential is a
static token, or the daemon runs without authentication. Only a session token
can be revoked here. To revoke a static token, remove it from the config and
restart the daemon. `[auth]` is read once, at startup: `SIGHUP` and
`POST /v1/config/reload` log the change as needing a restart and leave the
removed token working until then.

## `validation-failed`

**422.** The body or query parsed, but it breaks a constraint the document
declares, such as a `limit` outside `1..=1000` or a priority above 7.

`errors` lists every violation as `{ "pointer": …, "detail": … }`:

- A body member's `pointer` is an RFC 6901 JSON Pointer.
- A query parameter's `pointer` is `#/query/<name>`.

`detail` names the first violation and counts the rest.

## `invalid-cursor`

**400.** The `cursor` is not one this listing issued. It may be garbled, or it
may belong to a different listing. Start again without a cursor. A bad cursor
is never silently treated as the first page.

## `torrent-not-found`

**404.** No torrent with this infohash is assigned to any profile.

The operations that act through the torrent's session — `pause`, `resume`,
`recheck`, `reannounce`, `start`, `upload-limit`, `files`, a file's `priority`, and
`trackers` — also answer this for a torrent that is assigned but not loaded in
a session: one still being added, or one the boot left unloaded.
`GET /v1/torrents` and `GET /v1/torrents/{infohash}` still list such a
torrent, with phase `unknown`.

## `file-not-found`

**404**, from `PUT /v1/torrents/{infohash}/files/{index}/priority`. The torrent
has no file at this index.

## `profile-not-found`

**404.** No profile with this `profile_id` is configured.

## `root-not-found`

**404.** The pool has no managed root with this `root_id`.

## `plan-not-found`

**404.** The pool has no plan with this id.

## `pool-not-configured`

**404**, from every `/v1/pool` operation. The daemon has no `[pool]` section.
`GET /v1/server` reports this up front as `pool.configured`.

## `mutations-disabled`

**403.** The operation would change payload on disk, and `[pool]
allow_mutations` is off. `GET /v1/server` reports the switch as
`pool.allow_mutations`. It gates three things:

- creating a mutation plan
- applying a mutation plan
- `DELETE /v1/torrents/{infohash}?delete_files=true`, except for a torrent in
  its profile's `download_dir`: what the daemon downloaded, it may remove

## `downloads-not-allowed`

**403**, from `POST /v1/torrents` with `download`. The profile names no
`download_dir`, so it never downloads. Nothing was added.

## `download-dir-unavailable`

**409**, from `POST /v1/torrents` with `download`. The profile's `download_dir`
is missing, does not answer, or lacks the `.torrentd-download-dir` marker file
the operator creates in it: most likely its disk is not mounted. Nothing was
added. Mount the disk, or create the marker if the directory is new, and retry;
the daemon looks again every two seconds.

## `download-overlap`

**409**, from `POST /v1/torrents` with `download`. The download would write
over a file that is not its own, or that cannot be shown to be. Nothing was
added. `detail` names the torrent or the file:

- another torrent has a file at the same path, whether it seeds, downloads, or
  is on record and not loaded;
- a magnet that has no metadata yet has the directory: its files may be
  anything in it. A magnet being added needs a directory with no other
  torrent's file in it for the same reason;
- something is there already that is not a plain file with one name (a
  symlink, a hard link, a directory), or that the pool index has a torrent
  claiming, or the pool index could not be read to tell;
- the `save_path` of a magnet that has no metadata yet holds more than 100,000
  entries, files and directories together, which is as many as are looked
  through. Give it a directory of its own;
- where another torrent keeps its files cannot be told: no session holds it and
  no save path is recorded for it, or its session could not be asked. Retry
  once it is loaded or removed.

Give the download another `save_path` inside the `download_dir`, or remove the
torrent that has the files.

## `not-a-download`

**409**, from `POST /v1/torrents/{infohash}/start`. The torrent was not added
with `download`, or its download has completed; its `download` is `null`. A
torrent cannot be made a download after it was added: remove it and add it
again.

## `profile-unavailable`

**409.** The profile cannot take this request. The `profile_status` extension
member says why:

- **`failed`**: the profile never came up at boot, so its torrents are not
  loaded.
- **`vpn_down`**: the VPN monitor fenced the profile after its tunnel failed.
  It stays fenced until the operator sets it online
  (`PATCH /v1/profiles/{profile_id}` with `{"state": "online"}`) and its
  tunnel passes the check that request runs; nothing else un-quarantines it.
  That request answers this problem too, when the tunnel still fails, and
  [`kill-switch-not-in-force`](#kill-switch-not-in-force) while the kill
  switch is not in force.
- **`offline`**: the operator set the profile offline, or every profile with
  `POST /v1/profiles/offline-all`. Adds, adoptions and resumes are refused
  until it is set online.

## `kill-switch-not-in-force`

**409**, from `PATCH /v1/profiles/{profile_id}` with `{"state": "online"}` on a
fenced (`vpn_down`) profile, where `network_kill_switch` is on. The kill
switch's watch has every vpn profile fenced, because a check found its
nftables table gone or changed, or because too many checks in a row could not
run, and no check has found the table in force since. Lifting the fence then
would put the profile back on the network with nothing confining its egress,
so the profile stays fenced and its state is unchanged; the tunnel is not
checked. The watch installs the table again on its own: a check that finds it
still gone or changed reinstalls it, the next check after a failed reinstall,
then 2, 4 and 8 checks on, then every 10 checks (five minutes) for as long as
it stays lost, counting only checks `nft` can run. When a reinstall does not
take, fix what removes the table or what makes the reinstall fail (the error
log names it), restore the table yourself, or restart the daemon, which
installs it again; fix whatever keeps `nft` from running. Retry once a check
finds the table in force, which the daemon logs as lifting the fence it put on
the vpn profiles: from then on the request checks the tunnel and lifts the
fence as before.

## `torrent-exists`

**409**, from `POST /v1/torrents`. A torrent with this infohash is already
assigned, to this profile or another. An infohash belongs to exactly one
profile. An assignment registry that cannot be written — a full or read-only
state directory, say — is not a duplicate and answers
[`internal`](#internal) instead: nothing was added, so retry the add.

## `torrent-adding`

**409**, from `DELETE /v1/torrents/{infohash}`. The torrent is still being
added to its session. It is listed by `GET /v1/torrents` from the start, with
phase `unknown`, so its appearing there is not the signal: retry once it lists
a phase other than `unknown`.

## `payload-shared`

**409**, from `DELETE /v1/torrents/{infohash}?delete_files=true`. The pool
index has another torrent claiming some of this torrent's files — a
cross-seed of the same payload, or a conflict — so deleting them would delete
that torrent's payload too. `detail` names the first. Retry without
`delete_files` to remove the torrent alone.

For a torrent in its profile's `download_dir` it is another torrent having one
of its files, or one whose files cannot be told, as
[`download-overlap`](#download-overlap) describes.

## `payload-untrashable`

**409**, from `DELETE /v1/torrents/{infohash}?delete_files=true`. The payload
goes to the trash, never away, and this one cannot be shown safe to move
there. `detail` names the first file and which of these failed:

- it lies outside every managed root, so there is no trash to move it to;
- the pool index does not record it, or does not record this torrent
  claiming it, so the co-claimant check cannot see it;
- it changed since the scan that indexed it (size or mtime; a reboot or
  remount that renumbered its inode or device does not count).

Nothing was changed: the torrent is still in its session. Rescan
(`POST /v1/pool/scan`) and retry, or retry without `delete_files` to remove
the torrent alone and deal with the files by hand.

For a torrent in its profile's `download_dir`, which needs no index, it means
that a file is a symlink, not a regular file, or reached through one, or that
the directory is missing or not marked.

It is also the answer for a torrent the boot left unloaded: no session holds
it, so nothing can reach its payload. Nothing was changed; retry without
`delete_files` to clear its assignment, which is refused in turn with
[`torrent-unloaded`](#torrent-unloaded) while its resume file or `.torrent` is
still in its profile's stores.

## `torrent-unloaded`

**409**, from a plain `DELETE /v1/torrents/{infohash}` (no `delete_files`).
The boot left the torrent unloaded, and its profile's stores still hold its
resume file or `.torrent`, which `detail` names. Those files are what the next
boot loads it from, and for a torrent not adopted from the pool the only copy
of its metadata, so nothing was changed. An adoption the pool index records
`drifted` with no resume file is the exception: no boot loads it, so its
`.torrent` does not refuse the delete, which clears it so it can be adopted
again.

A boot leaves a torrent unloaded this way when its add failed, such as a save
path on a disk not mounted yet or a resume file libtorrent refused, or when
its trackers fall outside the profile's `allowed_tracker_urls`. The boot logs
a warning naming the torrent (`resume add failed` or `torrent-dir add failed`
for a failed add), and `torrentd_boot_torrent_load_failures` counts the
failed adds. Fix the cause and restart the
daemon, and the torrent loads. To retire it anyway, move the named files out
of the profile's resume and torrent directories and retry the delete; with
nothing left behind the claim, the delete clears it.

## `metadata-pending`

**409.** The torrent was added from a magnet URI and has not received its
metadata yet, so it has no file list, and a download waiting for its files to
be chosen cannot be started. Retry once `name` appears on the torrent.

## `path-not-confined`

**422**, from `POST /v1/torrents`. A path in the request is outside the
directories the daemon may use:

- A `server_path` source must lie inside the daemon's `.torrent` store, the
  pool's library, or a managed root.
- A `save_path` must lie inside `default_save_path` or a managed root.
- With `download`, a `save_path` must be an absolute path inside the profile's
  `download_dir`, with no `..`, and a magnet's must be a directory below it.
  No file of the torrent may lie outside the `download_dir`, through a symlink
  included, or be the marker file or in the trash the daemon keeps there.

The detail never says whether the path exists.

## `invalid-metainfo`

**422**, from `POST /v1/torrents`. The magnet URI or `.torrent` could not be
parsed, or the `.torrent` could not be read.

## `tracker-not-allowed`

**422**, from `POST /v1/torrents`. The profile sets `allowed_tracker_domains`,
and the torrent announces to a tracker outside them — a `.torrent`'s announce
list and a magnet's `tr=` parameters are both read — to one under none of the
profile's `allowed_tracker_urls` (another account's passkey on the same
tracker), or to no tracker at all; the `detail` says which. Every tracker must
be allowed, not just one. This guards against announcing one account's
passkey from another account's profile. `POST
/v1/pool/adoptions` refuses such a torrent the same way, in its `refused`
list.

## `plan-refused`

**409**, from `POST /v1/pool/plans`. The planner refused the request, and
`detail` says why. For example, the destination is already occupied, or the
torrent is not in the index.

## `plan-applying`

**409**, from `DELETE /v1/pool/plans/{plan_id}`. The plan is `applying`, and
nothing was deleted: an apply is running it now, or a crash left it and the
next boot re-drives it. Either way it ends `applied`, or `failed` when a step
fails or the re-drive refuses it, and can then be discarded.

## `plan-not-draft`

**409**, from `POST /v1/pool/plans/{plan_id}/apply`. The plan cannot be
applied in its current status: it is `applying` (another request claimed it
first), `applied` or `cancelled`.

A `draft` plan can be applied. So can a `failed` one: re-applying it retries
the steps that did not complete, unless a step is still `in_progress`. That
plan is accepted here but refused on every apply with
[`apply-failed`](#apply-failed).

It is also the answer to an apply that ran but whose end the index refused to
record: the write marking the plan `failed` or `applied` was refused, so the
plan is still `applying`, and `detail` names the refusal. The next boot
re-drives the plan where every step's outcome was recorded. A relocate step
still `in_progress` it first settles by where the payload is, so that plan
can still end `applied`; it parks the plan `failed` where a delete step is
still `in_progress`, or a relocate it cannot settle, such as one whose payload
is not whole in exactly one of its source and its destination.

## `apply-failed`

**409**, from `POST /v1/pool/plans/{plan_id}/apply`. The plan could not be
run at all, for example because the index could not be locked. `detail` names
the failure.

It is also the answer, on every apply, for a `failed` plan with a step still
`in_progress`: that step's outcome is unknown, because a run died mid-batch, a
move's wait was cut off, or the index refused the write recording the outcome
in a run that did not die, and nothing marks it resolved. Applying it again
never succeeds. Inspect the step's `src` (and `dst` for a move), rescan, then
discard the plan and build a new one.

A run that starts and then stops, on a failing step or because the index
refused to record a batch's outcomes, is **not** this problem. It answers `200` with an `ApplyOutcome` whose `status` is `failed`, and the
plan's steps show how far it got. Apply it again to retry, unless a step is
still `in_progress`, as above. The exception is a run whose end the index
refuses to record too, which answers
[`plan-not-draft`](#plan-not-draft) (see there).

## `confirm-token-required`

**422**, from `POST /v1/pool/plans/{plan_id}/apply`. The plan deletes data, so
it applies only when `confirm_token` repeats the token
`GET /v1/pool/plans/{plan_id}` currently reports for it.

## `confirm-token-mismatch`

**422**, from `POST /v1/pool/plans/{plan_id}/apply`. The `confirm_token` is not
this plan's current token. A token is derived from the plan's id, its steps,
and the pool index's generation, which every rescan advances. So a token read
before a rescan no longer matches, even for the same plan, and that is the
usual cause; a token from another plan never matches. Re-read the plan with
`GET /v1/pool/plans/{plan_id}`, check that its steps are still the ones to
apply, and re-send its fresh token.

## `delete-unconfirmed`

**422**, from `DELETE /v1/torrents/{infohash}?delete_files=true`. Deleting a
torrent's payload needs `confirm` set to the same infohash as the path, and it
was absent or named another torrent. Check that this is the torrent whose
files should go, then re-send with `confirm={infohash}`.

## `reload-pending`

**409**, from `POST /v1/config/reload`. A reload is already queued and has not
run yet. The queue, which `SIGHUP` shares, holds one reload, and the queued one
will read the same file. A request made once it has started is queued.

## `reload-unavailable`

**503**, from `POST /v1/config/reload`. The reload task is not running.

## `too-many-event-streams`

**503**, from `GET /v1/events`. 64 event streams are already open on this
daemon, and each holds its slot for as long as its client keeps it. Close a
stream you no longer read, or retry in a few seconds.

## `internal`

**500.** Something failed inside the daemon, most often the torrent engine,
the pool index or the assignment registry. `detail` says what was being
attempted. The cause is logged at `ERROR`, just before the trace line for the response, which carries its
`X-Request-Id`.

[RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457
