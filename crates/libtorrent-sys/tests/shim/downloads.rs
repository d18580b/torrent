//! The per-torrent download opt-in: what an `lt_add_torrent_*_download` add
//! may do, what every other add still may not, and the counters that tell.

use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;

use super::*;

const FORBIDDEN: u32 = LT_TF_AUTO_MANAGED
    | LT_TF_SHARE_MODE
    | LT_TF_SUPER_SEEDING
    | LT_TF_SEQUENTIAL_DOWNLOAD
    | LT_TF_STOP_WHEN_READY;

const PIECE_LEN: usize = 16 * 1024;
const PIECES: usize = 8;
const LEN: usize = PIECE_LEN * PIECES;
/// SHA-1 of one piece, `PIECE_LEN` bytes of `Z`.
const PIECE_SHA1: &str = "3e039b4b6cdd54fbe4c4259157894de80305c199";

fn payload() -> Vec<u8> {
    vec![b'Z'; LEN]
}

/// A trackerless single-file `.torrent` for [`payload`], with real hashes.
/// `name` also makes the info-hash, so two torrents in one test differ.
fn payload_torrent(name: &str) -> Vec<u8> {
    let sha1: Vec<u8> = (0..20)
        .map(|i| u8::from_str_radix(&PIECE_SHA1[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let mut out = format!(
        "d4:infod6:lengthi{LEN}e4:name{}:{name}12:piece lengthi{PIECE_LEN}e6:pieces{}:",
        name.len(),
        PIECES * 20
    )
    .into_bytes();
    for _ in 0..PIECES {
        out.extend_from_slice(&sha1);
    }
    out.extend_from_slice(b"ee");
    out
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("shim-dl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn c_path(&self) -> CString {
        CString::new(self.0.to_str().unwrap()).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn v1_hash(torrent: &[u8]) -> [u8; 20] {
    let mut hashes: lt_info_hashes = unsafe { std::mem::zeroed() };
    let mut err = [0 as c_char; 512];
    let rc = unsafe {
        lt_torrent_info_hashes(
            torrent.as_ptr(),
            torrent.len(),
            &mut hashes,
            err.as_mut_ptr(),
            512,
        )
    };
    assert_eq!(rc, LT_OK as i32, "{}", c_buf(&err));
    hashes.v1
}

/// Add a `.torrent`, with the opt-in or without it: the id, or the error.
fn add(
    s: *mut lt_session,
    torrent: &[u8],
    dir: &Scratch,
    flags: u32,
    download: bool,
) -> Result<lt_handle, String> {
    let save = dir.c_path();
    let mut ih = [0u8; 20];
    let mut err = [0 as c_char; 512];
    let f = if download {
        lt_add_torrent_file_download
    } else {
        lt_add_torrent_file
    };
    let h = unsafe {
        f(
            s,
            torrent.as_ptr(),
            torrent.len(),
            save.as_ptr(),
            flags,
            ptr::null(),
            ptr::null(),
            0,
            ih.as_mut_ptr(),
            err.as_mut_ptr(),
            512,
        )
    };
    if h == 0 {
        return Err(c_buf(&err));
    }
    assert_eq!(ih, v1_hash(torrent));
    Ok(h)
}

fn add_resume(
    s: *mut lt_session,
    resume: &[u8],
    torrent: &[u8],
    dir: &Scratch,
    flags_set: u32,
    download: bool,
) -> Result<lt_handle, String> {
    let save = dir.c_path();
    let mut ih = [0u8; 20];
    let mut err = [0 as c_char; 512];
    let f = if download {
        lt_add_torrent_resume_download
    } else {
        lt_add_torrent_resume_ex
    };
    let h = unsafe {
        f(
            s,
            resume.as_ptr(),
            resume.len(),
            torrent.as_ptr(),
            torrent.len(),
            save.as_ptr(),
            flags_set,
            0,
            ih.as_mut_ptr(),
            err.as_mut_ptr(),
            512,
        )
    };
    if h == 0 {
        Err(c_buf(&err))
    } else {
        Ok(h)
    }
}

/// `h`'s status, read now rather than when it next changes.
fn status_of(s: *mut lt_session, h: lt_handle) -> lt_torrent_status_view {
    let mut list: lt_status_list = unsafe { std::mem::zeroed() };
    let mut err = [0 as c_char; 512];
    let rc = unsafe { lt_torrent_statuses(s, &mut list, err.as_mut_ptr(), 512) };
    assert_eq!(rc, LT_OK as i32, "{}", c_buf(&err));
    assert!(!list.statuses.is_null(), "the session holds a torrent");
    let views = unsafe { std::slice::from_raw_parts(list.statuses, list.count) };
    let view = views.iter().find(|v| v.handle == h).copied();
    unsafe { lt_status_list_free(&mut list) };
    view.expect("the session holds the torrent")
}

fn flags_of(s: *mut lt_session, h: lt_handle) -> u32 {
    status_of(s, h).flags
}

fn apply_settings(s: *mut lt_session, json: &str) {
    let json = CString::new(json).unwrap();
    let mut err = [0 as c_char; 512];
    let rc = unsafe { lt_session_apply_settings(s, json.as_ptr(), err.as_mut_ptr(), 512) };
    assert_eq!(rc, LT_OK as i32, "{}", c_buf(&err));
}

/// Keep a connection neither side wants data from: a torrent in upload mode
/// and a seed would otherwise drop it, and a test that shows nothing is
/// downloaded would show it of a torrent with no peer.
fn keep_idle_connections(s: *mut lt_session) {
    apply_settings(s, r#"{"close_redundant_connections":false}"#);
}

fn counters(s: *mut lt_session, h: lt_handle) -> lt_download_counters {
    let mut c: lt_download_counters = unsafe { std::mem::zeroed() };
    let mut err = [0 as c_char; 512];
    let rc = unsafe { lt_torrent_download_counters(s, h, &mut c, err.as_mut_ptr(), 512) };
    assert_eq!(rc, LT_OK as i32, "{}", c_buf(&err));
    c
}

/// The torrent may download: out of upload mode and seed mode, and with none
/// of the flags no add may carry.
fn assert_downloads(s: *mut lt_session, h: lt_handle) {
    let flags = flags_of(s, h);
    let off = LT_TF_UPLOAD_MODE | LT_TF_SEED_MODE | FORBIDDEN;
    assert_eq!(flags & off, 0, "flags={flags:#x}");
}

fn assert_never_downloads(s: *mut lt_session, h: lt_handle) {
    let flags = flags_of(s, h);
    assert_ne!(flags & LT_TF_UPLOAD_MODE, 0, "flags={flags:#x}");
    assert_eq!(flags & FORBIDDEN, 0, "flags={flags:#x}");
}

/// The port a listen alert names.
fn listen_port(u: &lt_alert_union) -> Option<u16> {
    if u.kind != lt_alert_kind_LT_ALERT_LISTEN_SUCCEEDED {
        return None;
    }
    let endpoint = unsafe { u.payload.listen_succeeded.endpoint };
    let text = sized_c_str(endpoint.ptr, endpoint.len);
    let port = text.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
    port.filter(|p| *p != 0)
}

/// A session seeding `names`' complete, checked payloads, and its TCP port.
fn seeder(names: &[&str], dir: &Scratch) -> (*mut lt_session, u16) {
    let s = make_session();
    let port = seed_from(s, names, dir);
    (s, port)
}

/// Seed `names`' payloads from `s`, whose alerts nothing has read yet, and
/// wait until they are checked: `s`'s TCP port, which libtorrent names first.
fn seed_from(s: *mut lt_session, names: &[&str], dir: &Scratch) -> u16 {
    keep_idle_connections(s);
    for name in names {
        std::fs::write(dir.0.join(name), payload()).unwrap();
        add(s, &payload_torrent(name), dir, 0, false).unwrap();
    }
    let (mut port, mut checked) = (None, 0);
    wait_for(s, |u| {
        port = port.or_else(|| listen_port(u));
        if u.kind == lt_alert_kind_LT_ALERT_TORRENT_CHECKED {
            checked += 1;
        }
        (port.is_some() && checked == names.len()).then_some(())
    })
    .expect("the seeder listens and has checked its payloads");
    port.unwrap()
}

/// Dial the seeder from `h` until `done`, for up to 20 seconds. Whether it
/// came to hold.
///
/// Over TCP alone. libtorrent tries uTP first, at the port it was given, but
/// the system picked that port for the seeder's TCP socket: where another
/// socket holds it for UDP, the seeder's uTP listens on a later port, and the
/// dial waits on that other socket for longer than these 20 seconds.
fn pump(s: *mut lt_session, h: lt_handle, port: u16, done: impl Fn() -> bool) -> bool {
    apply_settings(s, r#"{"enable_outgoing_utp":false}"#);
    let ip = CString::new("127.0.0.1").unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        let rc = unsafe { lt_test_connect_peer(s, h, ip.as_ptr(), port) };
        assert_eq!(rc, LT_OK as i32);
        std::thread::sleep(Duration::from_millis(100));
    }
    done()
}

/// [`pump`] reaches a seeder whose port another socket holds for UDP.
#[test]
fn a_seeder_whose_udp_port_is_taken_is_still_reached() {
    let seed_dir = Scratch::new("taken-seed");
    let dir = Scratch::new("taken");
    let (_taken, seed, port) = loop {
        let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wanted = taken.local_addr().unwrap().port();
        let settings = NO_NET.replace("127.0.0.1:0", &format!("127.0.0.1:{wanted}"));
        let settings = CString::new(settings).unwrap();
        let seed = unsafe { lt_session_create(settings.as_ptr(), ptr::null_mut(), 0) };
        assert!(!seed.is_null(), "session create failed");
        let port = seed_from(seed, &["p"], &seed_dir);
        if port == wanted {
            break (taken, seed, port);
        }
        // The port was taken for TCP too, so the seeder listens on another.
        unsafe { lt_session_destroy(seed) };
    };
    let s = make_session();
    let h = add(s, &payload_torrent("p"), &dir, 0, true).unwrap();
    let finished = pump(s, h, port, || counters(s, h).total_done == LEN as u64);
    assert!(finished, "{:?}", counters(s, h));
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };
}

/// Beside a willing seeder, with the same flags from the caller, the opted-in
/// torrent takes the whole payload, and the one without the opt-in takes
/// nothing and creates no file.
#[test]
fn only_the_torrent_that_opted_in_downloads() {
    let names = ["opted", "library"];
    let seed_dir = Scratch::new("two-seed");
    let dir = Scratch::new("two");
    let (seed, port) = seeder(&names, &seed_dir);
    let s = make_session();
    keep_idle_connections(s);

    // Neither of the bits an opted-in add would stop for.
    let all = !(LT_TF_PAUSED | LT_TF_UPLOAD_MODE);
    let opted = add(s, &payload_torrent("opted"), &dir, all, true).unwrap();
    assert_downloads(s, opted);
    let library = add(s, &payload_torrent("library"), &dir, all, false).unwrap();
    assert_never_downloads(s, library);

    let before = counters(s, opted);
    assert_eq!(before.total_wanted, LEN as u64);
    assert_eq!(before.total_payload_download, 0);

    let finished = pump(s, opted, port, || {
        counters(s, opted).total_wanted_done == LEN as u64
    });
    let c = counters(s, opted);
    assert!(
        finished,
        "the download finished: {} of {LEN}",
        c.total_wanted_done
    );
    assert_eq!(c.total_done, LEN as u64);
    assert!(c.total_payload_download >= LEN as u64);
    assert!(c.total_download >= c.total_payload_download);
    assert_eq!(c.failed_bytes, 0);
    // libtorrent folds what it received into the lifetime total once a second.
    let totalled = pump(s, opted, port, || {
        counters(s, opted).all_time_download >= LEN as u64
    });
    assert!(totalled, "{}", counters(s, opted).all_time_download);

    // Connected to the same seeder for five seconds, the other took nothing.
    let connected = pump(s, library, port, || status_of(s, library).num_seeds >= 1);
    assert!(connected, "the library torrent reaches the seeder");
    let until = Instant::now() + Duration::from_secs(5);
    pump(s, library, port, || Instant::now() > until);
    assert_eq!(counters(s, library).total_payload_download, 0);
    assert_eq!(counters(s, library).total_done, 0);
    assert!(!dir.0.join("library").exists());

    // Written out by the session's shutdown at the latest.
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };
    assert!(std::fs::read(dir.0.join("opted")).unwrap() == payload());
}

/// The setter stops an opted-in torrent before it took anything, and lets it
/// download once enabled again.
#[test]
fn the_setter_stops_and_restarts_a_download() {
    let seed_dir = Scratch::new("set-seed");
    let dir = Scratch::new("set");
    let (seed, port) = seeder(&["p"], &seed_dir);
    let s = make_session();
    keep_idle_connections(s);
    let h = add(s, &payload_torrent("p"), &dir, LT_TF_PAUSED, true).unwrap();
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 0) }, LT_OK as i32);
    assert_never_downloads(s, h);
    assert_eq!(unsafe { lt_torrent_resume(s, h) }, LT_OK as i32);
    assert!(pump(s, h, port, || status_of(s, h).num_seeds >= 1));
    let until = Instant::now() + Duration::from_secs(5);
    pump(s, h, port, || Instant::now() > until);
    assert_eq!(counters(s, h).total_payload_download, 0);

    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_OK as i32);
    assert_downloads(s, h);
    assert!(pump(s, h, port, || counters(s, h).total_done == LEN as u64));
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };
}

/// A torrent added without the opt-in has no way to it: not by the setter, not
/// by adding it again with the opt-in.
#[test]
fn a_torrent_added_without_the_opt_in_never_gains_it() {
    let dir = Scratch::new("gain");
    let s = make_session();
    let torrent = payload_torrent("p");
    let resume = resume_for(&v1_hash(&torrent), false);
    let h = add(s, &torrent, &dir, LT_TF_PAUSED, false).unwrap();
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    assert!(add(s, &torrent, &dir, LT_TF_PAUSED, true).is_err());
    assert!(add_resume(s, &resume, &torrent, &dir, LT_TF_PAUSED, true).is_err());
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    assert_never_downloads(s, h);
    // Disabling is always allowed, and grants nothing.
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 0) }, LT_OK as i32);
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    assert_never_downloads(s, h);

    for bad in [0, 999_999] {
        for enable in [0, 1] {
            let rc = unsafe { lt_torrent_set_download(s, bad, enable) };
            assert_eq!(rc, LT_ERR, "handle {bad}, enable {enable}");
        }
    }
    let rc = unsafe { lt_torrent_set_download(ptr::null_mut(), 1, 0) };
    assert_eq!(rc, LT_ERR);
    unsafe { lt_session_destroy(s) };
}

/// `lt_torrent_enforce_no_download` ends the opt-in for good, and so does a
/// removal: the same torrent added again without it starts without it.
#[test]
fn enforcing_the_invariant_or_removing_the_torrent_ends_the_opt_in() {
    let dir = Scratch::new("end");
    let s = make_session();
    let torrent = payload_torrent("p");
    let h = add(s, &torrent, &dir, LT_TF_PAUSED, true).unwrap();
    assert_downloads(s, h);
    let rc = unsafe { lt_torrent_enforce_no_download(s, h) };
    assert_eq!(rc, LT_OK as i32);
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    assert_never_downloads(s, h);

    let other = payload_torrent("q");
    let h = add(s, &other, &dir, LT_TF_PAUSED, true).unwrap();
    assert_eq!(unsafe { lt_remove_torrent(s, h, 0) }, LT_OK as i32);
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    let again = add(s, &other, &dir, LT_TF_PAUSED, false).unwrap();
    assert_eq!(unsafe { lt_torrent_set_download(s, again, 1) }, LT_ERR);
    assert_never_downloads(s, again);
    unsafe { lt_session_destroy(s) };
}

/// libtorrent answers a resume add of a torrent it holds with that torrent. No
/// add without the opt-in may hand back one that downloads, so it loses it.
#[test]
fn a_resume_add_without_the_opt_in_takes_it_from_a_live_torrent() {
    let dir = Scratch::new("dup");
    let s = make_session();
    let torrent = payload_torrent("p");
    let resume = resume_for(&v1_hash(&torrent), false);
    let h = add(s, &torrent, &dir, LT_TF_PAUSED, true).unwrap();
    assert_downloads(s, h);
    let same = add_resume(s, &resume, &torrent, &dir, LT_TF_PAUSED, false).unwrap();
    assert_eq!(same, h, "libtorrent hands back the live torrent");
    assert_never_downloads(s, h);
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    unsafe { lt_session_destroy(s) };
}

/// The resume data `h` saves now.
fn saved(s: *mut lt_session, h: lt_handle) -> Vec<u8> {
    assert_eq!(unsafe { lt_save_resume_data(s, h, 0) }, LT_OK as i32);
    wait_for(s, |u| {
        (u.kind == lt_alert_kind_LT_ALERT_SAVE_RESUME_DATA).then(|| {
            let r = unsafe { u.payload.save_resume };
            unsafe { std::slice::from_raw_parts(r.buf, r.len) }.to_vec()
        })
    })
    .expect("a save_resume_data alert")
}

/// The opt-in is the caller's to give at each add: resume data saying upload
/// and seed mode does not stop an add that has it, and what an opted-in
/// torrent saves does not give it to an add that has not.
#[test]
fn resume_data_neither_grants_nor_withholds_the_opt_in() {
    let dir = Scratch::new("resume");
    let torrent = payload_torrent("p");
    let mut resume = Vec::new();
    resume.extend_from_slice(b"d12:auto_managedi1e");
    resume.extend_from_slice(b"11:file-format22:libtorrent resume file");
    resume.extend_from_slice(b"12:file-versioni1e");
    resume.extend_from_slice(b"9:info-hash20:");
    resume.extend_from_slice(&v1_hash(&torrent));
    resume.extend_from_slice(b"6:pausedi1e9:save_path4:/tmp9:seed_modei1e");
    resume.extend_from_slice(b"19:sequential_downloadi1e10:share_modei1e");
    resume.extend_from_slice(b"15:stop_when_readyi1e13:super_seedingi1e");
    resume.extend_from_slice(b"11:upload_modei1ee");

    let s = make_session();
    let set = LT_TF_PAUSED | LT_TF_SEED_MODE | FORBIDDEN;
    let h = add_resume(s, &resume, &torrent, &dir, set, true).unwrap();
    assert_downloads(s, h);
    let own = saved(s, h);
    unsafe { lt_session_destroy(s) };

    let s = make_session();
    let h = add_resume(s, &own, &torrent, &dir, LT_TF_PAUSED, false).unwrap();
    assert_never_downloads(s, h);
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    unsafe { lt_session_destroy(s) };
}

/// Asked for in upload mode, an opted-in torrent takes nothing beside a
/// willing seeder and has every file skipped, until it is started, and then
/// takes what was chosen since. A `.torrent`, and resume data that names no
/// priority; one it names is kept, and what it says of upload mode is not read.
#[test]
fn an_opted_in_add_can_wait_for_its_files_to_be_chosen() {
    let torrent = payload_torrent("p");
    let resume = |keys: &str| {
        let mut resume = b"d11:file-format22:libtorrent resume file".to_vec();
        resume.extend_from_slice(b"12:file-versioni1e");
        resume.extend_from_slice(keys.as_bytes());
        resume.extend_from_slice(b"9:info-hash20:");
        resume.extend_from_slice(&v1_hash(&torrent));
        resume.extend_from_slice(b"6:pausedi0e11:upload_modei1ee");
        resume
    };
    let wait = LT_TF_UPLOAD_MODE;

    let seed_dir = Scratch::new("wait-seed");
    let (seed, port) = seeder(&["p"], &seed_dir);
    let dir = Scratch::new("wait");
    let s = make_session();
    keep_idle_connections(s);
    let h = add(s, &torrent, &dir, wait, true).unwrap();
    assert_never_downloads(s, h);
    assert_eq!(counters(s, h).total_wanted, 0);
    assert!(pump(s, h, port, || status_of(s, h).num_seeds >= 1));
    // Chosen, and still nothing until it is started.
    let ok = LT_OK as i32;
    assert_eq!(unsafe { lt_torrent_set_file_priority(s, h, 0, 4) }, ok);
    let until = Instant::now() + Duration::from_secs(3);
    pump(s, h, port, || Instant::now() > until);
    let c = counters(s, h);
    assert_eq!((c.total_wanted, c.total_payload_download), (LEN as u64, 0));
    // Choosing a skipped file makes it, at its full length and all a hole.
    let made = std::fs::read(dir.0.join("p")).unwrap_or_default();
    assert!(made.iter().all(|b| *b == 0));
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, ok);
    assert!(pump(s, h, port, || counters(s, h).total_done == LEN as u64));
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };

    let dir = Scratch::new("wait-resume");
    for (keys, flags, wanted) in [
        ("", wait, 0),
        ("13:file_priorityli4ee", wait, LEN),
        ("13:file_priorityli0ee", 0, 0),
        ("", 0, LEN),
    ] {
        let s = make_session();
        let h = add_resume(s, &resume(keys), &torrent, &dir, flags, true).unwrap();
        if flags == wait {
            assert_never_downloads(s, h);
        } else {
            assert_downloads(s, h);
        }
        let got = counters(s, h).total_wanted;
        assert_eq!(got, wanted as u64, "{keys:?} {flags:#x}");
        unsafe { lt_session_destroy(s) };
    }
}

/// A seed dropped while every file was skipped is dialled again once one is
/// chosen and the torrent is started, with nothing naming it a second time.
#[test]
fn a_started_download_dials_the_seeds_it_had_no_use_for() {
    let seed_dir = Scratch::new("redial-seed");
    let (seed, port) = seeder(&["p"], &seed_dir);
    let dir = Scratch::new("redial");
    let s = make_session();
    let torrent = payload_torrent("p");
    let h = add(s, &torrent, &dir, LT_TF_UPLOAD_MODE, true).unwrap();
    // Connected, and dropped again.
    assert!(pump(s, h, port, || {
        let st = status_of(s, h);
        st.total_uploaded > 0 && st.num_peers == 0
    }));
    let ok = LT_OK as i32;
    assert_eq!(unsafe { lt_torrent_set_file_priority(s, h, 0, 4) }, ok);
    let wants = || counters(s, h).total_wanted == LEN as u64;
    let within = |done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        done()
    };
    assert!(within(&wants));
    assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, ok);
    assert!(within(&|| counters(s, h).total_done == LEN as u64));
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };
}

/// A magnet that names its files (`so=`) wants no other once its metadata is
/// there: this one names a second file of a torrent that has one.
#[test]
fn a_magnets_own_choice_of_files_is_kept() {
    let seed_dir = Scratch::new("so-seed");
    let (seed, port) = seeder(&["p"], &seed_dir);
    let hash: String = v1_hash(&payload_torrent("p"))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for (so, wanted) in [("&so=1", 0), ("", LEN)] {
        let dir = Scratch::new("so");
        let s = make_session();
        let uri = CString::new(format!("magnet:?xt=urn:btih:{hash}{so}")).unwrap();
        let save = dir.c_path();
        let mut ih = [0u8; 20];
        let mut err = [0 as c_char; 512];
        let h = unsafe {
            lt_add_torrent_magnet_download(
                s,
                uri.as_ptr(),
                save.as_ptr(),
                0,
                ih.as_mut_ptr(),
                err.as_mut_ptr(),
                512,
            )
        };
        assert_ne!(h, 0, "{}", c_buf(&err));
        assert!(pump(s, h, port, || status_of(s, h).has_metadata != 0));
        assert_eq!(counters(s, h).total_wanted, wanted as u64, "{so:?}");
        unsafe { lt_session_destroy(s) };
    }
    unsafe { lt_session_destroy(seed) };
}

/// Seed mode's piece list was never hashed. An opted-in add clears seed mode,
/// so it must not trust that list: it checks the payload, and has only the
/// half of it that is right. A file priority of 0 changes nothing: libtorrent
/// clears seed mode for it as it reads the resume data, and keeps the list.
#[test]
fn an_opted_in_add_checks_what_seed_mode_resume_data_claims() {
    let torrent = payload_torrent("p");
    let cases = [
        (1, 0, ""),
        (0, LT_TF_SEED_MODE, ""),
        (1, 0, "13:file_priorityli0ee"),
    ];
    for (case, (in_resume, flags_set, priority)) in cases.into_iter().enumerate() {
        let dir = Scratch::new(&format!("claim-{case}"));
        let mut half = payload();
        half[LEN / 2..].fill(0);
        std::fs::write(dir.0.join("p"), &half).unwrap();
        let mut resume = Vec::new();
        resume.extend_from_slice(b"d11:file-format22:libtorrent resume file");
        resume.extend_from_slice(b"12:file-versioni1e");
        resume.extend_from_slice(priority.as_bytes());
        resume.extend_from_slice(b"9:info-hash20:");
        resume.extend_from_slice(&v1_hash(&torrent));
        // Not paused: libtorrent takes an absent key as paused, and a paused
        // torrent checks nothing.
        resume.extend_from_slice(format!("6:pausedi0e6:pieces{PIECES}:").as_bytes());
        resume.extend_from_slice(&[1; PIECES]);
        resume.extend_from_slice(format!("9:save_path4:/tmp9:seed_modei{in_resume}ee").as_bytes());

        let s = make_session();
        let h = add_resume(s, &resume, &torrent, &dir, flags_set, true).unwrap();
        wait_for(s, |u| {
            (u.kind == lt_alert_kind_LT_ALERT_TORRENT_CHECKED).then_some(())
        })
        .expect("the payload is checked");
        assert_downloads(s, h);
        assert_eq!(counters(s, h).total_done, LEN as u64 / 2, "case {case}");
        unsafe { lt_session_destroy(s) };
    }
}

/// A peer claiming every piece, its messages written by hand so that what it
/// sends is exact.
struct RawPeer(TcpStream);

impl RawPeer {
    fn connect(port: u16, infohash: &[u8; 20]) -> Self {
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut hello = b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0".to_vec();
        hello.extend_from_slice(infohash);
        hello.extend_from_slice(b"-XX0001-abcdefghijkl");
        tcp.write_all(&hello).unwrap();
        let mut theirs = [0; 68];
        tcp.read_exact(&mut theirs).unwrap();
        let mut peer = Self(tcp);
        // A bitfield of all 8 pieces, then an unchoke.
        peer.send(5, &[0xff]);
        peer.send(1, &[]);
        peer
    }

    fn send(&mut self, id: u8, body: &[u8]) {
        let mut msg = (body.len() as u32 + 1).to_be_bytes().to_vec();
        msg.push(id);
        msg.extend_from_slice(body);
        self.0.write_all(&msg).unwrap();
    }

    /// The piece the session's next request names. A piece is one block.
    fn requested(&mut self) -> u32 {
        loop {
            let mut len = [0; 4];
            self.0.read_exact(&mut len).unwrap();
            let mut msg = vec![0; u32::from_be_bytes(len) as usize];
            self.0.read_exact(&mut msg).unwrap();
            if msg.first() == Some(&6) {
                return u32::from_be_bytes(msg[1..5].try_into().unwrap());
            }
        }
    }

    fn send_piece(&mut self, piece: u32, byte: u8) {
        let mut body = piece.to_be_bytes().to_vec();
        body.extend_from_slice(&[0; 4]);
        body.resize(8 + PIECE_LEN, byte);
        self.send(7, &body);
    }
}

/// What a torrent received and threw away, each cause in its own counter: one
/// good piece sent four times, three of them redundant, then a corrupt piece.
#[test]
fn the_counters_tell_redundant_failed_and_current_bytes_apart() {
    let dir = Scratch::new("waste");
    let s = make_session();
    let torrent = payload_torrent("p");
    let h = add(s, &torrent, &dir, 0, true).unwrap();
    // A peer that connects before the torrent has checked is turned away.
    let (mut port, mut checked) = (None, false);
    let port = wait_for(s, |u| {
        port = port.or_else(|| listen_port(u));
        checked |= u.kind == lt_alert_kind_LT_ALERT_TORRENT_CHECKED;
        port.filter(|_| checked)
    })
    .expect("the session listens and has checked the torrent");
    let mut peer = RawPeer::connect(port, &v1_hash(&torrent));
    let good = peer.requested();
    for _ in 0..4 {
        peer.send_piece(good, b'Z');
    }
    let bad = peer.requested();
    assert_ne!(bad, good);
    peer.send_piece(bad, b'X');

    let piece = PIECE_LEN as u64;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut peak = 0;
    loop {
        let c = counters(s, h);
        // The rate falls once the peer stops sending; no total does.
        let rate = c.download_payload_rate;
        if c.failed_bytes == piece && rate > 0 && rate < peak {
            assert_eq!(c.redundant_bytes, 3 * piece);
            assert_eq!(c.total_payload_download, 5 * piece);
            break;
        }
        peak = peak.max(rate);
        assert!(Instant::now() < deadline, "{c:?}, peak {peak}");
        std::thread::sleep(Duration::from_millis(50));
    }
    unsafe { lt_session_destroy(s) };
}

/// libtorrent zeroes what the header says it zeroes when announcing restarts,
/// and keeps the lifetime total.
#[test]
fn a_resume_after_a_pause_zeroes_what_counts_since_announcing() {
    let seed_dir = Scratch::new("zero-seed");
    let dir = Scratch::new("zero");
    let (seed, port) = seeder(&["p"], &seed_dir);
    let s = make_session();
    let h = add(s, &payload_torrent("p"), &dir, 0, true).unwrap();
    let totalled = pump(s, h, port, || {
        counters(s, h).all_time_download >= LEN as u64
    });
    assert!(totalled, "{:?}", counters(s, h));
    unsafe { lt_session_destroy(seed) };
    assert!(counters(s, h).total_payload_download >= LEN as u64);

    assert_eq!(unsafe { lt_torrent_pause(s, h) }, LT_OK as i32);
    assert_eq!(unsafe { lt_torrent_resume(s, h) }, LT_OK as i32);
    let c = counters(s, h);
    assert_eq!(c.total_payload_download, 0);
    assert_eq!((c.failed_bytes, c.redundant_bytes), (0, 0));
    assert!(c.all_time_download >= LEN as u64);
    unsafe { lt_session_destroy(s) };
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// A hybrid `.torrent` of [`payload`]'s first piece alone.
fn hybrid_torrent(name: &str) -> Vec<u8> {
    /// SHA-256 of one piece: the v2 root of a file of one block.
    const ROOT: &str = "7f7d7f621694cdc133548e9a3eb50d7f1dfdf6abd00bef37d46d18bc7967a433";
    let n = name.len();
    let mut out =
        format!("d4:infod9:file treed{n}:{name}d0:d6:lengthi{PIECE_LEN}e11:pieces root32:")
            .into_bytes();
    out.extend_from_slice(&unhex(ROOT));
    out.extend_from_slice(format!("eee6:lengthi{PIECE_LEN}e12:meta versioni2e").as_bytes());
    out.extend_from_slice(
        format!("4:name{n}:{name}12:piece lengthi{PIECE_LEN}e6:pieces20:").as_bytes(),
    );
    out.extend_from_slice(&unhex(PIECE_SHA1));
    out.extend_from_slice(b"e12:piece layersdee");
    out
}

/// A v2-only magnet is registered under its truncated v2 hash, and a later add
/// under the v1 hash its metadata proved, with a second id. That add, made
/// without the opt-in, still ends the one the first id was given.
#[test]
fn the_opt_in_ends_under_whichever_id_the_torrent_has() {
    let seed_dir = Scratch::new("hybrid-seed");
    let torrent = hybrid_torrent("p");
    let seed = make_session();
    keep_idle_connections(seed);
    std::fs::write(seed_dir.0.join("p"), &payload()[..PIECE_LEN]).unwrap();
    add(seed, &torrent, &seed_dir, 0, false).unwrap();
    let port = wait_for(seed, listen_port).expect("the seeder listens");

    let mut hashes: lt_info_hashes = unsafe { std::mem::zeroed() };
    let mut err = [0 as c_char; 512];
    let rc = unsafe {
        lt_torrent_info_hashes(
            torrent.as_ptr(),
            torrent.len(),
            &mut hashes,
            err.as_mut_ptr(),
            512,
        )
    };
    assert_eq!(rc, LT_OK as i32, "{}", c_buf(&err));
    assert_eq!((hashes.has_v1, hashes.has_v2), (1, 1));
    let uri = CString::new(format!("magnet:?xt=urn:btmh:1220{}", hex_of(&hashes.v2))).unwrap();

    let dir = Scratch::new("hybrid");
    let s = make_session();
    keep_idle_connections(s);
    let mut ih = [0u8; 20];
    let magnet = unsafe {
        lt_add_torrent_magnet_download(
            s,
            uri.as_ptr(),
            dir.c_path().as_ptr(),
            0,
            ih.as_mut_ptr(),
            err.as_mut_ptr(),
            512,
        )
    };
    assert_ne!(magnet, 0, "{}", c_buf(&err));
    assert_eq!(ih, hashes.v2[..20]);
    let fetched = pump(s, magnet, port, || details(s, magnet).has_metadata == 1);
    assert!(fetched, "the magnet fetches its metadata");

    let resume = resume_for(&hashes.v1, false);
    let second = add_resume(s, &resume, &torrent, &dir, 0, false).unwrap();
    assert_ne!(second, magnet, "the key changed, so the id did");
    assert_never_downloads(s, second);
    for h in [magnet, second] {
        assert_eq!(unsafe { lt_torrent_set_download(s, h, 1) }, LT_ERR);
    }
    unsafe { lt_session_destroy(s) };
    unsafe { lt_session_destroy(seed) };
}

/// A magnet takes the opt-in too, and every opted-in add still drops the web
/// seeds its source names.
#[test]
fn opted_in_adds_drop_web_seeds() {
    const HOST: &str = "dl-seed.invalid";
    let dir = Scratch::new("web");
    let s = make_session();
    let url = format!("http://{HOST}/f");
    let seeded = |name: &str| {
        let plain = payload_torrent(name);
        let mut out = format!("d9:httpseedsl{}:{url}e", url.len()).into_bytes();
        out.extend_from_slice(&plain[1..plain.len() - 1]);
        out.extend_from_slice(format!("8:url-listl{}:{url}ee", url.len()).as_bytes());
        out
    };
    let file = add(s, &seeded("a"), &dir, LT_TF_PAUSED, true).unwrap();

    let uri = CString::new(format!(
        "magnet:?xt=urn:btih:0707070707070707070707070707070707070707&ws={url}"
    ))
    .unwrap();
    let mut ih = [0u8; 20];
    let mut err = [0 as c_char; 512];
    let magnet = unsafe {
        lt_add_torrent_magnet_download(
            s,
            uri.as_ptr(),
            dir.c_path().as_ptr(),
            LT_TF_PAUSED | FORBIDDEN,
            ih.as_mut_ptr(),
            err.as_mut_ptr(),
            512,
        )
    };
    assert_ne!(magnet, 0, "{}", c_buf(&err));
    assert_eq!(ih, [7u8; 20]);

    let torrent = seeded("b");
    let resume = resume_for(&v1_hash(&torrent), true);
    let resumed = add_resume(s, &resume, &torrent, &dir, LT_TF_PAUSED, true).unwrap();

    for h in [file, magnet, resumed] {
        assert_downloads(s, h);
        let data = saved(s, h);
        for host in [HOST, "urlseed.invalid", "httpseed.invalid"] {
            assert!(!holds(&data, host), "kept a web seed on {host}");
        }
    }
    unsafe { lt_session_destroy(s) };
}

/// A refused counters read says which way, and leaves `*out` alone.
#[test]
fn download_counters_refuse_what_names_no_torrent() {
    let s = make_session();
    let mut c: lt_download_counters = unsafe { std::mem::zeroed() };
    c.total_done = 7;
    for (session, h, says) in [
        (s, 0, "unknown torrent handle"),
        (s, 999_999, "unknown torrent handle"),
        (ptr::null_mut(), 1, "null arg"),
    ] {
        let mut err = [0 as c_char; 512];
        let rc = unsafe { lt_torrent_download_counters(session, h, &mut c, err.as_mut_ptr(), 512) };
        assert_eq!(rc, LT_ERR);
        assert_eq!(c_buf(&err), says);
        assert_eq!(c.total_done, 7);
    }
    let rc = unsafe { lt_torrent_download_counters(s, 1, ptr::null_mut(), ptr::null_mut(), 0) };
    assert_eq!(rc, LT_ERR);
    unsafe { lt_session_destroy(s) };
}
