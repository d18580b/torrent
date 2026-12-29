// shim_torrent_ops.cpp — per-torrent commands.
// shim_internal.h says why the shim exists and how it is laid out.

#include "shim_internal.h"

#include <libtorrent/aux_/storage_utils.hpp>

#include <cerrno>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace lt_shim;

// -------------------------------------------------------------------------
// A durable aux::copy_file, in place of libtorrent's.
//
// Across filesystems libtorrent's move copies every file with this function
// and then unlinks the sources, with no fsync between: a power loss after the
// unlink could leave neither copy. This one returns only once the copy and
// its directory entries are on disk, and reports anything short of that as an
// error, on which libtorrent keeps the source.
//
// It replaces libtorrent's at link time, with no change to the vendored
// tree. In libtorrent the function is the only symbol of its translation unit
// (copy_file.cpp), and this one is linked first, so the linker never takes
// that unit from the static archive. A libtorrent that gave the unit another
// symbol anything needs would fail the link with a duplicate definition, not
// fall back to its own copy. tests/daemon/pool.rs in crates/torrentd checks
// the order of the calls a real move makes.
// -------------------------------------------------------------------------

namespace {

struct Fd {
    int fd;
    explicit Fd(int f) : fd(f) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(Fd const&) = delete;
    Fd& operator=(Fd const&) = delete;
};

bool copy_failed(lt::storage_error& se, lt::operation_t op, int err) {
    se.ec.assign(err, lt::system_category());
    se.operation = op;
    return false;
}

// Copy [offset, offset + len), which the source held when it was measured. A
// source that ends early is an error, so it is never unlinked over a short
// copy.
bool copy_range(int in, int out, off_t offset, off_t len,
                std::vector<char>& buf, lt::storage_error& se) {
    while (len > 0) {
        if (buf.empty()) {
            off_t in_off = offset;
            off_t out_off = offset;
            ssize_t const n = ::copy_file_range(
                in, &in_off, out, &out_off, static_cast<std::size_t>(len), 0);
            if (n > 0) {
                offset += n;
                len -= n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno != EXDEV && errno != EOPNOTSUPP && errno != ENOSYS
                && errno != EINVAL) {
                return copy_failed(se, lt::operation_t::file_copy, errno);
            }
            // Not supported between these two, or nothing copied: read and
            // write from here on, which tells an early end from a refusal.
            buf.resize(1 << 20);
        }
        auto const want = static_cast<std::size_t>(
            std::min(len, static_cast<off_t>(buf.size())));
        ssize_t const got = ::pread(in, buf.data(), want, offset);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) return copy_failed(se, lt::operation_t::file_read, errno);
        if (got == 0) return copy_failed(se, lt::operation_t::file_read, EIO);
        for (ssize_t done = 0; done < got;) {
            ssize_t const put = ::pwrite(out, buf.data() + done,
                static_cast<std::size_t>(got - done), offset + done);
            if (put < 0 && errno == EINTR) continue;
            if (put <= 0) {
                return copy_failed(se, lt::operation_t::file_write,
                                   put < 0 ? errno : EIO);
            }
            done += put;
        }
        offset += got;
        len -= got;
    }
    return true;
}

// Copy the data of `in`, leaving the holes of a sparse one holes.
bool copy_data(int in, int out, off_t size, bool sparse, lt::storage_error& se) {
    std::vector<char> buf;
    if (!sparse) return copy_range(in, out, 0, size, buf, se);
    for (off_t at = 0; at < size;) {
        off_t const data = ::lseek(in, at, SEEK_DATA);
        if (data < 0) {
            // Only a hole is left, or the source has shrunk to before `at`.
            if (errno == ENXIO) {
                struct ::stat now;
                if (::fstat(in, &now) != 0)
                    return copy_failed(se, lt::operation_t::file_stat, errno);
                if (now.st_size < size)
                    return copy_failed(se, lt::operation_t::file_read, EIO);
                return true;
            }
            if (errno == EINVAL || errno == EOPNOTSUPP)
                return copy_range(in, out, at, size - at, buf, se);
            return copy_failed(se, lt::operation_t::file_seek, errno);
        }
        off_t hole = ::lseek(in, data, SEEK_HOLE);
        if (hole < 0) return copy_failed(se, lt::operation_t::file_seek, errno);
        // It may have grown since it was measured.
        hole = std::min(hole, size);
        if (data >= hole) return true;
        if (!copy_range(in, out, data, hole - data, buf, se)) return false;
        at = hole;
    }
    return true;
}

// fsync every directory above `path`. The move may have made any of them, and
// an entry in one that is not on disk takes everything beneath it along. Only
// the file's own directory must be readable: one further up that is not
// cannot be opened to be synced, and is not one libtorrent made.
bool sync_parents(std::string path, lt::storage_error& se) {
    for (bool own = true;; own = false) {
        auto const slash = path.find_last_of('/');
        if (slash == std::string::npos) return true;
        path.resize(slash);
        Fd const dir(::open(path.empty() ? "/" : path.c_str(),
                            O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dir.fd < 0) {
            if (own || errno != EACCES)
                return copy_failed(se, lt::operation_t::file_open, errno);
        } else if (::fsync(dir.fd) != 0) {
            int const err = errno;
            // A filesystem that has no fsync for a directory (a read-only
            // image above the mount, say) holds nothing the move made.
            if (own || (err != EINVAL && err != EROFS && err != EOPNOTSUPP))
                return copy_failed(se, lt::operation_t::file, err);
        }
        if (path.empty()) return true;
    }
}

}  // namespace

namespace libtorrent { namespace aux {

void copy_file(std::string const& from, std::string const& to, storage_error& se) {
    se.ec.clear();
    Fd const in(::open(from.c_str(), O_RDONLY | O_CLOEXEC));
    if (in.fd < 0) {
        copy_failed(se, operation_t::file_open, errno);
        return;
    }
    struct ::stat st;
    if (::fstat(in.fd, &st) != 0) {
        copy_failed(se, operation_t::file_stat, errno);
        return;
    }
    bool const sparse = st.st_size > static_cast<off_t>(st.st_blocks) * 512;
    // Emptied first where the source is sparse, so its holes stay holes.
    Fd const out(::open(to.c_str(),
        O_RDWR | O_CREAT | O_CLOEXEC | (sparse ? O_TRUNC : 0), st.st_mode & 07777));
    if (out.fd < 0) {
        copy_failed(se, operation_t::file_open, errno);
        return;
    }
    if (::ftruncate(out.fd, st.st_size) != 0) {
        copy_failed(se, operation_t::file_truncate, errno);
        return;
    }
    if (!copy_data(in.fd, out.fd, st.st_size, sparse, se)) return;
    if (::fsync(out.fd) != 0) {
        copy_failed(se, operation_t::file_write, errno);
        return;
    }
    sync_parents(to, se);
}

}}  // namespace libtorrent::aux

namespace {

// An unknown value is refused rather than mapped: always_replace_files, the
// fallback it used to get, is the one choice that overwrites files at the
// destination, so a typo or a newer caller's constant would have replaced data.
lt::move_flags_t build_move_flags(std::uint32_t flags) {
    switch (flags) {
        case LT_MOVE_ALWAYS_REPLACE_FILES: return lt::move_flags_t::always_replace_files;
        case LT_MOVE_FAIL_IF_EXIST:        return lt::move_flags_t::fail_if_exist;
        case LT_MOVE_DONT_REPLACE:         return lt::move_flags_t::dont_replace;
        default: throw std::invalid_argument("unknown move flags");
    }
}

lt::resume_data_flags_t build_resume_flags(std::uint32_t flags) {
    lt::resume_data_flags_t f = {};
    if (flags & LT_RD_FLUSH_DISK_CACHE)  f |= lt::torrent_handle::flush_disk_cache;
    if (flags & LT_RD_SAVE_INFO_DICT)    f |= lt::torrent_handle::save_info_dict;
    if (flags & LT_RD_ONLY_IF_MODIFIED)  f |= lt::torrent_handle::only_if_modified;
    return f;
}

}  // namespace

namespace lt_shim {

void enforce_no_download_live(lt::torrent_handle const& th) {
    th.unset_flags(forbidden_torrent_flags);
    th.set_flags(lt::torrent_flags::upload_mode);
}

}  // namespace lt_shim

extern "C" int lt_remove_torrent(lt_session* s, lt_handle h, int delete_files) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    auto opts = delete_files ? lt::session_handle::delete_files : lt::remove_flags_t{};
    s->ses.remove_torrent(th, opts);
    s->unregister(th);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_pause(lt_session* s, lt_handle h) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.pause();
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_resume(lt_session* s, lt_handle h) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.resume();
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_force_recheck(lt_session* s, lt_handle h) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.force_recheck();
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_force_reannounce(lt_session* s, lt_handle h) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    // Every tracker, now: the defaults are seconds = 0, tracker_index = -1.
    th.force_reannounce();
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_unset_flags(lt_session* s, lt_handle h, std::uint32_t flags) {
    if (!s) return LT_ERR;
    // The discovery guards and nothing else: upload mode is what keeps a
    // torrent from requesting pieces, and no caller may lift it here.
    constexpr std::uint32_t clearable =
        LT_TF_DISABLE_PEX | LT_TF_DISABLE_DHT | LT_TF_DISABLE_LSD;
    if (flags & ~clearable) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    if (flags != 0) th.unset_flags(translate_torrent_flags(flags));
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_enforce_no_download(lt_session* s, lt_handle h) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    // It takes no flags, so it can only ever narrow what the torrent may do.
    // The opt-in goes first, so a throw below cannot leave it standing.
    s->revoke_download(th);
    enforce_no_download_live(th);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

// Have a torrent dial the peers it knows, where it takes none of them for one
// to dial. A finished torrent has no use for a seed, and is finished while
// every file it is missing is skipped; once a file is wanted libtorrent does
// not look at its peers again (torrent::resume_download), and would dial no
// seed before some peer it had never heard of turned up. Forgotten and added
// again, each is one to dial.
static void redial_known_peers(lt::torrent_handle th) {
    lt::torrent_status const st = th.status({});
    if (st.connect_candidates > 0 || st.list_peers <= st.num_peers) return;
    std::vector<lt::tcp::endpoint> const known = th.get_resume_data().peers;
    if (known.empty()) return;
    th.clear_peers();
    for (auto const& peer : known)
        th.connect_peer(peer, lt::peer_info::resume_data);
}

extern "C" int lt_torrent_set_download(lt_session* s, lt_handle h, int enable) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    if (!enable) {
        enforce_no_download_live(th);
        return LT_OK;
    }
    // Upload mode is the write protection of every library file, so it lifts
    // only for a torrent whose own add opted in. Seed mode was cleared by that
    // add, and libtorrent never sets it again.
    if (!s->may_download(h)) return LT_ERR;
    th.unset_flags(forbidden_torrent_flags | lt::torrent_flags::upload_mode);
    redial_known_peers(th);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_move_storage(lt_session* s, lt_handle h,
                                       const char* new_path, uint32_t flags)
{
    if (!s || !new_path) return LT_ERR;
    LT_SHIM_TRY
    lt::move_flags_t const mf = build_move_flags(flags);
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.move_storage(new_path, mf);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_set_upload_limit(lt_session* s, lt_handle h, int bps) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.set_upload_limit(bps);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_torrent_set_file_priority(lt_session* s, lt_handle h,
                                            int file_idx, uint8_t priority)
{
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.file_priority(lt::file_index_t{file_idx}, lt::download_priority_t{priority});
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_save_resume_data(lt_session* s, lt_handle h, uint32_t flags) {
    if (!s) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    th.save_resume_data(build_resume_flags(flags));
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

// -------------------------------------------------------------------------
// Test-only (see the header): nothing in the daemon calls these.
// -------------------------------------------------------------------------

extern "C" int lt_test_connect_peer(lt_session* s, lt_handle h,
                                    const char* ip, uint16_t port) {
    if (!s || !ip) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    lt::error_code ec;
    auto const addr = lt::make_address(ip, ec);
    if (ec) return LT_ERR;
    th.connect_peer(lt::tcp::endpoint(addr, port));
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}

extern "C" int lt_test_total_payload_download(lt_session* s, lt_handle h,
                                              uint64_t* out) {
    if (!s || !out) return LT_ERR;
    LT_SHIM_TRY
    auto th = s->lookup(h);
    if (!th.is_valid()) return LT_ERR;
    auto const st = th.status(lt::status_flags_t{});
    *out = static_cast<std::uint64_t>(st.total_payload_download);
    return LT_OK;
    LT_SHIM_CATCH(nullptr, 0, LT_ERR)
}
