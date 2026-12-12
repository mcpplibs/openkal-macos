// openkal.conn's message shapes and its stream with handles (openkal 0.27, clause 7.22; the
// channel of 0.26.3), as this kernel does it. conn.cpp dispatches here.
//
// A PAIR OF LOCAL STREAM SOCKETS, AND MESSAGES FRAMED HERE. This system has no
// local socket that keeps message boundaries and also says when its peer has
// gone (`SOCK_SEQPACKET' is not offered for local sockets), so a message is
//
//     <length: u32> <count: u32> <kind: u32> x count <the caller's bytes>
//
// written by one `sendmsg', its descriptors (`SCM_RIGHTS') attached to it. The
// kernel delivers descriptors with the bytes they were sent with, so they are
// received with the header. Nothing is kept in a table here (clause 7.1).
//
// A MESSAGE THAT DOES NOT FIT STAYS. Its header is read with MSG_PEEK and no
// control buffer, which takes neither the bytes nor the descriptors; only a
// message that fits is taken.
//
// NO SIGNAL FOR A CLOSED PEER: each socket is made with SO_NOSIGPIPE, so a send
// to a peer that has gone reports kal_err_closed instead of ending the program.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include <openkal/conn.h>

namespace okm {
int at_name(kal_dir base, const char* name, kal_uintptr len, bool listen, kal_uintptr& out);   // net.cpp
}

namespace {

constexpr okm_long nr_recvmsg = 27, nr_sendmsg = 28, nr_socketpair = 135;
constexpr okm_long af_unix = 1, scm_rights = 1, so_type = 0x1008, so_nosigpipe = 0x1022,
                   so_sndbuf = 0x1001, so_rcvbuf = 0x1002;
constexpr okm_long msg_peek = 0x2, msg_ctrunc = 0x20, msg_waitall = 0x40;

constexpr kal_uintptr kMaxBytes = 65536;
constexpr kal_uintptr kMaxHandles = 64;

struct kiovec { void* base; okm_uptr len; };
struct kmsghdr {
    void* name; unsigned namelen;
    kiovec* iov; int iovlen;
    void* control; unsigned controllen;
    int flags;
};
struct kcmsghdr { unsigned len; int level; int type; };

constexpr unsigned align4(unsigned n) { return (n + 3u) & ~3u; }
constexpr unsigned cmsg_space(unsigned data) { return align4(sizeof(kcmsghdr)) + align4(data); }
constexpr unsigned cmsg_len(unsigned data) { return align4(sizeof(kcmsghdr)) + data; }

// Whether `fd' is one end of a channel: a local stream socket.
bool is_channel(int fd) {
    int type = 0;
    unsigned len = sizeof type;
    if (okm::failed(okm::sys(okm::nr_getsockopt, fd, okm::sol_socket, so_type,
                             reinterpret_cast<okm_long>(&type), reinterpret_cast<okm_long>(&len))))
        return false;
    if (type != okm::sock_stream) return false;
    unsigned char address[128] = {};
    unsigned alen = sizeof address;
    if (okm::failed(okm::sys(okm::nr_getsockname, fd, reinterpret_cast<okm_long>(address),
                             reinterpret_cast<okm_long>(&alen))))
        return false;
    return alen >= 2 && address[1] == af_unix;   // the first byte is a length, the second the family
}

bool is_directory(int fd) {
    okm::kstat64 st{};
    return !okm::failed(okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st)))
        && (okm::stat_mode(st) & okm::s_ifmt) == okm::s_ifdir;
}

int descriptor_of(const kal_handle& c) {
    switch (c.kind) {
        case KAL_KIND_STREAM:
        case KAL_KIND_STREAM_OWNED: {
            const okm_long fd = static_cast<okm_long>(c.h);
            return fd >= 0 && fd < okm::kMaxDescriptor ? static_cast<int>(fd) : -1;
        }
        case KAL_KIND_DIR: {
            const int fd = okm::unpack(c.h);
            return fd >= 0 && is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_FILE: {
            const int fd = okm::unpack(c.h);
            return fd >= 0 && !is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_CONN: {   // a message-shaped connection; a stream-shaped one travels as its stream
            if (!okm::message_conn(c.h)) return -1;
            const int fd = okm::unpack(okm::conn_word(c.h));
            return fd >= 0 && is_channel(fd) ? fd : -1;
        }
        default: return -1;
    }
}

// The kind a received descriptor is, given the kind it was sent as: a stream received is the
// receiver's own (openkal 0.27, clause 7.22).
kal_uintptr kind_received(kal_uintptr kind) {
    return kind == KAL_KIND_STREAM || kind == KAL_KIND_STREAM_OWNED ? KAL_KIND_STREAM_OWNED : kind;
}

// The handle a received descriptor becomes: a stream is a bare descriptor, a connection a message-shaped
// one's word, every other kind a packed handle.
kal_uintptr handle_of(kal_uintptr kind, int fd) {
    if (kind_received(kind) == KAL_KIND_STREAM_OWNED) return static_cast<kal_uintptr>(fd);
    const kal_uintptr h = okm::pack(fd);
    return kind == KAL_KIND_CONN && h != 0 ? h | okm::kMessageConn : h;
}

// Each end is close-on-exec and sends no signal; and its buffers hold one message
// of the limit, header and all, so a message the limit admits is taken by an
// empty channel at once, as a packet socket elsewhere takes it: a local stream
// socket here starts with a few kilobytes. A system that grants less keeps what
// it grants; sending then waits for the reader, as it may.
bool prepare(int fd) {
    const int one = 1;
    const int room = static_cast<int>(2 * (sizeof(kal_u32) * (2 + kMaxHandles) + kMaxBytes));
    if (okm::failed(okm::sys(okm::nr_fcntl, fd, okm::f_setfd, okm::fd_cloexec))
        || okm::failed(okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_nosigpipe,
                                reinterpret_cast<okm_long>(&one), sizeof one)))
        return false;
    okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_sndbuf, reinterpret_cast<okm_long>(&room), sizeof room);
    okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_rcvbuf, reinterpret_cast<okm_long>(&room), sizeof room);
    return true;
}

}  // namespace

extern "C" {

int okm_channel_pair(kal_conn* a, kal_conn* b) {
    if (a == nullptr || b == nullptr) return kal_err_invalid;
    int fds[2] = { -1, -1 };
    const okm_long r = okm::sys(nr_socketpair, af_unix, okm::sock_stream, 0, reinterpret_cast<okm_long>(fds));
    if (okm::failed(r)) return okm::translate(r);
    if (!prepare(fds[0]) || !prepare(fds[1])) {
        okm::sys(okm::nr_close, fds[0]);
        okm::sys(okm::nr_close, fds[1]);
        return kal_err_io;
    }
    *a = kal_conn{ okm::pack(fds[0]) };
    *b = kal_conn{ okm::pack(fds[1]) };
    return kal_ok;
}

int okm_channel_send(kal_conn c, const void* bytes, kal_uintptr len,
                     const kal_handle* handles, kal_uintptr count) {
    const int fd = okm::unpack(c.h);
    if (fd < 0 || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr)) return kal_err_invalid;
    if (len > kMaxBytes || count > kMaxHandles) return kal_err_invalid;
    kal_u32 head[2 + kMaxHandles];
    int carried[kMaxHandles];
    head[0] = static_cast<kal_u32>(len);
    head[1] = static_cast<kal_u32>(count);
    for (kal_uintptr i = 0; i < count; ++i) {
        carried[i] = descriptor_of(handles[i]);
        if (carried[i] < 0) return kal_err_invalid;
        head[2 + i] = static_cast<kal_u32>(handles[i].kind);
    }
    kiovec iov[2] = { { head, (2 + count) * sizeof(kal_u32) }, { const_cast<void*>(bytes), len } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = len > 0 ? 2 : 1;
    if (count > 0) {
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(static_cast<unsigned>(count * sizeof(int)));
        h->level = static_cast<int>(okm::sol_socket);
        h->type = static_cast<int>(scm_rights);
        okm::copy(control + align4(sizeof(kcmsghdr)), carried, count * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(static_cast<unsigned>(count * sizeof(int)));
    }
    // One call for the whole message; a short write of a stream is finished
    // without the descriptors, which went with its first part.
    const okm_uptr total = iov[0].len + len;
    okm_uptr done = 0;
    while (done < total) {
        okm_long r;
        do {
            r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), 0);
        } while (okm::interrupted(r));
        if (okm::failed(r)) return okm::translate(r);
        done += static_cast<okm_uptr>(r);
        if (done >= total) break;
        // What is left of the two parts.
        m.control = nullptr;
        m.controllen = 0;
        okm_uptr skip = done;
        int at = 0;
        while (at < m.iovlen && skip >= iov[at].len) { skip -= iov[at].len; ++at; }
        iov[at].base = static_cast<char*>(iov[at].base) + skip;
        iov[at].len -= skip;
        m.iov = iov + at;
        m.iovlen -= at;
    }
    return kal_ok;
}

int okm_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count) {
    const int fd = okm::unpack(c.h);
    if (fd < 0 || len == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    // The two counts, without taking anything.
    kal_u32 sizes[2] = {};
    kiovec peek_iov[1] = { { sizes, sizeof sizes } };
    kmsghdr peek{};
    peek.iov = peek_iov;
    peek.iovlen = 1;
    okm_long r;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&peek), msg_peek | msg_waitall);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    if (r == 0) return kal_err_closed;
    if (r != sizeof sizes || sizes[1] > kMaxHandles || sizes[0] > kMaxBytes) return kal_err_io;
    const kal_uintptr body = sizes[0], n = sizes[1];
    *len = body;
    *count = n;
    if (body > room || n > slots) return kal_err_no_space;

    kal_u32 head[2 + kMaxHandles];
    kiovec iov[2] = { { head, (2 + n) * sizeof(kal_u32) }, { bytes, body } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = body > 0 ? 2 : 1;
    m.control = n > 0 ? control : nullptr;
    m.controllen = n > 0 ? cmsg_space(static_cast<unsigned>(n * sizeof(int))) : 0;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&m), msg_waitall);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    if (static_cast<okm_uptr>(r) != iov[0].len + body) return kal_err_io;
    int received[kMaxHandles];
    kal_uintptr got = 0;
    if (n > 0 && m.controllen >= cmsg_len(0)) {
        const auto* h = reinterpret_cast<const kcmsghdr*>(control);
        if (h->level == okm::sol_socket && h->type == scm_rights) {
            got = (h->len - cmsg_len(0)) / sizeof(int);
            okm::copy(received, control + align4(sizeof(kcmsghdr)), got * sizeof(int));
        }
    }
    if (got != n || (m.flags & msg_ctrunc) != 0) {
        for (kal_uintptr i = 0; i < got; ++i) okm::sys(okm::nr_close, received[i]);
        return kal_err_io;
    }
    for (kal_uintptr i = 0; i < n; ++i) {
        okm::sys(okm::nr_fcntl, received[i], okm::f_setfd, okm::fd_cloexec);
        handles[i] = kal_handle{ kind_received(head[2 + i]), handle_of(head[2 + i], received[i]) };
    }
    return kal_ok;
}

int okm_channel_limits(kal_uintptr* bytes, kal_uintptr* handles) {
    if (bytes == nullptr || handles == nullptr) return kal_err_invalid;
    *bytes = kMaxBytes;
    *handles = kMaxHandles;
    return kal_ok;
}

int okm_channel_adopt(kal_stream s, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const okm_long fd = static_cast<okm_long>(s.h);
    if (fd < 0 || fd >= okm::kMaxDescriptor || !is_channel(static_cast<int>(fd))) return kal_err_invalid;
    *out = kal_conn{ okm::pack(static_cast<int>(fd)) };
    return kal_ok;
}

// A CHANNEL REACHED BY A NAME: the channel is a local stream socket already, so
// the rendezvous is `okm_net_listen_at''s own (net.cpp), each end prepared as a
// pair's is. A connector's framed messages wait in its socket until it is accepted.
int okm_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out) {
    if (out == nullptr) return kal_err_invalid;
    return okm::at_name(base, name, len, true, out->h);
}

int okm_channel_accept(kal_listener l, kal_conn* out) {
    const int fd = okm::unpack(l.h);
    if (fd < 0 || out == nullptr) return kal_err_invalid;
    for (;;) {
        const okm_long r = okm::sys(okm::nr_accept, fd, 0, 0);
        if (okm::interrupted(r)) continue;
        if (okm::failed(r)) return okm::translate(r);
        if (!prepare(static_cast<int>(r))) {
            okm::sys(okm::nr_close, r);
            return kal_err_io;
        }
        out->h = okm::pack(static_cast<int>(r));
        return kal_ok;
    }
}

int okm_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    kal_uintptr h = 0;
    if (const int rc = okm::at_name(base, name, len, false, h); rc != kal_ok) return rc;
    const int fd = okm::unpack(h);
    if (!prepare(fd)) {
        okm::sys(okm::nr_close, fd);
        return kal_err_io;
    }
    out->h = h;
    return kal_ok;
}

// A STREAM WITH HANDLES: bytes as written, descriptors beside them (`SCM_RIGHTS', no header) --- the
// convention a protocol of this system's programs uses. The descriptors travel with the first byte of
// the send, all or none, so a send that carries any carries at least one byte. A connection is openkal's own
// and travels only in a message.
int okm_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr* sent) {
    if (fd < 0 || sent == nullptr || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr))
        return kal_err_invalid;
    if (count > kMaxHandles || (count > 0 && len == 0)) return kal_err_invalid;
    int carried[kMaxHandles];
    for (kal_uintptr i = 0; i < count; ++i) {
        if (handles[i].kind == KAL_KIND_CONN) return kal_err_invalid;
        carried[i] = descriptor_of(handles[i]);
        if (carried[i] < 0) return kal_err_invalid;
    }
    kiovec iov[1] = { { const_cast<void*>(bytes), len } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    if (count > 0) {
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(static_cast<unsigned>(count * sizeof(int)));
        h->level = static_cast<int>(okm::sol_socket);
        h->type = static_cast<int>(scm_rights);
        okm::copy(control + align4(sizeof(kcmsghdr)), carried, count * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(static_cast<unsigned>(count * sizeof(int)));
    }
    okm_long r;
    do {
        r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    *sent = static_cast<kal_uintptr>(r);
    return kal_ok;
}

// Bytes, and the descriptors that arrived with them, each received as a file (the peer conveys no
// kind). With no room for handles, what arrives beside the bytes is released here.
int okm_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count) {
    if (fd < 0 || got == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    if (slots > 0 && slots < kMaxHandles) return kal_err_invalid;
    kiovec iov[1] = { { bytes, room } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    m.control = control;
    m.controllen = sizeof control;
    okm_long r;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&m), 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    *got = static_cast<kal_uintptr>(r);
    *count = 0;
    if (m.controllen >= cmsg_len(0)) {
        const auto* h = reinterpret_cast<const kcmsghdr*>(control);
        if (h->level == okm::sol_socket && h->type == scm_rights) {
            const kal_uintptr n = (h->len - cmsg_len(0)) / sizeof(int);
            int received[kMaxHandles];
            okm::copy(received, control + align4(sizeof(kcmsghdr)), n * sizeof(int));
            for (kal_uintptr i = 0; i < n; ++i) {
                if (slots == 0) { okm::sys(okm::nr_close, received[i]); continue; }
                okm::sys(okm::nr_fcntl, received[i], okm::f_setfd, okm::fd_cloexec);
                handles[i] = kal_handle{ KAL_KIND_FILE, okm::pack(received[i]) };
            }
            if (slots > 0) *count = n;
        }
    }
    return kal_ok;
}

bool okm_is_local_stream(int fd) { return is_channel(fd); }

kal_uintptr okm_conn_max_handles(void) { return kMaxHandles; }

}  // extern "C"
