// openkal.conn (openkal 0.27, clause 7.22), as this kernel does it.
//
// EVERY SHAPE IS A STREAM SOCKET HERE. A stream is TCP or a local stream socket (net.cpp); a message
// shape is a local stream socket that frames each message and carries its descriptors with it
// (channel.cpp); the stream with handles is a local stream socket with descriptors beside its bytes
// (`SCM_RIGHTS', no header). The socket cannot tell a message shape from a stream, so the word does
// (internal.h, kMessageConn): set on every message-shaped connection and listener this unit gives, taken off
// before the unit of the shape is called.
#include "sys.h"
#include "handle.h"
#include "internal.h"

namespace {

bool message_shape(kal_uintptr shape) { return (shape & KAL_CONN_MESSAGE) != 0; }
bool known_shape(kal_uintptr shape) { return (shape & ~(KAL_CONN_MESSAGE | KAL_CONN_HANDLES)) == 0; }

// Exactly one of a name and an endpoint.
int place_kind(const kal_place* at) {
    if (at == nullptr || at->size < sizeof(kal_place)) return -1;
    const bool name = at->name != nullptr || at->len != 0;
    const bool address = at->endpoint != nullptr;
    if (name == address) return -1;
    return name ? 0 : 1;
}

// A connection of a message shape: its word marked.
int marked(int e, kal_uintptr& h) {
    if (e == kal_ok) h |= okm::kMessageConn;
    return e;
}

}  // namespace

extern "C" {

int kal_conn_pair(kal_uintptr shape, kal_conn* a, kal_conn* b) {
    if (!known_shape(shape) || a == nullptr || b == nullptr) return kal_err_invalid;
    if (message_shape(shape)) {
        const int e = okm_channel_pair(a, b);
        if (e == kal_ok) { a->h |= okm::kMessageConn; b->h |= okm::kMessageConn; }
        return e;
    }
    // A pair of streams is a pair of local stream sockets, prepared as a channel's ends are, which is
    // also what a stream with handles is.
    const int e = okm_channel_pair(a, b);
    return e;
}

int kal_conn_listen(kal_uintptr shape, const kal_place* at, kal_listener* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    switch (place_kind(at)) {
        case 0: return message_shape(shape) ? marked(okm_channel_listen_at(at->dir, at->name, at->len, out), out->h)
                                            : okm_net_listen_at(at->dir, at->name, at->len, out);
        case 1: return shape == 0 ? okm_net_listen(at->endpoint, out) : kal_err_not_supported;
        default: return kal_err_invalid;
    }
}

int kal_conn_accept(kal_listener l, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    if (okm::message_conn(l.h)) return marked(okm_channel_accept(kal_listener{ okm::conn_word(l.h) }, out), out->h);
    return okm_net_accept(l, out);
}

int kal_conn_open(kal_uintptr shape, const kal_place* at, kal_conn* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    switch (place_kind(at)) {
        case 0: return message_shape(shape) ? marked(okm_channel_connect_at(at->dir, at->name, at->len, out), out->h)
                                            : okm_net_connect_at(at->dir, at->name, at->len, out);
        case 1: return shape == 0 ? okm_net_connect(at->endpoint, out) : kal_err_not_supported;
        default: return kal_err_invalid;
    }
}

int kal_conn_adopt(kal_stream s, kal_uintptr shape, kal_conn* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    if (message_shape(shape)) return marked(okm_channel_adopt(s, out), out->h);
    const okm_long fd = static_cast<okm_long>(s.h);
    if (fd < 0 || fd >= okm::kMaxDescriptor) return kal_err_invalid;
    int type = 0;
    unsigned len = sizeof type;
    if (okm::failed(okm::sys(okm::nr_getsockopt, fd, okm::sol_socket, 0x1008 /* SO_TYPE */,
                             reinterpret_cast<okm_long>(&type), reinterpret_cast<okm_long>(&len)))
        || type != okm::sock_stream)
        return kal_err_invalid;
    out->h = okm::pack(static_cast<int>(fd));
    return out->h == 0 ? kal_err_invalid : kal_ok;
}

int kal_conn_send(kal_conn l, const kal_message* m, kal_uintptr* sent) {
    if (m == nullptr || sent == nullptr || m->size < sizeof(kal_message)) return kal_err_invalid;
    if (okm::message_conn(l.h)) {
        const int e = okm_channel_send(kal_conn{ okm::conn_word(l.h) }, m->bytes, m->len, m->handles, m->count);
        *sent = e == kal_ok ? m->len : 0;
        return e;
    }
    const int fd = okm::unpack(l.h);
    if (fd < 0) return kal_err_invalid;
    return okm_stream_send(fd, m->bytes, m->len, m->handles, m->count, sent);
}

int kal_conn_recv(kal_conn l, kal_message* m) {
    if (m == nullptr || m->size < sizeof(kal_message)) return kal_err_invalid;
    kal_uintptr got = 0, count = 0;
    int e;
    if (okm::message_conn(l.h)) {
        e = okm_channel_receive(kal_conn{ okm::conn_word(l.h) }, m->bytes, m->len, &got, m->handles, m->count, &count);
    } else {
        const int fd = okm::unpack(l.h);
        if (fd < 0) return kal_err_invalid;
        e = okm_stream_receive(fd, m->bytes, m->len, &got, m->handles, m->count, &count);
    }
    if (e == kal_ok || e == kal_err_no_space) {
        m->len = got;
        m->count = count;
    }
    return e;
}

int kal_conn_shutdown(kal_conn l, int direction) { return okm_net_shutdown(kal_conn{ okm::conn_word(l.h) }, direction); }

int kal_conn_endpoint(kal_handle h, int which, kal_endpoint* out) {
    if (out == nullptr) return kal_err_invalid;
    const kal_uintptr word = okm::conn_word(h.h);
    if (h.kind == KAL_KIND_CONN) {
        if (which == KAL_CONN_PEER) return okm_net_peer(kal_conn{ word }, out);
        if (which == KAL_CONN_LOCAL) return okm_net_local(kal_conn{ word }, out);
        return kal_err_invalid;
    }
    if (h.kind == KAL_KIND_LISTENER && which == KAL_CONN_LOCAL) return okm_net_listener_local(kal_listener{ word }, out);
    return kal_err_invalid;
}

int kal_conn_limits(kal_uintptr shape, kal_uintptr* bytes, kal_uintptr* handles) {
    if (!known_shape(shape) || bytes == nullptr || handles == nullptr) return kal_err_invalid;
    if (message_shape(shape)) {
        const int e = okm_channel_limits(bytes, handles);
        if (e == kal_ok && (shape & KAL_CONN_HANDLES) == 0) *handles = 0;
        return e;
    }
    *bytes = ~kal_uintptr{0};   // a stream send is bounded by nothing but the caller's buffer
    *handles = (shape & KAL_CONN_HANDLES) != 0 ? okm_conn_max_handles() : 0;
    return kal_ok;
}

}  // extern "C"
