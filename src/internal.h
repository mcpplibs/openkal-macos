// What one unit of this implementation defines for another: the operations each interface's unit
// implements for one kind of resource, which the general operations of openkal 0.27 --- kal_close,
// kal_stream_of, kal_props, and openkal.conn --- dispatch to. None begins with `kal_', so none is part
// of the surface (clause 9).
#pragma once
#include "sys.h"
#include <openkal.h>

namespace okm {

// THE SHAPE OF A CONNECTION IS IN ITS WORD. A message shape here is a local stream socket that frames what
// it carries (channel.cpp), the same kind of socket a stream shape is, so the socket cannot say which it
// is. The word does: a packed handle holds a descriptor below 65536 plus one in its low half
// (handle.h), so this position is never part of it. Every operation on a connection takes the position off
// before it unpacks the word, and nothing is kept in a table (clause 7.1).
inline constexpr okm_uptr kMessageConn = okm_uptr{1} << 31;
inline bool message_conn(okm_uptr h) { return (h & kMessageConn) != 0; }
inline okm_uptr conn_word(okm_uptr h) { return h & ~kMessageConn; }

}  // namespace okm

extern "C" {

// fs.cpp
void okm_fs_close_dir(kal_dir d);
void okm_fs_close_file(kal_file f);
kal_stream okm_fs_stream(kal_file f);
// process.cpp
void okm_process_close(kal_process p);
void okm_job_close(kal_job j);
void okm_pipe_close(kal_stream s);
// secret.cpp, datagram.cpp
void okm_secret_close(kal_secret_store s);
void okm_datagram_close(kal_datagram d);

// net.cpp: the stream shape
int okm_net_connect(const kal_endpoint* to, kal_conn* out);
int okm_net_listen(const kal_endpoint* local, kal_listener* out);
int okm_net_accept(kal_listener l, kal_conn* out);
int okm_net_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okm_net_connect_at(kal_dir base, const char* name, kal_uintptr len, kal_conn* out);
kal_stream okm_net_stream(kal_conn c);
int okm_net_peer(kal_conn c, kal_endpoint* out);
int okm_net_local(kal_conn c, kal_endpoint* out);
int okm_net_listener_local(kal_listener l, kal_endpoint* out);
int okm_net_shutdown(kal_conn c, int direction);
void okm_net_close(kal_conn c);
void okm_net_close_listener(kal_listener l);

// channel.cpp: the message shapes, and the stream with handles. Each takes a word without
// kMessageConn and gives one without it.
int okm_channel_pair(kal_conn* a, kal_conn* b);
int okm_channel_send(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count);
int okm_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count);
int okm_channel_limits(kal_uintptr* bytes, kal_uintptr* handles);
int okm_channel_adopt(kal_stream s, kal_conn* out);
int okm_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okm_channel_accept(kal_listener l, kal_conn* out);
int okm_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, kal_conn* out);
int okm_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr* sent);
int okm_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count);
bool okm_is_local_stream(int fd);
kal_uintptr okm_conn_max_handles(void);

// Each interface's properties (kal_props).
kal_uintptr okm_random_props(void);
kal_uintptr okm_time_props(void);
kal_uintptr okm_process_props(void);
kal_uintptr okm_task_props(void);
kal_uintptr okm_exec_props(void);
kal_uintptr okm_space_props(void);
kal_uintptr okm_region_props(void);
kal_uintptr okm_prof_props(void);
kal_uintptr okm_debug_props(void);
kal_uintptr okm_datagram_props(void);
kal_uintptr okm_net_props(void);

}
