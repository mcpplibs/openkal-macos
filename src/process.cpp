#include "sys.h"
#include "handle.h"
#include "rights.h"

// This system's sandbox, which its library supplies and no C library in this
// ecosystem defines (port/libSystem.tbd); and the parts of its `fork' a
// confined start duplicates with (space.cpp).
extern "C" int sandbox_init_with_parameters(const char* profile, unsigned long long flags,
                                            const char* const parameters[], char** error);
namespace okm {
void fork_prepare();
void fork_parent();
void fork_child();
}
#include <openkal/process.h>
#include <openkal/memory.h>
#include <openkal/task.h>
#include <openkal/time.h>

namespace okm { extern bool g_pipe_ignored_here; }

// A program image that has been started.
//
// This system has no operation that starts a program relative to a directory,
// so the directory is entered by the duplicate before it replaces itself --- a
// duplicate that exists for the length of two calls, is not a resource the
// caller receives, and is exactly what openkal declines to offer for that
// reason. The caller's own working directory is not touched, which is the
// property the interface requires and which an implementation that entered the
// directory before duplicating would not have.

namespace {

bool units_observable();   // defined beside the unit's reference (clause 7.18)



// --- confinement (0.23): this system's sandbox ---------------------------------
//
// THE RULES ARE THIS SYSTEM'S PROFILE LANGUAGE, applied to the started program
// before it is replaced (`sandbox_init_with_parameters'), and kept across the
// replacement. Everything is allowed but reading a file's content outside the
// grants and this system's own libraries, and writing outside the grants that
// are not read-only and the devices a program writes to. Asking whether a name
// exists, and what it is, is not refused: it reveals what the name is, which
// the rule above already allows a program to learn by trying.
//
// THE RULES ARE AS LONG AS THE GRANTS MAKE THEM (0.22.1). A fixed 16 KiB was
// exceeded by sixteen long grants, and the start was refused with
// kal_err_invalid, which says the request was malformed. The capacity is now
// the bound of what `build' can write --- the fixed rules, the program's name
// quoted, and each grant's name quoted in both rules --- and memory for it is
// obtained before the start. A start whose rules cannot be held fails with
// kal_err_no_memory; one whose rules outgrow the bound, which the bound
// excludes, with kal_err_no_space.
struct profile {
    static constexpr okm_uptr kFixed = 1024;          // the literal rules, with room
    static constexpr okm_uptr kName  = 1024;          // F_GETPATH's MAXPATHLEN
    static constexpr okm_uptr kGrant = 2 * (16 + 2 * kName + 2);
    char*    text = nullptr;
    okm_uptr cap  = 0;
    okm_uptr n    = 0;
    profile() = default;
    profile(const profile&) = delete;
    profile& operator=(const profile&) = delete;
    ~profile() { if (text) kal_free(text, cap, 1); }
    bool reserve(kal_uintptr grants, const char* program) {
        okm_uptr p = 0;
        while (program[p]) ++p;
        cap  = kFixed + 2 * p + 4 + grants * kGrant;
        text = static_cast<char*>(kal_alloc(cap, 1));
        return text != nullptr;
    }
    bool put(const char* s) { while (*s) { if (n + 1 >= cap) return false; text[n++] = *s++; } text[n] = '\0'; return true; }
    bool quoted(const char* s) {
        if (!put("\"")) return false;
        for (; *s; ++s) {
            if (n + 3 >= cap) return false;
            if (*s == '"' || *s == '\\') text[n++] = '\\';
            text[n++] = *s;
        }
        text[n] = '\0';
        return put("\"");
    }
    int build(const okm_long* grants, const okm_u32* rights, kal_uintptr g, const char* program) {
        if (!reserve(g, program)) return kal_err_no_memory;
        char path[kName];
        bool ok = put("(version 1)\n(allow default)\n(deny file-write* (require-not (require-any"
                      " (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\")");
        for (kal_uintptr i = 0; ok && i < g; ++i) {
            if (rights[i] & okm::rights::read_only) continue;
            if (okm::failed(okm::sys(okm::nr_fcntl, grants[i], okm::f_getpath, reinterpret_cast<okm_long>(path)))) continue;
            ok = put(" (subpath ") && quoted(path) && put(")");
        }
        // WHAT A PROGRAM OF THIS SYSTEM READS BEFORE ITS FIRST INSTRUCTION:
        // its libraries, in /System, /usr/lib and the system's cryptex
        // (/private/preboot/Cryptexes), the loader's caches, and the root
        // directory itself, which the system's start reads --- refused it, a
        // program is ended there (measured on macOS 15: SIGABRT, termination
        // namespace 35, `deny file-read-data /'). The root's entries are names,
        // which every program may learn by trying them.
        ok = ok && put(")))\n(deny file-read-data (require-not (require-any"
                       " (literal \"/\") (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/usr/share\")"
                       " (subpath \"/private/var/db/dyld\") (subpath \"/private/preboot/Cryptexes\")"
                       " (subpath \"/Library/Apple\") (subpath \"/dev\")"
                       " (literal ") && quoted(program) && put(")");
        for (kal_uintptr i = 0; ok && i < g; ++i) {
            if (okm::failed(okm::sys(okm::nr_fcntl, grants[i], okm::f_getpath, reinterpret_cast<okm_long>(path)))) continue;
            ok = put(" (subpath ") && quoted(path) && put(")");
        }
        return ok && put(")))\n") ? kal_ok : kal_err_no_space;
    }
};

constexpr char     kPreopens[]  = "KAL_PREOPENS=";
constexpr okm_uptr kPreopensLen = sizeof kPreopens - 1;
constexpr okm_uptr kPidDigits   = 10;

// THE TWO VARIABLES 0.23 WRITES BESIDE IT: what each grant carries
// (`KAL_GRANT_RIGHTS', read in fs.cpp) and the started program's resource
// preference (`KAL_RESOURCES', read in env.cpp). A value of either the caller
// supplied is left out where this start writes its own. A start that states no
// preference writes none and leaves the caller's variable where it is: the
// preference is inherited through the environment the caller gives
// (openkal 0.26.1, clause 7.17), and a program that is not an openkal program
// receives exactly that environment.
constexpr char     kRights[]     = "KAL_GRANT_RIGHTS=";
constexpr okm_uptr kRightsLen    = sizeof kRights - 1;
constexpr char     kResources[]  = "KAL_RESOURCES=";
constexpr okm_uptr kResourcesLen = sizeof kResources - 1;

bool starts_with(const char* s, kal_uintptr n, const char* key, okm_uptr klen) {
    if (n < klen) return false;
    for (okm_uptr i = 0; i < klen; ++i) if (s[i] != key[i]) return false;
    return true;
}

// What one start conveys beside the grants' names.
struct conveyance {
    char        rights[4096];
    okm_uptr    rights_len = 0;
    bool        any_rights = false;
    okm_long    record_src[16];
    kal_uintptr records = 0;
    const char* resources = nullptr;
};

bool names_preopens(const char* s, kal_uintptr n) {
    if (n < kPreopensLen) return false;
    for (okm_uptr i = 0; i < kPreopensLen; ++i)
        if (s[i] != kPreopens[i]) return false;
    return true;
}

okm_uptr digits(okm_uptr v) {
    okm_uptr n = 1;
    while (v >= 10) { v /= 10; ++n; }
    return n;
}

char* put_decimal(char* o, okm_uptr v) {
    char b[24]; int i = 0;
    do { b[i++] = static_cast<char>('0' + v % 10); v /= 10; } while (v);
    while (i) *o++ = b[--i];
    return o;
}

// Every descriptor from `from' upward is marked to close when the image is
// replaced. This kernel has no `close_range'. What it has is `/dev/fd', which
// lists the descriptors of the process reading it, so exactly those are marked;
// where it cannot be read, every number below the descriptor limit is tried,
// and an unlimited limit is taken as OPEN_MAX, which is the bound this system's
// own C library applies in the same case.
void close_on_exec_from(okm_long from) {
    const okm_long dir = okm::sys(okm::nr_openat, okm::at_fdcwd,
                                  reinterpret_cast<okm_long>("/dev/fd"),
                                  okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
    if (!okm::failed(dir)) {
        alignas(8) char buf[4096];
        okm_i64 position = 0;
        for (;;) {
            const okm_long n = okm::sys(okm::nr_getdirentries64, dir,
                                        reinterpret_cast<okm_long>(buf),
                                        static_cast<okm_long>(sizeof buf),
                                        reinterpret_cast<okm_long>(&position));
            if (okm::interrupted(n)) continue;
            if (okm::failed(n) || n == 0) break;
            for (okm_long at = 0; at < n; ) {
                const auto* d = reinterpret_cast<const okm::kdirent64*>(buf + at);
                okm_long fd = 0; bool number = d->namlen > 0;
                for (unsigned short c = 0; c < d->namlen; ++c) {
                    if (d->name[c] < '0' || d->name[c] > '9') { number = false; break; }
                    fd = fd * 10 + (d->name[c] - '0');
                }
                if (number && fd >= from && fd != dir)
                    okm::sys(okm::nr_fcntl, fd, okm::f_setfd, okm::fd_cloexec);
                if (d->reclen == 0) break;
                at += d->reclen;
            }
        }
        okm::sys(okm::nr_close, dir);
        return;
    }

    okm_u64 lim[2] = { 256, 256 };
    okm::sys(okm::nr_getrlimit, okm::rlimit_nofile, reinterpret_cast<okm_long>(lim));
    const okm_u64 bound = lim[0] > static_cast<okm_u64>(okm::open_max)
                        ? static_cast<okm_u64>(okm::open_max) : lim[0];
    for (okm_long fd = from; static_cast<okm_u64>(fd) < bound; ++fd)
        okm::sys(okm::nr_fcntl, fd, okm::f_setfd, okm::fd_cloexec);
}

// The counted arrays the interface takes become the terminated arrays this
// kernel takes. Every allocation happens before the program is duplicated, so
// that the duplicate performs nothing but a few calls: a duplicate of a program
// that has more than one execution context may hold a lock no context in it
// will release.
struct vector {
    char** slots = nullptr;
    char*  bytes = nullptr;
    okm_uptr slots_bytes = 0;
    okm_uptr bytes_bytes = 0;
    bool   ok = true;

    bool build(const char** items, const kal_uintptr* lens, kal_uintptr n) {
        okm_uptr total = 0;
        for (kal_uintptr i = 0; i < n; ++i) total += lens[i] + 1;
        slots_bytes = (n + 1) * sizeof(char*);
        bytes_bytes = total == 0 ? 1 : total;
        slots = static_cast<char**>(kal_alloc(slots_bytes, alignof(char*)));
        bytes = static_cast<char*>(kal_alloc(bytes_bytes, 1));
        if (!slots || !bytes) { ok = false; return false; }
        okm_uptr at = 0;
        for (kal_uintptr i = 0; i < n; ++i) {
            okm::copy(bytes + at, items[i], lens[i]);
            bytes[at + lens[i]] = '\0';
            slots[i] = bytes + at;
            at += lens[i] + 1;
        }
        slots[n] = nullptr;
        return true;
    }

    // THE ENVIRONMENT, WHICH CARRIES THE NAMES OF THE GRANTED DIRECTORIES.
    //
    // A granted directory reaches the started program as a descriptor, and a
    // descriptor carries no name. The names travel in one variable,
    //
    //     KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}
    //
    // which the started program reads when it first enumerates its preopens
    // (`table' in fs.cpp). The arrangement and its spelling are openkal-linux's,
    // which takes them from systemd's LISTEN_FDS, LISTEN_FDNAMES and LISTEN_PID;
    // one spelling on both kernels is what lets a program read its grants
    // without knowing which implementation started it. It is bound to the
    // process it was written for in the same way: `<pid>' is ten digits written
    // by the duplicate once it knows its own number, so a value inherited
    // through a program that does not read it, a shell for example, names no
    // one when it arrives one generation further down.
    //
    // Every variable of that name the caller supplied is left out, so a value
    // is never forwarded; one is added only when the caller asked for grants,
    // and asking for none (a count of zero) is a value with no entries.
    char*    pid_digits = nullptr;
    char*    rights_pid_digits = nullptr;

    bool build_env(const char** items, const kal_uintptr* lens, kal_uintptr n,
                   const kal_preopen* grants, kal_uintptr g, const conveyance& c) {
        auto left_out = [&](const char* s, kal_uintptr l) {
            return names_preopens(s, l) || starts_with(s, l, kRights, kRightsLen)
                || (c.resources && starts_with(s, l, kResources, kResourcesLen));
        };
        kal_uintptr kept = 0;
        okm_uptr total = 0;
        for (kal_uintptr i = 0; i < n; ++i) {
            if (left_out(items[i], lens[i])) continue;
            ++kept; total += lens[i] + 1;
        }
        okm_uptr extra = 0;
        if (grants) {
            extra = kPreopensLen + kPidDigits + 1;
            for (kal_uintptr i = 0; i < g; ++i)
                extra += 3 + digits(3 + i) + digits(grants[i].len) + grants[i].len;
        }
        if (c.any_rights) extra += kRightsLen + kPidDigits + c.rights_len + 1;
        const okm_uptr res_len = c.resources ? okm::length(c.resources) : 0;
        if (c.resources) extra += kResourcesLen + res_len + 1;
        slots_bytes = (kept + (grants ? 1 : 0) + (c.any_rights ? 1 : 0) + (c.resources ? 1 : 0) + 1)
                    * sizeof(char*);
        bytes_bytes = total + extra == 0 ? 1 : total + extra;
        slots = static_cast<char**>(kal_alloc(slots_bytes, alignof(char*)));
        bytes = static_cast<char*>(kal_alloc(bytes_bytes, 1));
        if (!slots || !bytes) { ok = false; return false; }
        okm_uptr at = 0, k = 0;
        for (kal_uintptr i = 0; i < n; ++i) {
            if (left_out(items[i], lens[i])) continue;
            okm::copy(bytes + at, items[i], lens[i]);
            bytes[at + lens[i]] = '\0';
            slots[k++] = bytes + at;
            at += lens[i] + 1;
        }
        if (grants) {
            char* o = bytes + at;
            slots[k++] = o;
            okm::copy(o, kPreopens, kPreopensLen); o += kPreopensLen;
            pid_digits = o;
            okm::fill(o, '0', kPidDigits); o += kPidDigits;
            for (kal_uintptr i = 0; i < g; ++i) {
                *o++ = ';'; o = put_decimal(o, 3 + i);
                *o++ = ','; o = put_decimal(o, grants[i].len);
                *o++ = ',';
                okm::copy(o, grants[i].name, grants[i].len); o += grants[i].len;
            }
            *o = '\0';
            at = static_cast<okm_uptr>(o + 1 - bytes);
        }
        if (c.any_rights) {
            char* o = bytes + at;
            slots[k++] = o;
            okm::copy(o, kRights, kRightsLen); o += kRightsLen;
            rights_pid_digits = o;
            okm::fill(o, '0', kPidDigits); o += kPidDigits;
            okm::copy(o, c.rights, c.rights_len); o += c.rights_len;
            *o = '\0';
            at = static_cast<okm_uptr>(o + 1 - bytes);
        }
        if (c.resources) {
            char* o = bytes + at;
            slots[k++] = o;
            okm::copy(o, kResources, kResourcesLen); o += kResourcesLen;
            okm::copy(o, c.resources, res_len); o += res_len;
            *o = '\0';
            at = static_cast<okm_uptr>(o + 1 - bytes);
        }
        slots[k] = nullptr;
        return true;
    }

    // In the duplicate, which is the first point at which the number is known.
    void stamp(okm_long pid) const {
        char* const where[2] = { pid_digits, rights_pid_digits };
        for (char* d : where) {
            if (!d) continue;
            okm_long v = pid;
            for (int i = static_cast<int>(kPidDigits) - 1; i >= 0; --i) {
                d[i] = static_cast<char>('0' + v % 10);
                v /= 10;
            }
        }
    }

    ~vector() {
        if (slots) kal_free(slots, slots_bytes, alignof(char*));
        if (bytes) kal_free(bytes, bytes_bytes, 1);
    }
};

constexpr okm_long nr_fchdir = 13;
// openkal 0.11: the unit a started program joins.
constexpr okm_long nr_setpgid = 82;
// openkal 0.26.3: a session of its own, and the terminal's foreground group.
constexpr okm_long nr_setsid = 147;
constexpr okm_long nr_getpgid = 151;
// _IOR('t', 19, struct termios), _IOR('t', 119, int) and _IOW('t', 118, int).
constexpr okm_long tiocgeta  = 0x40000000L | (72L << 16) | ('t' << 8) | 19;
constexpr okm_long tiocgpgrp = 0x40000000L | (4L << 16) | ('t' << 8) | 119;
constexpr okm_long tiocspgrp = 0x80000000L | (4L << 16) | ('t' << 8) | 118;
bool is_terminal(okm_long fd) {
    unsigned char t[72];
    return !okm::failed(okm::sys(okm::nr_ioctl, fd, tiocgeta, reinterpret_cast<okm_long>(t)));
}
// Sets the foreground group of the terminal at `fd' with SIGTTOU held, which a
// process outside the foreground would otherwise be stopped by.
okm_long set_foreground(okm_long fd, int group) {
    unsigned int ttou = 1u << (22 - 1), previous = 0;
    okm::sys(okm::nr_sigprocmask, 1 /* SIG_BLOCK */, reinterpret_cast<okm_long>(&ttou),
             reinterpret_cast<okm_long>(&previous));
    const okm_long r = okm::sys(okm::nr_ioctl, fd, tiocspgrp, reinterpret_cast<okm_long>(&group));
    okm::sys(okm::nr_sigprocmask, 3 /* SIG_SETMASK */, reinterpret_cast<okm_long>(&previous), 0);
    return r;
}

// --- reporting a replacement that failed -----------------------------------
//
// THE REPLACEMENT HAPPENS IN THE DUPLICATE, SO ITS FAILURE WAS REPORTED TO
// NOBODY. Version 0.13.
//
// A program is started here by duplicating this image and replacing the
// duplicate. The replacement is the part that can fail --- the name is absent,
// or is a directory, or is not a program, or may not be executed --- and it
// failed inside an image the caller does not have. This implementation ended
// that image with 127 and answered kal_ok with a handle, so a caller learned
// something was wrong only by waiting and reading 127, which is exactly what a
// program that RAN and exited 127 reports. openkal SPEC.md clause 11 entry 16.
//
// The arrangement is openkal-linux's: a pipe whose ends close when the image
// is replaced. Nothing arrives, the replacement happened; a value arrives, it
// did not, and the value says why.
struct exec_report {
    int  fd[2] = { -1, -1 };
    bool armed = false;

    // THE PIPE MUST NOT SIT WHERE THE DUPLICATE IS ABOUT TO PLACE SOMETHING.
    // The duplicate places streams at 0, 1 and 2 and granted directories at 3
    // and upwards, so a pipe that happened to hold one of those numbers would
    // be closed by the very placement whose failure it exists to report --- and
    // the parent would then read end-of-input and call that success.
    //
    // F_DUPFD_CLOEXEC answers the lowest FREE descriptor at or above a bound,
    // atomically. There is no pipe2 on this kernel, so each end is marked
    // close-on-exec separately before being lifted; a caller that spawns from
    // one context, which is what this operation is used from, is not affected
    // by the two steps not being atomic with each other.
    bool open(kal_uintptr placements) {
        okm_long w = -1;
        const okm_long r = okm::pipe_pair(w);
        if (okm::failed(r)) return false;
        fd[0] = static_cast<int>(r);
        fd[1] = static_cast<int>(w);
        okm::sys(okm::nr_fcntl, fd[0], okm::f_setfd, okm::fd_cloexec);
        okm::sys(okm::nr_fcntl, fd[1], okm::f_setfd, okm::fd_cloexec);
        const okm_long floor = 3 + static_cast<okm_long>(placements);
        armed = lift(fd[0], floor) && lift(fd[1], floor);
        if (!armed) close_both();
        return armed;
    }

    void close_both() {
        if (fd[0] >= 0) okm::sys(okm::nr_close, fd[0]);
        if (fd[1] >= 0) okm::sys(okm::nr_close, fd[1]);
        fd[0] = fd[1] = -1;
    }

    // In the duplicate, once the replacement has returned --- which it does
    // only when it did not happen.
    void say(okm_long failure) const {
        if (!armed) return;
        okm_long value = failure;
        okm::sys(okm::nr_write, fd[1],
                 reinterpret_cast<okm_long>(&value), sizeof value);
    }

    // In this image. Zero when the replacement happened, otherwise the
    // kernel's own negative value for why it did not.
    okm_long heard() {
        if (!armed) return 0;
        okm::sys(okm::nr_close, fd[1]);
        fd[1] = -1;
        okm_long value = 0;
        okm_long n;
        // A transfer this short is not divided, but it can be interrupted.
        do {
            n = okm::sys(okm::nr_read, fd[0],
                         reinterpret_cast<okm_long>(&value), sizeof value);
        } while (n == -okm::e_intr);
        okm::sys(okm::nr_close, fd[0]);
        fd[0] = -1;
        return (n == static_cast<okm_long>(sizeof value)) ? value : 0;
    }

private:
    static bool lift(int& f, okm_long floor) {
        const okm_long n = okm::sys(okm::nr_fcntl, f, okm::f_dupfd_cloexec, floor);
        if (okm::failed(n)) return false;
        okm::sys(okm::nr_close, f);
        f = static_cast<int>(n);
        return true;
    }
};

// A duplicate that could not be replaced is ended, and this image waits for it
// so that nothing is left for a caller to meet later. It is the one wait this
// implementation performs that a caller did not ask for, and it is bounded:
// the duplicate has already reached `exit'.
inline void reap(okm_long child) {
    int status = 0;
    okm_long r;
    do {
        r = okm::sys(okm::nr_wait4, child,
                     reinterpret_cast<okm_long>(&status), 0, 0);
    } while (r == -okm::e_intr);
}

}  // namespace

extern "C" {

// Starting a program. One function since openkal 0.11, where three declarations
// became one and their modifiers became positions in `kal_spawn'.
//
// AND THIS IMPLEMENTATION IS WHERE THE MISSING MODIFIER WAS ALREADY VISIBLE,
// which is worth recording rather than quietly fixing.
//
// This kernel has no `execveat', so a program named relative to a directory has
// always been started by entering that directory first --- the `fchdir(base)'
// below used to be the whole story. So a started program's working directory WAS
// `base' here, and on the other kernel it was whatever that implementation
// happened to be in. Same openkal calls, two different observable answers,
// and neither was wrong because the specification said nothing.
//
// ⇒ 0.11 gives the caller a second directory, and both implementations now enter
// the one the caller named. The divergence is gone because the thing that caused
// it --- a property nobody had declared --- is declared.
}  // extern "C" (reopened below)

// --- the handles of this interface (0.17) ------------------------------------
//
// A started program's handle is its identifier. Since 0.17 two more kinds are
// told apart by the top byte: this program itself, and a program found by its
// identifier. This kernel has no descriptor for a program, so the second
// carries, above the identifier, twenty-four bits of the moment the program
// started --- what tells the program found apart from a later one given the
// same number (process.h: "records started_ns at the open").
namespace {
constexpr unsigned kind_child = 0, kind_self = 1, kind_opened = 2;
inline unsigned handle_kind(kal_process h) { return static_cast<unsigned>(h.h >> 56); }
inline okm_long handle_pid(kal_process h) { return static_cast<okm_long>(h.h & 0xffffffffu); }

// `proc_bsdinfo', as `proc_info' (PROC_PIDTBSDINFO) writes it.
struct bsdinfo {
    okm_u32 flags, status, xstatus, pid, ppid, uid, gid, ruid, rgid, svuid, svgid, rfu;
    char comm[16]; char name[32];
    okm_u32 nfiles, pgid, pjobc, tdev, tpgid; int nice;
    okm_u64 start_sec, start_usec;
};
static_assert(sizeof(bsdinfo) == 136, "proc_bsdinfo");

bool bsd(okm_long pid, bsdinfo& out) {
    const okm_long r = okm::sys(okm::nr_proc_info, 2 /* PROC_INFO_CALL_PIDINFO */, pid,
                                3 /* PROC_PIDTBSDINFO */, 0, reinterpret_cast<okm_long>(&out),
                                sizeof out);
    return !okm::failed(r) && r == static_cast<okm_long>(sizeof out);
}

okm_u32 start_mark(const bsdinfo& b) {
    const okm_u64 us = b.start_sec * 1000000ull + b.start_usec;
    return static_cast<okm_u32>((us ^ (us >> 24) ^ (us >> 48)) & 0xffffffu);
}

bool cpu_ns(okm_long pid, okm_u64& out) {
    alignas(8) unsigned char ri[400] = {};       // rusage_info_v0 and some
    const okm_long r = okm::sys(okm::nr_proc_info, 9 /* PROC_INFO_CALL_PIDRUSAGE */, pid,
                                0 /* RUSAGE_INFO_V0 */, 0, reinterpret_cast<okm_long>(ri), 0);
    if (okm::failed(r)) return false;
    okm_u64 user = 0, sys = 0;
    okm::copy(reinterpret_cast<char*>(&user), reinterpret_cast<const char*>(ri + 16), 8);
    okm::copy(reinterpret_cast<char*>(&sys), reinterpret_cast<const char*>(ri + 24), 8);
    okm_u32 n = 1, d = 1;
    okm::timebase(n, d);
    out = (user + sys) / d * n + (user + sys) % d * n / d;
    return true;
}

bool has_ended(kal_process h) {
    if (handle_kind(h) == kind_self) return false;
    bsdinfo b{};
    if (handle_kind(h) == kind_opened) {
        if (!bsd(handle_pid(h), b)) return true;
        if (b.status == 5 /* SZOMB */) return true;
        return start_mark(b) != static_cast<okm_u32>((h.h >> 32) & 0xffffffu);
    }
    alignas(8) unsigned char info[128] = {};
    const okm_long r = okm::sys(okm::nr_waitid, 1 /* P_PID */, handle_pid(h),
                                reinterpret_cast<okm_long>(info),
                                0x4 | 0x1 | 0x20 /* WEXITED | WNOHANG | WNOWAIT */);
    if (r == -10 /* ECHILD */) return true;
    if (okm::failed(r)) return false;
    int si_pid = 0;
    okm::copy(reinterpret_cast<char*>(&si_pid), reinterpret_cast<const char*>(info + 8), sizeof si_pid);
    return si_pid != 0;
}

// --- what a program and a unit use, and a limit on a unit (openkal 0.20) ----
//
// A PROGRAM'S MEMORY is its footprint as this kernel accounts it
// (`proc_pid_rusage', RUSAGE_INFO_V4: `ri_phys_footprint' now and
// `ri_lifetime_max_phys_footprint' at most), which is what the system's own
// tools report for a program. The kernel keeps the record of an ended program
// until it is collected, so `kal_process_wait' waits without collecting
// (WNOWAIT) and `kal_process_close' collects (0.18): what a program used remains
// readable while its handle is held.
//
// A UNIT IS A PROCESS GROUP, and this kernel lists a group's members
// (`proc_listpgrppids'): a unit's use is the sum of its members' footprints.
//
// A LIMIT IS SUPERVISED: a context started with the first limit observes the
// limited units and ends one it sees over its limit, every 500 ms below half
// the limit, 200 ms below four fifths and 100 ms above. This kernel has no
// ceiling upon a set of programs to delegate the limit to.
bool footprint(okm_long pid, okm_u64& now, okm_u64& peak) {
    alignas(8) unsigned char ri[296] = {};       // rusage_info_v4
    const okm_long r = okm::sys(okm::nr_proc_info, 9 /* PROC_INFO_CALL_PIDRUSAGE */, pid,
                                4 /* RUSAGE_INFO_V4 */, 0, reinterpret_cast<okm_long>(ri), 0);
    if (okm::failed(r)) return false;
    okm::copy(reinterpret_cast<char*>(&now), reinterpret_cast<const char*>(ri + 72), 8);
    okm::copy(reinterpret_cast<char*>(&peak), reinterpret_cast<const char*>(ri + 240), 8);
    if (peak < now) peak = now;
    return true;
}

// The members of process group `unit', at most `cap' of them, into `out'.
okm_long group_members(okm_long unit, int* out, okm_long cap) {
    const okm_long r = okm::sys(okm::nr_proc_info, 1 /* PROC_INFO_CALL_LISTPIDS */,
                                2 /* PROC_PGRP_ONLY */, unit, 0, reinterpret_cast<okm_long>(out),
                                cap * static_cast<okm_long>(sizeof(int)));
    if (okm::failed(r)) return 0;
    okm_long n = r / static_cast<okm_long>(sizeof(int));
    if (n > cap) n = cap;
    okm_long live = 0;
    for (okm_long i = 0; i < n; ++i) if (out[i] > 0) out[live++] = out[i];
    return live;
}

kal_u32 unit_use(okm_long unit, okm_u64& memory) {
    int pids[1024];
    const okm_long n = group_members(unit, pids, 1024);
    memory = 0;
    kal_u32 count = 0;
    for (okm_long i = 0; i < n; ++i) {
        okm_u64 now = 0, peak = 0;
        if (!footprint(pids[i], now, peak)) continue;
        memory += now;
        ++count;
    }
    return count;
}

// A unit this program limited. `killed' names the programs the supervisor
// ended for the limit: an ended program's group is not something this kernel
// reports reliably once it has ended, so the programs are recorded as they are
// ended.
struct limited { okm_long unit; okm_u64 limit; int ended; int count; int killed[64]; };
constexpr int kLimited = 64;
limited g_limited[kLimited];
volatile int g_limited_lock = 0;
int g_supervising = 0;
void lock_limited() { while (__atomic_exchange_n(&g_limited_lock, 1, __ATOMIC_ACQUIRE)) { } }
void unlock_limited() { __atomic_store_n(&g_limited_lock, 0, __ATOMIC_RELEASE); }
limited* row_of(okm_long unit) {
    for (auto& r : g_limited) if (r.unit == unit) return &r;
    return nullptr;
}

void supervise(void*) {
    for (;;) {
        okm_u64 worst = 0;
        bool any = false;
        for (int i = 0; i < kLimited; ++i) {
            lock_limited();
            const limited r = g_limited[i];
            unlock_limited();
            if (r.unit == 0 || r.limit == 0 || r.ended) continue;
            any = true;
            int pids[1024];
            const okm_long n = group_members(r.unit, pids, 1024);
            okm_u64 memory = 0;
            for (okm_long k = 0; k < n; ++k) {
                okm_u64 now = 0, peak = 0;
                if (footprint(pids[k], now, peak)) memory += now;
            }
            if (n == 0) continue;
            if (memory > r.limit) {
                // Recorded before they are ended, so that a wait that returns
                // because of the end already finds why.
                lock_limited();
                if (g_limited[i].unit == r.unit) {
                    g_limited[i].ended = 1;
                    for (okm_long k = 0; k < n && g_limited[i].count < 64; ++k)
                        g_limited[i].killed[g_limited[i].count++] = pids[k];
                }
                unlock_limited();
                okm::sys(okm::nr_kill, -r.unit, 9 /* SIGKILL */);
                continue;
            }
            const okm_u64 share = memory * 1000 / r.limit;
            if (share > worst) worst = share;
        }
        if (!any) {
            __atomic_store_n(&g_supervising, 0, __ATOMIC_RELEASE);
            lock_limited();
            bool again = false;
            for (const auto& r : g_limited) if (r.unit && r.limit && !r.ended) again = true;
            unlock_limited();
            if (!again || __atomic_exchange_n(&g_supervising, 1, __ATOMIC_ACQ_REL)) return;
            continue;
        }
        kal_time_sleep((worst < 500 ? 500u : worst < 800 ? 200u : 100u) * 1000u * 1000u);
    }
}

// Whether a program ended on SIGKILL was ended by its unit's limit: one the
// supervisor recorded as it ended it.
bool ended_by_limit(okm_long pid) {
    bool found = false;
    lock_limited();
    for (const auto& r : g_limited)
        for (int k = 0; r.unit && k < r.count && !found; ++k) found = r.killed[k] == pid;
    unlock_limited();
    return found;
}
}  // namespace

namespace okm {
// How a started program ended, read without collecting it; `block' waits for
// it. Shared with openkal.timeout. This kernel's `siginfo_t' places the code at
// 8, the identifier at 12 and the status at 20.
int child_outcome(okm_long pid, bool block, int* status, int* terminated, bool& ended) {
    alignas(8) unsigned char info[128] = {};
    okm_long r;
    do r = okm::sys(okm::nr_waitid, 1 /* P_PID */, pid, reinterpret_cast<okm_long>(info),
                    0x4 | 0x20 | (block ? 0 : 0x1) /* WEXITED | WNOWAIT [| WNOHANG] */);
    while (okm::interrupted(r));
    ended = false;
    if (okm::failed(r)) return okm::translate(r);
    int si_code = 0, si_pid = 0, si_status = 0;
    okm::copy(reinterpret_cast<char*>(&si_code), reinterpret_cast<const char*>(info + 8), sizeof si_code);
    okm::copy(reinterpret_cast<char*>(&si_pid), reinterpret_cast<const char*>(info + 12), sizeof si_pid);
    okm::copy(reinterpret_cast<char*>(&si_status), reinterpret_cast<const char*>(info + 20), sizeof si_status);
    if (si_pid == 0 && si_code == 0) return kal_ok;          // not yet
    ended = true;
    if (si_code == 1 /* CLD_EXITED */) {
        if (status) *status = si_status & 0xff;
        if (terminated) *terminated = 0;
    } else {
        if (status) *status = si_status;
        if (terminated) *terminated = (si_status == 9 && ended_by_limit(pid)) ? KAL_TERMINATED_LIMIT : 1;
    }
    return kal_ok;
}
}  // namespace okm

namespace {
// EVERY ENVIRONMENT ENTRY IS `NAME=value' (0.17, process.h).
bool entries_well_formed(const char** envp, const kal_uintptr* lens, kal_uintptr n) {
    for (kal_uintptr i = 0; i < n; ++i) {
        if (envp[i] == nullptr) return false;
        kal_uintptr eq = 0;
        while (eq < lens[i] && envp[i][eq] != '=') ++eq;
        if (eq == 0 || eq == lens[i]) return false;
    }
    return true;
}
}  // namespace

extern "C" {

int kal_process_self(kal_process* out) {
    if (out == nullptr) return kal_err_invalid;
    *out = kal_process{ (static_cast<kal_uintptr>(kind_self) << 56)
                        | static_cast<kal_uintptr>(okm::sys(okm::nr_getpid)) };
    return kal_ok;
}

int kal_process_open_id(kal_u64 id, kal_process* out) {
    if (out == nullptr || id == 0) return kal_err_invalid;
    if (id > 0x7fffffffu) return kal_err_not_found;
    bsdinfo b{};
    if (!bsd(static_cast<okm_long>(id), b)) {
        const okm_long probe = okm::sys(okm::nr_kill, static_cast<okm_long>(id), 0);
        return probe == -1 /* EPERM */ ? kal_err_permission : kal_err_not_found;
    }
    if (b.status == 5 /* SZOMB */) return kal_err_not_found;
    *out = kal_process{ (static_cast<kal_uintptr>(kind_opened) << 56)
                        | (static_cast<kal_uintptr>(start_mark(b)) << 32)
                        | static_cast<kal_uintptr>(id) };
    return kal_ok;
}

int kal_process_info(kal_process p, kal_u32 wanted, kal_program_info* out) {
    if (out == nullptr || p.h == 0 || out->self_size < 8) return kal_err_invalid;
    const kal_u32 self = out->self_size;
    kal_program_info v{};
    v.self_size = self;
    const okm_long pid = handle_pid(p);
    v.id = static_cast<kal_u64>(pid);
    v.present = KAL_PINFO_ID | KAL_PINFO_ENDED;
    const bool ended = has_ended(p);
    v.ended = ended ? 1u : 0u;
    bsdinfo b{};
    if (!ended && (wanted & KAL_PINFO_STARTED) && bsd(pid, b)) {
        v.started_ns = b.start_sec * 1000000000ull + b.start_usec * 1000ull;
        v.present |= KAL_PINFO_STARTED;
    }
    // CPU (0.21): of a started program that has ended, from the record the
    // kernel keeps until it is collected, as its peak memory below.
    okm_u64 c = 0;
    if ((wanted & KAL_PINFO_CPU) && (!ended || handle_kind(p) == kind_child) && cpu_ns(pid, c)) {
        v.cpu_ns = c;
        v.present |= KAL_PINFO_CPU;
    }
    // MEMORY (openkal 0.20): the footprint now and at most; of a started
    // program that has ended, the peak from the record the kernel keeps until it
    // is collected. Only where the structure has room for the fields.
    // Where the caller's structure reaches the fields: one built for 0.22 ends
    // with them, and is answered as it was.
    constexpr kal_u32 memory_end = static_cast<kal_u32>(__builtin_offsetof(kal_program_info, memory_peak_bytes) + 8);
    constexpr kal_u32 faults_end = static_cast<kal_u32>(__builtin_offsetof(kal_program_info, faults_major) + 8);
    if ((wanted & KAL_PINFO_MEMORY) && self >= memory_end
        && (!ended || handle_kind(p) == kind_child)) {
        okm_u64 now = 0, peak = 0;
        if (footprint(handle_kind(p) == kind_self ? okm::sys(okm::nr_getpid) : pid, now, peak)) {
            v.memory_bytes = ended ? 0 : now;
            v.memory_peak_bytes = peak;
            v.present |= KAL_PINFO_MEMORY;
        }
    }
    // PAGE FAULTS (0.23): this program's from the kernel's account of it
    // (`getrusage'), a running one's from its task (PROC_PIDTASKINFO: every
    // fault, and those that read a page in). Of an ended program this kernel
    // keeps no count of faults, and none is reported.
    if ((wanted & (KAL_PINFO_FAULTS | KAL_PINFO_MAJOR)) && self >= faults_end && !ended) {
        okm_u64 minor = 0, major = 0;
        bool ok = false;
        if (handle_kind(p) == kind_self) {
            okm_long ru[18] = {};
            ok = !okm::failed(okm::sys(okm::nr_getrusage, 0 /* RUSAGE_SELF */, reinterpret_cast<okm_long>(ru)));
            minor = static_cast<okm_u64>(ru[8]); major = static_cast<okm_u64>(ru[9]);
        } else {
            alignas(8) unsigned char ti[96] = {};
            const okm_long r = okm::sys(okm::nr_proc_info, 2 /* PROC_INFO_CALL_PIDINFO */, pid,
                                        4 /* PROC_PIDTASKINFO */, 0, reinterpret_cast<okm_long>(ti), sizeof ti);
            if (!okm::failed(r) && r >= 64) {
                int faults = 0, pageins = 0;
                okm::copy(&faults, ti + 52, 4);
                okm::copy(&pageins, ti + 56, 4);
                major = static_cast<okm_u64>(pageins);
                minor = faults > pageins ? static_cast<okm_u64>(faults - pageins) : 0;
                ok = true;
            }
        }
        if (ok) { v.faults_minor = minor; v.faults_major = major; v.present |= KAL_PINFO_FAULTS | KAL_PINFO_MAJOR; }
    }
    const kal_u32 n = self < sizeof v ? self : static_cast<kal_u32>(sizeof v);
    okm::copy(reinterpret_cast<char*>(out), reinterpret_cast<const char*>(&v), n);
    return kal_ok;
}

int kal_process_spawn(const kal_spawn* how,
                      const char* path, kal_uintptr path_len,
                      const char** argv, const kal_uintptr* argv_lens, kal_uintptr argc,
                      const char** envp, const kal_uintptr* envp_lens, kal_uintptr envc,
                      const kal_spawn_streams* streams,
                      kal_process* out) {
    if (how == nullptr || out == nullptr) return kal_err_invalid;

    const int b = okm::unpack(how->base.h);
    const int w = okm::unpack(how->work.h);
    if (b < 0 || w < 0) return kal_err_invalid;
    if (!okm::acceptable(path, path_len)) return kal_err_invalid;
    if (how->grant_count > 0 && how->grants == nullptr) return kal_err_invalid;

    // A LIFETIME THIS KERNEL CANNOT BIND IS REFUSED BEFORE ANYTHING STARTS.
    // The reason is unchanged from 0.10 and is stated at kal_process_props: the
    // binding must hold however the caller ends, including when it is killed
    // outright, and what this system offers instead is a WATCH, which needs a
    // live context to notice. Composing it would move the defect from "refused"
    // to "works except when it matters".
    constexpr kal_uintptr nulls = KAL_SPAWN_NULL_IN | KAL_SPAWN_NULL_OUT | KAL_SPAWN_NULL_ERR;
    constexpr kal_uintptr preferences = KAL_SPAWN_RESOURCES_BALANCED | KAL_SPAWN_RESOURCES_PERFORMANCE
                                      | KAL_SPAWN_RESOURCES_ECONOMY;
    if (how->flags & ~(nulls | preferences | KAL_SPAWN_CONFINE | KAL_SPAWN_FOREGROUND | KAL_SPAWN_NO_TERMINAL))
        return kal_err_not_supported;
    // THE TERMINAL'S FOREGROUND AND NONE AT ALL (0.26.3, clauses 7.20 and 7.21).
    const bool foreground = (how->flags & KAL_SPAWN_FOREGROUND) != 0;
    const bool no_terminal = (how->flags & KAL_SPAWN_NO_TERMINAL) != 0;
    if (foreground && how->job == nullptr) return kal_err_invalid;
    if (no_terminal) {
        if (foreground) return kal_err_invalid;
        if (how->job != nullptr && how->job->h != 0) return kal_err_invalid;
        const kal_uintptr null_at[3] = { KAL_SPAWN_NULL_IN, KAL_SPAWN_NULL_OUT, KAL_SPAWN_NULL_ERR };
        const kal_uintptr given[3] = { streams ? streams->in.h : 0, streams ? streams->out.h : 0,
                                       streams ? streams->err.h : 0 };
        for (int i = 0; i < 3; ++i) {
            if (how->flags & null_at[i]) continue;
            if (is_terminal(given[i] != 0 ? static_cast<okm_long>(given[i]) : i)) return kal_err_invalid;
        }
    }
    const int caller_group = static_cast<int>(okm::sys(nr_getpgid, 0));
    // ONE PREFERENCE (0.23).
    const kal_uintptr preference = how->flags & preferences;
    if ((preference & (preference - 1)) != 0) return kal_err_invalid;
    const bool confine = (how->flags & KAL_SPAWN_CONFINE) != 0;
    // THE NULL DEVICE BESIDE A STREAM AT ONE POSITION is two answers to one
    // question (openkal 0.22, clause 7.15).
    if (streams != nullptr
        && (((how->flags & KAL_SPAWN_NULL_IN) && streams->in.h != 0)
            || ((how->flags & KAL_SPAWN_NULL_OUT) && streams->out.h != 0)
            || ((how->flags & KAL_SPAWN_NULL_ERR) && streams->err.h != 0)))
        return kal_err_invalid;
    if (envc > 0 && (envp == nullptr || envp_lens == nullptr)) return kal_err_invalid;
    if (!entries_well_formed(envp, envp_lens, envc)) return kal_err_invalid;

    okm::terminated p(path, path_len);
    if (!p.ok) return kal_err_invalid;

    // Resolved before the duplication, because a failure after it would leave a
    // duplicate to be reaped and a caller with an error it cannot act upon. A
    // name travels in the environment, which cannot carry a zero byte.
    constexpr kal_uintptr max_grants = 16;
    if (how->grant_count > max_grants) return kal_err_invalid;
    okm_long granted[max_grants];
    for (kal_uintptr i = 0; i < how->grant_count; ++i) {
        const kal_preopen& g = how->grants[i];
        const int fd = okm::unpack(g.dir.h);
        if (fd < 0) return kal_err_invalid;
        if (g.len > okm::max_name || (g.len > 0 && g.name == nullptr)) return kal_err_invalid;
        for (kal_uintptr c = 0; c < g.len; ++c)
            if (g.name[c] == '\0') return kal_err_invalid;
        granted[i] = fd;
    }

    // WHAT EACH GRANT CARRIES, AND THE PREFERENCE (0.23).
    conveyance carry;
    okm_u32 grant_rights[max_grants] = {};
    for (kal_uintptr i = 0; i < how->grant_count; ++i) {
        okm_u32 flags = 0; int record = -1; const char* prefix = ""; okm_uptr plen = 0;
        if (!okm::rights::conveyed(static_cast<int>(granted[i]), &flags, &record, &prefix, &plen)) continue;
        grant_rights[i] = flags;
        long dest = -1;
        if (record >= 0 && carry.records < 16) {
            dest = static_cast<long>(3 + how->grant_count + carry.records);
            carry.record_src[carry.records++] = record;
        }
        char entry[64];
        char* o = entry;
        *o++ = ';'; o = put_decimal(o, i);
        *o++ = ','; o = put_decimal(o, flags);
        *o++ = ',';
        if (dest < 0) { *o++ = '-'; *o++ = '1'; } else o = put_decimal(o, static_cast<okm_uptr>(dest));
        *o++ = ','; o = put_decimal(o, plen);
        *o++ = ',';
        const okm_uptr head = static_cast<okm_uptr>(o - entry);
        if (carry.rights_len + head + plen >= sizeof carry.rights) return kal_err_invalid;
        okm::copy(carry.rights + carry.rights_len, entry, head); carry.rights_len += head;
        okm::copy(carry.rights + carry.rights_len, prefix, plen); carry.rights_len += plen;
        carry.any_rights = true;
    }
    carry.resources = preference == KAL_SPAWN_RESOURCES_PERFORMANCE ? "performance"
                    : preference == KAL_SPAWN_RESOURCES_ECONOMY ? "economy"
                    : preference == KAL_SPAWN_RESOURCES_BALANCED ? "balanced" : nullptr;

    vector args, envs;
    if (!args.build(argv, argv_lens, argc)) return kal_err_no_memory;
    if (!envs.build_env(envp, envp_lens, envc, how->grants, how->grant_count, carry))
        return kal_err_no_memory;

    // THE PROGRAM'S NAME IS MADE ABSOLUTE BEFORE THE DIRECTORY MOVES, because
    // with no `execveat' the two things `base' and `work' now mean cannot both be
    // served by one `fchdir'. `F_GETPATH' answers the path of an open directory,
    // which src/fs.cpp already relies on for the same reason: this kernel has no
    // call that reports a working directory, so a path is obtained from the
    // descriptor that names it.
    char whole[1024];
    kal_uintptr n = 0;
    if (p.buf[0] == '/') {
        while (p.buf[n] && n < sizeof whole - 1) { whole[n] = p.buf[n]; ++n; }
    } else {
        const okm_long r = okm::sys(okm::nr_fcntl, b, okm::f_getpath,
                                    reinterpret_cast<okm_long>(whole));
        if (okm::failed(r)) return okm::translate(r);
        while (whole[n] && n < sizeof whole - 1) ++n;
        if (n && whole[n - 1] != '/' && n < sizeof whole - 1) whole[n++] = '/';
        for (kal_uintptr i = 0; p.buf[i] && n < sizeof whole - 1; ++i) whole[n++] = p.buf[i];
    }
    if (n >= sizeof whole - 1) return kal_err_invalid;
    whole[n] = '\0';

    // CONFINED (0.23): the rules are written here, before the duplication, and
    // applied in the duplicate before it is replaced.
    profile rules;
    if (confine) {
        const int built = rules.build(granted, grant_rights, how->grant_count, whole);
        if (built != kal_ok) return built;
    }

    const okm_long in = streams ? static_cast<okm_long>(streams->in.h)  : 0;
    const okm_long ou = streams ? static_cast<okm_long>(streams->out.h) : 0;
    const okm_long er = streams ? static_cast<okm_long>(streams->err.h) : 0;

    // The unit, named here by a process group --- which is to say by whichever
    // program formed it first. Zero for the first member; a later one is given
    // the number to join.
    const okm_long join = how->job ? static_cast<okm_long>(how->job->h) : 0;
    const bool     unit = how->job != nullptr;

    // The bound is 3 + grant_count, because the placements below reach that
    // far. A caller that cannot arm the report is not refused for it: `heard'
    // then answers zero and this operation behaves as it did before 0.13,
    // which is the same fallback openkal-linux takes.
    exec_report report;
    report.open(how->grant_count + carry.records);

    // A CONFINED START DUPLICATES AS THIS SYSTEM'S `fork' DOES (space.cpp):
    // the duplicate calls into this system's library to apply the rules, and the
    // library's locks must be consistent there. Any other start calls nothing
    // there, and duplicates without the protocol, as before.
    bool is_duplicate = false;
    if (confine) okm::fork_prepare();
    const okm_long child = okm::duplicate(is_duplicate);
    if (confine && !is_duplicate) okm::fork_parent();
    if (okm::failed(child)) { report.close_both(); return okm::translate(child); }

    // The duplicate is distinguished by the second value the call returns and
    // not by the first: both images receive the same first value here. The
    // reason, and what happens to an implementation that tests the first alone,
    // are in src/sys.h beside the call.
    if (is_duplicate) {
        if (confine) okm::fork_child();
        // WHAT THE STARTED PROGRAM RECEIVES IS THE THREE STREAMS AND THE GRANTED
        // DIRECTORIES, AND NOTHING ELSE (SPEC.md clause 7.13).
        //
        // Every source is first moved above the positions being filled, because
        // placing one source on its position must not overwrite another that
        // still has to be read: a granted directory, a stream or the working
        // directory may each occupy a number between 0 and 3+n. Placing them one
        // at a time where they stood let one grant arrive as a copy of another,
        // and let a placement overwrite the directory the program was to run
        // in. A source that is moved has its own descriptor flag; `dup2' onto a
        // different number clears it on the copy it places, including where the
        // source happened to be the position itself --- which `dup2' left
        // untouched, still marked to close, so that the grant never arrived.
        const okm_long top = static_cast<okm_long>(3 + how->grant_count + carry.records);
        auto lift = [&](okm_long fd) -> okm_long {
            const okm_long r = okm::sys(okm::nr_fcntl, fd, okm::f_dupfd_cloexec, top);
            if (okm::failed(r)) {
                report.say(r);
                okm::sys(okm::nr_exit, 127);
                for (;;) { }
            }
            return r;
        };
        // THE NULL DEVICE (openkal 0.22), opened in the duplicate, so that the
        // caller holds no descriptor for it; it is placed as any other source
        // is, and its own descriptor is marked to close.
        okm_long device = 0;
        if (how->flags & nulls) {
            const okm_long fd = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>("/dev/null"),
                                         okm::o_rdwr | okm::o_cloexec, 0);
            if (okm::failed(fd)) {
                report.say(fd);
                okm::sys(okm::nr_exit, 127);
                for (;;) { }
            }
            device = lift(fd);
        }
        const okm_long sin = (how->flags & KAL_SPAWN_NULL_IN)  ? device : in != 0 ? lift(in) : 0;
        const okm_long sou = (how->flags & KAL_SPAWN_NULL_OUT) ? device : ou != 0 ? lift(ou) : 0;
        const okm_long ser = (how->flags & KAL_SPAWN_NULL_ERR) ? device : er != 0 ? lift(er) : 0;
        for (kal_uintptr i = 0; i < how->grant_count; ++i) granted[i] = lift(granted[i]);
        okm_long records[16];
        for (kal_uintptr j = 0; j < carry.records; ++j) records[j] = lift(carry.record_src[j]);
        const okm_long work = lift(w);

        if (sin != 0) okm::sys(okm::nr_dup2, sin, 0);
        if (sou != 0) okm::sys(okm::nr_dup2, sou, 1);
        if (ser != 0) okm::sys(okm::nr_dup2, ser, 2);
        for (kal_uintptr i = 0; i < how->grant_count; ++i)
            okm::sys(okm::nr_dup2, granted[i], static_cast<okm_long>(3 + i));
        // The records of recorded grants, after the grants (0.23).
        for (kal_uintptr j = 0; j < carry.records; ++j)
            okm::sys(okm::nr_dup2, records[j], static_cast<okm_long>(3 + how->grant_count + j));

        // What the CALLER itself inherited without the flag is not a handle it
        // granted. A program that starts others inside a sandbox passes every
        // descriptor it holds to them, and one of those reaching beyond the
        // sandbox is exactly what the sandbox was for.
        close_on_exec_from(top);

        envs.stamp(okm::sys(okm::nr_getpid));

        // The directory the program RUNS in --- `whole' already carries where it
        // is named from, so this no longer has to serve both.
        //
        // A FAILURE HERE MUST NOT REACH `execve'. Running the right program in
        // the wrong directory is the silent wrongness this pipe exists to
        // remove, so it is reported through the same channel an exec failure
        // uses.
        if (const okm_long e = okm::sys(nr_fchdir, work); okm::failed(e)) {
            report.say(e);
            okm::sys(okm::nr_exit, 127);
            for (;;) { }
        }

        // WITHOUT A CONTROLLING TERMINAL (openkal 0.26.3, clause 7.21): a session
        // of its own, whose group is the new unit when one was asked for.
        if (no_terminal) okm::sys(nr_setsid);
        else if (unit) okm::sys(nr_setpgid, 0, join);
        // THE TERMINAL'S FOREGROUND, given here before the program runs
        // (openkal 0.26.3, clause 7.20), where the caller's group holds it.
        if (foreground) {
            int holder = 0;
            if (!okm::failed(okm::sys(okm::nr_ioctl, 0, tiocgpgrp, reinterpret_cast<okm_long>(&holder)))
                && holder == caller_group)
                set_foreground(0, static_cast<int>(okm::sys(nr_getpgid, 0)));
        }

        // SIGPIPE AS THIS PROGRAM WAS STARTED WITH, not as this implementation
        // set it for its own writes (env.cpp): an ignore would outlive `execve'.
        if (okm::g_pipe_ignored_here) {
            struct { void (*handler)(int); void* tramp; unsigned int mask; int flags; } standard{};
            okm::sys(46 /* sigaction */, 13 /* SIGPIPE */, reinterpret_cast<okm_long>(&standard), 0);
        }

        // CONFINED: the rules, before the replacement; the sandbox stays across
        // it. A confinement that could not be made is a start that failed.
        if (confine) {
            char* error = nullptr;
            if (sandbox_init_with_parameters(rules.text, 0, nullptr, &error) != 0) {
                report.say(-okm::e_perm);
                okm::sys(okm::nr_exit, 127);
                for (;;) { }
            }
        }

        const okm_long why = okm::sys(okm::nr_execve, reinterpret_cast<okm_long>(whole),
                                      reinterpret_cast<okm_long>(args.slots),
                                      reinterpret_cast<okm_long>(envs.slots));
        // Reached only when the replacement did not happen, because when it
        // does there is nothing here to reach.
        report.say(why);
        okm::sys(okm::nr_exit, 127);
        for (;;) { }
    }

    // A START THAT DID NOT HAPPEN IS REPORTED, AND BY ITS REASON. Version
    // 0.13. Before this the duplicate's own failure reached nobody: this image
    // read nothing from a channel that did not exist and answered kal_ok with
    // a handle, whatever the name given it was.
    if (const okm_long why = report.heard()) {
        reap(child);
        return okm::translate(why);
    }

    // Written only after the start succeeded, and only when the unit was new:
    // the first member's identifier IS the group's.
    if (unit && join == 0) how->job->h = static_cast<kal_uintptr>(child);

    *out = kal_process{ static_cast<kal_uintptr>(child) };
    return kal_ok;
}

// A channel: a pair of streams of which one end is meant to cross a spawn.
//
// This kernel's `pipe' reports BOTH descriptors as return values rather than
// through a buffer, which is a property of its calling convention and not of the
// call: the second value comes back in the second register. src/sys.h says the
// same thing about the duplication primitive, and for the same reason.
//
// THERE IS NO pipe2 HERE, so close-on-exec is set afterwards with fcntl. Doing
// it in two steps is not equivalent under a concurrent spawn --- another context
// starting a program between the two would inherit the descriptors --- and this
// implementation states that rather than concealing it. A caller that spawns
// from one context, which is what a program using this operation does, is not
// affected.
int kal_process_channel(kal_stream* mine, kal_stream* theirs) {
    if (mine == nullptr || theirs == nullptr) return kal_err_invalid;

    okm_long second = 0;
    const okm_long first = okm::pipe_pair(second);
    if (okm::failed(first)) return okm::translate(first);

    constexpr okm_long f_setfd = 2, fd_cloexec = 1;
    okm::sys(okm::nr_fcntl, first,  f_setfd, fd_cloexec);
    okm::sys(okm::nr_fcntl, second, f_setfd, fd_cloexec);

    // Bare descriptors, because openkal.stream's transfer operations take what
    // this kernel takes. kal_fs_stream reports a file's stream the same way.
    *mine   = kal_stream{ static_cast<kal_uintptr>(first)  };   // the reading end
    *theirs = kal_stream{ static_cast<kal_uintptr>(second) };   // the writing end
    return kal_ok;
}

void kal_process_channel_close(kal_stream s) {
    // The standard streams are borrowed and are numbered 0, 1 and 2; closing one
    // of those through this operation would take a stream away from the whole
    // program.
    const okm_long fd = static_cast<okm_long>(s.h);
    if (fd < 3) return;
    okm::sys(okm::nr_close, fd);
}

// Starting a program that receives exactly the directories named.

// One program, whatever unit it is in --- the unit has its own operation below,
int kal_process_wait(kal_process h, int* status, int* terminated_by_environment) {
    if (h.h == 0) return kal_err_invalid;
    if (handle_kind(h) == kind_self) return kal_err_invalid;
    if (handle_kind(h) == kind_opened) return kal_err_not_supported;
    // NOT COLLECTED HERE (0.18): waited for and left in the kernel's record
    // until `kal_process_close', so that what it used remains readable.
    bool ended = false;
    return okm::child_outcome(handle_pid(h), true, status, terminated_by_environment, ended);
}

// so this one's meaning never turns on how the program was started.
int kal_process_terminate(kal_process h) {
    if (h.h == 0) return kal_err_invalid;
    if (handle_kind(h) == kind_self) return kal_err_invalid;
    if (handle_kind(h) == kind_opened) return kal_err_not_supported;
    const okm_long r = okm::sys(okm::nr_kill, static_cast<okm_long>(h.h), 15 /* SIGTERM */);
    return okm::failed(r) ? okm::translate(r) : kal_ok;
}

// NOT CLAIMED HERE, FOR THE SAME REASON THE SIGPIPE NOTE IN src/env.cpp
// GIVES. Observing a request to end means installing a disposition, and this
// kernel's `sigaction' takes a structure carrying a TRAMPOLINE its C library
// supplies. A disposition installed with the wrong shape shows up as a program
// dying in a way nobody can trace --- and a facility this repository has not
// MEASURED is exactly what it refuses to claim elsewhere.
//
// ⇒ Null, and KAL_PROCESS_PROP_STOP_REQUESTED unclaimed, so a caller that asks
// first is told. The other implementation answers it; this one will when it can
// be exercised here.
// A WORD THIS PROGRAM'S ENVIRONMENT SETS WHEN SOMEBODY HAS ASKED IT TO END.
//
// THE TRAMPOLINE IS THIS IMPLEMENTATION'S OWN, WHICH IS WHY THIS ARRIVED A
// VERSION LATE. The raw `sigaction' of this kernel takes a structure whose
// SECOND field is `sa_tramp': the kernel enters that address, not the handler,
// and the handler is passed to it as an argument. A C library ordinarily
// supplies it (`_sigtramp' in libsystem) and there is no C library beneath this
// implementation. A structure installed with a null or wrong `sa_tramp' does not
// fail at installation --- it fails on DELIVERY, inside the handler, at an
// address that belongs to nobody, which is the least attributable failure this
// implementation could ship. So the order was: a conformance check that raises
// the signal first, this second.
//
// ARMED ON THE FIRST ENQUIRY AND NOT AT STARTUP, exactly as openkal-linux
// argues: a program that never asks keeps the default action, and adding this
// operation therefore changes nothing for anyone who does not use it.
namespace {

kal_u32 g_stop_word = 0;
int     g_stop_armed = 0;

#if defined(__aarch64__)

constexpr okm_long nr_sigaction = 46;

// What the kernel enters. Its arguments are (handler, infostyle, sig, siginfo,
// ucontext, token) in x0..x5; it calls the handler with sig, siginfo and
// ucontext and then asks the kernel to restore the interrupted context.
//
// THE TOKEN IS PASSED BACK (0.15). The kernel validates `sigreturn' against a
// per-thread token it hands the trampoline in x5, and validation is switched
// on for the process the first time anything installs a disposition through
// the C library. Until then a trampoline that passed nothing worked --- which
// is how this one shipped --- and afterwards `sigreturn' refused, and the
// `brk' below ended the program with SIGTRAP: measured, a program that called
// `signal(SIGINT, SIG_IGN)' before arming the word died on its first SIGTERM.
//
// x19, x20 AND x21 ARE USED WITHOUT BEING SAVED, and that is correct here rather
// than sloppy: this function does not return to its caller. `sigreturn' restores
// the whole of the interrupted context, callee-saved registers included, so the
// values these two held belong to a frame the kernel is about to reinstate.
extern "C" void okm_sigtramp(void);
asm(".globl _okm_sigtramp\n"
    ".p2align 2\n"
    "_okm_sigtramp:\n"
    "  mov x19, x1\n"          // infostyle
    "  mov x20, x4\n"          // ucontext
    "  mov x21, x5\n"          // token
    "  mov x8,  x0\n"          // handler
    "  mov x0,  x2\n"          // sig
    "  mov x1,  x3\n"          // siginfo
    "  mov x2,  x20\n"         // ucontext
    "  blr x8\n"
    "  mov x0,  x20\n"         // ucontext
    "  mov x1,  x19\n"         // infostyle
    "  mov x2,  x21\n"         // token
    "  mov x16, #184\n"        // SYS_sigreturn
    "  svc #0x80\n"
    "  brk #1\n");             // sigreturn does not come back

int g_stop_signal = 0;   // which request came first, for kal_process_end_as_requested

void stop_handler(int signo) {
    int none = 0;
    __atomic_compare_exchange_n(&g_stop_signal, &none, signo, false,
                                __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    // EACH REQUEST IS COUNTED (openkal 0.25), and the count skips zero when it
    // wraps, so the word is never zero again once a request has arrived. One
    // exchange both counts and skips zero, so handlers of two signals that
    // interrupt one another each count, at the wrap as everywhere else; an add
    // followed by a fix-up could lose the second count between the two.
    kal_u32 seen = __atomic_load_n(&g_stop_word, __ATOMIC_RELAXED), next;
    do {
        next = seen + 1u;
        if (next == 0) next = 1u;
    } while (!__atomic_compare_exchange_n(&g_stop_word, &seen, next, false,
                                          __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    // Woken through the same operation `kal_task_wake' performs, issued as the
    // raw call because a handler may not enter code that takes a lock. Waking
    // ALL of them: any number of contexts may be waiting upon this one word, and
    // the handler has no way to learn how many.
    okm::sys(okm::nr_ulock_wake,
             okm::ul_compare_and_wait | okm::ulf_no_errno | okm::ulf_wake_all,
             reinterpret_cast<okm_long>(&g_stop_word), 0);
}

// The structure this kernel's `sigaction' takes. `sa_tramp' is the second field
// and is the whole reason this is spelled out rather than borrowed.
struct macos_sigaction {
    void (*handler)(int);
    void (*tramp)(void*, int, int, void*, void*);
    unsigned int mask;
    int flags;
};

// THE RESULT IS EXAMINED, AND THE FUNCTION EXISTS TO RETURN IT. An
// installation that failed would leave a word that can never change, and
// answering the caller with one is `nothing here reports success having done
// nothing' in its exact form: the program would ask whether its end had been
// requested, be told no, and go on being told no after it had been.
bool arm_one(int signo) {
    // A REQUEST THE STARTER ARRANGED NOT TO DELIVER STAYS UNDELIVERED (0.17,
    // the take-over rule): an inherited SIG_IGN is left as it is.
    {
        struct { void (*handler)(int); unsigned int mask; int flags; } old{};
        if (!okm::failed(okm::sys(nr_sigaction, signo, 0, reinterpret_cast<okm_long>(&old)))
            && old.handler == reinterpret_cast<void (*)(int)>(1))
            return true;
    }
    macos_sigaction act{};
    act.handler = &stop_handler;
    act.tramp   = reinterpret_cast<void (*)(void*, int, int, void*, void*)>(&okm_sigtramp);
    return !okm::failed(okm::sys(nr_sigaction, signo,
                                 reinterpret_cast<okm_long>(&act), 0));
}

#endif  // __aarch64__

}  // namespace

const kal_u32* kal_process_stop_requested(void) {
#if defined(__aarch64__)
    // THREE STATES AND NOT TWO: not yet tried, armed, refused. A second
    // caller must be told what the first found rather than arming again --- and
    // must not be told `not yet tried' while the first is still inside the
    // installation.
    int state = __atomic_load_n(&g_stop_armed, __ATOMIC_ACQUIRE);
    if (state == 0) {
        // SIGTERM is the one `kal_process_terminate' sends here; SIGINT is what
        // an interactive stream delivers; SIGHUP is the terminal that started
        // the program closing (0.15.1). All are requests to end, which is the
        // whole of what this word reports.
        const bool ok = arm_one(15) && arm_one(2) && arm_one(1);
        state = ok ? 1 : -1;
        __atomic_store_n(&g_stop_armed, state, __ATOMIC_RELEASE);
    }
    return state == 1 ? &g_stop_word : nullptr;
#else
    // DECLINED ON THE OTHER ARCHITECTURE, AND NOT BECAUSE IT CANNOT BE
    // WRITTEN. The trampoline above has an x86_64 counterpart of the same
    // length. What it does not have is a way to be RUN: the build tool has no
    // release for x86_64 on this system, so continuous integration compiles the
    // sources there and executes nothing --- and a trampoline that has never
    // been entered is the one thing this operation must not ship. Clause 6.2
    // makes the absence a fact a caller reads, and `kal_process_props' below
    // does not claim the position.
    return 0;
#endif
}

// ENDS AS THE REQUEST WOULD HAVE ENDED THE PROGRAM (0.17): the request's
// default treatment restored, the request unblocked and sent again; a program
// still here a moment later ends with the status a shell gives one so ended.
int kal_process_end_as_requested(void) {
    if (__atomic_load_n(&g_stop_word, __ATOMIC_ACQUIRE) == 0) return kal_err_invalid;
#if defined(__aarch64__)
    int signo = __atomic_load_n(&g_stop_signal, __ATOMIC_RELAXED);
    if (signo == 0) signo = 15;
    macos_sigaction act{};                         // SIG_DFL, no trampoline needed
    okm::sys(nr_sigaction, signo, reinterpret_cast<okm_long>(&act), 0);
    unsigned int set = 1u << (signo - 1);
    okm::sys(okm::nr_sigprocmask, 2 /* SIG_UNBLOCK */, reinterpret_cast<okm_long>(&set), 0);
    okm::sys(okm::nr_kill, okm::sys(okm::nr_getpid), signo);
    // THE MOMENT IS WAITED FOR (0.24.1). The kernel gives a signal sent to the
    // program to the first of its contexts that does not block it, which need
    // not be the caller: called from another context, `kill' returned before
    // the signal was delivered, and the exit below ended the program first, so
    // its starter saw 143 where the request's own end was SIGTERM (measured:
    // okrun 0.7.0, whose own context acts on the request, on macos-15 arm64).
    // As openkal-linux, a tenth of a second; the exit is reached only if the
    // signal was not delivered in it.
    for (int i = 0; i < 100; ++i) kal_time_sleep(1000000ull);
    okm::sys(okm::nr_exit, 128 + signo);
#endif
    for (;;) { }
}

// This program itself joins or forms a unit --- what `kal_spawn.job' cannot say,
// because that places a program the caller STARTS and a copy wishing to lead a
// unit must say so about ITSELF before it replaces itself.
int kal_process_job_enter(kal_job* j) {
    if (j == nullptr) return kal_err_invalid;
    const okm_long join = static_cast<okm_long>(j->h);
    const okm_long r = okm::sys(nr_setpgid, 0, join);
    if (okm::failed(r)) return okm::translate(r);
    if (join == 0) j->h = static_cast<kal_uintptr>(okm::sys(okm::nr_getpid));
    return kal_ok;
}

// THE TERMINAL'S FOREGROUND, GIVEN OR TAKEN BACK (openkal 0.26.3, clause 7.20),
// read from the terminal and the groups as they are. Never from a program that
// is running: given only where this program's group holds it, taken back only
// from a group with no member left.
int kal_process_job_foreground(kal_stream terminal, const kal_job* unit) {
    const okm_long fd = static_cast<okm_long>(terminal.h);
    if (!is_terminal(fd)) return kal_err_invalid;
    int holder = 0;
    if (okm::failed(okm::sys(okm::nr_ioctl, fd, tiocgpgrp, reinterpret_cast<okm_long>(&holder))))
        return kal_err_permission;
    const int own = static_cast<int>(okm::sys(nr_getpgid, 0));
    int to = own;
    if (unit != nullptr) {
        if (holder != own) return kal_err_permission;
        to = static_cast<int>(unit->h);
    } else {
        if (holder == own) return kal_ok;
        if (okm::sys(okm::nr_kill, -static_cast<okm_long>(holder), 0) != -okm::e_srch)
            return kal_err_permission;
    }
    const okm_long r = set_foreground(fd, to);
    return okm::failed(r) ? okm::translate(r) : kal_ok;
}

// Every program in the unit, including ones never held as a handle.
//
// A group is named by a process identifier, and those are reused: once the
// program that formed it has ended and the numbers have wrapped, this can reach
// a different group. That is what this system does, and it is recorded rather
// than hidden.
int kal_process_job_terminate(kal_job j) {
    if (j.h == 0) return kal_err_invalid;
    // The signal that cannot be declined --- see openkal-linux for the reasoning:
    // a unit contains programs the caller never held a handle to, so a request any
    // member may ignore does not terminate the unit.
    const okm_long r = okm::sys(okm::nr_kill, -static_cast<okm_long>(j.h), 9 /* SIGKILL */);
    return okm::failed(r) ? okm::translate(r) : kal_ok;
}

// A group here is a number and not a resource, so there is nothing to release.
void kal_process_job_close(kal_job j) {
    if (j.h == 0) return;
    lock_limited();
    if (limited* r = row_of(static_cast<okm_long>(j.h))) *r = limited{};
    unlock_limited();
}

// WHAT A UNIT USES (openkal 0.20): its members' footprints, summed.
int kal_process_job_usage(kal_job j, kal_job_usage* out) {
    if (out == nullptr || j.h == 0 || out->self_size < 8) return kal_err_invalid;
    kal_job_usage v{};
    v.self_size = out->self_size;
    okm_u64 memory = 0;
    v.members = unit_use(static_cast<okm_long>(j.h), memory);
    if (v.members == 0) return kal_err_invalid;
    v.memory_bytes = memory;
    const kal_u32 n = out->self_size < sizeof v ? out->self_size : static_cast<kal_u32>(sizeof v);
    okm::copy(reinterpret_cast<char*>(out), reinterpret_cast<const char*>(&v), n);
    return kal_ok;
}

// A LIMIT ON A UNIT (openkal 0.20), supervised.
int kal_process_job_limit(kal_job j, kal_uintptr kind, kal_u64 value) {
    if (kind != KAL_JOB_LIMIT_MEMORY || j.h == 0) return kal_err_invalid;
    const okm_long unit = static_cast<okm_long>(j.h);
    lock_limited();
    limited* r = row_of(unit);
    if (r == nullptr && value != 0) r = row_of(0);
    if (r == nullptr) { unlock_limited(); return value == 0 ? kal_ok : kal_err_no_memory; }
    if (r->unit == 0) *r = limited{ unit, 0, 0, 0, {} };
    r->limit = value;
    unlock_limited();
    if (value != 0 && !__atomic_exchange_n(&g_supervising, 1, __ATOMIC_ACQ_REL)) {
        kal_task t{};
        if (kal_task_start(&supervise, nullptr, &t) != kal_ok) {
            __atomic_store_n(&g_supervising, 0, __ATOMIC_RELEASE);
            return kal_err_no_memory;
        }
    }
    return kal_ok;
}

// Releasing the handle does not affect the program. A started program that has
// ended is collected now, which `kal_process_wait' did not do (0.18); one still
// running continues, and this environment collects it when the caller exits.
void kal_process_close(kal_process h) {
    if (h.h == 0 || handle_kind(h) != kind_child) return;
    alignas(8) unsigned char info[128] = {};
    okm_long r;
    do r = okm::sys(okm::nr_waitid, 1 /* P_PID */, handle_pid(h), reinterpret_cast<okm_long>(info),
                    0x4 | 0x1 /* WEXITED | WNOHANG */);
    while (okm::interrupted(r));
}

// Starting a program whose lifetime is bound to this one's. Version 0.10.
//

// EVERY POSITION THE SPECIFICATION HAS ASSIGNED IS ACCOUNTED FOR HERE, either
// by being claimed or by being deliberately absent. BOUND_LIFETIME is absent
// because `kal_process_spawn' above refuses every flag; STOP_REQUESTED is
// claimed only where the trampoline it needs has been entered by a running
// program, which is the architecture continuous integration executes.
// JOB_OBSERVE is claimed where a reference can be made (clause 7.18, 0.26):
// where the boot session's name and this program's start can be read.
kal_uintptr kal_process_props(void) { return (units_observable() ? KAL_PROCESS_PROP_JOB_OBSERVE : 0u) |
    KAL_PROCESS_PROP_TERMINATE | KAL_PROCESS_PROP_STREAM_PASSING
  | KAL_PROCESS_PROP_EXIT_STATUS
  | KAL_PROCESS_PROP_CHANNEL | KAL_PROCESS_PROP_GRANT_DIR
  | KAL_PROCESS_PROP_JOB | KAL_PROCESS_PROP_JOB_USAGE | KAL_PROCESS_PROP_JOB_LIMIT_SUPERVISED
  | KAL_PROCESS_PROP_OPEN_ID
  | KAL_PROCESS_PROP_NULL_STREAMS
  | KAL_PROCESS_PROP_FOREGROUND | KAL_PROCESS_PROP_NO_TERMINAL
  | KAL_PROCESS_PROP_CONFINE
#if defined(__aarch64__)
  // AND IT AGREES WITH `kal_process_stop_requested', WHICH IS A REQUIREMENT
  // AND NOT A COURTESY: the header defines null there as the absence this
  // position reports, so the two cannot disagree. It is read and never armed
  // --- asking what an implementation can do must not install a disposition ---
  // so this claims the position until an installation has actually been refused,
  // and stops claiming it afterwards.
  | (__atomic_load_n(&g_stop_armed, __ATOMIC_ACQUIRE) == -1
        ? 0u : KAL_PROCESS_PROP_STOP_REQUESTED)
#endif
  ; }

}

// Observable units (openkal 0.24). The unit stays the kernel's own group;
// identity validation does not create a registry or infer quiet from a leader.
//
// WHAT AN OBSERVATION CAN ESTABLISH (openkal 0.26, clause 7.18). This kernel
// has one process space, so a reference names its boot session and nothing
// else:
//   another boot session   every program of it has ended                 EMPTY
//   no such group          the kernel holds none                         EMPTY
//   the number is another program's
//                          a number is given again only once no program
//                          holds it as its group, so the unit ended      EMPTY
//   the group                                                            OCCUPIED
// Where the boot session cannot be read nothing is established: `open'
// refuses, and the property is not claimed.
#include "unit_reference.h"
namespace {
struct unit_identity {
    kal_u64 group = 0, birth = 0;
    char boot[64]{}, space[64]{};
};
bool unit_birth(okm_long pid, kal_u64& value) {
    bsdinfo b{}; if (!bsd(pid == 0 ? okm::sys(okm::nr_getpid) : pid,b)) return false;
    value = b.start_sec * 1000000ull + b.start_usec; return value != 0;
}
bool unit_origin(char* boot, char*) {
    static const char name[] = "kern.bootsessionuuid";
    int lookup[2]{0,3}, oid[8]{}; okm_uptr oid_size = sizeof oid;
    auto rc = okm::sys(okm::nr_sysctl,reinterpret_cast<okm_long>(lookup),2,
        reinterpret_cast<okm_long>(oid),reinterpret_cast<okm_long>(&oid_size),
        reinterpret_cast<okm_long>(name),sizeof name - 1);
    if (okm::failed(rc) || oid_size < sizeof(int)) return false;
    okm_uptr size = 63;
    rc = okm::sys(okm::nr_sysctl,reinterpret_cast<okm_long>(oid),oid_size / sizeof(int),
        reinterpret_cast<okm_long>(boot),reinterpret_cast<okm_long>(&size),0,0);
    if (okm::failed(rc) || size == 0 || size > 63) return false;
    boot[size] = 0; return true;
}
bool unit_parse(const char* p, kal_uintptr n, unit_identity& u) {
    if (!p || n == 0 || n > 256) return false;
    unit_reference::reader r{p,n}; char kind[8]{};
    return r.token(kind, sizeof kind) && unit_reference::same(kind,"M2")
        && r.number(u.group) && u.group > 0 && u.group <= 0x7fffffffu
        && r.number(u.birth) && u.birth != 0
        && r.token(u.boot,sizeof u.boot) && r.at == n;
}
enum class origin { here, another_boot, unreadable };
origin unit_origin_of(const unit_identity& u) {
    char boot[64]{}, space[64]{};
    if (!unit_origin(boot,space)) return origin::unreadable;
    return unit_reference::same(u.boot,boot) ? origin::here : origin::another_boot;
}
bool unit_same_origin(const unit_identity& u) { return unit_origin_of(u) == origin::here; }
// Read once: the answer is a property of where the program runs.
bool units_observable() {
    static int known = -1;
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k < 0) {
        char boot[64]{}, space[64]{}; kal_u64 own = 0;
        k = unit_origin(boot,space) && unit_birth(0,own) && own != 0 ? 1 : 0;
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k == 1;
}
}
extern "C" {
int kal_process_job_create(kal_job* out, char* reference, kal_uintptr capacity, kal_uintptr* used) {
    if (!out || !reference || !used) return kal_err_invalid;
    if (capacity < 256) return kal_err_no_space;
    unit_identity u;
    u.group = static_cast<kal_u64>(okm::sys(okm::nr_getpid));
    if (!unit_origin(u.boot,u.space)||!unit_birth(0,u.birth)||!u.birth) return kal_err_not_supported;
    unit_reference::writer w; w.text("M2;"); w.number(u.group); w.next(); w.number(u.birth); w.next();
    w.text(u.boot);
    if (!w.valid) return kal_err_no_space;
    kal_job job{}; const int rc = kal_process_job_enter(&job);
    if (rc != kal_ok) return rc;
    *out = job; return unit_reference::copy(w,reference,capacity,used);
}
int kal_process_job_open(const char* reference, kal_uintptr length, kal_job* out) {
    if (!out) return kal_err_invalid;
    unit_identity u; if (!unit_parse(reference,length,u)) return kal_err_invalid;
    if (unit_origin_of(u) == origin::unreadable) return kal_err_not_supported;
    out->h = static_cast<kal_uintptr>(u.group); return kal_ok;
}
int kal_process_job_observe(kal_job job, const char* reference, kal_uintptr length, kal_u32* state) {
    if (!state) return kal_err_invalid; *state = KAL_JOB_UNKNOWN;
    unit_identity u; if (!unit_parse(reference,length,u) || job.h != u.group) return kal_err_invalid;
    const origin from = unit_origin_of(u);
    if (from == origin::another_boot) { *state = KAL_JOB_EMPTY; return kal_ok; }
    if (from != origin::here) return kal_ok;
    const auto status = okm::sys(okm::nr_kill,-static_cast<okm_long>(u.group),0);
    if (status == -3 /* ESRCH */) { *state = KAL_JOB_EMPTY; return kal_ok; }
    if (okm::failed(status)) return kal_ok;
    kal_u64 birth = 0;
    if (unit_birth(static_cast<okm_long>(u.group),birth) && birth != u.birth) { *state = KAL_JOB_EMPTY; return kal_ok; }
    *state = KAL_JOB_OCCUPIED; return kal_ok;
}
int kal_process_job_retire(kal_job job, const char* reference, kal_uintptr length,
                           const kal_program_identity* continuation, kal_u32* state) {
    if (!state) return kal_err_invalid; *state = KAL_JOB_UNKNOWN;
    unit_identity u; if (!unit_parse(reference,length,u) || job.h != u.group) return kal_err_invalid;
    kal_u64 birth = 0;
    if (static_cast<kal_u64>(okm::sys(okm::nr_getpid)) != u.group || !unit_same_origin(u)
        || !unit_birth(0,birth) || birth != u.birth) return kal_err_permission;
    if (!continuation || !continuation->id || continuation->id > 0x7fffffffu || !continuation->started_ns)
        return kal_ok;
    const auto anchor = static_cast<okm_long>(continuation->id);
    bsdinfo destination{},self{};
    if (!bsd(anchor,destination) || destination.status == 5
        || destination.start_sec * 1000000000ull + destination.start_usec * 1000ull != continuation->started_ns
        || !bsd(static_cast<okm_long>(u.group),self)) return kal_ok;
    if (destination.pgid == 0 || destination.pgid == u.group) return kal_ok;
    const auto destination_group = destination.pgid;
    if (self.pgid == u.group) {
        if (okm::failed(okm::sys(nr_setpgid,0,static_cast<okm_long>(destination.pgid)))) return kal_ok;
    } else if (self.pgid != destination.pgid) return kal_ok;
    if (!bsd(anchor,destination) || destination.status == 5
        || destination.start_sec * 1000000000ull + destination.start_usec * 1000ull != continuation->started_ns
        || destination.pgid != destination_group
        || !bsd(static_cast<okm_long>(u.group),self) || self.pgid != destination_group) return kal_ok;
    return kal_process_job_observe(job,reference,length,state);
}
}
