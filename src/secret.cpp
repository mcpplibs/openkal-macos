// openkal.secret on macOS --- the user's keychain, through the system's own tool
// (0.24.3, openkal 0.26.2).
//
// THE TOOL, NOT THE FRAMEWORK, TOUCHES AN ITEM. This system binds an item of a
// keychain to the code of the program that made it: another program is refused
// it or a person is asked, and a program no vendor has signed is another program
// after every build (measured on macOS 15: a second build reading what the first
// stored was refused, -25293, even with an access list naming no program; an
// image's loader, updated apart from the images it runs, is the same case).
// openkal's secret is the user's and not the program's (clause 11, entry 67), so
// every item here is made, read and removed by /usr/bin/security, whose code
// does not change with this program's: the item is bound to the tool, and every
// program of the user reaches it the same way. It is also how the keyring
// library of gh and other command-line programs reach the keychain.
//
// NOTHING WAITS FOR A PERSON. The tool asks one when the keychain is locked, and
// waits (measured: a find on a locked default keychain was still waiting when it
// was ended 15 seconds later). So the keychain is asked first, in this process
// and read-only: Security.framework, loaded at run time, says whether the
// default keychain is unlocked (SecKeychainCopyDefault and SecKeychainGetStatus,
// which ask nobody: measured on a locked keychain, 7 ms). Locked is
// kal_err_again; no default keychain is kal_err_not_found. The framework is
// reached through the loader's own NSAddImage family, names no C library
// defines --- `dlopen' is one a C library above this implementation may define
// for itself --- and weakly: a system without them is not asked, and the bound
// below is what holds there. Whatever still asks a person (the keychain locked
// between the question and the tool; an item another program made, whose access
// list does not name the tool) is bounded: the tool is given five seconds and
// then ended, and the operation is kal_err_again, the store changed or not.
//
// THE SECRET IS NEVER ON A COMMAND LINE. A command line is shown to every
// program that lists the user's processes and kept by systems that record what
// starts. A put gives the tool its command on standard input (`security -i'),
// which takes one command of at most 4094 bytes before its line break (a buffer
// of 4096 with the terminator; a longer line is cut and its rest run as another
// command, measured in the tool's source, security.c and readline.c). The secret
// is written as text in quotes where it can be --- no zero byte and no line
// break; `"' and `\' escaped --- and in hexadecimal otherwise, two characters a
// byte. A command that would be longer is kal_err_no_space: with the longest
// names, each made of characters that need escaping, that is 1517 bytes of any
// secret, above KAL_SECRET_MIN_CAPACITY; with names of an ordinary length, about
// 2000 bytes of any secret and 4000 of text. A get and a removal name the service
// and account on the command line, which are names and not secrets.
//
// WHAT THE TOOL PRINTS IS READ BACK EXACTLY. `find-generic-password -g' prints
// the secret on its standard error after `password: ' --- as `"text"' when every
// byte is printable ASCII other than `\', printed as it is (a `"' included);
// otherwise as `0x' and every byte in hexadecimal, then a space and a printable
// form this file does not read; and nothing at all for an empty secret. Measured
// for every kind of byte; the tool's source (keychain_utilities.c, print_buffer)
// says the same.
//
// THE STORE IS THE USER'S, AS THE TOOL KNOWS IT: a put goes to the default
// keychain; a get and a removal find the pair in the keychains the user lists.
#include "sys.h"
#include "handle.h"
#include <openkal/secret.h>
#include <openkal/memory.h>
#include <openkal/process.h>
#include <openkal/stream.h>
#include <openkal/time.h>
#include <openkal/timeout.h>

namespace okm { extern char** g_envp; void ensure_recorded(); }

// The loader's own way to bring in an image and find a name in it, older than
// `dlopen' on this system and kept by it (port/libSystem.tbd). Weak: a system
// without them leaves the keychain's state unasked.
extern "C" {
struct mach_header;
const struct mach_header* NSAddImage(const char* image, unsigned options) __attribute__((weak_import));
void* NSLookupSymbolInImage(const struct mach_header* image, const char* name, unsigned options)
    __attribute__((weak_import));
void* NSAddressOfSymbol(void* symbol) __attribute__((weak_import));
}

namespace {

constexpr char      kTool[]   = "/usr/bin/security";
constexpr char      kToolFromRoot[] = "usr/bin/security";   // as a start names it: below its base
constexpr okm_uptr  kLine     = 4094;                  // the longest command the tool reads whole
constexpr kal_u64   kBoundNs  = 5000000000ull;          // five seconds for one run of the tool
constexpr okm_uptr  kCaptureMax = okm_uptr{1} << 22;   // what a get holds of the tool's output

// The framework's answers (OSStatus) this file tells apart.
constexpr int kNoSuchKeychain        = -25294;
constexpr int kNoDefaultKeychain     = -25307;
constexpr int kInteractionNotAllowed = -25308;
constexpr unsigned kUnlocked         = 1u;              // kSecUnlockStateStatus

void wipe(void* p, okm_uptr n) {
    auto* b = static_cast<volatile unsigned char*>(p);
    for (okm_uptr i = 0; i < n; ++i) b[i] = 0;
}

// UTF-8 text of 1 to 255 bytes with no control character (secret.h).
bool admissible(const char* p, kal_uintptr n) {
    if (p == nullptr || n == 0 || n > KAL_SECRET_NAME_MAX) return false;
    kal_uintptr i = 0;
    while (i < n) {
        const unsigned c = static_cast<unsigned char>(p[i]);
        if (c < 0x20 || c == 0x7f) return false;
        if (c < 0x80) { ++i; continue; }
        unsigned need; unsigned cp, least;
        if (c >= 0xc2 && c <= 0xdf)      { need = 1; cp = c & 0x1f; least = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; least = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; least = 0x10000; }
        else return false;
        if (n - i - 1 < need) return false;
        for (unsigned k = 1; k <= need; ++k) {
            const unsigned d = static_cast<unsigned char>(p[i + k]);
            if ((d & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3f);
        }
        if (cp < least || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        i += need + 1;
    }
    return true;
}

// --- the keychain's state, asked without asking anyone ---------------------------

using copy_default_fn = int (*)(const void** keychain);
using get_status_fn   = int (*)(const void* keychain, unsigned* status);
using release_fn      = void (*)(const void* object);

struct framework {
    copy_default_fn copy_default;
    get_status_fn   get_status;
    release_fn      release;
};

framework g_framework;
int       g_reached;   // 0 not yet, 1 being reached, 2 reached, 3 not reachable

bool load(framework& f) {
    if (NSAddImage == nullptr || NSLookupSymbolInImage == nullptr || NSAddressOfSymbol == nullptr) return false;
    constexpr unsigned add_return_on_error = 0x1;      // NSADDIMAGE_OPTION_RETURN_ON_ERROR
    constexpr unsigned lookup_return_on_error = 0x4;   // NSLOOKUPSYMBOLINIMAGE_OPTION_RETURN_ON_ERROR
    const mach_header* security =
        NSAddImage("/System/Library/Frameworks/Security.framework/Versions/A/Security", add_return_on_error);
    const mach_header* foundation =
        NSAddImage("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", add_return_on_error);
    if (security == nullptr || foundation == nullptr) return false;
    void* a = NSLookupSymbolInImage(security, "_SecKeychainCopyDefault", lookup_return_on_error);
    void* b = NSLookupSymbolInImage(security, "_SecKeychainGetStatus", lookup_return_on_error);
    void* c = NSLookupSymbolInImage(foundation, "_CFRelease", lookup_return_on_error);
    if (a == nullptr || b == nullptr || c == nullptr) return false;
    f.copy_default = reinterpret_cast<copy_default_fn>(NSAddressOfSymbol(a));
    f.get_status   = reinterpret_cast<get_status_fn>(NSAddressOfSymbol(b));
    f.release      = reinterpret_cast<release_fn>(NSAddressOfSymbol(c));
    return f.copy_default != nullptr && f.get_status != nullptr && f.release != nullptr;
}

// Reached once, by the first context that asks; another that asks meanwhile
// waits the two milliseconds it takes.
const framework* reach() {
    for (;;) {
        int state = __atomic_load_n(&g_reached, __ATOMIC_ACQUIRE);
        if (state == 2) return &g_framework;
        if (state == 3) return nullptr;
        if (state == 0 && __atomic_compare_exchange_n(&g_reached, &state, 1, false, __ATOMIC_ACQ_REL,
                                                      __ATOMIC_ACQUIRE)) {
            framework f{};
            const bool ok = load(f);
            if (ok) g_framework = f;
            __atomic_store_n(&g_reached, ok ? 2 : 3, __ATOMIC_RELEASE);
            return ok ? &g_framework : nullptr;
        }
        kal_time_sleep(1000000u);
    }
}

int status_error(int status) {
    if (status == kNoDefaultKeychain || status == kNoSuchKeychain) return kal_err_not_found;
    if (status == kInteractionNotAllowed) return kal_err_again;
    return kal_err_io;
}

// Whether the default keychain is there and unlocked now.
int ready() {
    const framework* f = reach();
    if (f == nullptr) return kal_ok;
    const void* keychain = nullptr;
    const int found = f->copy_default(&keychain);
    if (found != 0 || keychain == nullptr) return found != 0 ? status_error(found) : kal_err_not_found;
    unsigned status = 0;
    const int asked = f->get_status(keychain, &status);
    f->release(keychain);
    if (asked != 0) return status_error(asked);
    return (status & kUnlocked) != 0 ? kal_ok : kal_err_again;
}

// --- the tool ----------------------------------------------------------------------

// What the tool wrote to its standard error, in memory obtained for it and
// overwritten before it is released: a get's secret passes through it.
struct capture {
    char*    bytes = nullptr;
    okm_uptr size  = 0;
    okm_uptr used  = 0;
    bool grow() {
        const okm_uptr next = size == 0 ? 4096 : size * 2;
        if (next > kCaptureMax) return false;
        char* b = static_cast<char*>(kal_alloc(next, 1));
        if (b == nullptr) return false;
        if (bytes != nullptr) {
            okm::copy(b, bytes, used);
            wipe(bytes, size);
            kal_free(bytes, size, 1);
        }
        bytes = b;
        size = next;
        return true;
    }
    ~capture() {
        if (bytes == nullptr) return;
        wipe(bytes, size);
        kal_free(bytes, size, 1);
    }
};

kal_u64 left(kal_u64 deadline) {
    const kal_u64 now = kal_time_monotonic();
    return now < deadline ? deadline - now : 0;
}

// The program's own environment, as a start takes it: what the tool reads of
// the user's preferences is what this program would read.
struct environment {
    const char** items = nullptr;
    kal_uintptr* lens  = nullptr;
    kal_uintptr  count = 0;
    kal_uintptr  room  = 0;
    bool make() {
        okm::ensure_recorded();
        for (char** e = okm::g_envp; e && *e; ++e) ++room;
        if (room == 0) return true;
        items = static_cast<const char**>(kal_alloc(room * sizeof(const char*), alignof(const char*)));
        lens  = static_cast<kal_uintptr*>(kal_alloc(room * sizeof(kal_uintptr), alignof(kal_uintptr)));
        if (items == nullptr || lens == nullptr) return false;
        for (char** e = okm::g_envp; e && *e && count < room; ++e) {
            const okm_uptr n = okm::length(*e);
            okm_uptr eq = 0;
            while (eq < n && (*e)[eq] != '=') ++eq;
            if (eq == 0 || eq == n) continue;   // not an entry a start passes on
            items[count] = *e;
            lens[count] = n;
            ++count;
        }
        return true;
    }
    ~environment() {
        if (items) kal_free(items, room * sizeof(const char*), alignof(const char*));
        if (lens)  kal_free(lens, room * sizeof(kal_uintptr), alignof(kal_uintptr));
    }
};

// Runs the tool with `args', giving it `input' on its standard input and
// keeping its standard error in `err' when they are given. kal_ok with the
// tool's exit status in `*status', or why it did not end within the bound: then
// it has been ended, and the answer is kal_err_again.
int run(const char* const* args, const kal_uintptr* lens, kal_uintptr argc,
        const char* input, okm_uptr input_len, capture* err, int* status) {
    const kal_u64 deadline = kal_time_monotonic() + kBoundNs;

    environment env;
    if (!env.make()) return kal_err_no_memory;

    kal_stream in_child{}, in_mine{}, err_mine{}, err_child{};
    if (input != nullptr) {
        // The reading end goes to the tool, the writing end stays here.
        const int c = kal_process_channel(&in_child, &in_mine);
        if (c != kal_ok) return c;
    }
    if (err != nullptr) {
        const int c = kal_process_channel(&err_mine, &err_child);
        if (c != kal_ok) {
            if (input != nullptr) { kal_process_channel_close(in_child); kal_process_channel_close(in_mine); }
            return c;
        }
    }

    // The tool is named below the root, where it also runs.
    const okm_long root = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>("/"),
                                   okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
    int rc = okm::failed(root) ? okm::translate(root) : kal_ok;
    kal_process p{};
    if (rc == kal_ok) {
        const kal_dir dir{ okm::pack(static_cast<int>(root)) };
        kal_spawn how{};
        how.base = dir;
        how.work = dir;
        how.flags = KAL_SPAWN_NULL_OUT | (input == nullptr ? KAL_SPAWN_NULL_IN : 0u)
                  | (err == nullptr ? KAL_SPAWN_NULL_ERR : 0u);
        kal_spawn_streams streams{};
        if (input != nullptr) streams.in = in_child;
        if (err != nullptr) streams.err = err_child;
        rc = kal_process_spawn(&how, kToolFromRoot, sizeof kToolFromRoot - 1, const_cast<const char**>(args), lens, argc,
                               env.items, env.lens, env.count, &streams, &p);
        okm::release(dir.h);
    }
    if (input != nullptr) kal_process_channel_close(in_child);
    if (err != nullptr) kal_process_channel_close(err_child);
    if (rc != kal_ok) {
        if (input != nullptr) kal_process_channel_close(in_mine);
        if (err != nullptr) kal_process_channel_close(err_mine);
        return rc;
    }

    // The command, whole: it is far below what a channel holds.
    bool expired = false;
    if (input != nullptr) {
        okm_uptr at = 0;
        while (at < input_len) {
            const kal_u64 ns = left(deadline);
            if (ns == 0) { expired = true; break; }
            const kal_intptr w = kal_timeout_write(in_mine, input + at, input_len - at, ns);
            if (w == -kal_err_again) { expired = true; break; }
            if (w <= 0) break;   // the tool is gone; its status says why
            at += static_cast<okm_uptr>(w);
        }
        kal_process_channel_close(in_mine);
    }
    // What it says, to its end.
    bool kept = true;
    if (err != nullptr) {
        while (!expired) {
            if (err->used == err->size && !err->grow()) { kept = false; break; }
            const kal_u64 ns = left(deadline);
            if (ns == 0) { expired = true; break; }
            const kal_intptr r = kal_timeout_read(err_mine, err->bytes + err->used, err->size - err->used, ns);
            if (r == -kal_err_again) { expired = true; break; }
            if (r <= 0) break;
            err->used += static_cast<okm_uptr>(r);
        }
        kal_process_channel_close(err_mine);
    }

    int st = 0, ended_by_environment = 0, waited = kal_ok;
    if (!expired && kept) {
        const kal_u64 ns = left(deadline);
        if (ns == 0) expired = true;
        else if (const int w = kal_timeout_wait_process(p, ns, &st, &ended_by_environment); w == kal_err_again)
            expired = true;
        else waited = w;
    }
    if (expired || !kept || waited != kal_ok) {
        // Ended outright: a tool waiting for a person, or stopped, ends at once.
        okm::sys(okm::nr_kill, static_cast<okm_long>(p.h & 0xffffffffu), 9 /* SIGKILL */);
        kal_process_wait(p, &st, &ended_by_environment);
        kal_process_close(p);
        return expired ? kal_err_again : !kept ? kal_err_no_memory : waited;
    }
    kal_process_close(p);
    if (ended_by_environment) return kal_err_io;
    *status = st;
    return kal_ok;
}

// The tool's exit status is the low byte of the framework's answer.
int outcome(int status) {
    switch (status) {
        case 0:   return kal_ok;
        case 44:                                          // errSecItemNotFound, -25300
        case 37:                                          // errSecNoDefaultKeychain, -25307
        case 50:  return kal_err_not_found;               // errSecNoSuchKeychain, -25294
        case 36:  return kal_err_again;                   // errSecInteractionNotAllowed, -25308
        case 51:                                          // errSecAuthFailed, -25293
        case 128:                                         // errSecUserCanceled, -128
        case 195: return kal_err_permission;              // errSecWrPerm, -61
        default:  return kal_err_io;
    }
}

// A put's command for `security -i', built in place; `fits' is false when it
// would be longer than the tool reads whole.
struct command {
    char     text[kLine + 1];
    okm_uptr n    = 0;
    bool     fits = true;
    void raw(const char* s, okm_uptr len) {
        if (!fits || len > kLine - n) { fits = false; return; }
        okm::copy(text + n, s, len);
        n += len;
    }
    void word(const char* s) { raw(s, okm::length(s)); }
    void quoted(const unsigned char* s, okm_uptr len) {
        raw("\"", 1);
        for (okm_uptr i = 0; i < len && fits; ++i) {
            if (s[i] == '"' || s[i] == '\\') raw("\\", 1);
            raw(reinterpret_cast<const char*>(s + i), 1);
        }
        raw("\"", 1);
    }
    void hex(const unsigned char* s, okm_uptr len) {
        constexpr char digits[] = "0123456789ABCDEF";
        for (okm_uptr i = 0; i < len && fits; ++i) {
            const char pair[2] = { digits[s[i] >> 4], digits[s[i] & 15] };
            raw(pair, 2);
        }
    }
    ~command() { wipe(text, sizeof text); }
};

bool is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }
unsigned hex_value(char c) {
    return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>((c | 0x20) - 'a' + 10);
}

// The secret in what `find-generic-password -g' printed: written to `out' up to
// `cap' bytes, its length returned; -1 when the output has no secret in a form
// the tool prints.
kal_intptr decode(const char* t, okm_uptr n, unsigned char* out, kal_uintptr cap) {
    constexpr char tag[] = "password: ";
    constexpr okm_uptr tag_len = sizeof tag - 1;
    okm_uptr at = 0;
    for (;;) {
        bool here = n - at >= tag_len;
        for (okm_uptr k = 0; here && k < tag_len; ++k) here = t[at + k] == tag[k];
        if (here) break;
        while (at < n && t[at] != '\n') ++at;
        if (at >= n) return -1;
        ++at;
    }
    at += tag_len;
    okm_uptr end = at;
    while (end < n && t[end] != '\n') ++end;
    if (end == n) return -1;
    kal_uintptr length = 0;
    if (end - at >= 2 && t[at] == '0' && t[at + 1] == 'x') {
        okm_uptr i = at + 2;
        while (i + 1 < end && is_hex(t[i]) && is_hex(t[i + 1])) {
            if (length < cap) out[length] = static_cast<unsigned char>(hex_value(t[i]) << 4 | hex_value(t[i + 1]));
            ++length;
            i += 2;
        }
        return i < end && t[i] == ' ' ? static_cast<kal_intptr>(length) : -1;
    }
    if (at == end) return 0;
    if (end - at < 2 || t[at] != '"' || t[end - 1] != '"') return -1;
    for (okm_uptr i = at + 1; i + 1 < end; ++i) {
        if (length < cap) out[length] = static_cast<unsigned char>(t[i]);
        ++length;
    }
    return static_cast<kal_intptr>(length);
}

// --- the stores ------------------------------------------------------------------
//
// A store holds nothing of the system's: the tool finds the user's keychains
// itself every time. The handle is a slot and a generation all the same (clause
// 7.2), so that a store closed in one place and used in another is found stale
// rather than answered for.
constexpr int      kSlots = 16;
constexpr unsigned kIndexBits = 5;

struct slot { unsigned generation; unsigned open; };
slot g_slots[kSlots];

bool live(kal_secret_store s) {
    const kal_uintptr index = s.h & ((kal_uintptr{1} << kIndexBits) - 1u);
    if (index == 0 || index > kSlots) return false;
    const slot& sl = g_slots[index - 1];
    return __atomic_load_n(&sl.open, __ATOMIC_ACQUIRE) == 1 &&
           static_cast<kal_uintptr>(__atomic_load_n(&sl.generation, __ATOMIC_ACQUIRE)) == (s.h >> kIndexBits);
}

}  // namespace

extern "C" {

int kal_secret_open(kal_secret_store* out) {
    if (out == nullptr) return kal_err_invalid;
    // No tool, no store: a system built from this one's sources may lack it.
    constexpr okm_long x_ok = 1;
    if (okm::failed(okm::sys(okm::nr_faccessat, okm::at_fdcwd, reinterpret_cast<okm_long>(kTool), x_ok, 0)))
        return kal_err_not_found;
    if (const int r = ready(); r != kal_ok) return r;
    for (int k = 0; k < kSlots; ++k) {
        unsigned expected = 0;
        if (__atomic_compare_exchange_n(&g_slots[k].open, &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            const unsigned g = __atomic_load_n(&g_slots[k].generation, __ATOMIC_ACQUIRE);
            out->h = (static_cast<kal_uintptr>(g) << kIndexBits) | static_cast<kal_uintptr>(k + 1);
            return kal_ok;
        }
    }
    return kal_err_no_memory;
}

void kal_secret_close(kal_secret_store s) {
    if (!live(s)) return;
    slot& sl = g_slots[(s.h & ((kal_uintptr{1} << kIndexBits) - 1u)) - 1];
    __atomic_add_fetch(&sl.generation, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&sl.open, 0u, __ATOMIC_RELEASE);
}

int kal_secret_put(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                   const void* secret, kal_uintptr len) {
    if (!admissible(service, sn) || !admissible(account, an) || (secret == nullptr && len != 0)) return kal_err_invalid;
    if (!live(s)) return kal_err_invalid;
    const auto* bytes = static_cast<const unsigned char*>(secret);
    bool text = true;
    for (kal_uintptr i = 0; i < len && text; ++i) text = bytes[i] != 0 && bytes[i] != '\n';
    command c;
    c.word("add-generic-password -U -s ");
    c.quoted(reinterpret_cast<const unsigned char*>(service), sn);
    c.word(" -a ");
    c.quoted(reinterpret_cast<const unsigned char*>(account), an);
    if (text) { c.word(" -w "); c.quoted(bytes, len); }
    else      { c.word(" -X "); c.hex(bytes, len); }
    if (!c.fits) return kal_err_no_space;
    c.text[c.n] = '\n';
    if (const int r = ready(); r != kal_ok) return r;
    const char* const args[] = { "security", "-i" };
    const kal_uintptr lens[] = { 8, 2 };
    int status = 0;
    const int r = run(args, lens, 2, c.text, c.n + 1, nullptr, &status);
    return r != kal_ok ? r : outcome(status);
}

kal_intptr kal_secret_get(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                          void* out, kal_uintptr cap) {
    if (!admissible(service, sn) || !admissible(account, an) || (out == nullptr && cap != 0)) return -kal_err_invalid;
    if (!live(s)) return -kal_err_invalid;
    if (const int r = ready(); r != kal_ok) return -r;
    const char* const args[] = { "security", "find-generic-password", "-s", service, "-a", account, "-g" };
    const kal_uintptr lens[] = { 8, 21, 2, sn, 2, an, 2 };
    capture err;
    int status = 0;
    const int r = run(args, lens, 7, nullptr, 0, &err, &status);
    if (r != kal_ok) return -r;
    if (const int o = outcome(status); o != kal_ok) return -o;
    const kal_intptr length = decode(err.bytes, err.used, static_cast<unsigned char*>(out), cap);
    return length < 0 ? -kal_err_io : length;
}

int kal_secret_remove(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an) {
    if (!admissible(service, sn) || !admissible(account, an)) return kal_err_invalid;
    if (!live(s)) return kal_err_invalid;
    if (const int r = ready(); r != kal_ok) return r;
    const char* const args[] = { "security", "delete-generic-password", "-s", service, "-a", account };
    const kal_uintptr lens[] = { 8, 23, 2, sn, 2, an };
    int status = 0;
    const int r = run(args, lens, 6, nullptr, 0, nullptr, &status);
    return r != kal_ok ? r : outcome(status);
}

}  // extern "C"
