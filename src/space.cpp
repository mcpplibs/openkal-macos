#include "sys.h"
#include "internal.h"
#include <openkal/space.h>

// openkal.space upon this kernel's duplication primitive.
//
// THE PRIMITIVE IS ALREADY IN src/sys.h AND WAS ALREADY IN USE: openkal.process
// starts a program by duplicating this one and replacing the duplicate, so the
// call, its two return values and the reason the second one matters were
// written down before this interface existed. What is added here is the other
// use of the same primitive --- the one where the duplicate is not replaced.
//
// THE DUPLICATE IS DISTINGUISHED BY THE SECOND VALUE THE CALL RETURNS AND
// NOT BY THE FIRST. Both images receive a process identifier in the first
// register on this system: the original receives the duplicate's and the
// duplicate receives the ORIGINAL's, so an implementation that tested the first
// against zero --- which is what the other kernel's convention would suggest ---
// would decide that neither image was the duplicate. src/sys.h records the
// measurement beside the call.

extern "C" {

// THE SYSTEM LIBRARY'S OWN PREPARATION FOR A DUPLICATE, WITHOUT WHICH THE
// DUPLICATE CANNOT START A THREAD.
//
// This system's `fork' is not only the primitive. Around it each part of the
// system library takes its locks, and in the copy each makes its state true of
// the new process --- among the rest the name of the task, through which the
// thread library allocates every stack, and the thread library's own record of
// which threads exist. The primitive alone left the copy holding the original's
// state, and the first thread it asked for failed (mcpplibs/openkal-musl#55).
//
// MEASURED on macOS 14.8.9, in a program that duplicated itself with the
// primitive and asked the copy for a thread:
//
//     nothing                                  EAGAIN
//     the two child preparations alone         the copy was killed
//     and the thread library's locks around    0
//     the whole set below, five times twenty   0
//
// The library's own `fork' calls these from a routine it does not export, so
// the parts are called directly, in its order: locks before the primitive from
// the outermost part inward, released in the original in the reverse order,
// and the state renewed in the copy. Each is exported under a name no C library
// in this ecosystem defines, so it is reachable beneath one as above one. The
// handlers a program registers with `pthread_atfork' are not run: a copy made
// here is not a `fork' the program asked for.
// EACH PART IS BOUND IF THE LIBRARY HAS IT (0.23.5). The names are the library's
// own, between its parts, and a system built from the same sources need not
// export every one of them from the library a program links (measured on
// PureDarwin 26.5: `Symbol not found: __pthread_atfork_prepare', and the
// program was not started at all). A part that is not there is not called: the
// state it would have prepared is that part's, which a program that cannot
// name the part did not reach either.
#define OKM_PART __attribute__((weak_import))
void _dyld_atfork_prepare(void) OKM_PART;
void _dyld_atfork_parent(void) OKM_PART;
void _dyld_fork_child(void) OKM_PART;
void _malloc_fork_prepare(void) OKM_PART;
void _malloc_fork_parent(void) OKM_PART;
void _malloc_fork_child(void) OKM_PART;
void _libc_fork_prepare(void) OKM_PART;
void _libc_fork_parent(void) OKM_PART;
void _libc_fork_child(void) OKM_PART;
void _pthread_atfork_prepare(void) OKM_PART;
void _pthread_atfork_parent(void) OKM_PART;
void _pthread_atfork_child(void) OKM_PART;
void _mach_fork_child(void) OKM_PART;
#undef OKM_PART

}  // extern "C"

namespace {

void part(void (*routine)(void)) { if (routine != nullptr) routine(); }
void prepare() {
    part(_dyld_atfork_prepare); part(_malloc_fork_prepare); part(_libc_fork_prepare); part(_pthread_atfork_prepare);
}
void in_the_original() {
    part(_pthread_atfork_parent); part(_libc_fork_parent); part(_malloc_fork_parent); part(_dyld_atfork_parent);
}
void in_the_copy() {
    part(_mach_fork_child); part(_dyld_fork_child); part(_pthread_atfork_child); part(_malloc_fork_child); part(_libc_fork_child);
}

}  // namespace

// THE SAME PROTOCOL FOR A CONFINED START (0.23, process.cpp), whose duplicate
// calls into this system's library before it is replaced.
namespace okm {
void fork_prepare() { prepare(); }
void fork_parent()  { in_the_original(); }
void fork_child()   { in_the_copy(); }
}  // namespace okm

extern "C" {

int kal_space_start(void (*entry)(void*), void* arg, void* stack_top,
                    kal_process* out) {
    if (entry == nullptr || out == nullptr) return kal_err_invalid;

    // THE STACK ARGUMENT IS ACCEPTED AND IGNORED, AND THE HEADER STATES THAT AS
    // ONE OF THE TWO PERMITTED BEHAVIOURS. This kernel's primitive gives the
    // started context a copy of the caller's own stack, so there is nothing for
    // a caller-supplied one to be used for; a caller cannot observe which of the
    // two occurred and has no decision resting upon it.
    (void)stack_top;

    bool is_duplicate = false;
    prepare();
    const okm_long child = okm::duplicate(is_duplicate);
    if (okm::failed(child)) { in_the_original(); return okm::translate(child); }

    if (is_duplicate) {
        in_the_copy();
        entry(arg);
        // THE ENTRY IS NOT REQUIRED TO RETURN, AND IF IT DOES THE CONTEXT ENDS.
        //
        // Returning from here would return into the duplication's caller in the
        // copied space, which is the whole program running a second time from
        // the middle of this function. Ending the context is the only defined
        // thing to do, and the status says the entry returned rather than
        // choosing one.
        for (;;) okm::sys(okm::nr_exit, 0);
    }

    in_the_original();
    *out = kal_process{ static_cast<kal_uintptr>(child) };
    return kal_ok;
}

// Both positions hold on this kernel.
//
// The handles accompany the memory: the duplicate receives a copy of the
// descriptor table, so every handle the caller holds is open in the copy at the
// same number, and the packing in handle.h recovers the same descriptor from the
// same word.
//
// The copy is deferred: this kernel maps the pages copy-on-write, so a store to
// copied memory can fail with the machine out of memory after this call has
// already reported success. An implementation cannot undefer that, and stating
// it is what lets a program that cannot tolerate it know which environment it
// is in.
kal_uintptr okm_space_props(void) { return
    KAL_SPACE_PROP_CLONE_HANDLES | KAL_SPACE_PROP_DEFERRED_COPY; }

}  // extern "C"
