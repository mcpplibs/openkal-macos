# openkal-macos

An implementation of [openkal](https://github.com/mcpplibs/openkal) for macOS,
written on the kernel's own calls.

```toml
[dependencies]
openkal = "0.27.0"

[target.'cfg(os = "macos")'.dependencies]
openkal-macos = "0.25.0"
```

Its purpose is as much to test the specification as to be used. A specification
satisfied only by the system it was written against has not been shown to be
portable, however many programs that system hosts; a second implementation on a
different system is what turns the claim into an observation.

## What 0.25.0 changes (openkal 0.27)

openkal 0.27 converges the surface (its `docs/model.md` is the model, `docs/migration/0.27.md` the
names), and this implementation follows it; nothing behaves differently.

- **One release and one stream view** (`src/handle.cpp`): `kal_close` and `kal_stream_of` dispatch on
  the handle's kind. An owned stream (`KAL_KIND_STREAM_OWNED`) is a pipe's end or a stream received.
- **One enquiry of properties** (`src/version.cpp`): `kal_props(KAL_IFACE_*)`.
- **`openkal.conn`** (`src/conn.cpp`). Every shape is a stream socket on this system: a stream is TCP
  or a local stream socket, a message shape the framed local socket of 0.24.4's channel, the stream with
  handles a local stream socket with `SCM_RIGHTS` beside its bytes, a received descriptor a file. The
  socket cannot say which shape it is, so a message-shaped connection's word carries one position the packed
  descriptor never uses (`src/internal.h`); nothing is kept in a table. A message carries a
  message-shaped connection; a stream-shaped one travels as its stream.
- **A file with no name** (`KAL_OPEN_ANONYMOUS`): a shared memory object whose name is removed as it is
  made. It is reached by mapping only, and its length is given once.
- **The pipe** is `kal_process_pipe`, and `KAL_PROCESS_PROP_PIPE`.

The sections below use the names of the openkal each version was written against.

## What 0.24.5 adds (openkal 0.26.4)

`KAL_TERM_PASS_OUTPUT`: what a program writes reaches the display as written. The kernel's
processing of output (`OPOST`) is off while the position is set, and every flag it governs
(`ONLCR` among them) is kept for when it is on again; the mode word reports it from the same
flag. A session that relays the terminal its command runs on needs it. The terminal suite
observes the byte through a pseudo terminal.

## What 0.24.4 adds (openkal 0.26.3)

**A unit in the terminal's foreground.** With `KAL_SPAWN_FOREGROUND` the started
program, in the process group that is its unit, sets the terminal's foreground group
to its own before it replaces itself, where the caller's group holds it, with
`SIGTTOU` held. `kal_process_job_foreground` gives the foreground to a unit where the
caller's group holds it and takes it back where the group holding it has no member
left (`kill(-group, 0)` is `ESRCH`); nothing is kept between the two (clause 7.20).

**A program without a controlling terminal.** `KAL_SPAWN_NO_TERMINAL` makes the
started program call `setsid` instead of `setpgid`. A terminal among its streams
(`TIOCGETA` answers on it), a foreground beside it and a unit that exists are refused
before anything is started (clause 7.21). `tests/openkal_0_27.cpp` drives both on a
pseudo-terminal that is the controlling terminal of a session the test makes.

**A channel that carries handles** (`openkal.channel`, clause 7.22). This system has
no local socket that keeps message boundaries and also reports its peer's end, so a
channel is a pair of local stream sockets and each message is framed here: its
length, its handle count and each handle's kind, then its bytes, written by one
`sendmsg` with the descriptors (`SCM_RIGHTS`) attached. A message that does not fit
is measured with a peek that takes neither bytes nor descriptors, and stays. Each
socket has `SO_NOSIGPIPE`, so a send to a peer that has gone reports it instead of
ending the program. `KAL_PROCESS_PROP_UNIT_HELD` is not claimed: a unit is a process
group, which a member may leave. Observed across a start in `tests/openkal_0_27.cpp`.
**Reached by a name** (`kal_channel_listen_at`, `kal_channel_accept`,
`kal_channel_connect_at`): the channel is a local stream socket already, so the
rendezvous is `kal_net_listen_at`'s own, each end prepared as a pair's is; a
connector's messages wait in its socket until it is accepted.

## Observable process units

The process interface provides the OpenKal 0.24 declared-unit operations.
References retain the original process identity, birth and boot session.
Retirement checks the live continuation before and after membership migration;
ambiguity reports `unknown`. No process registry is installed.

**What an observation answers (0.24.0, openkal 0.26, clause 7.18).** This kernel
has one process space, so a reference names its boot session and nothing else.
A reference of another boot session is `empty`, where `kal_process_job_open`
refused it; one whose number a program of another start now holds is `empty`,
where it was `unknown`: a number is given again only once no program holds it as
its group. `KAL_PROCESS_PROP_JOB_OBSERVE` is claimed only where the boot session
and the caller's start can be read. `tests/a_unit_reference_names_its_boot_session.cpp`.

**A start is bounded by the kernel alone (0.24.0, openkal 0.26, clause 7.6).** An
argument vector or an environment of more than 512 entries was refused and
reported as `kal_err_no_memory`; the constant guarded no buffer. It is removed:
the kernel bounds the bytes of both together (`ARG_MAX`), and its refusal
(`E2BIG`) is reported as `kal_err_no_space`, where it was `kal_err_io`.
`tests/a_start_is_bounded_by_the_kernel_alone.cpp`.

**The confinement rules are as long as the grants make them (0.22.1).** The
sandbox profile names each grant in the write rule and in the read rule. Its
buffer was a fixed 16 KiB, and sixteen grants with names near `MAXPATHLEN`
exceeded it; the start was refused with `kal_err_invalid`. The buffer is now
sized to the bound of what the rules can contain for the grants of that start.
A start whose rules cannot be held reports `kal_err_no_memory`; overflowing the
bound, which the bound excludes, reports `kal_err_no_space`. The dependency on
OpenKal is the compatible range `^0.24.0`.

## Interfaces provided

Every interface of `SURFACE.txt` except `openkal.prof` and `openkal.debug`, which are a
loader's (clause 12.3). `tools/check-surface.sh --complete` in the specification package
compares the exported names against `SURFACE.txt`.

The five that openkal 0.8 added were declined by this implementation until now,
and each is provided in whole:

| | on this system |
| --- | --- |
| `openkal.net` | the kernel's own socket calls. There is no `accept4` and no flag upon `socket` that closes a descriptor across a spawn, so close-on-exec is set afterwards with `fcntl` |
| `openkal.datagram` | the same calls, with `SOCK_DGRAM` |
| `openkal.timeout` | `poll`, whose bound is stated in milliseconds. `ppoll` does not exist here, so a millisecond is the granularity this implementation reports — what the environment can distinguish rather than what would be convenient |
| `openkal.space` | the duplication primitive `openkal.process` was already built on. The duplicate is distinguished by the call's **second** return value: both images receive a process identifier in the first, so an implementation testing that one against zero would decide that neither image was the duplicate |
| `openkal.exec` | a mapping obtained writable and made executable afterwards, which is the only order this system permits. The instruction-cache maintenance is **not** performed here: `__builtin___clear_cache` becomes a call to `___clear_cache` in the compiler's support library on `arm64`, and this implementation is reachable from a program that carries no other runtime. The specification places that maintenance upon the program |

**Clause 6.5 names this system and `openkal.exec` in terms**, and says
availability may be settled by how the artifact is *produced* — a signed
declaration applied after the link. That clause is about memory which is
writable and executable **at the same time**, which is not what this interface
offers: a region here is writable, then published, then executable, and never
both. The conformance suite reserves a region, writes an instruction sequence
into it, publishes it, **calls it**, and compares what it returned — so the
reading is settled by the system rather than by this paragraph. If that
observation stops holding, the remedy is clause 6.5's: a feature of this
package, provided at dependency resolution.

The package exports no module: the interface belongs to the specification, and
this package supplies definitions.

## Why it does not borrow the system's C library

openkal says nothing about what else a program contains, and a program above it
may supply every name the system's own library supplies. If it does, and the
names agree, this implementation's calls resolve to the program's and the
program's resolve back here. The recursion is unbounded and it appears in
neither side's source.

Version 0.2 of this implementation borrowed the system's library. That is a
correct implementation of openkal for a program that borrows nothing, and it is
wrong for the program clause 1 names first among the consumers the specification
expects. Version 0.3 issues the kernel's calls instead.

**Two names remain, and both were chosen for one property: no C library defines
them.** A program that defines every ordinary name still leaves them reachable.

| name | why a kernel call could not replace it |
| --- | --- |
| `clock_gettime_nsec_np` | this system counts elapsed time in a unit of the processor's; the conversion lives in a library rather than in the kernel |
| `pthread_create_from_mach_thread` | creating an execution context here means arranging state the kernel does not arrange, and reproducing that arrangement would be reproducing a part of this system inside an implementation of openkal |

The second is required only under the `standalone` feature. Which names were
reachable and which were not was measured on the system rather than remembered:
`.github/workflows/probe.yml` asked it, and the sources are written against its
answers.

## The `standalone` feature

Whether this implementation is the whole of the program's environment.

Ordinarily a program already carries a runtime of its own, that runtime has
received control from the loader, and it creates execution contexts. This
implementation borrows both, and that is the default.

Sometimes there is no such runtime — because the program supplies one itself, or
because it has none. Then nothing in the program has received control and
nothing creates contexts, and this implementation supplies the entry point and
creates contexts through the one name above. That is what `standalone` selects.

It is a statement about the program, not a smaller or faster variant of the
implementation, and the consumer that knows which arrangement holds is the one
that declares it.

## Where this system differs from Linux, and what each difference demonstrates

These are recorded because they are the return on writing a second
implementation. Each is a place where an interface could have assumed a
mechanism, and did not.

**A failure is reported by a flag, not by the sign of the result.** The kernel's
convention is not the one openkal's reference implementation meets, and openkal
does not name a convention: an operation reports one of thirteen values from a
closed set, and how the environment reported it is the implementation's business.

**The monotonic clock continues during suspension.** On Linux it stops. A
program measuring an interval across a suspension obtains different answers from
the two, and no operation reports which it is dealing with.
`KAL_TIME_PROP_MONOTONIC_SUSPENDS` exists for this, and this divergence is the
clearest evidence in either implementation that the properties of clause 6.2
were necessary rather than decorative.

**Names are compared without regard to case.** A program that creates two names
differing only in case succeeds on one implementation and not on the other.
`KAL_FS_PROP_CASE_SENSITIVE` reports it in advance, which no operation could.

**There is no kernel call that suspends for a duration.** What this system's own
library uses is a wait upon an object a program carrying no other runtime does
not have. So the wait `openkal.task` already requires is used, upon an address
nothing ever wakes. That is not a substitute for a sleep; it is a sleep,
expressed with the operation this system has.

**There is no kernel call that starts a program relative to a directory.** The
program's name is made absolute from the path of the base directory
(`F_GETPATH`) before the program is duplicated, and the duplicate enters the
working directory the caller named before it replaces itself --- a duplicate
that exists for the length of a few calls and is not a resource the caller
receives, which is exactly what openkal declines to offer as an operation of its
own. The caller's working directory is untouched, which is the property the
interface requires. Because the program is started by its absolute name, no
descriptor has to survive the start for a program that needs an interpreter.

**A started program receives the three streams and its grants, and nothing
else.** Clause 7.13. Every source is first moved above the positions being
filled, so that placing one cannot overwrite another; everything above the
grants is then marked to close on replacement, including what the calling
program itself inherited. This kernel has no `close_range`: the descriptors are
read from `/dev/fd`, which lists those of the process reading it, and where it
cannot be read every number below the descriptor limit is marked, an unlimited
limit being taken as `OPEN_MAX`. No program keeps a descriptor for its own file,
because the program is started by its whole name rather than through a
descriptor, and an interpreter reopens that name.

**Granted directories are named in the environment.** A grant arrives as a
descriptor at 3 and upward, and its name in the variable
`KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}`, spelled as openkal-linux spells it.
`<pid>` is written by the started process itself, so a value inherited through a
program that does not read it names no one. A program started with grants
enumerates exactly those directories, the first of which is the directory it
regards as the one it was started in; a program started without them enumerates
the working directory and `/`, as before. A grant names directories to a program
that confines itself to its preopens; it does not confine a program that opens
`/` on its own, which is the environment's responsibility (clause 11, entry 6).

**The suspension primitive exists here too.** `openkal.task` declares its
boundary as a wait upon a word. This kernel offers that operation under a
different name and with no shared ancestry with the one Linux offers. That two
unrelated systems provide it is the evidence that it is the shape of the thing
rather than the shape of one kernel — and version 0.2, which built the primitive
out of a mutex and a condition variable, had this backwards.

**A context's identity is read, not asked of the kernel.** `kal_task_current`
is the call a C library above makes most often: openkal-musl finds `errno`,
thread-specific data and an ok image's thread-local variables through it, 1.58
million times in one `clangd --check`. Linux answers it from a per-thread cache;
here it was a system call per answer until 0.17.1, and clangd.okb parsed 1.25 to
1.96 times slower than the native clangd on the macOS arm64 runners while the
same image parses as fast on Linux arm64. Since 0.17.1 it is the same kernel identifier, read from the record
this system's library keeps for each thread (`pthread_threadid_np`, a name no C
library in this ecosystem defines).

## What 0.24.3 adds (openkal 0.26.2)

**`openkal.secret`: a secret the user's keychain keeps** (clause 11, entry 67).

| | on this system |
| --- | --- |
| the store | the user's keychains as the system's tool knows them: a put goes to the default keychain, a get and a removal find the pair in the keychains the user lists |
| who touches an item | `/usr/bin/security`, never this program: the system binds an item to the code of the program that made it, and a program no vendor signed is another program after every build (measured: refused, -25293). The tool's code does not change with the program's, so the secret is the user's and every program of the user reaches it the same way --- as gh's keyring library does |
| nobody is waited for | the tool asks a person when the keychain is locked and waits (measured: still waiting after 15 s). The default keychain is first asked whether it is unlocked, in this process and read-only, through Security.framework loaded at run time by the loader's `NSAddImage` family (names no C library defines; weak); locked is `kal_err_again`, none is `kal_err_not_found`. What still asks a person is bounded: five seconds, then the tool is ended and the answer is `kal_err_again` |
| the secret | never on a command line: a put's command is the tool's standard input (`security -i`), the secret quoted as text where it can be and in hexadecimal otherwise. The tool reads 4094 bytes of command; longer is `kal_err_no_space` --- with the longest names, 1517 bytes of any secret, above `KAL_SECRET_MIN_CAPACITY` |
| read back | exactly, from what `find-generic-password -g` prints: `"text"` or `0x` and hexadecimal (measured for every kind of byte) |

`tests/secret_store.cpp` writes into the keychain only where
`OPENKAL_CONFORMANCE_SECRET=1` says it is the run's, and makes a locked scratch
keychain the default for a moment only where `OPENKAL_MACOS_SECRET_SCRATCH=1` also
says so; CI sets both.

## What 0.24.2 changes

**A start that states no preference leaves the environment as it was given**
(openkal 0.26.1, clause 7.17). A start removed every `KAL_RESOURCES` variable the
caller gave and wrote this process's own preference where it was not balanced, so
a program that is not an openkal program received a variable its caller had not
written, and a caller that composed an environment could not start a program with
the default. The variable is now written only for a start that states a
preference; a caller that passes its own environment on passes its preference with
it. The suite of 0.26.1 observes both starts.

## What 0.24.1 corrects

**A request acted on by another context ends the program as the request.**
`kal_process_end_as_requested` restores the request's default treatment, unblocks
it and sends it to the program again; a program still there a moment later ends
with the status a shell gives one so ended. The kernel gives a signal sent to the
program to the first of its contexts that does not block it, which need not be
the caller, and the moment was not waited for: called from a context other than
the first, `kill` returned before the signal was delivered and the exit ended the
program first, so its starter saw the status 143 where the request's own end was
`SIGTERM` (measured: okrun 0.7.0, whose own context acts on the request, on the
macos-15 arm64 runners). The call now waits up to a tenth of a second for the
delivery, as openkal-linux does, before that exit.
`tests/stop_word_and_sigpipe.cpp` runs twenty copies whose second context acts on
the request while the first waits for it; each ends by `SIGTERM`.

## What 0.23.5 corrects

**A part of `fork` the library does not export is not called.** Starting a context
(`kal_space_start`, and a confined start) calls the parts of the library's own `fork`
by their names: dyld's, the allocator's, the C library's and the thread library's
handlers. They were ordinary imports, so a system built from the same sources whose
library does not export every one of them did not start the program at all (measured
on PureDarwin 26.5: `dyld: Symbol not found: __pthread_atfork_prepare`, expected in
`/usr/lib/libSystem.B.dylib`). Each is now a weak import, called when it is bound. On
macOS every one is bound and nothing changes.

## What 0.23.4 corrects

**The stub of `libSystem` lists `__bzero` for x86_64.** Clang lowers a zeroing
`memset` to `__bzero` on this system's x86_64, and this package's objects carry
such stores in a release build. A link with no SDK --- the cross link that the
stub serves --- therefore stopped at `undefined symbol: __bzero`, so a release
build for `x86_64-macos-musl` failed for every program. The stub now lists the
name for x86_64, and the program binds it to the system's library when it runs.
CI links such a program on Linux and runs it on an Intel Mac.

## What 0.23.3 corrects

**The stub of `libSystem` is supplied only when the link has no SDK.** A build
for this system with a target requested (`mcpp build --target aarch64-macos`) on
a Mac put `port/` on the link, ahead of the SDK that mcpp has named there since
2026.8.25.2, and the three names of the stub shadowed the SDK's complete library
(`undefined symbol: strlen`). The build program now asks mcpp's
`MCPP_TARGET_SDK` (2026.11.14.1+), the SDK the link names, and supplies the stub
when a target was requested and that is empty: a cross link from another host.
An older mcpp sets no such variable, and the condition is then the previous one.

## What 0.23.2 corrects

The manifest declares `openkal = "^0.25.0"`. An implementation written against a
patch release of the specification conforms to every later patch of that minor
version (openkal clause 8); with an exact version, a consumer that names openkal
0.25.1 could not resolve with this implementation.

## What 0.23.1 corrects

**A handle is retired before its descriptor is closed.** A connection, a listener
and a datagram socket were closed first and retired second. The kernel gives a
closed number to the next open in any context, so a file opened by another context
between the two took the number with the generation the socket's handle still had,
and the retire then made the file's handle stale: its stream was answered as zero,
which is standard input, its reads returned nothing of the file, and its descriptor
was never closed (openkal-linux#53; this implementation has the same construction).
Every release is now one function, which retires and then closes.

**One release closes.** The generation is advanced by a compare-and-exchange from
the value the handle carries, so a second release of the same word, in the same
context or another, closes nothing. It is read and advanced through the atomic
operations.

**A released handle's stream is no stream.** `kal_fs_stream` and `kal_net_stream`
answer a handle that names no live descriptor with a word no descriptor has, and a
transfer upon it reports `kal_err_invalid`. They answered zero.

## What 0.23 adds (openkal 0.25)

**A second name for a file** (`kal_fs_hard_link`) is `linkat` with no flags, so a
final link receives the name itself. `KAL_FS_PROP_HARD_LINKS` is claimed on APFS
and HFS+, which store several names for one file, and not on a network volume,
whose answer depends on its server. A directory is refused with
`kal_err_is_directory` before the call, because the kernel's own answer (`EPERM`)
names a permission; two volumes are refused by the kernel with `EXDEV`, which is
reported as `kal_err_not_supported`.

**The requests to end are counted.** The handler adds one to the stop word for each
request, and one where the count would wrap to zero, in a single compare-and-exchange,
so two handlers that interrupt one another each count.

## What 0.21 adds (openkal 0.23)

**A region at an address.** `kal_exec_alloc_at` passes the address as a hint,
which this kernel honours where nothing is there, and releases a mapping placed
elsewhere: `MAP_FIXED` would replace what is there. `KAL_EXEC_PROP_PLACE` is
claimed where executable memory is available.

**A part sealed, a part read in.** `kal_exec_seal_part` lowers the part's
greatest protection with `mach_vm_protect` for `KAL_EXEC_SEAL_FOREVER`, which
this kernel does not raise again; `KAL_EXEC_MAP_PREFETCH` is `MADV_WILLNEED`.

**A handle with less** (`kal_fs_dir_attenuate`), with its record and the
statement that nothing beneath changes: the table openkal-linux keeps, with the
listing read by `getdirentries64` and a record reopened to append through the
name `F_GETPATH` gives. **A listing with attributes**: `getattrlistbulk` returns
a batch of entries with their kind, size, time and identity, and
`KAL_FS_PROP_LIST_INFO` is claimed.

**Confinement** (`KAL_SPAWN_CONFINE`): a sandbox profile written from the grants
and their rights, applied with `sandbox_init_with_parameters` in the duplicate
before it is replaced.

**Observation.** A fault is reported on an alternate stack, naming each frame's
file from `proc_pidinfo(PROC_PIDREGIONPATHINFO)` and its symbol from the file's
Mach-O or ELF table. Samples are `ITIMER_PROF` and `SIGPROF`; touches are a part
made readable and not executable, each page made executable again at its first
execution (`SIGBUS` or `SIGSEGV`) and recorded. `kal_process_info`
reports faults from `getrusage` for this program and `PROC_PIDTASKINFO` for
another; `kal_memory_info` is `hw.memsize` and `kern.memorystatus_level`.

**A suspension is not processor time (0.21.1).** The kernel reads the word a
wait names (`ulock_wait`) without taking a fault and answers `EFAULT` for a page
not yet present. `kal_time_sleep` waited on a word of zeros nothing had written,
so every wait failed at once and a sleep was a spin of the processor for its
whole length: 200 ms asleep cost 127 to 200 ms of processor time on the arm64
and x86_64 runners. The word is now on the sleeping context's stack, and every
wait reads its word and asks again on `EFAULT`, as the system's own C library
does. The conformance suite asserts that 200 ms asleep is under 50 ms of
processor time.

**Asked before this implementation's initialiser ran (0.21.3).** This format
runs initialisers in link order, and an initialiser linked ahead of this package
asks first: openkal-musl's, which reads the program's directories when it brings
the C library up, ahead of this package in the hosted arrangement. It was
answered as though the program had been started with none: the directories a
starter granted, with their rights, gave way to this implementation's defaults,
the whole file system writable (mcpplibs/os's process test: a program granted a
directory read-only created a file in it). The arguments and the environment
are now taken from the loader's record of them (`_NSGetArgc`, `_NSGetArgv`,
`_NSGetEnviron`) when they have not been recorded yet. The conformance suite
asks from an initialiser linked ahead of the package.

**The granularity is the machine's (0.21.2).** `kal_time_monotonic_granularity`
read the source until it changed, and the difference --- 41, 42 or more as the
reading loop was scheduled --- differed from one start of a program to the next.
It is now the kernel's tick (`mach_timebase_info`) rounded up: 42 ns on arm64,
1 ns on x86_64. openkal-image's runner compares it among the implementation's
facts before it uses a snapshot of a program's initialisers, and declined one
for that difference alone. The conformance suite asserts that another start of
a program states the same granularity.

## What 0.20 adds (openkal 0.22)

**The null device at a position.** `KAL_SPAWN_NULL_IN`, `KAL_SPAWN_NULL_OUT` and
`KAL_SPAWN_NULL_ERR` place `/dev/null` at the started program's standard input,
output or error; `KAL_PROCESS_PROP_NULL_STREAMS` is claimed. The device is opened
in the duplicate that becomes the program, so the caller holds no descriptor for
it. A flag beside a stream at the same position is `kal_err_invalid`.

## What 0.19 adds (openkal 0.21)

**Instructions from a file.** `kal_exec_map_part` maps the file's pages over part
of a region (`mmap` with `MAP_FIXED`, private), read, or read and executed;
`KAL_EXEC_PROP_FILE` is claimed where executable memory is available.

**An ended program's processor time.** `kal_process_info` reports `cpu_ns` of a
started program that has ended from the record the kernel keeps until it is
collected (`proc_pid_rusage`), as its peak memory.

**A chunk of `kal_alloc` is carved as it is used.** A free list threaded through
each 1 MiB chunk when it was mapped made the whole chunk resident. A block is
now carved when it is handed out, and an alignment wider than 4096 bytes is
mapped.

## What 0.18 adds (openkal 0.20)

**Transfers at an offset** are the kernel's `pread` and `pwrite`.

**Regions.** `openkal.region` over `mmap`: this kernel does not charge backing
apart from reservation, so `KAL_REGION_PROP_OVERCOMMIT` is claimed and
`kal_region_commit` makes no call. Returning a part's backing is a fresh fixed
anonymous mapping over it --- the kernel's advice for unneeded pages keeps their
contents until it wants the memory, and the specification promises zero after
`kal_region_decommit` --- and discarding is that advice, `madvise(MADV_FREE)`.

**A volume is asked once.** Whether a file may be started is a property of its
volume as well as of its node (`KAL_INFO_EXECUTABLE`); the volume's answer
(`fstatfs64`) is kept by the device number the node reports, so a `stat` that
wants the field makes one system call. Eight volumes are kept.

**What a program and a unit use.** `KAL_PINFO_MEMORY` is the footprint the
system's own tools report (`proc_pid_rusage`, `ri_phys_footprint` and
`ri_lifetime_max_phys_footprint`). The kernel keeps an ended program's record
until it is collected, so `kal_process_wait` waits without collecting (`waitid`
with `WNOWAIT`) and `kal_process_close` collects. A unit is a process group; the
kernel lists its members (`proc_listpgrppids`) and a unit's use is their
footprints summed (`KAL_PROCESS_PROP_JOB_USAGE`).

**A limit on a unit is supervised** (`KAL_PROCESS_PROP_JOB_LIMIT_SUPERVISED`):
a context started with the first limit observes the limited units every 500 ms
below half the limit, 200 ms below four fifths and 100 ms above, and ends a unit
over its limit with SIGKILL; `kal_process_wait` reports its programs with
`KAL_TERMINATED_LIMIT`. This kernel has no ceiling upon a set of programs to
which the limit could be left.

## The region a context stands on

`kal_task_stack` reports the stack of the calling context, and this
implementation asks the library that arranged the thread rather than measuring
anything: `_pthread_self` names the caller and the two `_np` enquiries answer
where its stack is. Nothing here can be wrong in the way a computed bound can,
because no bound is computed.

The three names are chosen the way this implementation chooses every name it
takes from that library: a name is reachable from here when no C library in this
ecosystem defines it. `pthread_self` is a name musl defines --- so the
underscored `_pthread_self` is the one called, and the ordinary spelling would
have handed this system's library a thread record of another library's layout.
Neither `pthread_get_stackaddr_np` nor `pthread_get_stacksize_np` is defined by
any C library here, so both are called as they are spelled.

The answer is the library's own: the reservation for a thread whose stack the
limit sizes, and the usable mapping for one whose stack was allocated. The
specification does not require an implementation to tell the two apart, and this
one does not.

The pair is what the cross-link finds, not what the source reads. A Mach-O
symbol carries one more underscore than its C name, so `_pthread_self` is
`__pthread_self` in `port/libSystem.tbd` while the two `_np` names are not ---
measured by linking a program that calls the enquiry and reading what the linker
asked for, which is also how the stub's list was produced.

## Conformance

The suite lives in the specification package and is the same suite every
implementation runs. That it is the same suite is the point: a conformance
suite that differed between implementations would be testing implementations
rather than the specification.

```bash
git clone https://github.com/mcpplibs/openkal .spec
bash .spec/tools/run-conformance.sh openkal-macos . full,optional
```

The `secret` section writes into the user's keychain, so it runs only where the
keychain is the run's, and is told so:

```bash
OPENKAL_CONFORMANCE_SECRET=1 bash .spec/tools/run-conformance.sh openkal-macos . full,optional,secret
```

## Architectures

`arm64` and `x86_64`. The system-call numbers are the same on both; what differs
is the calling convention, the register the current context's record is reached
through, and one field of a signal context. All three are in `src/sys.h`.

## License

Apache-2.0.
