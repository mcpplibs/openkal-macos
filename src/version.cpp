#include "sys.h"
#include "internal.h"

// What this implementation says about itself before it is used. Both answers are
// constants; openkal/version.h states why they belong to no interface.
extern "C" {

kal_u64 kal_version(void) { return KAL_VERSION; }

kal_u64 kal_interfaces(void) {
    // Written out rather than derived: a word derived from what happens to be
    // linked would report a facility as present when the linker had merely
    // kept it.
    return KAL_IFACE_ABORT  | KAL_IFACE_STREAM   | KAL_IFACE_MEMORY
         | KAL_IFACE_ENV    | KAL_IFACE_TIME     | KAL_IFACE_RANDOM
         | KAL_IFACE_FS     | KAL_IFACE_PROCESS  | KAL_IFACE_TASK
         | KAL_IFACE_EXEC   | KAL_IFACE_TERMINAL | KAL_IFACE_CONN
         | KAL_IFACE_DATAGRAM | KAL_IFACE_SPACE  | KAL_IFACE_TIMEOUT
         | KAL_IFACE_MAP      | KAL_IFACE_REGION
         // openkal.prof and openkal.debug for a program of this environment
         // (0.23): samples and a fault's report (observe.cpp).
         | KAL_IFACE_PROF     | KAL_IFACE_DEBUG
         // openkal.secret (0.24.3, openkal 0.26.2): the user's keychain,
         // through the system's own tool (secret.cpp).
         | KAL_IFACE_SECRET;
}

// Each interface's properties, from the unit that implements it (openkal 0.27).
kal_uintptr kal_props(kal_u64 iface) {
    if (iface == KAL_IFACE_RANDOM)   return okm_random_props();
    if (iface == KAL_IFACE_TIME)     return okm_time_props();
    if (iface == KAL_IFACE_PROCESS)  return okm_process_props();
    if (iface == KAL_IFACE_TASK)     return okm_task_props();
    if (iface == KAL_IFACE_EXEC)     return okm_exec_props();
    if (iface == KAL_IFACE_SPACE)    return okm_space_props();
    if (iface == KAL_IFACE_REGION)   return okm_region_props();
    if (iface == KAL_IFACE_PROF)     return okm_prof_props();
    if (iface == KAL_IFACE_DEBUG)    return okm_debug_props();
    if (iface == KAL_IFACE_DATAGRAM) return okm_datagram_props();
    // A link reaches an address, and a local stream carries descriptors beside its bytes
    // (SCM_RIGHTS), the convention this system's programs share.
    if (iface == KAL_IFACE_CONN)     return okm_net_props() | KAL_CONN_PROP_ADDRESS | KAL_CONN_PROP_STREAM_HANDLES;
    return 0;
}

}
