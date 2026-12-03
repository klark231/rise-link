// rise-link, in the game: MH Rise's own local play (nn::ldn) and sockets (nn::socket), seen from inside it.
//
// Step 1 (this build): every hook logs what the game does and then calls the game's own function, unchanged. Nothing
// in the game behaves differently, ldn_mitm (or the real wireless) still does the local play, and other games aren't
// touched at all: this module is loaded by Atmosphère only with MH Rise (atmosphere/contents/0100B04011742000). The
// log shows the module loads, which functions this version of the game has, and the order the game calls them in,
// which step 2 (local play through the hub servers, as the Android port does) is built on.
//
// Every function is found by its name in the game's own symbol table when the module starts, never linked: a name
// this version of the game doesn't have is logged and left alone, it can't stop the game from starting.

#include "lib.hpp"
#include <atomic>
#include <cstdarg>
#include <cstring>

namespace {

// ---- the game's functions, by name -------------------------------------------------------------------------------

uintptr_t Find(const char *name) {
    using exl::util::ModuleIndex;
    for (auto index : {ModuleIndex::Sdk, ModuleIndex::Main, ModuleIndex::Subsdk0, ModuleIndex::Subsdk1, ModuleIndex::Subsdk2,
                       ModuleIndex::Subsdk3, ModuleIndex::Subsdk4}) {
        if (!exl::util::HasModule(index)) continue;
        const auto &info = exl::util::GetModuleInfo(index);
        if (!info.m_Mod) continue;
        auto *object = const_cast<rtld::ModuleObject *>(info.m_Mod->GetModuleRuntime());
        if (!object || !object->dynsym || !object->hash_bucket) continue;
        if (const Elf_Sym *s = object->GetSymbolByName(name); s && s->st_value)
            return reinterpret_cast<uintptr_t>(object->module_base) + s->st_value;
    }
    return 0;
}

// ---- the log: sd:/config/rise_link/game.log -----------------------------------------------------------------------

struct FileHandle {
    void *handle;
};
struct WriteOption {
    int flags;
};
using MountFn = u32 (*)(const char *);
using CreateDirFn = u32 (*)(const char *);
using CreateFileFn = u32 (*)(const char *, long);
using OpenFileFn = u32 (*)(FileHandle *, const char *, int);
using WriteFileFn = u32 (*)(FileHandle, long, const void *, unsigned long, const WriteOption &);
using CloseFileFn = void (*)(FileHandle);

struct Fs {
    MountFn mount = nullptr;
    CreateDirFn create_dir = nullptr;
    CreateFileFn create_file = nullptr;
    OpenFileFn open_file = nullptr;
    WriteFileFn write_file = nullptr;
    CloseFileFn close_file = nullptr;
    bool ready = false;
    long offset = 0;
} g_fs;

constexpr const char kLogPath[] = "rl_sd:/config/rise_link/game.log";
constexpr long kLogMax = 4 << 20;
std::atomic_flag g_log_lock = ATOMIC_FLAG_INIT;
u64 g_start_tick = 0;

// A small printf (%s %d %u %x %llu %llx %p): the module stays away from libc's, which may allocate
void Format(char *out, size_t size, const char *fmt, va_list ap) {
    size_t n = 0;
    auto put = [&](char c) {
        if (n + 1 < size) out[n++] = c;
    };
    auto num = [&](unsigned long long v, int base, bool neg, int width) {
        char tmp[24];
        int k = 0;
        do {
            tmp[k++] = "0123456789abcdef"[v % base];
            v /= base;
        } while (v && k < 24);
        while (k < width && k < 24) tmp[k++] = '0';
        if (neg) put('-');
        while (k) put(tmp[--k]);
    };
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') {
            put(*p);
            continue;
        }
        p++;
        int width = 0;
        while (*p >= '0' && *p <= '9') width = width * 10 + (*p++ - '0');
        bool ll = false;
        while (*p == 'l') {
            ll = true;
            p++;
        }
        switch (*p) {
            case 's': {
                const char *s = va_arg(ap, const char *);
                for (s = s ? s : "(null)"; *s; s++) put(*s);
                break;
            }
            case 'd': {
                long long v = ll ? va_arg(ap, long long) : va_arg(ap, int);
                num(v < 0 ? -v : v, 10, v < 0, width);
                break;
            }
            case 'u': num(ll ? va_arg(ap, unsigned long long) : va_arg(ap, unsigned), 10, false, width); break;
            case 'x': num(ll ? va_arg(ap, unsigned long long) : va_arg(ap, unsigned), 16, false, width); break;
            case 'p': num(reinterpret_cast<uintptr_t>(va_arg(ap, void *)), 16, false, width); break;
            case '%': put('%'); break;
            default: put('?'); break;
        }
    }
    out[n] = 0;
}

// nn::fs aborts the game on any failed call unless told otherwise, and without the patched main.npdm the game may not
// open the SD card: MountSdCardForDebug then closed Rise at start ("The software was closed because an error occurred",
// 2026-12-03). Every fs call of ours runs with that turned off for its thread, and is skipped if it can't be.
struct NoAutoAbort {
    using CtorFn = void (*)(void *);
    using SetFn = void (*)(bool);
    using IsFn = bool (*)();
    static inline CtorFn ctor = nullptr, dtor = nullptr;
    static inline SetFn set = nullptr;
    static inline IsFn is = nullptr;
    static inline bool resolved = false;
    alignas(16) unsigned char obj[64]{};
    bool scoped = false, restore = false, ok = false;

    static void Resolve() {
        if (resolved) return;
        resolved = true;
        ctor = reinterpret_cast<CtorFn>(Find("_ZN2nn2fs23ScopedAutoAbortDisablerC1Ev"));
        dtor = reinterpret_cast<CtorFn>(Find("_ZN2nn2fs23ScopedAutoAbortDisablerD1Ev"));
        set = reinterpret_cast<SetFn>(Find("_ZN2nn2fs19SetEnabledAutoAbortEb"));
        is = reinterpret_cast<IsFn>(Find("_ZN2nn2fs18IsEnabledAutoAbortEv"));
    }
    static bool Available() {
        Resolve();
        return (ctor && dtor) || set;
    }
    NoAutoAbort() {
        Resolve();
        if (ctor && dtor) {
            ctor(obj);
            scoped = ok = true;
        } else if (set) {
            restore = is ? is() : true;
            set(false);
            ok = true;
        }
    }
    ~NoAutoAbort() {
        if (scoped) dtor(obj);
        else if (ok && restore) set(true);
    }
};

void Log(const char *fmt, ...) {
    char line[512];
    const u64 ms = (svcGetSystemTick() - g_start_tick) / 19200;  // (the system tick is 19.2 MHz)
    char head[32];
    size_t h = 0;
    {
        char tmp[16];
        int k = 0;
        u64 v = ms / 1000;
        do tmp[k++] = '0' + v % 10, v /= 10; while (v && k < 16);
        head[h++] = '[';
        while (k) head[h++] = tmp[--k];
        head[h++] = '.';
        head[h++] = '0' + (ms / 100) % 10;
        head[h++] = '0' + (ms / 10) % 10;
        head[h++] = '0' + ms % 10;
        head[h++] = ']';
        head[h++] = ' ';
    }
    memcpy(line, head, h);
    va_list ap;
    va_start(ap, fmt);
    Format(line + h, sizeof(line) - h - 1, fmt, ap);
    va_end(ap);
    size_t len = strlen(line);
    line[len++] = '\n';
    svcOutputDebugString(line, len);
    while (g_log_lock.test_and_set(std::memory_order_acquire)) {
    }
    if (g_fs.ready && g_fs.offset < kLogMax) {
        NoAutoAbort no_abort;
        FileHandle f{};
        if (g_fs.open_file(&f, kLogPath, 2 | 4) == 0) {  // (Write | Append)
            const WriteOption flush{1};
            if (g_fs.write_file(f, g_fs.offset, line, len, flush) == 0) g_fs.offset += static_cast<long>(len);
            g_fs.close_file(f);
        }
    }
    g_log_lock.clear(std::memory_order_release);
}

void OpenLog() {
    g_fs.mount = reinterpret_cast<MountFn>(Find("_ZN2nn2fs19MountSdCardForDebugEPKc"));
    g_fs.create_dir = reinterpret_cast<CreateDirFn>(Find("_ZN2nn2fs15CreateDirectoryEPKc"));
    g_fs.create_file = reinterpret_cast<CreateFileFn>(Find("_ZN2nn2fs10CreateFileEPKcl"));
    g_fs.open_file = reinterpret_cast<OpenFileFn>(Find("_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci"));
    g_fs.write_file = reinterpret_cast<WriteFileFn>(Find("_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE"));
    g_fs.close_file = reinterpret_cast<CloseFileFn>(Find("_ZN2nn2fs9CloseFileENS0_10FileHandleE"));
    if (!g_fs.mount || !g_fs.create_dir || !g_fs.create_file || !g_fs.open_file || !g_fs.write_file || !g_fs.close_file) {
        Log("rise-link: no SD card functions in this game (mount %p): logging to the debug output only", g_fs.mount);
        return;
    }
    if (!NoAutoAbort::Available()) {
        Log("rise-link: this game can't turn off nn::fs's abort on errors: no SD log (debug output only)");
        return;
    }
    NoAutoAbort no_abort;
    if (const u32 r = g_fs.mount("rl_sd"); r != 0) {
        Log("rise-link: the SD card can't be opened from the game (result %x): put the patched main.npdm in "
            "atmosphere/contents/0100B04011742000/exefs (tools/patch_npdm.py)", r);
        return;
    }
    g_fs.create_dir("rl_sd:/config");
    g_fs.create_dir("rl_sd:/config/rise_link");
    g_fs.create_file(kLogPath, 0);  // (there already: kept, and written on from its end)
    g_fs.ready = true;
    // (each start begins a fresh section; the file grows to 4 MB at most)
    g_fs.offset = 0;
    using GetFileSizeFn = u32 (*)(long *, FileHandle);
    if (auto size_of = reinterpret_cast<GetFileSizeFn>(Find("_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE"))) {
        FileHandle f{};
        if (g_fs.open_file(&f, kLogPath, 1) == 0) {
            long size = 0;
            if (size_of(&size, f) == 0) g_fs.offset = size;
            g_fs.close_file(f);
        }
    }
}

// ---- what the game sends where -------------------------------------------------------------------------------------

// A sockaddr_in as the SDK has it: u8 length, u8 family (2), u16 port, u32 address (network byte order)
bool Addr(const void *sa, unsigned len, u32 *ip, u16 *port) {
    if (!sa || len < 8) return false;
    const u8 *p = static_cast<const u8 *>(sa);
    if (p[1] != 2) return false;
    *port = static_cast<u16>(p[2] << 8 | p[3]);
    *ip = static_cast<u32>(p[4]) << 24 | static_cast<u32>(p[5]) << 16 | static_cast<u32>(p[6]) << 8 | p[7];
    return true;
}

std::atomic<u32> g_sends{0}, g_recvs{0}, g_binds{0}, g_connects{0};
std::atomic<int> g_ldn_state{-1};
std::atomic<u32> g_local_net{0};  // the local play network's subnet (its address & 0xFFFFFF00) while in one

bool LocalPlay(u32 ip) {
    const u32 net = g_local_net.load();
    return net && (ip & 0xFFFFFF00u) == net;
}

}  // namespace

// ---- nn::ldn -------------------------------------------------------------------------------------------------------

// (the body is the variadic part: its commas would split a plain macro argument)
#define LDN_HOOK(Name, Ret, Params, ...)                                                                                \
    HOOK_DEFINE_TRAMPOLINE(Ldn##Name) {                                                                                 \
        static Ret Callback Params __VA_ARGS__                                                                          \
    };

LDN_HOOK(Initialize, u32, (), {
    const u32 r = Orig();
    Log("ldn Initialize -> %x", r);
    return r;
})
LDN_HOOK(Finalize, void, (), {
    Log("ldn Finalize (sockets: %u sends, %u receives in local play)", g_sends.load(), g_recvs.load());
    g_local_net = 0;
    Orig();
})
LDN_HOOK(GetState, int, (), {
    const int s = Orig();
    if (g_ldn_state.exchange(s) != s) Log("ldn state %d (0 none, 1 initialized, 2 access point, 3 created, 4 station, 5 connected, 6 error)", s);
    return s;
})
LDN_HOOK(OpenAccessPoint, u32, (), {
    const u32 r = Orig();
    Log("ldn OpenAccessPoint -> %x", r);
    return r;
})
LDN_HOOK(CloseAccessPoint, u32, (), {
    const u32 r = Orig();
    Log("ldn CloseAccessPoint -> %x", r);
    return r;
})
LDN_HOOK(OpenStation, u32, (), {
    const u32 r = Orig();
    Log("ldn OpenStation -> %x", r);
    return r;
})
LDN_HOOK(CloseStation, u32, (), {
    const u32 r = Orig();
    Log("ldn CloseStation -> %x", r);
    return r;
})
LDN_HOOK(CreateNetwork, u32, (const void *config, const void *security, const void *user), {
    const u8 *c = static_cast<const u8 *>(config);
    u64 local_id;
    memcpy(&local_id, c, 8);
    u16 scene, lcv;
    memcpy(&scene, c + 0x0A, 2);
    memcpy(&lcv, c + 0x14, 2);
    const u32 r = Orig(config, security, user);
    Log("ldn CreateNetwork (local communication id %llx, scene %u, %u players at most, version %u) -> %x",
        static_cast<unsigned long long>(local_id), scene, c[0x12], lcv, r);
    return r;
})
LDN_HOOK(DestroyNetwork, u32, (), {
    const u32 r = Orig();
    Log("ldn DestroyNetwork -> %x", r);
    g_local_net = 0;
    return r;
})
LDN_HOOK(SetAdvertiseData, u32, (const void *data, unsigned long size), {
    const u32 r = Orig(data, size);
    static u32 n = 0;
    if (n++ < 20) Log("ldn SetAdvertiseData %u bytes -> %x", static_cast<u32>(size), r);
    return r;
})
LDN_HOOK(Scan, u32, (void *out, int *count, int max, const void *filter, int channel), {
    const u32 r = Orig(out, count, max, filter, channel);
    static u32 n = 0;
    if (n++ < 50) Log("ldn Scan (up to %d) -> %x, %d networks", max, r, count ? *count : -1);
    return r;
})
LDN_HOOK(Connect, u32, (const void *info, const void *security, const void *user, int lcv, int option), {
    const u32 r = Orig(info, security, user, lcv, option);
    Log("ldn Connect (version %d, option %d) -> %x", lcv, option, r);
    return r;
})
LDN_HOOK(Disconnect, u32, (), {
    const u32 r = Orig();
    Log("ldn Disconnect -> %x", r);
    g_local_net = 0;
    return r;
})
LDN_HOOK(GetIpv4Address, u32, (u32 *address, u32 *mask), {
    const u32 r = Orig(address, mask);
    if (r == 0 && address && *address) {
        const u32 net = *address & 0xFFFFFF00u;
        if (g_local_net.exchange(net) != net)
            Log("ldn address %u.%u.%u.%u mask %x", *address >> 24, (*address >> 16) & 255, (*address >> 8) & 255,
                *address & 255, mask ? *mask : 0);
    }
    return r;
})
LDN_HOOK(GetDisconnectReason, int, (), {
    const int d = Orig();
    static int last = -1;
    if (d != last) Log("ldn disconnect reason %d", d);
    last = d;
    return d;
})

// ---- nn::socket (both overloads of each: the game may use either) -------------------------------------------------

#define SOCK_SENDTO(Name)                                                                                              \
    HOOK_DEFINE_TRAMPOLINE(Name) {                                                                                     \
        static long Callback(int fd, const void *buf, unsigned long n, int flags, const void *addr, unsigned len) {    \
            u32 ip;                                                                                                    \
            u16 port;                                                                                                  \
            if (Addr(addr, len, &ip, &port) && LocalPlay(ip)) {                                                       \
                const u32 k = g_sends.fetch_add(1);                                                                    \
                if (k < 30 || k % 5000 == 0)                                                                           \
                    Log("socket %d SendTo %u.%u.%u.%u:%u, %u bytes (#%u)", fd, ip >> 24, (ip >> 16) & 255,           \
                        (ip >> 8) & 255, ip & 255, port, static_cast<u32>(n), k + 1);                                  \
            }                                                                                                          \
            return Orig(fd, buf, n, flags, addr, len);                                                                 \
        }                                                                                                              \
    };
SOCK_SENDTO(SendToA)
SOCK_SENDTO(SendToB)

#define SOCK_RECVFROM(Name)                                                                                            \
    HOOK_DEFINE_TRAMPOLINE(Name) {                                                                                     \
        static long Callback(int fd, void *buf, unsigned long n, int flags, void *addr, unsigned *len) {              \
            const long r = Orig(fd, buf, n, flags, addr, len);                                                         \
            u32 ip;                                                                                                    \
            u16 port;                                                                                                  \
            if (r > 0 && len && Addr(addr, *len, &ip, &port) && LocalPlay(ip)) {                                       \
                const u32 k = g_recvs.fetch_add(1);                                                                    \
                if (k < 30 || k % 5000 == 0)                                                                           \
                    Log("socket %d RecvFrom %u.%u.%u.%u:%u, %d bytes (#%u)", fd, ip >> 24, (ip >> 16) & 255,         \
                        (ip >> 8) & 255, ip & 255, port, static_cast<int>(r), k + 1);                                  \
            }                                                                                                          \
            return r;                                                                                                  \
        }                                                                                                              \
    };
SOCK_RECVFROM(RecvFromA)
SOCK_RECVFROM(RecvFromB)

#define SOCK_ADDR_CALL(Name, What, Counter)                                                                            \
    HOOK_DEFINE_TRAMPOLINE(Name) {                                                                                     \
        static int Callback(int fd, const void *addr, unsigned len) {                                                 \
            const int r = Orig(fd, addr, len);                                                                         \
            u32 ip;                                                                                                    \
            u16 port;                                                                                                  \
            if (Addr(addr, len, &ip, &port) && Counter.fetch_add(1) < 40)                                             \
                Log("socket %d " What " %u.%u.%u.%u:%u -> %d", fd, ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255,        \
                    ip & 255, port, r);                                                                                \
            return r;                                                                                                  \
        }                                                                                                              \
    };
SOCK_ADDR_CALL(BindA, "Bind", g_binds)
SOCK_ADDR_CALL(BindB, "Bind", g_binds)
SOCK_ADDR_CALL(ConnectA, "Connect", g_connects)
SOCK_ADDR_CALL(ConnectB, "Connect", g_connects)

// ---- start ---------------------------------------------------------------------------------------------------------

namespace {

template <typename Hook>
void Install(const char *what, const char *name, int &found, int &missing) {
    if (const uintptr_t at = Find(name)) {
        Hook::InstallAtPtr(at);
        found++;
    } else {
        Log("not in this game: %s (%s)", what, name);
        missing++;
    }
}

}  // namespace

extern "C" void exl_main(void *, void *) {
    g_start_tick = svcGetSystemTick();
    exl::hook::Initialize();
    OpenLog();
    Log("rise-link (in MH Rise), step 1: watching local play and its sockets, changing nothing");
    int found = 0, missing = 0;
    Install<LdnInitialize>("ldn::Initialize", "_ZN2nn3ldn10InitializeEv", found, missing);
    Install<LdnFinalize>("ldn::Finalize", "_ZN2nn3ldn8FinalizeEv", found, missing);
    Install<LdnGetState>("ldn::GetState", "_ZN2nn3ldn8GetStateEv", found, missing);
    Install<LdnOpenAccessPoint>("ldn::OpenAccessPoint", "_ZN2nn3ldn15OpenAccessPointEv", found, missing);
    Install<LdnCloseAccessPoint>("ldn::CloseAccessPoint", "_ZN2nn3ldn16CloseAccessPointEv", found, missing);
    Install<LdnOpenStation>("ldn::OpenStation", "_ZN2nn3ldn11OpenStationEv", found, missing);
    Install<LdnCloseStation>("ldn::CloseStation", "_ZN2nn3ldn12CloseStationEv", found, missing);
    Install<LdnCreateNetwork>("ldn::CreateNetwork",
        "_ZN2nn3ldn13CreateNetworkERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_10UserConfigE", found, missing);
    Install<LdnDestroyNetwork>("ldn::DestroyNetwork", "_ZN2nn3ldn14DestroyNetworkEv", found, missing);
    Install<LdnSetAdvertiseData>("ldn::SetAdvertiseData", "_ZN2nn3ldn16SetAdvertiseDataEPKvm", found, missing);
    Install<LdnScan>("ldn::Scan", "_ZN2nn3ldn4ScanEPNS0_11NetworkInfoEPiiRKNS0_10ScanFilterEi", found, missing);
    Install<LdnConnect>("ldn::Connect",
        "_ZN2nn3ldn7ConnectERKNS0_11NetworkInfoERKNS0_14SecurityConfigERKNS0_10UserConfigEiNS0_13ConnectOptionE", found, missing);
    Install<LdnDisconnect>("ldn::Disconnect", "_ZN2nn3ldn10DisconnectEv", found, missing);
    Install<LdnGetIpv4Address>("ldn::GetIpv4Address", "_ZN2nn3ldn14GetIpv4AddressEPNS0_11Ipv4AddressEPNS0_10SubnetMaskE", found, missing);
    Install<LdnGetDisconnectReason>("ldn::GetDisconnectReason", "_ZN2nn3ldn19GetDisconnectReasonEv", found, missing);
    Install<SendToA>("socket::SendTo (int)", "_ZN2nn6socket6SendToEiPKvmiPK8sockaddrj", found, missing);
    Install<SendToB>("socket::SendTo (MsgFlag)", "_ZN2nn6socket6SendToEiPKvmNS0_7MsgFlagEPKNS0_8SockAddrEj", found, missing);
    Install<RecvFromA>("socket::RecvFrom (int)", "_ZN2nn6socket8RecvFromEiPvmiP8sockaddrPj", found, missing);
    Install<RecvFromB>("socket::RecvFrom (MsgFlag)", "_ZN2nn6socket8RecvFromEiPvmNS0_7MsgFlagEPNS0_8SockAddrEPj", found, missing);
    Install<BindA>("socket::Bind (sockaddr)", "_ZN2nn6socket4BindEiPK8sockaddrj", found, missing);
    Install<BindB>("socket::Bind (SockAddr)", "_ZN2nn6socket4BindEiPKNS0_8SockAddrEj", found, missing);
    Install<ConnectA>("socket::Connect (sockaddr)", "_ZN2nn6socket7ConnectEiPK8sockaddrj", found, missing);
    Install<ConnectB>("socket::Connect (SockAddr)", "_ZN2nn6socket7ConnectEiPKNS0_8SockAddrEj", found, missing);
    Log("rise-link: %d functions hooked, %d not in this game (an overload the game doesn't use is normal)", found, missing);
}

extern "C" NORETURN void exl_exception_entry() {
    EXL_ABORT("Default exception handler called!");
}
