#include "bsd_mitm.hpp"
#include "hub_discovery.hpp"
#include "rl_config.hpp"
#include "rl_log.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <new>

namespace ams::mitm::bsd {

    namespace {

        using ldn::HubDiscovery;

        constexpr u8 AfInet = 2;
        constexpr size_t SockaddrSize = 16;  /* BSD's sockaddr_in: u8 len, u8 family, u16 port, u32 address, zero[8] */

        /* What's known about a game's socket: its local port, and the network address it's connected to (if it is) */
        struct SocketState {
            u64 process = 0;
            s32 fd = -1;
            u16 local_port = 0;   /* host byte order; 0: not looked up yet */
            u32 peer = 0;         /* host byte order; 0: not connected to a network address */
            u16 peer_port = 0;
        };
        constexpr size_t MaxSockets = 128;
        constinit SocketState g_sockets[MaxSockets];
        constinit os::SdkMutex g_lock;
        constinit u32 g_logged_sends = 0, g_logged_recvs = 0, g_logged_binds = 0, g_logged_lost = 0;

        bool Enabled() {
            const rl::Config &c = rl::GetConfig();
            return c.hub && c.sockets;
        }

        bool IsNetworkAddress(u32 a) { return (a & 0xFFFF0000u) == 0xA9FE0000u; }

        /* A sockaddr_in's address and port (host byte order); false if it isn't one */
        bool ParseAddr(const u8 *p, size_t size, u32 *addr, u16 *port) {
            if (size < 8 || p[1] != AfInet) return false;
            *port = static_cast<u16>(p[2] << 8 | p[3]);
            *addr = static_cast<u32>(p[4]) << 24 | static_cast<u32>(p[5]) << 16 | static_cast<u32>(p[6]) << 8 | p[7];
            return true;
        }

        size_t WriteAddr(u8 *p, size_t size, u32 addr, u16 port) {
            u8 s[SockaddrSize] = {};
            s[0] = SockaddrSize;
            s[1] = AfInet;
            s[2] = static_cast<u8>(port >> 8);
            s[3] = static_cast<u8>(port);
            s[4] = static_cast<u8>(addr >> 24);
            s[5] = static_cast<u8>(addr >> 16);
            s[6] = static_cast<u8>(addr >> 8);
            s[7] = static_cast<u8>(addr);
            const size_t n = std::min(size, SockaddrSize);
            std::memcpy(p, s, n);
            return n;
        }

        SocketState *Find(u64 process, s32 fd, bool create) {
            SocketState *free_slot = nullptr;
            for (auto &s : g_sockets) {
                if (s.fd == fd && s.process == process) return &s;
                if (!free_slot && s.fd < 0) free_slot = &s;
            }
            if (!create) return nullptr;
            if (!free_slot) free_slot = &g_sockets[fd % MaxSockets];  /* (full: the oldest guess goes) */
            *free_slot = SocketState{process, fd, 0, 0, 0};
            return free_slot;
        }

        /* A loopback packet from rise-link's helper: the real sender and the payload's offset */
        bool IsDelivery(const u8 *data, size_t size, const u8 *from, size_t from_size) {
            if (size < HubDiscovery::DeliverHeader || std::memcmp(data, HubDiscovery::DeliverMagic, 4) != 0) return false;
            if (!from) return true;  /* (Recv: no address to check) */
            u32 a;
            u16 port;
            if (!ParseAddr(from, from_size, &a, &port)) return false;
            return a == 0x7F000001u && htons(port) == HubDiscovery::Get().HelperPortN();
        }

        struct InFdFlags {
            s32 fd;
            s32 flags;
        };
        struct OutRetErr {
            s32 ret;
            s32 err;
        };
        struct OutRetErrLen {
            s32 ret;
            s32 err;
            u32 len;
        };

    }

    namespace {
        /* Lessons from ryu_ldn_nx (a sysmodule of the same kind that boots and plays fine on the same consoles):
           - a game opens a first bsd:u session it never registers (no RegisterClient) and never uses; taking that one
             made consoles unstable, so each game process's first session is left alone;
           - closing a session to bsd:u that was never registered freezes the system, so a session of ours that ends
             unregistered keeps its session to bsd:u open (it goes with the game process). */
        struct ProcessCount {
            u64 process = 0;
            u32 sessions = 0;
        };
        constinit ProcessCount g_process_sessions[8];
        constinit os::SdkMutex g_count_lock;
        constinit std::shared_ptr<::Service> *g_kept[16] = {};
        constinit size_t g_kept_count = 0;

        /* sf::CopyHandle has changed between Atmosphère versions: the handle is GetOsHandle() and must be Detach()ed
           (it would be closed with the message) in newer ones, GetValue() and not owned in older ones */
        template<typename H> auto HandleOf(H &h, int) -> decltype(h.GetOsHandle()) { return h.GetOsHandle(); }
        template<typename H> auto HandleOf(H &h, long) -> decltype(h.GetValue()) { return h.GetValue(); }
        template<typename H> auto DetachHandle(H &h, int) -> decltype(h.Detach(), void()) { h.Detach(); }
        template<typename H> void DetachHandle(H &, long) {}

        /* This process's bsd:u sessions so far, the new one counted */
        u32 CountSession(u64 process) {
            std::scoped_lock lk(g_count_lock);
            ProcessCount *free_slot = nullptr;
            for (auto &p : g_process_sessions) {
                if (p.process == process && p.sessions) return ++p.sessions;
                if (!free_slot && !p.sessions) free_slot = &p;
            }
            if (!free_slot) free_slot = &g_process_sessions[process % 8];
            *free_slot = ProcessCount{process, 1};
            return 1;
        }
    }

    bool BsdMitmService::ShouldMitm(const sm::MitmProcessInfo &client_info) {
        /* (system processes ask at boot: no SD card, no log, no lock, for them) */
        if (!ncm::IsApplicationId(client_info.program_id)) return false;
        rl::LoadConfig();  /* (the overlay may have switched crossplay since: a game's start is when it counts) */
        const u64 id = client_info.program_id.value;
        if (!rl::IsGame(id)) return false;
        const rl::Config &c = rl::GetConfig();
        if (!c.hub || !c.sockets) {
            RL_LOG("sockets of %016llx: left alone (%s)", static_cast<unsigned long long>(id), c.hub ? "sockets = 0" : "crossplay off: mode = lan");
            return false;
        }
        const u32 n = CountSession(client_info.process_id.value);
        if (n == 1) {
            RL_LOG("sockets of %016llx: its first bsd:u session left alone (never used)", static_cast<unsigned long long>(id));
            return false;
        }
        RL_LOG("sockets of %016llx: session %u through rise-link (crossplay)", static_cast<unsigned long long>(id), n);
        return true;
    }

    BsdMitmService::~BsdMitmService() {
        if (!m_registered && m_forward_service) {
            std::scoped_lock lk(g_count_lock);
            if (g_kept_count < sizeof(g_kept) / sizeof(g_kept[0])) {
                g_kept[g_kept_count++] = new std::shared_ptr<::Service>(std::move(m_forward_service));
                RL_LOG("a bsd:u session that never registered: its session to bsd:u kept open (%zu kept)", g_kept_count);
            }
        }
    }

    /* Cmd 0, passed on as it is (ryu_ldn_nx's way), only to know the session is registered */
    Result BsdMitmService::RegisterClient(sf::Out<u64> out_result, const LibraryConfigData &config, const sf::ClientProcessId &client_pid, u64 tmem_size, sf::CopyHandle &&transfer_memory) {
        AMS_UNUSED(client_pid);
        const struct {
            LibraryConfigData config;
            u64 pid_placeholder;
            u64 tmem_size;
        } in = { config, 0, tmem_size };
        u64 out = 0;
        const Handle tmem = static_cast<Handle>(HandleOf(transfer_memory, 0));
        const Result rc = serviceMitmDispatchInOut(m_forward_service.get(), 0, in, out,
            .in_send_pid = true,
            .in_num_handles = 1,
            .in_handles = { tmem },
            .override_pid = m_client_info.process_id.value,
        );
        DetachHandle(transfer_memory, 0);  /* (the game's handle: passed on, not ours to close) */
        if (R_SUCCEEDED(rc)) m_registered = true;
        out_result.SetValue(out);
        return rc;
    }

    /* The socket's local port, binding it to any address first if the game never did (a sendto would have) */
    u16 BsdMitmService::LocalPort(s32 fd) {
        const u64 process = m_client_info.process_id.value;
        {
            std::scoped_lock lk(g_lock);
            if (SocketState *s = Find(process, fd, false); s && s->local_port) return s->local_port;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            u8 addr[SockaddrSize] = {};
            OutRetErrLen out{};
            const Result rc = serviceDispatchInOut(m_forward_service.get(), 16, fd, out,
                .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
                .buffers = { { addr, sizeof(addr) } },
            );
            u32 a = 0;
            u16 port = 0;
            if (R_SUCCEEDED(rc) && out.ret == 0 && ParseAddr(addr, sizeof(addr), &a, &port) && port) {
                std::scoped_lock lk(g_lock);
                Find(process, fd, true)->local_port = port;
                return port;
            }
            if (attempt == 0) {  /* not bound: to any address, a port of the system's choosing */
                u8 any[SockaddrSize];
                WriteAddr(any, sizeof(any), 0, 0);
                OutRetErr bout{};
                serviceDispatchInOut(m_forward_service.get(), 13, fd, bout,
                    .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
                    .buffers = { { any, sizeof(any) } },
                );
            }
        }
        RL_LOG("sockets: no local port for socket %d: other players' answers can't reach it", fd);
        return 0;
    }

    Result BsdMitmService::SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data, const sf::InAutoSelectBuffer &addr) {
        AMS_UNUSED(flags);
        u32 to;
        u16 port;
        if (!Enabled() || !ParseAddr(addr.GetPointer(), addr.GetSize(), &to, &port) || !IsNetworkAddress(to))
            return sm::mitm::ResultShouldForwardToSession();
        auto &hub = HubDiscovery::Get();
        if (!hub.Address()) {
            if (g_logged_lost++ < 5) RL_LOG("sockets: the game sent to 169.254.x.x outside a hub network (lost)");
            return sm::mitm::ResultShouldForwardToSession();
        }
        const u16 local = LocalPort(fd);
        hub.SendFromGame(local, to, port, data.GetPointer(), data.GetSize());
        if (g_logged_sends < 10) {
            g_logged_sends++;
            RL_LOG("sockets: game -> %u.%u.%u.%u:%u, %u bytes from port %u", to >> 24, (to >> 16) & 255, (to >> 8) & 255,
                   to & 255, port, static_cast<u32>(data.GetSize()), local);
        }
        out_ret.SetValue(static_cast<s32>(data.GetSize()));
        out_errno.SetValue(0);
        R_SUCCEED();
    }

    Result BsdMitmService::Send(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data) {
        AMS_UNUSED(flags);
        if (!Enabled()) return sm::mitm::ResultShouldForwardToSession();
        u32 peer = 0;
        u16 peer_port = 0;
        {
            std::scoped_lock lk(g_lock);
            if (SocketState *s = Find(m_client_info.process_id.value, fd, false); s && s->peer) {
                peer = s->peer;
                peer_port = s->peer_port;
            }
        }
        auto &hub = HubDiscovery::Get();
        if (!peer || !hub.Address()) return sm::mitm::ResultShouldForwardToSession();
        hub.SendFromGame(LocalPort(fd), peer, peer_port, data.GetPointer(), data.GetSize());
        out_ret.SetValue(static_cast<s32>(data.GetSize()));
        out_errno.SetValue(0);
        R_SUCCEED();
    }

    Result BsdMitmService::RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data, const sf::OutAutoSelectBuffer &addr) {
        if (!Enabled() || !HubDiscovery::Get().Address()) return sm::mitm::ResultShouldForwardToSession();
        /* (room for the header in front of what the game asked for) */
        const size_t want = data.GetSize() + HubDiscovery::DeliverHeader;
        u8 *tmp = new (std::nothrow) u8[want];
        if (!tmp) return sm::mitm::ResultShouldForwardToSession();
        u8 from[0x20] = {};
        const size_t from_size = std::min<size_t>(addr.GetSize(), sizeof(from));
        const InFdFlags in{fd, flags};
        OutRetErrLen out{};
        const Result rc = serviceDispatchInOut(m_forward_service.get(), 9, in, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out, SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers = { { tmp, want }, { from, from_size } },
        );
        if (R_FAILED(rc)) {
            delete[] tmp;
            return rc;
        }
        if (out.ret < 0) {
            out_ret.SetValue(out.ret);
            out_errno.SetValue(out.err);
            out_addrlen.SetValue(0);
            delete[] tmp;
            R_SUCCEED();
        }
        const size_t got = static_cast<size_t>(out.ret);
        if (IsDelivery(tmp, got, from, from_size)) {
            u32 sender;
            u16 sender_port;
            std::memcpy(&sender, tmp + 4, 4);
            std::memcpy(&sender_port, tmp + 8, 2);
            const size_t n = std::min(got - HubDiscovery::DeliverHeader, data.GetSize());
            std::memcpy(data.GetPointer(), tmp + HubDiscovery::DeliverHeader, n);
            const size_t alen = WriteAddr(addr.GetPointer(), addr.GetSize(), ntohl(sender), ntohs(sender_port));
            if (g_logged_recvs < 10) {
                g_logged_recvs++;
                const u32 s = ntohl(sender);
                RL_LOG("sockets: game <- %u.%u.%u.%u:%u, %u bytes", s >> 24, (s >> 16) & 255, (s >> 8) & 255, s & 255,
                       ntohs(sender_port), static_cast<u32>(n));
            }
            out_ret.SetValue(static_cast<s32>(n));
            out_addrlen.SetValue(addr.GetSize() ? SockaddrSize : 0);
            AMS_UNUSED(alen);
        } else {
            const size_t n = std::min(got, data.GetSize());
            std::memcpy(data.GetPointer(), tmp, n);
            if (addr.GetSize()) std::memcpy(addr.GetPointer(), from, std::min<size_t>(from_size, out.len));
            out_ret.SetValue(static_cast<s32>(n));
            out_addrlen.SetValue(out.len);
        }
        out_errno.SetValue(0);
        delete[] tmp;
        R_SUCCEED();
    }

    Result BsdMitmService::Recv(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data) {
        if (!Enabled() || !HubDiscovery::Get().Address()) return sm::mitm::ResultShouldForwardToSession();
        {
            std::scoped_lock lk(g_lock);
            SocketState *s = Find(m_client_info.process_id.value, fd, false);
            if (!s || !s->peer) return sm::mitm::ResultShouldForwardToSession();
        }
        const size_t want = data.GetSize() + HubDiscovery::DeliverHeader;
        u8 *tmp = new (std::nothrow) u8[want];
        if (!tmp) return sm::mitm::ResultShouldForwardToSession();
        const InFdFlags in{fd, flags};
        OutRetErr out{};
        const Result rc = serviceDispatchInOut(m_forward_service.get(), 8, in, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers = { { tmp, want } },
        );
        if (R_FAILED(rc)) {
            delete[] tmp;
            return rc;
        }
        if (out.ret < 0) {
            out_ret.SetValue(out.ret);
            out_errno.SetValue(out.err);
            delete[] tmp;
            R_SUCCEED();
        }
        const size_t got = static_cast<size_t>(out.ret);
        const size_t skip = IsDelivery(tmp, got, nullptr, 0) ? HubDiscovery::DeliverHeader : 0;
        const size_t n = std::min(got - skip, data.GetSize());
        std::memcpy(data.GetPointer(), tmp + skip, n);
        out_ret.SetValue(static_cast<s32>(n));
        out_errno.SetValue(0);
        delete[] tmp;
        R_SUCCEED();
    }

    Result BsdMitmService::Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        u32 a;
        u16 port;
        if (!Enabled() || !ParseAddr(addr.GetPointer(), addr.GetSize(), &a, &port) || !IsNetworkAddress(a))
            return sm::mitm::ResultShouldForwardToSession();
        /* The network address isn't the console's: any address, the same port */
        u8 any[SockaddrSize];
        WriteAddr(any, sizeof(any), 0, port);
        OutRetErr out{};
        R_TRY(serviceDispatchInOut(m_forward_service.get(), 13, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
            .buffers = { { any, sizeof(any) } },
        ));
        if (g_logged_binds < 10) {
            g_logged_binds++;
            RL_LOG("sockets: bind to %u.%u.%u.%u:%u made a bind to any address (%s)", a >> 24, (a >> 16) & 255,
                   (a >> 8) & 255, a & 255, port, out.ret == 0 ? "done" : "failed");
        }
        if (out.ret == 0 && port) {
            std::scoped_lock lk(g_lock);
            Find(m_client_info.process_id.value, fd, true)->local_port = port;
        }
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.ret < 0 ? out.err : 0);
        R_SUCCEED();
    }

    Result BsdMitmService::Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        u32 a;
        u16 port;
        if (!Enabled() || !ParseAddr(addr.GetPointer(), addr.GetSize(), &a, &port) || !IsNetworkAddress(a))
            return sm::mitm::ResultShouldForwardToSession();
        /* (UDP: a connect only says where sends go. TCP over the hub isn't carried: see the log if a game needs it) */
        LocalPort(fd);
        {
            std::scoped_lock lk(g_lock);
            SocketState *s = Find(m_client_info.process_id.value, fd, true);
            s->peer = a;
            s->peer_port = port;
        }
        RL_LOG("sockets: socket %d connected to %u.%u.%u.%u:%u (through the hub; UDP only)", fd, a >> 24, (a >> 16) & 255,
               (a >> 8) & 255, a & 255, port);
        out_ret.SetValue(0);
        out_errno.SetValue(0);
        R_SUCCEED();
    }

    Result BsdMitmService::GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr) {
        if (!Enabled()) return sm::mitm::ResultShouldForwardToSession();
        u32 peer = 0;
        u16 peer_port = 0;
        {
            std::scoped_lock lk(g_lock);
            if (SocketState *s = Find(m_client_info.process_id.value, fd, false); s && s->peer) {
                peer = s->peer;
                peer_port = s->peer_port;
            }
        }
        if (!peer) return sm::mitm::ResultShouldForwardToSession();
        out_addrlen.SetValue(static_cast<u32>(WriteAddr(addr.GetPointer(), addr.GetSize(), peer, peer_port)));
        out_ret.SetValue(0);
        out_errno.SetValue(0);
        R_SUCCEED();
    }

    Result BsdMitmService::GetSockName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr) {
        const u32 self = Enabled() ? HubDiscovery::Get().Address() : 0;
        if (!self) return sm::mitm::ResultShouldForwardToSession();
        OutRetErrLen out{};
        R_TRY(serviceDispatchInOut(m_forward_service.get(), 16, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers = { { addr.GetPointer(), addr.GetSize() } },
        ));
        u32 a;
        u16 port;
        /* (bound to any address: the game asks where it is in the network) */
        if (out.ret == 0 && ParseAddr(addr.GetPointer(), addr.GetSize(), &a, &port) && a == 0)
            WriteAddr(addr.GetPointer(), addr.GetSize(), self, port);
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.ret < 0 ? out.err : 0);
        out_addrlen.SetValue(out.len);
        R_SUCCEED();
    }

    Result BsdMitmService::Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd) {
        AMS_UNUSED(out_ret, out_errno);
        {
            std::scoped_lock lk(g_lock);
            if (SocketState *s = Find(m_client_info.process_id.value, fd, false)) *s = SocketState{};
        }
        return sm::mitm::ResultShouldForwardToSession();
    }

}
