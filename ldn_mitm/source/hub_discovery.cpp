#include "hub_discovery.hpp"
#include "rl_config.hpp"
#include "rl_log.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace ams::mitm::ldn {

    namespace {

        /* ---- the SDK's structures, as bytes (the same offsets as the port's ldn.cpp) ---------------------------- */

        constexpr size_t InfoSize = 0x480;
        static_assert(sizeof(NetworkInfo) == InfoSize);
        constexpr size_t NiLocalId = 0x00, NiSceneId = 0x0A, NiSessionId = 0x10, NiBssid = 0x20, NiSsidLen = 0x26,
                         NiSsid = 0x27, NiChannel = 0x48, NiLinkLevel = 0x4A, NiNetType = 0x4B, NiSecParam = 0x50,
                         NiSecMode = 0x60, NiNodeMax = 0x66, NiNodeCount = 0x67, NiNodes = 0x68, NiAdvSize = 0x26A,
                         NiAdv = 0x26C;
        constexpr size_t NodeSize = 0x40, NodeAddr = 0x00, NodeMac = 0x04, NodeId = 0x0A, NodeConnected = 0x0B,
                         NodeName = 0x0C, NodeLcv = 0x2E;
        constexpr size_t FilterSessionId = 0x10, FilterNetType = 0x20, FilterBssid = 0x24, FilterSsidLen = 0x2A,
                         FilterSsid = 0x2B, FilterFlags = 0x5C;
        constexpr size_t NameSize = 33;
        constexpr int MaxNodes = 8;

        u16 Get16(const u8 *p) { return static_cast<u16>(p[0] | p[1] << 8); }
        u32 Get32(const u8 *p) { return Get16(p) | static_cast<u32>(Get16(p + 2)) << 16; }
        u64 Get64(const u8 *p) { return Get32(p) | static_cast<u64>(Get32(p + 4)) << 32; }
        void Put16(u8 *p, u16 v) { p[0] = static_cast<u8>(v); p[1] = static_cast<u8>(v >> 8); }
        void Put32(u8 *p, u32 v) { Put16(p, static_cast<u16>(v)); Put16(p + 2, static_cast<u16>(v >> 16)); }
        void Put64(u8 *p, u64 v) { Put32(p, static_cast<u32>(v)); Put32(p + 4, static_cast<u32>(v >> 32)); }
        void Add16(std::vector<u8> &b, u16 v) { b.push_back(static_cast<u8>(v)); b.push_back(static_cast<u8>(v >> 8)); }
        void Add32(std::vector<u8> &b, u32 v) { Add16(b, static_cast<u16>(v)); Add16(b, static_cast<u16>(v >> 16)); }
        void Add64(std::vector<u8> &b, u64 v) { Add32(b, static_cast<u32>(v)); Add32(b, static_cast<u32>(v >> 32)); }

        /* ---- the hub protocol --------------------------------------------------------------------------------------- */

        constexpr u16 ServerProtocol = 1;
        constexpr u16 LinkProtocol = 0x5202;     /* MH Rise's hubs */
        constexpr u16 LinkProtocolHub = 0x52;    /* the same, for servers that turn 0x5202 away (a newer mhgu-hub) */
        constexpr u16 LinkVersion = 2;
        constexpr u32 ErrVersion = 4;

        enum : u8 { MsgList = 1, MsgHost = 2, MsgAttach = 3, MsgJoin = 4, MsgUpdate = 5, MsgPing = 6 };
        enum : u8 { MsgHubs = 16, MsgHosted = 17, MsgIncoming = 18, MsgSpliced = 19, MsgError = 20, MsgHubs4 = 21 };
        enum : u8 { LinkHello = 1, LinkWelcome = 2, LinkInfo = 3, LinkData = 4, LinkBye = 5, LinkPing = 6, LinkReject = 7 };
        constexpr size_t DataHeader = 12;
        constexpr size_t MaxServerFrame = 65600, MaxLinkFrame = 16384;
        constexpr s64 LinkPingMs = 10000, LinkSilenceMs = 30000, ServerPingMs = 15000, ServerRetryMs = 10000;
        constexpr int ConnectTimeoutMs = 4000, AnswerTimeoutMs = 6000, JoinTimeoutMs = 15000;

        constexpr Result ResultBadState = MAKERESULT(0xCB, 32);
        constexpr Result ResultConnectionFailed = MAKERESULT(0xCB, 31);
        constexpr Result ResultAdvertiseTooLarge = MAKERESULT(0xCB, 10);

        s64 NowMs() { return os::GetSystemTick().ToTimeSpan().GetMilliSeconds(); }

        u64 Random64() {
            u64 v;
            os::GenerateRandomBytes(&v, sizeof(v));
            return v;
        }

        /* SHA-256, for the matchmaking key's room (FIPS 180-4) */
        void Sha256(const u8 *data, size_t size, u8 out[32]) {
            static const u32 k[64] = {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
                0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
                0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
                0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
                0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
                0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
                0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
                0xc67178f2};
            u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
            std::vector<u8> m(data, data + size);
            m.push_back(0x80);
            while (m.size() % 64 != 56) m.push_back(0);
            for (int i = 7; i >= 0; i--) m.push_back(static_cast<u8>(static_cast<u64>(size) * 8 >> (8 * i)));
            auto rotr = [](u32 x, int n) { return (x >> n) | (x << (32 - n)); };
            for (size_t off = 0; off < m.size(); off += 64) {
                u32 w[64];
                for (int i = 0; i < 16; i++)
                    w[i] = static_cast<u32>(m[off + 4 * i]) << 24 | static_cast<u32>(m[off + 4 * i + 1]) << 16 |
                           static_cast<u32>(m[off + 4 * i + 2]) << 8 | m[off + 4 * i + 3];
                for (int i = 16; i < 64; i++) {
                    const u32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    const u32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
                for (int i = 0; i < 64; i++) {
                    const u32 t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
                    const u32 t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
                    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
                }
                h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
            }
            for (int i = 0; i < 8; i++)
                for (int j = 0; j < 4; j++) out[4 * i + j] = static_cast<u8>(h[i] >> (24 - 8 * j));
        }

        void RoomOfKey(u8 room[16]) {
            std::memset(room, 0, 16);
            const char *key = rl::GetConfig().key;
            if (!key[0]) return;
            u8 digest[32];
            Sha256(reinterpret_cast<const u8 *>(key), std::strlen(key), digest);
            std::memcpy(room, digest, 16);
        }

        std::vector<u8> ServerHeader(u16 protocol) {
            std::vector<u8> h = {'M', 'H', 'G', 'S'};
            Add16(h, ServerProtocol);
            Add16(h, protocol);
            u8 room[16];
            RoomOfKey(room);
            h.insert(h.end(), room, room + 16);
            return h;
        }

        std::vector<u8> MakeFrame(u8 type, const std::vector<u8> &payload) {
            std::vector<u8> f;
            f.reserve(5 + payload.size());
            Add32(f, static_cast<u32>(payload.size() + 1));
            f.push_back(type);
            f.insert(f.end(), payload.begin(), payload.end());
            return f;
        }

        std::vector<u8> DataFrame(u32 from, u16 from_port, u32 to, u16 to_port, const void *data, size_t size) {
            std::vector<u8> f;
            f.reserve(DataHeader + size);
            Add32(f, from);
            Add16(f, from_port);
            Add32(f, to);
            Add16(f, to_port);
            const u8 *b = static_cast<const u8 *>(data);
            f.insert(f.end(), b, b + size);
            return f;
        }

        bool IsBroadcast(u32 a) { return a == 0xFFFFFFFFu || (a & 0xFF) == 0xFF; }

        void AddrStr(u32 a, char *out, size_t n) {
            util::TSNPrintf(out, n, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255);
        }

        /* ---- sockets ------------------------------------------------------------------------------------------------ */

        void SetNonBlocking(int fd) {
            const int flags = fcntl(fd, F_GETFL, 0);
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }

        bool Resolve(const rl::Server &s, sockaddr_in *out) {
            std::memset(out, 0, sizeof(*out));
            out->sin_family = AF_INET;
            out->sin_port = htons(s.port);
            if (inet_pton(AF_INET, s.host, &out->sin_addr) == 1) return true;
            addrinfo hints{}, *res = nullptr;
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(s.host, nullptr, &hints, &res) != 0 || !res) {
                RL_LOG("%s: the name doesn't resolve (no internet, or a typo in config.ini?)", s.host);
                return false;
            }
            out->sin_addr = reinterpret_cast<sockaddr_in *>(res->ai_addr)->sin_addr;
            freeaddrinfo(res);
            return true;
        }

        /* A non-blocking TCP connection started (-1: no socket) */
        int StartConnect(const sockaddr_in &to) {
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) return -1;
            SetNonBlocking(fd);
            const int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
            if (::connect(fd, reinterpret_cast<const sockaddr *>(&to), sizeof(to)) != 0 && errno != EINPROGRESS) {
                ::close(fd);
                return -1;
            }
            return fd;
        }

        bool Connected(int fd) {
            int err = 0;
            socklen_t len = sizeof(err);
            return getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0;
        }

        /* A connection, waited for (the IPC thread's searches and joins) */
        int ConnectBlocking(const sockaddr_in &to, int timeout_ms) {
            const int fd = StartConnect(to);
            if (fd < 0) return -1;
            pollfd p{fd, POLLOUT, 0};
            if (poll(&p, 1, timeout_ms) != 1 || !Connected(fd)) {
                ::close(fd);
                return -1;
            }
            return fd;
        }

        bool SendAll(int fd, const void *data, size_t size) {
            const u8 *p = static_cast<const u8 *>(data);
            while (size) {
                const ssize_t n = ::send(fd, p, size, 0);
                if (n > 0) {
                    p += n;
                    size -= static_cast<size_t>(n);
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    pollfd pf{fd, POLLOUT, 0};
                    if (poll(&pf, 1, 3000) != 1) return false;
                    continue;
                }
                return false;
            }
            return true;
        }

        bool SendFrame(int fd, u8 type, const std::vector<u8> &payload) {
            const std::vector<u8> f = MakeFrame(type, payload);
            return SendAll(fd, f.data(), f.size());
        }

        bool RecvAll(int fd, u8 *p, size_t size, int timeout_ms) {
            const s64 until = NowMs() + timeout_ms;
            while (size) {
                const s64 left = until - NowMs();
                if (left <= 0) return false;
                pollfd pf{fd, POLLIN, 0};
                if (poll(&pf, 1, static_cast<int>(left)) != 1) return false;
                const ssize_t n = ::recv(fd, p, size, 0);
                if (n > 0) {
                    p += n;
                    size -= static_cast<size_t>(n);
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    return false;
                }
            }
            return true;
        }

        bool ReadFrameBlocking(int fd, u8 *type, std::vector<u8> *payload, size_t max, int timeout_ms) {
            u8 head[4];
            if (!RecvAll(fd, head, 4, timeout_ms)) return false;
            const u32 size = Get32(head);
            if (size < 1 || size > max + 1) return false;
            std::vector<u8> body(size);
            if (!RecvAll(fd, body.data(), size, timeout_ms < 3000 ? 3000 : timeout_ms)) return false;
            *type = body[0];
            payload->assign(body.begin() + 1, body.end());
            return true;
        }

        /* ---- state ---------------------------------------------------------------------------------------------- */

        enum class Kind { Server, Attach, Peer, HostLink };
        enum class Step { Connecting, AwaitHosted, Hosted, AwaitSpliced, AwaitHello, Linked };

        struct Conn {
            int fd = -1;
            Kind kind = Kind::Server;
            Step step = Step::Connecting;
            int server = -1;          /* index in the config's servers */
            u16 protocol = LinkProtocol;
            u64 ticket = 0;           /* Attach: the INCOMING ticket */
            std::vector<u8> in;       /* bytes received, not yet a whole frame */
            int node = -1;            /* Peer: the station's node */
            u32 address = 0;          /* Peer: its address */
            s64 last_heard = 0, last_ping = 0, started = 0;
            bool dead = false;
            const char *why = "it left";
        };

        constinit os::SdkRecursiveMutex g_mu;
        CommState g_state = CommState::None;
        HubDiscovery::EventFunc g_event;
        bool g_active = false;      /* in a network (host or station) */
        bool g_host = false;
        u8 g_info[InfoSize];
        u32 g_address = 0;
        u8 g_mac[6];
        u8 g_node_last[MaxNodes];   /* each node's connected flag at the last GetNetworkInfoLatestUpdate */
        std::vector<Conn *> g_conns;
        sockaddr_in g_server_addr[8];
        bool g_server_resolved[8];
        bool g_server_dialect[8];   /* the server turned 0x5202 away: 0x52 */
        s64 g_server_retry_at[8];
        bool g_server_listed[8];

        struct Found {
            u8 info[InfoSize];
            int server;
            u64 hub;
            u16 protocol;
        };
        std::vector<Found> g_found;

        int g_helper = -1;
        u16 g_helper_port_n = 0;
        std::vector<u8> g_deliver_buf;

        alignas(os::ThreadStackAlignment) u8 g_stack[0x8000];
        os::ThreadType g_thread;
        bool g_thread_started = false;

        /* stats for the log */
        u64 g_sent = 0, g_received = 0;
        s64 g_stats_at = 0;

        void Signal() {
            if (g_event) g_event();
        }

        void SetState(CommState s) {
            if (g_state == s) return;
            g_state = s;
            Signal();
        }

        /* Packets for this console's game: to its socket over loopback, with who sent them in front */
        void Deliver(u32 from, u16 from_port, u16 to_port, const u8 *data, size_t size) {
            if (g_helper < 0 || size > 65000) return;
            std::vector<u8> &d = g_deliver_buf;
            d.resize(HubDiscovery::DeliverHeader + size);
            std::memcpy(d.data(), HubDiscovery::DeliverMagic, 4);
            const u32 from_n = htonl(from);
            const u16 port_n = htons(from_port);
            std::memcpy(d.data() + 4, &from_n, 4);
            std::memcpy(d.data() + 8, &port_n, 2);
            std::memcpy(d.data() + HubDiscovery::DeliverHeader, data, size);
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            to.sin_port = htons(to_port);
            ::sendto(g_helper, d.data(), d.size(), 0, reinterpret_cast<sockaddr *>(&to), sizeof(to));
            g_received++;
        }

        void Close(Conn *c) {
            if (c->fd >= 0) {
                ::shutdown(c->fd, SHUT_RDWR);
                ::close(c->fd);
                c->fd = -1;
            }
            c->dead = true;
        }

        void UpdateServers() {
            const std::vector<u8> body(g_info, g_info + InfoSize);
            for (Conn *c : g_conns)
                if (c->kind == Kind::Server && c->step == Step::Hosted && !c->dead && !SendFrame(c->fd, MsgUpdate, body))
                    Close(c);
        }

        void BroadcastInfo() {
            const std::vector<u8> body(g_info, g_info + InfoSize);
            for (Conn *c : g_conns)
                if (c->kind == Kind::Peer && c->step == Step::Linked && !c->dead && !SendFrame(c->fd, LinkInfo, body))
                    Close(c);
            UpdateServers();
            Signal();
        }

        void HostRoute(Conn *source, u32 from, u16 from_port, u32 to, u16 to_port, const u8 *data, size_t size) {
            const bool broadcast = IsBroadcast(to);
            if ((broadcast || to == g_address) && source) Deliver(from, from_port, to_port, data, size);
            if (!broadcast && to == g_address) return;
            std::vector<u8> f;
            for (Conn *c : g_conns) {
                if (c == source || c->kind != Kind::Peer || c->step != Step::Linked || c->dead) continue;
                if (!broadcast && c->address != to) continue;
                if (f.empty()) f = DataFrame(from, from_port, to, to_port, data, size);
                if (!SendFrame(c->fd, LinkData, f)) Close(c);
                else g_sent++;
            }
        }

        void DropPeer(Conn *c) {
            const bool was_in = c->kind == Kind::Peer && c->step == Step::Linked && c->node > 0;
            Close(c);
            if (was_in) {
                u8 *n = g_info + NiNodes + c->node * NodeSize;
                std::memset(n, 0, NodeSize);
                if (g_info[NiNodeCount] > 1) g_info[NiNodeCount]--;
                RL_LOG("host: player %d left (%s)", c->node, c->why);
                BroadcastInfo();
            }
        }

        void LeaveLocked(bool tell, const char *why) {
            for (Conn *c : g_conns) {
                if (tell && !c->dead && c->fd >= 0 && (c->kind == Kind::Peer || c->kind == Kind::HostLink) &&
                    c->step == Step::Linked) {
                    const std::vector<u8> reason = {3, 0, 0, 0};
                    SendFrame(c->fd, LinkBye, reason);
                }
                Close(c);
                delete c;
            }
            g_conns.clear();
            if (g_active) RL_LOG("left the network (%s); %llu packets sent, %llu received", why,
                                 static_cast<unsigned long long>(g_sent), static_cast<unsigned long long>(g_received));
            g_active = false;
            g_host = false;
            g_address = 0;
        }

        /* ---- host: the listing on each server and the players who join ------------------------------------------- */

        void StartServer(int i) {
            const rl::Config &cfg = rl::GetConfig();
            if (i >= cfg.server_count) return;
            if (!g_server_resolved[i]) {
                g_server_resolved[i] = Resolve(cfg.servers[i], &g_server_addr[i]);
                if (!g_server_resolved[i]) {
                    g_server_retry_at[i] = NowMs() + ServerRetryMs;
                    return;
                }
            }
            Conn *c = new Conn();
            c->kind = Kind::Server;
            c->server = i;
            c->protocol = g_server_dialect[i] ? LinkProtocolHub : LinkProtocol;
            c->fd = StartConnect(g_server_addr[i]);
            c->started = c->last_heard = c->last_ping = NowMs();
            if (c->fd < 0) {
                delete c;
                g_server_retry_at[i] = NowMs() + ServerRetryMs;
                return;
            }
            g_server_retry_at[i] = 0;
            g_conns.push_back(c);
        }

        void StartAttach(int server, u16 protocol, u64 ticket) {
            Conn *c = new Conn();
            c->kind = Kind::Attach;
            c->server = server;
            c->protocol = protocol;
            c->ticket = ticket;
            c->fd = StartConnect(g_server_addr[server]);
            c->started = c->last_heard = c->last_ping = NowMs();
            if (c->fd < 0) {
                RL_LOG("host: a player wants in, but no connection to the server for them");
                delete c;
                return;
            }
            g_conns.push_back(c);
        }

        /* The connection is up: what it says first */
        void OnConnected(Conn *c) {
            const rl::Config &cfg = rl::GetConfig();
            if (c->kind == Kind::Server) {
                std::vector<u8> body = ServerHeader(c->protocol);
                body.insert(body.end(), g_info, g_info + InfoSize);
                if (c->protocol == LinkProtocolHub) body.insert(body.end(), 8, 0);  /* (no session code) */
                if (!SendFrame(c->fd, MsgHost, body)) return Close(c);
                c->step = Step::AwaitHosted;
            } else if (c->kind == Kind::Attach) {
                std::vector<u8> req = ServerHeader(c->protocol);
                Add64(req, c->ticket);
                if (!SendFrame(c->fd, MsgAttach, req)) return Close(c);
                c->step = Step::AwaitSpliced;
            }
            AMS_UNUSED(cfg);
        }

        void OnHello(Conn *c, const std::vector<u8> &p) {
            if (p.size() < 11 + NameSize) return Close(c);
            const u16 version = Get16(p.data());
            if (version != LinkVersion && version != 1) {
                SendFrame(c->fd, LinkReject, {4, 0, 0, 0});
                RL_LOG("host: a player with link version %u turned away", version);
                return Close(c);
            }
            if (p[4]) {  /* a search's question: the network, then goodbye */
                SendFrame(c->fd, LinkInfo, std::vector<u8>(g_info, g_info + InfoSize));
                return Close(c);
            }
            const int max = std::min<int>(g_info[NiNodeMax], MaxNodes);
            int node = -1;
            for (int n = 1; n < max; n++)
                if (!g_info[NiNodes + n * NodeSize + NodeConnected]) {
                    node = n;
                    break;
                }
            if (node < 0) {
                SendFrame(c->fd, LinkReject, {3, 0, 0, 0});
                RL_LOG("host: a player turned away (the network is full)");
                return Close(c);
            }
            c->node = node;
            c->address = (g_address & 0xFFFFFF00u) | static_cast<u32>(node + 1);
            u8 *n = g_info + NiNodes + node * NodeSize;
            std::memset(n, 0, NodeSize);
            Put32(n + NodeAddr, c->address);
            std::memcpy(n + NodeMac, p.data() + 5, 6);
            n[NodeId] = static_cast<u8>(node);
            n[NodeConnected] = 1;
            std::memcpy(n + NodeName, p.data() + 11, NameSize - 1);
            Put16(n + NodeLcv, Get16(p.data() + 2));
            g_info[NiNodeCount]++;
            std::vector<u8> welcome;
            welcome.push_back(static_cast<u8>(node));
            Add32(welcome, c->address);
            welcome.insert(welcome.end(), g_info, g_info + InfoSize);
            if (version >= LinkVersion) Add32(welcome, static_cast<u32>(Random64()) | 1);
            if (!SendFrame(c->fd, LinkWelcome, welcome)) return Close(c);
            c->step = Step::Linked;
            c->why = "the connection closed";
            char addr[20], name[NameSize] = {};
            AddrStr(c->address, addr, sizeof(addr));
            std::memcpy(name, p.data() + 11, NameSize - 1);
            const u16 my_lcv = Get16(g_info + NiNodes + NodeLcv), their_lcv = Get16(p.data() + 2);
            RL_LOG("host: player %d joined: %s (%s), local communication version %u%s", node, name, addr, their_lcv,
                   their_lcv != my_lcv ? " (this console's is different: if the game drops them, that's why)" : "");
            BroadcastInfo();
        }

        void OnFrame(Conn *c, u8 type, const std::vector<u8> &p) {
            c->last_heard = NowMs();
            switch (c->kind) {
                case Kind::Server:
                    if (c->step == Step::AwaitHosted) {
                        if (type == MsgHosted && p.size() >= 8) {
                            c->step = Step::Hosted;
                            g_server_listed[c->server] = true;
                            RL_LOG("host: listed on %s (hub %016llx%s)", rl::GetConfig().servers[c->server].host,
                                   static_cast<unsigned long long>(Get64(p.data())),
                                   c->protocol == LinkProtocolHub ? ", link protocol 0x52" : "");
                            UpdateServers();
                        } else if (type == MsgError && p.size() >= 4 && Get32(p.data()) == ErrVersion &&
                                   c->protocol == LinkProtocol) {
                            RL_LOG("host: %s turned 0x5202 away: listing under 0x52", rl::GetConfig().servers[c->server].host);
                            g_server_dialect[c->server] = true;
                            g_server_retry_at[c->server] = NowMs();  /* (again at once, under 0x52) */
                            Close(c);
                        } else {
                            RL_LOG("host: %s didn't list the network (answer %u, error %u)",
                                   rl::GetConfig().servers[c->server].host, type, p.size() >= 4 ? Get32(p.data()) : 0);
                            Close(c);
                        }
                    } else if (type == MsgIncoming && p.size() >= 8) {
                        RL_LOG("host: a player is joining through %s", rl::GetConfig().servers[c->server].host);
                        StartAttach(c->server, c->protocol, Get64(p.data()));
                    }
                    break;
                case Kind::Attach:
                    if (type == MsgSpliced) {
                        c->kind = Kind::Peer;
                        c->step = Step::AwaitHello;
                    } else {
                        RL_LOG("host: the server didn't connect a joining player (answer %u)", type);
                        Close(c);
                    }
                    break;
                case Kind::Peer:
                    if (c->step == Step::AwaitHello) {
                        if (type == LinkHello) OnHello(c, p);
                        else Close(c);
                    } else if (type == LinkData && p.size() >= DataHeader) {
                        HostRoute(c, c->address, Get16(p.data() + 4), Get32(p.data() + 6), Get16(p.data() + 10),
                                  p.data() + DataHeader, p.size() - DataHeader);
                    } else if (type == LinkBye) {
                        c->why = "it left";
                        DropPeer(c);
                    }
                    break;
                case Kind::HostLink:
                    if (type == LinkData && p.size() >= DataHeader) {
                        Deliver(Get32(p.data()), Get16(p.data() + 4), Get16(p.data() + 10), p.data() + DataHeader,
                                p.size() - DataHeader);
                    } else if (type == LinkInfo && p.size() == InfoSize) {
                        std::memcpy(g_info, p.data(), InfoSize);
                        Signal();
                    } else if (type == LinkBye) {
                        RL_LOG("station: the host closed the network");
                        HubDiscovery::Get().disconnect_reason = DisconnectReason::DestroyedByUser;
                        LeaveLocked(false, "the host closed it");
                        SetState(CommState::Station);
                    }
                    break;
            }
        }

        /* Whole frames out of what a connection received */
        void ReadConn(Conn *c) {
            u8 buf[4096];
            for (;;) {
                const ssize_t n = ::recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);
                if (n > 0) {
                    c->in.insert(c->in.end(), buf, buf + n);
                    if (n < static_cast<ssize_t>(sizeof(buf))) break;
                    continue;
                }
                if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    c->why = "the connection closed";
                    if (c->kind == Kind::Peer) DropPeer(c);
                    else Close(c);
                    return;
                }
                break;
            }
            const size_t max = c->kind == Kind::Server || c->kind == Kind::Attach ? MaxServerFrame : MaxLinkFrame;
            size_t at = 0;
            while (!c->dead && c->in.size() - at >= 4) {
                const u32 size = Get32(c->in.data() + at);
                if (size < 1 || size > max + 1) {
                    RL_LOG("a connection sent a frame of %u bytes: closed", size);
                    if (c->kind == Kind::Peer) DropPeer(c);
                    else Close(c);
                    return;
                }
                if (c->in.size() - at < 4 + size) break;
                const u8 type = c->in[at + 4];
                const std::vector<u8> payload(c->in.begin() + at + 5, c->in.begin() + at + 4 + size);
                at += 4 + size;
                OnFrame(c, type, payload);
                if (!g_active) return;  /* (the network ended: c is gone) */
            }
            if (!c->dead) c->in.erase(c->in.begin(), c->in.begin() + at);
        }

        /* Pings, silences, servers to list on again */
        void Timers() {
            const s64 now = NowMs();
            for (Conn *c : g_conns) {
                if (c->dead) continue;
                if (c->step == Step::Connecting || c->step == Step::AwaitHosted || c->step == Step::AwaitSpliced ||
                    c->step == Step::AwaitHello) {
                    if (now - c->started > AnswerTimeoutMs + ConnectTimeoutMs) {
                        if (c->kind == Kind::Server)
                            RL_LOG("host: no answer from %s", rl::GetConfig().servers[c->server].host);
                        Close(c);
                    }
                    continue;
                }
                const s64 every = c->kind == Kind::Server ? ServerPingMs : LinkPingMs;
                if (now - c->last_ping > every) {
                    c->last_ping = now;
                    if (!SendFrame(c->fd, static_cast<u8>(c->kind == Kind::Server ? static_cast<u8>(MsgPing) : static_cast<u8>(LinkPing)), {})) {
                        c->why = "a send failed";
                        if (c->kind == Kind::Peer) DropPeer(c);
                        else Close(c);
                        continue;
                    }
                }
                if (c->kind != Kind::Server && now - c->last_heard > LinkSilenceMs) {
                    c->why = "nothing heard for 30 s";
                    if (c->kind == Kind::Peer) DropPeer(c);
                    else Close(c);
                }
            }
            /* the station's link gone: out of the network */
            if (!g_host) {
                bool linked = false;
                for (Conn *c : g_conns)
                    if (c->kind == Kind::HostLink && !c->dead) linked = true;
                if (!linked) {
                    RL_LOG("station: lost the host");
                    HubDiscovery::Get().disconnect_reason = DisconnectReason::SignalLost;
                    LeaveLocked(false, "the link to the host was lost");
                    SetState(CommState::Station);
                    return;
                }
            }
            /* the host's listings: each server again 10 s after it went */
            if (g_host) {
                const rl::Config &cfg = rl::GetConfig();
                for (int i = 0; i < cfg.server_count && i < 8; i++) {
                    bool have = false;
                    for (Conn *c : g_conns)
                        if (c->kind == Kind::Server && c->server == i && !c->dead) have = true;
                    if (have) continue;
                    if (g_server_retry_at[i] == 0) {
                        g_server_retry_at[i] = now + ServerRetryMs;
                        if (g_server_listed[i]) RL_LOG("host: the listing on %s ended: again in 10 s", cfg.servers[i].host);
                        g_server_listed[i] = false;
                    }
                    if (now >= g_server_retry_at[i]) StartServer(i);
                }
            }
            /* dead ones go */
            for (size_t i = 0; i < g_conns.size();) {
                if (g_conns[i]->dead) {
                    delete g_conns[i];
                    g_conns.erase(g_conns.begin() + i);
                } else {
                    i++;
                }
            }
            if (now - g_stats_at > 60000) {
                g_stats_at = now;
                RL_LOG("%s: %d connections, %llu packets sent, %llu received", g_host ? "host" : "station",
                       static_cast<int>(g_conns.size()), static_cast<unsigned long long>(g_sent),
                       static_cast<unsigned long long>(g_received));
            }
        }

        void Worker(void *) {
            std::vector<pollfd> fds;
            std::vector<Conn *> who;
            for (;;) {
                fds.clear();
                who.clear();
                {
                    std::scoped_lock lk(g_mu);
                    if (g_active) {
                        for (Conn *c : g_conns) {
                            if (c->dead || c->fd < 0) continue;
                            fds.push_back({c->fd, static_cast<short>(c->step == Step::Connecting ? POLLOUT : POLLIN), 0});
                            who.push_back(c);
                        }
                    }
                }
                if (fds.empty()) {
                    os::SleepThread(TimeSpan::FromMilliSeconds(100));
                    std::scoped_lock lk(g_mu);
                    if (g_active) Timers();
                    continue;
                }
                const int n = ::poll(fds.data(), fds.size(), 200);
                std::scoped_lock lk(g_mu);
                if (!g_active) continue;
                if (n > 0) {
                    for (size_t i = 0; i < fds.size() && g_active; i++) {
                        if (!fds[i].revents) continue;
                        Conn *c = who[i];
                        if (std::find(g_conns.begin(), g_conns.end(), c) == g_conns.end() || c->dead || c->fd != fds[i].fd)
                            continue;
                        if (c->step == Step::Connecting) {
                            if (Connected(c->fd)) OnConnected(c);
                            else {
                                if (c->kind == Kind::Server)
                                    RL_LOG("host: can't reach %s:%u", rl::GetConfig().servers[c->server].host,
                                           rl::GetConfig().servers[c->server].port);
                                Close(c);
                            }
                        } else {
                            ReadConn(c);
                        }
                    }
                }
                if (g_active) Timers();
            }
        }

        bool Matches(const u8 *info, const ScanFilter &filter) {
            const u8 *f = reinterpret_cast<const u8 *>(&filter);
            const u32 flags = Get32(f + FilterFlags);
            if ((flags & ScanFilterFlag_LocalCommunicationId) && Get64(f) != Get64(info + NiLocalId)) return false;
            if ((flags & ScanFilterFlag_SceneId) && Get16(f + NiSceneId) != Get16(info + NiSceneId)) return false;
            if ((flags & ScanFilterFlag_SessionId) && std::memcmp(f + FilterSessionId, info + NiSessionId, 16) != 0) return false;
            if ((flags & ScanFilterFlag_NetworkType) && (Get32(f + FilterNetType) & info[NiNetType]) == 0) return false;
            if ((flags & 8) && std::memcmp(f + FilterBssid, info + NiBssid, 6) != 0) return false;
            if ((flags & ScanFilterFlag_Ssid) &&
                (f[FilterSsidLen] != info[NiSsidLen] || std::memcmp(f + FilterSsid, info + NiSsid, f[FilterSsidLen]) != 0))
                return false;
            return true;
        }

        /* One server's hubs (LIST), under one link protocol; refused: the server turned the protocol away */
        void ListServer(int index, const sockaddr_in &addr, u16 protocol, std::vector<Found> &out, bool *refused) {
            const int fd = ConnectBlocking(addr, ConnectTimeoutMs);
            if (fd < 0) {
                RL_LOG("search: can't reach %s", rl::GetConfig().servers[index].host);
                return;
            }
            u8 type = 0;
            std::vector<u8> p;
            if (SendFrame(fd, MsgList, ServerHeader(protocol)) && ReadFrameBlocking(fd, &type, &p, MaxServerFrame, AnswerTimeoutMs)) {
                if ((type == MsgHubs || type == MsgHubs4) && p.size() >= 4) {
                    const size_t entry = 8 + (type == MsgHubs4 ? 2 + 8 : 0) + InfoSize;
                    const u32 count = Get32(p.data());
                    for (u32 i = 0; i < count && 4 + (i + 1) * entry <= p.size(); i++) {
                        const u8 *e = p.data() + 4 + i * entry;
                        Found h;
                        h.server = index;
                        h.hub = Get64(e);
                        h.protocol = protocol;
                        std::memcpy(h.info, e + entry - InfoSize, InfoSize);
                        out.push_back(h);
                    }
                } else if (type == MsgError && p.size() >= 4 && Get32(p.data()) == ErrVersion) {
                    *refused = true;
                } else {
                    RL_LOG("search: %s answered %u", rl::GetConfig().servers[index].host, type);
                }
            } else {
                RL_LOG("search: no answer from %s", rl::GetConfig().servers[index].host);
            }
            ::close(fd);
        }

    }

    HubDiscovery &HubDiscovery::Get() {
        static HubDiscovery g_instance;
        return g_instance;
    }

    CommState HubDiscovery::getState() const {
        return g_state;
    }

    u32 HubDiscovery::Address() const {
        return g_active ? g_address : 0;
    }

    u16 HubDiscovery::HelperPortN() const {
        return g_helper_port_n;
    }

    Result HubDiscovery::initialize(EventFunc event) {
        rl::LogInit();
        rl::LoadConfig();
        std::scoped_lock lk(g_mu);
        g_event = event;
        if (!g_mac[0]) {
            const u64 r = Random64();
            g_mac[0] = 0x02;  /* locally administered */
            for (int k = 1; k < 6; k++) g_mac[k] = static_cast<u8>(r >> (8 * k));
        }
        if (g_helper < 0) {
            g_helper = ::socket(AF_INET, SOCK_DGRAM, 0);
            sockaddr_in in{};
            in.sin_family = AF_INET;
            in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (g_helper < 0 || ::bind(g_helper, reinterpret_cast<sockaddr *>(&in), sizeof(in)) != 0) {
                RL_LOG("no loopback socket (errno %d): the game won't get other players' packets", errno);
            } else {
                socklen_t len = sizeof(in);
                getsockname(g_helper, reinterpret_cast<sockaddr *>(&in), &len);
                g_helper_port_n = in.sin_port;
            }
        }
        if (!g_thread_started) {
            R_TRY(os::CreateThread(&g_thread, Worker, nullptr, g_stack, sizeof(g_stack), 0x15, 2));
            os::SetThreadNamePointer(&g_thread, "rise_link::hub");
            os::StartThread(&g_thread);
            g_thread_started = true;
        }
        for (int i = 0; i < 8; i++) {
            g_server_resolved[i] = false;
            g_server_dialect[i] = false;
            g_server_retry_at[i] = 0;
            g_server_listed[i] = false;
        }
        LeaveLocked(false, "a new session");
        disconnect_reason = DisconnectReason::None;
        RL_LOG("local play started (hub mode)");
        SetState(CommState::Initialized);
        R_SUCCEED();
    }

    Result HubDiscovery::finalize() {
        std::scoped_lock lk(g_mu);
        LeaveLocked(true, "the game ended local play");
        g_state = CommState::None;
        g_event = nullptr;
        R_SUCCEED();
    }

    Result HubDiscovery::openAccessPoint() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::None) return ResultBadState;
        LeaveLocked(true, "opening an access point");
        SetState(CommState::AccessPoint);
        R_SUCCEED();
    }

    Result HubDiscovery::closeAccessPoint() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::AccessPoint || g_state == CommState::AccessPointCreated) {
            LeaveLocked(true, "the access point closed");
            SetState(CommState::Initialized);
        }
        R_SUCCEED();
    }

    Result HubDiscovery::createNetwork(const SecurityConfig *security, const UserConfig *user, const NetworkConfig *config) {
        std::scoped_lock lk(g_mu);
        if (g_state != CommState::AccessPoint) return ResultBadState;
        LeaveLocked(false, "a new network");
        const u8 *cfg = reinterpret_cast<const u8 *>(config);
        /* (advertise data the game set before creating the network stays) */
        u8 adv[2 + 0x180];
        std::memcpy(adv, g_info + NiAdvSize, sizeof(adv));
        std::memset(g_info, 0, InfoSize);
        std::memcpy(g_info + NiAdvSize, adv, sizeof(adv));
        u8 *i = g_info;
        Put64(i + NiLocalId, Get64(cfg + 0x00));
        Put16(i + NiSceneId, Get16(cfg + 0x0A));
        for (int k = 0; k < 2; k++) {
            Put64(i + NiSessionId + 8 * k, Random64());
            Put64(i + NiSecParam + 8 * k, Random64());
        }
        std::memcpy(i + NiBssid, g_mac, 6);
        static const char hex[] = "0123456789abcdef";
        i[NiSsidLen] = 32;
        for (int k = 0; k < 32; k++) i[NiSsid + k] = static_cast<u8>(hex[(i[NiSessionId + k / 2] >> (k % 2 ? 0 : 4)) & 15]);
        Put16(i + NiChannel, Get16(cfg + 0x10) ? Get16(cfg + 0x10) : 6);
        i[NiLinkLevel] = 3;
        i[NiNetType] = 2;
        Put16(i + NiSecMode, security->securityMode);
        int max = cfg[0x12];
        if (max < 1) max = 1;
        if (max > MaxNodes) max = MaxNodes;
        i[NiNodeMax] = static_cast<u8>(max);
        i[NiNodeCount] = 1;
        g_address = 0xA9FE0000u | static_cast<u32>(1 + i[NiSessionId] % 254) << 8 | 1;
        u8 *host = i + NiNodes;
        Put32(host + NodeAddr, g_address);
        std::memcpy(host + NodeMac, g_mac, 6);
        host[NodeId] = 0;
        host[NodeConnected] = 1;
        std::memcpy(host + NodeName, user->userName, NameSize - 1);
        Put16(host + NodeLcv, Get16(cfg + 0x14));
        std::memset(g_node_last, 0, sizeof(g_node_last));
        g_active = true;
        g_host = true;
        g_sent = g_received = 0;
        g_stats_at = NowMs();
        const rl::Config &c = rl::GetConfig();
        for (int k = 0; k < c.server_count && k < 8; k++) {
            g_server_listed[k] = false;
            StartServer(k);
        }
        char addr[20];
        AddrStr(g_address, addr, sizeof(addr));
        RL_LOG("host: network created (%d players at most, local communication id %016llx, version %u, address %s, "
               "%d hub servers)", max, static_cast<unsigned long long>(Get64(cfg)), Get16(cfg + 0x14), addr, c.server_count);
        if (!c.server_count) RL_LOG("host: no hub servers in config.ini: nobody can find this network");
        SetState(CommState::AccessPointCreated);
        R_SUCCEED();
    }

    Result HubDiscovery::destroyNetwork() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::AccessPointCreated) {
            LeaveLocked(true, "the game closed it");
            SetState(CommState::AccessPoint);
        }
        R_SUCCEED();
    }

    Result HubDiscovery::setAdvertiseData(const u8 *data, uint16_t size) {
        if (size > 0x180) return ResultAdvertiseTooLarge;
        std::scoped_lock lk(g_mu);
        Put16(g_info + NiAdvSize, size);
        std::memset(g_info + NiAdv, 0, 0x180);
        if (size) std::memcpy(g_info + NiAdv, data, size);
        if (g_active && g_host) BroadcastInfo();
        R_SUCCEED();
    }

    Result HubDiscovery::openStation() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::None) return ResultBadState;
        LeaveLocked(true, "opening a station");
        SetState(CommState::Station);
        R_SUCCEED();
    }

    Result HubDiscovery::closeStation() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::Station || g_state == CommState::StationConnected) {
            LeaveLocked(true, "the station closed");
            SetState(CommState::Initialized);
        }
        R_SUCCEED();
    }

    Result HubDiscovery::scan(NetworkInfo *out, u16 *count, ScanFilter filter) {
        const u16 max = *count;
        *count = 0;
        if (g_state == CommState::None) return ResultBadState;
        rl::LoadConfig();
        const rl::Config cfg = rl::GetConfig();
        std::vector<Found> all;
        int reached = 0;
        for (int s = 0; s < cfg.server_count && s < 8; s++) {
            sockaddr_in addr;
            if (!Resolve(cfg.servers[s], &addr)) continue;
            reached++;
            std::vector<Found> got;
            bool refused = false;
            ListServer(s, addr, LinkProtocol, got, &refused);
            if (refused) ListServer(s, addr, LinkProtocolHub, got, &refused);
            for (Found &h : got) {
                if (!Matches(h.info, filter)) continue;
                bool dup = false;
                for (const Found &o : all)
                    if (std::memcmp(o.info + NiSessionId, h.info + NiSessionId, 16) == 0) dup = true;
                if (!dup) all.push_back(h);
            }
        }
        u16 n = 0;
        for (const Found &h : all) {
            if (n >= max) break;
            std::memcpy(reinterpret_cast<u8 *>(out) + n * InfoSize, h.info, InfoSize);
            n++;
        }
        *count = n;
        RL_LOG("search: %u networks (%d of %d servers reached)", n, reached, cfg.server_count);
        std::scoped_lock lk(g_mu);
        g_found = std::move(all);
        R_SUCCEED();
    }

    Result HubDiscovery::connect(const NetworkInfo *info, UserConfig *user, u16 lcv) {
        Found target{};
        bool known = false;
        {
            std::scoped_lock lk(g_mu);
            if (g_state != CommState::Station) return ResultBadState;
            for (const Found &h : g_found)
                if (std::memcmp(h.info + NiSessionId, reinterpret_cast<const u8 *>(info) + NiSessionId, 16) == 0) {
                    target = h;
                    known = true;
                }
        }
        if (!known) {
            RL_LOG("join: that network isn't in the last search");
            return ResultConnectionFailed;
        }
        const rl::Config cfg = rl::GetConfig();
        if (target.server >= cfg.server_count) return ResultConnectionFailed;
        sockaddr_in addr;
        if (!Resolve(cfg.servers[target.server], &addr)) return ResultConnectionFailed;
        const int fd = ConnectBlocking(addr, ConnectTimeoutMs);
        if (fd < 0) {
            RL_LOG("join: can't reach %s", cfg.servers[target.server].host);
            return ResultConnectionFailed;
        }
        std::vector<u8> req = ServerHeader(target.protocol);
        Add64(req, target.hub);
        u8 type = 0;
        std::vector<u8> p;
        if (!SendFrame(fd, MsgJoin, req) || !ReadFrameBlocking(fd, &type, &p, MaxServerFrame, JoinTimeoutMs) || type != MsgSpliced) {
            RL_LOG("join: the server didn't connect us (%s)",
                   type == MsgError && p.size() >= 4 ? (Get32(p.data()) == 2 ? "the host didn't answer" : "an error") : "no answer");
            ::close(fd);
            return ResultConnectionFailed;
        }
        std::vector<u8> hello;
        Add16(hello, LinkVersion);
        Add16(hello, lcv);
        hello.push_back(0);
        hello.insert(hello.end(), g_mac, g_mac + 6);
        const u8 *name = reinterpret_cast<const u8 *>(user->userName);
        hello.insert(hello.end(), name, name + NameSize);
        if (!SendFrame(fd, LinkHello, hello) || !ReadFrameBlocking(fd, &type, &p, MaxLinkFrame, AnswerTimeoutMs)) {
            RL_LOG("join: the host didn't answer our hello");
            ::close(fd);
            return ResultConnectionFailed;
        }
        if (type == LinkReject) {
            RL_LOG("join: the host turned us away (%u: 3 full, 4 another link version)", p.size() >= 4 ? Get32(p.data()) : 0);
            ::close(fd);
            return ResultConnectionFailed;
        }
        if (type != LinkWelcome || p.size() < 5 + InfoSize) {
            RL_LOG("join: an answer we don't know (%u)", type);
            ::close(fd);
            return ResultConnectionFailed;
        }
        std::scoped_lock lk(g_mu);
        LeaveLocked(false, "joining another");
        g_address = Get32(p.data() + 1);
        std::memcpy(g_info, p.data() + 5, InfoSize);
        std::memset(g_node_last, 0, sizeof(g_node_last));
        Conn *c = new Conn();
        c->fd = fd;
        c->kind = Kind::HostLink;
        c->step = Step::Linked;
        c->server = target.server;
        c->started = c->last_heard = c->last_ping = NowMs();
        g_conns.push_back(c);
        g_active = true;
        g_host = false;
        g_sent = g_received = 0;
        g_stats_at = NowMs();
        disconnect_reason = DisconnectReason::None;
        char a[20], hostname[NameSize] = {};
        AddrStr(g_address, a, sizeof(a));
        std::memcpy(hostname, g_info + NiNodes + NodeName, NameSize - 1);
        const u16 host_lcv = Get16(g_info + NiNodes + NodeLcv);
        RL_LOG("station: in %s's network as player %u (%s), local communication version %u%s", hostname, p[0], a, lcv,
               host_lcv != lcv ? " (the host's is different: if the game drops us, that's why)" : "");
        SetState(CommState::StationConnected);
        R_SUCCEED();
    }

    Result HubDiscovery::disconnect() {
        std::scoped_lock lk(g_mu);
        if (g_state == CommState::StationConnected) {
            LeaveLocked(true, "the game left");
            disconnect_reason = DisconnectReason::DisconnectedByUser;
            SetState(CommState::Station);
        }
        R_SUCCEED();
    }

    Result HubDiscovery::getNetworkInfo(NetworkInfo *out) {
        std::scoped_lock lk(g_mu);
        if (!g_active) return ResultBadState;
        std::memcpy(out, g_info, InfoSize);
        R_SUCCEED();
    }

    Result HubDiscovery::getNetworkInfo(NetworkInfo *out, NodeLatestUpdate *updates, int count) {
        std::scoped_lock lk(g_mu);
        if (!g_active) return ResultBadState;
        std::memcpy(out, g_info, InfoSize);
        for (int k = 0; k < MaxNodes; k++) {
            const u8 now = g_info[NiNodes + k * NodeSize + NodeConnected] ? 1 : 0;
            u8 change = NodeStateChange_None;
            if (now && !g_node_last[k]) change = NodeStateChange_Connect;
            else if (!now && g_node_last[k]) change = NodeStateChange_Disconnect;
            if (k < count) {
                std::memset(&updates[k], 0, sizeof(updates[k]));
                updates[k].stateChange = change;
            }
            g_node_last[k] = now;
        }
        R_SUCCEED();
    }

    void HubDiscovery::SendFromGame(u16 from_port, u32 to, u16 to_port, const void *data, size_t size) {
        std::scoped_lock lk(g_mu);
        if (!g_active) return;
        if (g_host) {
            HostRoute(nullptr, g_address, from_port, to, to_port, static_cast<const u8 *>(data), size);
            return;
        }
        for (Conn *c : g_conns)
            if (c->kind == Kind::HostLink && !c->dead) {
                if (!SendFrame(c->fd, LinkData, DataFrame(g_address, from_port, to, to_port, data, size))) Close(c);
                else g_sent++;
            }
    }

}
