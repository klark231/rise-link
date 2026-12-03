#pragma once
// Local play through the mhrise-recomp port's hub servers (the protocol of its runtime/src/nnsdk/ldn.cpp, byte for
// byte), so a Switch and the Android port meet in one network, either one hosting.
//
// A network the game creates is listed on each hub server (HOST, link protocol 0x5202 MH Rise; 0x52 for a server that
// turns that away), and a player who joins gets here through the server (INCOMING ticket, then ATTACH: a TCP connection
// the server splices to theirs). A search lists the servers' hubs (LIST: HUBS / HUBS4); joining one is JOIN, then the
// link: HELLO, WELCOME (node, address, NetworkInfo, token), then INFO, DATA, PING, BYE frames both ways.
//
// Every console in a network has an address 169.254.x.n (n = node + 1): the game's packets for those addresses are
// taken from its sockets (bsd_mitm.cpp) and go down the link as DATA frames; the host passes them on to their station.
// Packets for this console are sent to the game's socket over loopback with a 10-byte header (DeliverMagic, the sender's
// address and port), which bsd_mitm takes off again, so the game sees them come from the player who sent them.
#include <stratosphere.hpp>
#include <functional>
#include "ldn_types.hpp"
#include "lan_discovery.hpp"

namespace ams::mitm::ldn {

    class HubDiscovery {
        public:
            static constexpr u8 DeliverMagic[4] = {'R', 'L', 'D', '1'};
            static constexpr size_t DeliverHeader = 10;
            using EventFunc = std::function<void()>;

            static HubDiscovery &Get();

            DisconnectReason disconnect_reason = DisconnectReason::None;

            Result initialize(EventFunc event);
            Result finalize();
            Result openAccessPoint();
            Result closeAccessPoint();
            Result createNetwork(const SecurityConfig *security, const UserConfig *user, const NetworkConfig *config);
            Result destroyNetwork();
            Result setAdvertiseData(const u8 *data, uint16_t size);
            Result openStation();
            Result closeStation();
            Result scan(NetworkInfo *out, u16 *count, ScanFilter filter);
            Result connect(const NetworkInfo *info, UserConfig *user, u16 lcv);
            Result disconnect();
            Result getNetworkInfo(NetworkInfo *out);
            Result getNetworkInfo(NetworkInfo *out, NodeLatestUpdate *updates, int count);
            CommState getState() const;

            /* For the sockets (bsd_mitm.cpp): this console's address while in a network (host byte order; 0: none) */
            u32 Address() const;
            /* The game sent a datagram to a network address: to its player(s) */
            void SendFromGame(u16 from_port, u32 to, u16 to_port, const void *data, size_t size);
            /* The loopback port packets for the game come from (network byte order: as a sockaddr has it) */
            u16 HelperPortN() const;
    };

}
