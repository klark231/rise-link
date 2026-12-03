#pragma once
// The game's sockets (bsd:u), for applications only, while hub play is on (rl_config.hpp: mode = hub, sockets = 1).
// A Switch has no route to the hub network's addresses (169.254.x.n), so what the game sends there is taken here and
// goes through the hub (HubDiscovery::SendFromGame); what other players send it comes in over loopback and gets its
// sender's address back here (RecvFrom / Recv). A bind to the network address is made a bind to any address, and
// GetSockName answers with the network address. Every other call, and all of them outside hub play, goes on to the
// system's bsd service unchanged.
#include <stratosphere.hpp>

namespace ams::mitm::bsd {
    /* RegisterClient's settings (cmd 0; as libnx's bsd.c and ryu_ldn_nx have it) */
    struct __attribute__((packed)) LibraryConfigData {
        u32 version;
        u32 tcp_tx_buf_size;
        u32 tcp_rx_buf_size;
        u32 tcp_tx_buf_max_size;
        u32 tcp_rx_buf_max_size;
        u32 udp_tx_buf_size;
        u32 udp_rx_buf_size;
        u32 sb_efficiency;
    };
    static_assert(sizeof(LibraryConfigData) == 32);
}

#define AMS_RL_BSD_MITM(C, H)                                                                                                                                                                                                                                  \
    AMS_SF_METHOD_INFO(C, H, 0,  Result, RegisterClient, (ams::sf::Out<u64> out_result, const ::ams::mitm::bsd::LibraryConfigData &config, const ams::sf::ClientProcessId &client_pid, u64 tmem_size, ams::sf::CopyHandle &&transfer_memory),          (out_result, config, client_pid, tmem_size, std::move(transfer_memory))) \
    AMS_SF_METHOD_INFO(C, H, 8,  Result, Recv,        (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::OutAutoSelectBuffer &data),                                                                          (out_ret, out_errno, fd, flags, data))                    \
    AMS_SF_METHOD_INFO(C, H, 9,  Result, RecvFrom,    (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, ams::sf::Out<u32> out_addrlen, s32 fd, s32 flags, const ams::sf::OutAutoSelectBuffer &data, const ams::sf::OutAutoSelectBuffer &addr), (out_ret, out_errno, out_addrlen, fd, flags, data, addr)) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Send,        (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::InAutoSelectBuffer &data),                                                                           (out_ret, out_errno, fd, flags, data))                    \
    AMS_SF_METHOD_INFO(C, H, 11, Result, SendTo,      (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::InAutoSelectBuffer &data, const ams::sf::InAutoSelectBuffer &addr),                                  (out_ret, out_errno, fd, flags, data, addr))              \
    AMS_SF_METHOD_INFO(C, H, 13, Result, Bind,        (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, const ams::sf::InAutoSelectBuffer &addr),                                                                                       (out_ret, out_errno, fd, addr))                           \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Connect,     (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, const ams::sf::InAutoSelectBuffer &addr),                                                                                       (out_ret, out_errno, fd, addr))                           \
    AMS_SF_METHOD_INFO(C, H, 15, Result, GetPeerName, (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, ams::sf::Out<u32> out_addrlen, s32 fd, const ams::sf::OutAutoSelectBuffer &addr),                                                     (out_ret, out_errno, out_addrlen, fd, addr))              \
    AMS_SF_METHOD_INFO(C, H, 16, Result, GetSockName, (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, ams::sf::Out<u32> out_addrlen, s32 fd, const ams::sf::OutAutoSelectBuffer &addr),                                                     (out_ret, out_errno, out_addrlen, fd, addr))              \
    AMS_SF_METHOD_INFO(C, H, 26, Result, Close,       (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd),                                                                                                                                (out_ret, out_errno, fd))

AMS_SF_DEFINE_MITM_INTERFACE(ams::mitm::bsd, IBsdMitmInterface, AMS_RL_BSD_MITM, 0x524C4253)

namespace ams::mitm::bsd {

    class BsdMitmService : public sf::MitmServiceImplBase {
        public:
            BsdMitmService(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c) : sf::MitmServiceImplBase(std::forward<std::shared_ptr<::Service>>(s), c) { /* ... */ }
            ~BsdMitmService();

            static bool ShouldMitm(const sm::MitmProcessInfo &client_info);

            Result RegisterClient(sf::Out<u64> out_result, const LibraryConfigData &config, const sf::ClientProcessId &client_pid, u64 tmem_size, sf::CopyHandle &&transfer_memory);

            Result Recv(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data);
            Result RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data, const sf::OutAutoSelectBuffer &addr);
            Result Send(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data);
            Result SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data, const sf::InAutoSelectBuffer &addr);
            Result Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr);
            Result Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr);
            Result GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr);
            Result GetSockName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr);
            Result Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd);

        private:
            bool m_registered = false;  /* RegisterClient went through: only then may its session to bsd:u be closed */
            u16 LocalPort(s32 fd);
    };
    static_assert(IsIBsdMitmInterface<BsdMitmService>);

}
