#include "ldn_icommunication.hpp"
#include <arpa/inet.h>
#include "rl_config.hpp"
#include "rl_log.hpp"

/* The backend this session uses: hub servers (rise-link) or ldn_mitm's LAN play */
#define BACKEND_CALL(call) (this->hub ? HubDiscovery::Get().call : this->lanDiscovery.call)

namespace ams::mitm::ldn {
    static_assert(sizeof(NetworkInfo) == 0x480, "sizeof(NetworkInfo) should be 0x480");
    static_assert(sizeof(ConnectNetworkData) == 0x7C, "sizeof(ConnectNetworkData) should be 0x7C");
    static_assert(sizeof(ScanFilter) == 0x60, "sizeof(ScanFilter) should be 0x60");

    // https://reswitched.github.io/SwIPC/ifaces.html#nn::ldn::detail::IUserLocalCommunicationService

    Result ICommunicationService::Initialize(const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::Initialize pid: %" PRIu64, client_process_id);

        if (this->state_event == nullptr) {
            // ClearMode, inter_process
            this->state_event = new os::SystemEvent(::ams::os::EventClearMode_AutoClear, true);
        }

        rl::LoadConfig();
        this->hub = rl::Crossplay(this->program_id);
        RL_LOG("local play for %016llx: %s", static_cast<unsigned long long>(this->program_id),
               this->hub ? "through the hub (crossplay)" : "ldn_mitm's LAN play");
        if (this->hub) {
            R_TRY(HubDiscovery::Get().initialize([this](){
                this->onEventFired();
            }));
        } else {
            R_TRY(lanDiscovery.initialize([&](){
                this->onEventFired();
            }));
        }

        return ResultSuccess();
    }

    Result ICommunicationService::InitializeSystem2(u64 unk, const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::InitializeSystem2 unk: %" PRIu64, unk);
        this->error_state = unk;
        return this->Initialize(client_process_id);
    }

    Result ICommunicationService::Finalize() {
        Result rc = this->hub ? HubDiscovery::Get().finalize() : lanDiscovery.finalize();
        this->hub = false;
        if (this->state_event) {
            delete this->state_event;
            this->state_event = nullptr;
        }
        return rc;
    }

    Result ICommunicationService::OpenAccessPoint() {
        return BACKEND_CALL(openAccessPoint());
    }

    Result ICommunicationService::CloseAccessPoint() {
        return BACKEND_CALL(closeAccessPoint());
    }

    Result ICommunicationService::DestroyNetwork() {
        return BACKEND_CALL(destroyNetwork());
    }

    Result ICommunicationService::OpenStation() {
        return BACKEND_CALL(openStation());
    }

    Result ICommunicationService::CloseStation() {
        return BACKEND_CALL(closeStation());
    }

    Result ICommunicationService::Disconnect() {
        return BACKEND_CALL(disconnect());
    }

    Result ICommunicationService::CreateNetwork(CreateNetworkConfig data) {
        return BACKEND_CALL(createNetwork(&data.securityConfig, &data.userConfig, &data.networkConfig));;
    }

    Result ICommunicationService::SetAdvertiseData(sf::InAutoSelectBuffer data) {
        return BACKEND_CALL(setAdvertiseData(data.GetPointer(), data.GetSize()));
    }

    Result ICommunicationService::GetState(sf::Out<u32> state) {
        state.SetValue(static_cast<u32>(BACKEND_CALL(getState())));

        if (this->error_state) {
            if (BACKEND_CALL(disconnect_reason) != DisconnectReason::None) {
                return MAKERESULT(0x10, static_cast<u32>(BACKEND_CALL(disconnect_reason)));
            }
        }

        return 0;
    }

    Result ICommunicationService::GetIpv4Address(sf::Out<u32> address, sf::Out<u32> netmask) {
        if (this->hub) {
            /* The hub network's address (169.254.x.n): what the other players send this console's game to */
            if (const u32 own = HubDiscovery::Get().Address(); own) {
                address.SetValue(own);
                netmask.SetValue(0xFFFFFF00u);
                return 0;
            }
        }
        u32 gateway, primary_dns, secondary_dns;
        Result rc = nifmGetCurrentIpConfigInfo(address.GetPointer(), netmask.GetPointer(), &gateway, &primary_dns, &secondary_dns);

        address.SetValue(ntohl(address.GetValue()));
        netmask.SetValue(ntohl(netmask.GetValue()));

        LogFormat("get_ipv4_address %x %x", address.GetValue(), netmask.GetValue());

        return rc;
    }

    Result ICommunicationService::GetNetworkInfo(sf::Out<NetworkInfo> buffer) {
        LogFormat("get_network_info %p state: %d", buffer.GetPointer(), static_cast<u32>(BACKEND_CALL(getState())));

        return BACKEND_CALL(getNetworkInfo(buffer.GetPointer()));
    }

    Result ICommunicationService::GetDisconnectReason(sf::Out<u32> reason) {
        auto dr = static_cast<u32>(BACKEND_CALL(disconnect_reason));
        LogFormat("GetDisconnectReason %p state: %d reason: %u", reason.GetPointer(), static_cast<u32>(BACKEND_CALL(getState())), dr);
        reason.SetValue(dr);

        return 0;
    }

    Result ICommunicationService::GetNetworkInfoLatestUpdate(sf::Out<NetworkInfo> buffer, sf::OutArray<NodeLatestUpdate> pUpdates) {
        LogFormat("get_network_info_latest buffer %p", buffer.GetPointer());
        LogFormat("get_network_info_latest pUpdates %p %" PRIu64, pUpdates.GetPointer(), pUpdates.GetSize());

        return BACKEND_CALL(getNetworkInfo(buffer.GetPointer(), pUpdates.GetPointer(), pUpdates.GetSize()));
    }

    Result ICommunicationService::GetSecurityParameter(sf::Out<SecurityParameter> out) {
        Result rc = 0;

        SecurityParameter data;
        NetworkInfo info;
        rc = BACKEND_CALL(getNetworkInfo(&info));
        if (R_SUCCEEDED(rc)) {
            NetworkInfo2SecurityParameter(&info, &data);
            out.SetValue(data);
        }

        return rc;
    }

    Result ICommunicationService::GetNetworkConfig(sf::Out<NetworkConfig> out) {
        Result rc = 0;

        NetworkConfig data;
        NetworkInfo info;
        rc = BACKEND_CALL(getNetworkInfo(&info));
        if (R_SUCCEEDED(rc)) {
            NetworkInfo2NetworkConfig(&info, &data);
            out.SetValue(data);
        }

        return rc;
    }

    Result ICommunicationService::AttachStateChangeEvent(sf::Out<sf::CopyHandle> handle) {
        handle.SetValue(this->state_event->GetReadableHandle(), false);
        return ResultSuccess();
    }

    Result ICommunicationService::Scan(sf::Out<u32> outCount, sf::OutAutoSelectArray<NetworkInfo> buffer, u16 channel, ScanFilter filter) {
		AMS_UNUSED(channel);
        Result rc = 0;
        u16 count = buffer.GetSize();

        rc = BACKEND_CALL(scan(buffer.GetPointer(), &count, filter));
        outCount.SetValue(count);

        LogFormat("scan %d %d", count, rc);

        return rc;
    }

    Result ICommunicationService::Connect(ConnectNetworkData param, const NetworkInfo &data) {
        LogFormat("ICommunicationService::connect");
        LogHex(&data, sizeof(NetworkInfo));
        LogHex(&param, sizeof(param));

        return BACKEND_CALL(connect(&data, &param.userConfig, param.localCommunicationVersion));
    }

    void ICommunicationService::onEventFired() {
        if (this->state_event) {
            LogFormat("onEventFired signal_event");
            this->state_event->Signal();
        }
    }

    /*nyi*/
    Result ICommunicationService::SetStationAcceptPolicy(u8 policy) {
		AMS_UNUSED(policy);
        return 0;
    }

    Result ICommunicationService::SetWirelessControllerRestriction() {
        return 0;
    }

    Result ICommunicationService::ScanPrivate() {
        return 0;
    }

    Result ICommunicationService::CreateNetworkPrivate() {
        return 0;
    }

    Result ICommunicationService::Reject() {
        return 0;
    }

    Result ICommunicationService::AddAcceptFilterEntry() {
        return 0;
    }

    Result ICommunicationService::ClearAcceptFilter() {
        return 0;
    }

    Result ICommunicationService::ConnectPrivate() {
        return 0;
    }
}
