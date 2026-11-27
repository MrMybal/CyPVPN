#include "Support.hpp"
#include <CyLink/Platform/TcpSocket.hpp>
#include <CyLink/Syncthing/SyncthingInstance.hpp>
#include <CyLink/Syncthing/SyncthingTunnel.hpp>
#include <CyPVPN/CyLink.hpp>
using namespace cypvpn;
struct RealNode {
    std::shared_ptr<cylink::syncthing::SyncthingInstance> instance;
    std::shared_ptr<cylink::ISyncthingBridge> bridge;
    std::shared_ptr<cylink::syncthing::SyncthingTunnelBackend> tunnel;
    std::shared_ptr<cylink::Engine> engine;
    std::string address;
    ~RealNode() {
        if (engine)
            engine->shutdown();
        if (tunnel)
            tunnel->shutdown();
        if (bridge)
            bridge->stop();
        if (instance)
            instance->stop();
    }
    void start(const std::filesystem::path &binary, const std::filesystem::path &home,
               const std::string &name) {
        auto port = cylink::platform::TcpListener::listenLoopback(0).value().port();
        address = "tcp://127.0.0.1:" + std::to_string(port);
        cylink::syncthing::SyncthingInstanceOptions options;
        options.runtime = cylink::syncthing::SyncthingRuntime::Process;
        options.executable = binary;
        options.homeDirectory = home;
        options.deviceName = name;
        options.listenAddresses = {address};
        options.globalDiscovery = false;
        options.localDiscovery = false;
        options.relays = false;
        options.natTraversal = false;
        options.reconnectIntervalS = 1;
        options.startupTimeout = 60s;
        options.eventPollTimeout = 1s;
        instance = cylink::syncthing::SyncthingInstance::create(options).value();
        check(bool(instance->initialize()), "Syncthing identity initialization failed");
        tunnel = instance->transport().value();
        bridge = instance->bridge();
        check(bool(bridge->start()), "Syncthing start failed");
        eventually([&] { return tunnel->bridgeConnected(); }, "Syncthing channel unavailable", 20000ms);
        cylink::EngineOptions engineOptions;
        engineOptions.transport = tunnel;
        engineOptions.joinTimeout = 30s;
        engine = cylink::Engine::create(engineOptions).value();
    }
};
int main(int argc, char **argv) {
    try {
        check(argc == 4,
              "usage: cypvpn_syncthing_tests <bridge> <Syncthing fork executable> <state directory>");
        Runtime runtime(std::filesystem::absolute(argv[1]));
        auto state = std::filesystem::path(argv[3]);
        RealNode a, b;
        a.start(argv[2], state / "a", "cypvpn-test-a");
        b.start(argv[2], state / "b", "cypvpn-test-b");
        cylink::SyncthingDevice remote;
        remote.peer = b.instance->deviceId();
        remote.name = "b";
        remote.addresses = {b.address};
        check(bool(a.bridge->addDevice(remote)), "Syncthing device introduction failed");
        remote.peer = a.instance->deviceId();
        remote.name = "a";
        remote.addresses = {a.address};
        check(bool(b.bridge->addDevice(remote)), "Syncthing reverse introduction failed");
        auto network = a.engine->createNetwork("Private VPN over actual Syncthing").value();
        auto invite = a.engine->createInvite(network.id).value();
        check(bool(b.engine->joinNetworkBlocking(invite)), "CyLink join through real Syncthing failed");
        std::mutex mutex;
        std::shared_ptr<MemoryInterface> na, nb;
        auto factory = [&](bool first) {
            return [&, first](const Config &, const Peer &) {
                auto nic = std::make_shared<MemoryInterface>();
                std::lock_guard lock(mutex);
                (first ? na : nb) = nic;
                return nic;
            };
        };
        NetworkService va(a.engine, runtime, network.id, state / "vpn-a", factory(true));
        NetworkService vb(b.engine, runtime, network.id, state / "vpn-b", factory(false));
        va.participate(true);
        vb.participate(true);
        Config c;
        c.network = unhex(network.id.toHex());
        c.peers = {{idOf(a.engine->localPeer()), va.publicKey(), Address::parse("10.77.0.1"),
                    Address::parse("fd77::1")},
                   {idOf(b.engine->localPeer()), vb.publicKey(), Address::parse("10.77.0.2"),
                    Address::parse("fd77::2")}};
        va.configure(c);
        eventually([&] { return va.active() && vb.active(); }, "VPN activation through Syncthing failed",
                   15000ms);
        auto session = a.engine->scopedSession(network.id, b.engine->localPeer(), vpnResourceId);
        check(session && session->maxDatagramSize() == 1183, "actual scoped datagram limit differs");
        std::shared_ptr<MemoryInterface> input, output;
        {
            std::lock_guard lock(mutex);
            input = na;
            output = nb;
        }
        for (bool v6 : {false, true}) {
            auto packet =
                v6 ? ipv6(c.peers[0].ipv6, c.peers[1].ipv6) : ipv4(c.peers[0].ipv4, c.peers[1].ipv4);
            Bytes got;
            auto next = std::chrono::steady_clock::time_point{};
            eventually(
                [&] {
                    auto now = std::chrono::steady_clock::now();
                    if (now >= next) {
                        input->inject(packet);
                        next = now + 200ms;
                    }
                    while (output->take(got))
                        if (got == packet)
                            return true;
                    return false;
                },
                "WireGuard over real Syncthing transfer failed", 15000ms);
        }
        eventually([&] { return va.stats().handshakes > 0; }, "actual WireGuard handshake missing");
        std::cout << "Real Syncthing fork on loopback -> CyLink Network scope (1183 bytes) -> fragmented "
                     "WireGuard IPv4/IPv6 (1280 bytes): PASS\n";
        va.stop();
        vb.stop();
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
