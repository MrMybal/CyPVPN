// Actual CyLink Engines, invitation, persistent VPN keys/leases and scoped WireGuard transfer.
#include "ExampleSupport.hpp"
#include <CyPVPN/CyLink.hpp>
#include <mutex>
int main(int argc, char **argv) {
    using namespace cypvpn;
    try {
        check(argc == 3, "usage: cypvpn_cylink <absolute bridge> <local state directory>");
        Runtime runtime(std::filesystem::absolute(argv[1]));
        const auto state = std::filesystem::path(argv[2]);
        std::filesystem::create_directories(state);
        auto hub = cytransport::loopback::createLoopbackHub();
        std::array<std::shared_ptr<cytransport::ITransportBackend>, 2> transports;
        std::array<std::shared_ptr<cylink::Engine>, 2> engines;
        for (unsigned i = 0; i < 2; ++i) {
            transports[i] = cytransport::loopback::createLoopbackBackend(
                hub, cytransport::loopback::makeLoopbackPeerId("vpn-demo-" + std::to_string(i)));
            check(bool(transports[i]->listen()), "transport listen failed");
            cylink::EngineOptions options;
            options.transport = transports[i];
            engines[i] = cylink::Engine::create(options).value();
        }
        auto network = engines[0]->createNetwork("Private IP demo").value();
        auto invitation = engines[0]->createInvite(network.id).value();
        check(bool(engines[1]->joinNetworkBlocking(invitation)), "CyLink join failed");
        std::array<std::shared_ptr<MemoryInterface>, 2> interfaces;
        std::mutex mutex;
        auto factory = [&](unsigned i) {
            return [&, i](const Config &, const Peer &) {
                // Native deployments use SystemInterface::connect() here.
                auto interface = std::make_shared<MemoryInterface>();
                std::lock_guard lock(mutex);
                interfaces[i] = interface;
                return interface;
            };
        };
        NetworkService owner(engines[0], runtime, network.id, state / "owner", factory(0));
        NetworkService member(engines[1], runtime, network.id, state / "member", factory(1));
        owner.participate(true);
        member.participate(true);
        Config config;
        config.network = unhex(network.id.toHex());
        AddressPool leases(state / (network.id.toHex() + ".state"), config.ipv4, config.ipv6);
        config.peers.push_back(leases.allocate(idOf(engines[0]->localPeer()), owner.publicKey()));
        config.peers.push_back(leases.allocate(idOf(engines[1]->localPeer()), member.publicKey()));
        // Distributed hosts approve pending() announcements before enrolling those keys.
        owner.configure(config);
        eventually([&] { return owner.active() && member.active(); }, "VPN activation failed");
        std::shared_ptr<MemoryInterface> input, output;
        {
            std::lock_guard lock(mutex);
            input = interfaces[0];
            output = interfaces[1];
        }
        auto packet = ipv6(config.peers[0].ipv6, config.peers[1].ipv6);
        check(input->inject(packet), "virtual interface queue full");
        Bytes received;
        eventually([&] { return output->take(received); }, "VPN transfer failed");
        check(received == packet, "decrypted packet changed");
        std::cout << "CyLink Network " << network.id.toShortHex() << ": " << received.size()
                  << " IPv6 bytes through scopedTransport(networkId, cypvpn-v1) and WireGuard.\n";
        owner.stop();
        member.stop();
        for (auto &engine : engines)
            engine->shutdown();
        for (auto &transport : transports)
            transport->shutdown();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
