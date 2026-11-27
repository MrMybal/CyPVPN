#include "Support.hpp"
#include <CyPVPN/CyLink.hpp>
using namespace cypvpn;
int main(int argc, char **argv) {
    try {
        check(argc == 3, "bridge and state directory required");
        Runtime runtime(std::filesystem::absolute(argv[1]));
        auto state = std::filesystem::path(argv[2]);
        std::filesystem::create_directories(state);
        auto hub = cytransport::loopback::createLoopbackHub();
        std::array<std::shared_ptr<cytransport::ITransportBackend>, 3> backends;
        std::array<std::shared_ptr<cylink::Engine>, 3> engines;
        for (unsigned i = 0; i < 3; ++i) {
            backends[i] = cytransport::loopback::createLoopbackBackend(
                hub, cytransport::loopback::makeLoopbackPeerId("engine" + std::to_string(i)));
            check(bool(backends[i]->listen()), "listen failed");
            cylink::EngineOptions o;
            o.transport = backends[i];
            engines[i] = cylink::Engine::create(o).value();
        }
        auto one = engines[0]->createNetwork("VPN one").value();
        for (unsigned i = 1; i < 3; ++i) {
            auto invite = engines[0]->createInvite(one.id).value();
            check(bool(engines[i]->joinNetworkBlocking(invite)), "real CyLink join failed");
        }
        auto two = engines[1]->createNetwork("VPN two").value();
        auto invite = engines[1]->createInvite(two.id).value();
        check(bool(engines[2]->joinNetworkBlocking(invite)), "second Network join failed");
        std::array<std::shared_ptr<MemoryInterface>, 5> nics;
        std::mutex nicMutex;
        auto factory = [&](unsigned i) {
            return [&, i](const Config &, const Peer &) {
                auto nic = std::make_shared<MemoryInterface>();
                std::lock_guard lock(nicMutex);
                nics[i] = nic;
                return nic;
            };
        };
        auto nic = [&](unsigned i) {
            std::lock_guard lock(nicMutex);
            return nics[i];
        };
        std::vector<std::unique_ptr<NetworkService>> services;
        for (unsigned i = 0; i < 3; ++i)
            services.push_back(std::make_unique<NetworkService>(engines[i], runtime, one.id,
                                                                state / std::to_string(i), factory(i)));
        for (unsigned i = 1; i < 3; ++i)
            services.push_back(std::make_unique<NetworkService>(engines[i], runtime, two.id,
                                                                state / std::to_string(i), factory(i + 2)));
        for (auto &s : services)
            s->participate(true);
        Config c;
        c.network = unhex(one.id.toHex());
        for (unsigned i = 0; i < 3; ++i)
            c.peers.push_back({idOf(engines[i]->localPeer()), services[i]->publicKey(),
                               Address::parse("10.77.0." + std::to_string(i + 1)),
                               Address::parse("fd77::" + std::to_string(i + 1))});
        services[0]->configure(c);
        Config d;
        d.network = unhex(two.id.toHex());
        d.ipv4 = Prefix::parse("10.78.0.0/24");
        d.ipv6 = Prefix::parse("fd78::/64");
        for (unsigned i = 1; i < 3; ++i)
            d.peers.push_back({idOf(engines[i]->localPeer()), services[i + 2]->publicKey(),
                               Address::parse("10.78.0." + std::to_string(i)),
                               Address::parse("fd78::" + std::to_string(i))});
        services[3]->configure(d);
        eventually(
            [&] {
                for (auto &s : services)
                    if (!s->active())
                        return false;
                return true;
            },
            "Network services did not activate");
        auto profile = engines[0]->networks().network(one.id).value();
        check(profile.findResource(vpnResourceId)->localPath.empty(), "VPN used a fake path");
        auto transfer = [&](unsigned from, unsigned to, const Peer &a, const Peer &b) {
            auto p = ipv6(a.ipv6, b.ipv6);
            Bytes out;
            auto next = std::chrono::steady_clock::time_point{};
            eventually(
                [&] {
                    auto now = std::chrono::steady_clock::now();
                    if (now >= next) {
                        check(nic(from)->inject(p), "NIC injection failed");
                        next = now + 150ms;
                    }
                    while (nic(to)->take(out))
                        if (out == p)
                            return true;
                    return false;
                },
                "CyLink scoped WireGuard transfer failed");
        };
        transfer(0, 1, c.peers[0], c.peers[1]);
        transfer(0, 2, c.peers[0], c.peers[2]);
        transfer(1, 2, c.peers[1], c.peers[2]);
        transfer(3, 4, d.peers[0], d.peers[1]);
        check(services[1]->publicKey() != services[3]->publicKey(), "keys reused across Networks");
        auto cross = ipv4(c.peers[1].ipv4, d.peers[1].ipv4);
        nic(1)->inject(cross);
        eventually([&] { return services[1]->stats().ipRejected > 0; }, "cross-Network IP not rejected");
        Bytes out;
        std::this_thread::sleep_for(50ms);
        while (nic(4)->take(out))
            check(out != cross, "cross-Network IP delivered");
        rejects([&] { services[1]->configure(c); }, ErrorCode::Unauthorized);
        eventually(
            [&] {
                auto p = services[0]->pending();
                for (const auto &[id, key] : p)
                    if (id == c.peers[1].id && key == services[1]->publicKey())
                        return true;
                return false;
            },
            "authenticated public-key announcement failed");
        std::cout
            << "CyLink: real invites, 3 members, 2 Networks, shared physical sessions, distinct keys, "
               "pathless resource, no forwarding, admin authorization, reliable key announcements: PASS\n";
        check(bool(engines[0]->removeMember(one.id, engines[2]->localPeer())), "exclusion failed");
        eventually([&] { return !services[2]->active(); }, "excluded service still active");
        transfer(0, 1, c.peers[0], c.peers[1]);
        transfer(3, 4, d.peers[0], d.peers[1]);
        check(!engines[0]->scopedSession(one.id, engines[2]->localPeer(), vpnResourceId),
              "excluded scope still reachable");
        services[3]->participate(false);
        check(!services[3]->active(), "consent refusal ignored");
        services[3]->participate(true);
        eventually([&] { return services[3]->active(); }, "participation restart failed");
        transfer(3, 4, d.peers[0], d.peers[1]);
        std::cout << "CyLink: exclusion isolated to one Network, consent, restart: PASS\n";
        for (auto &s : services)
            s->stop();
        for (auto &e : engines)
            e->shutdown();
        for (auto &b : backends)
            b->shutdown();
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
