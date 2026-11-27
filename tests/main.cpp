#include "Support.hpp"
#include <fstream>
#include <map>
using namespace cypvpn;
class CaptureSession : public cytransport::IPeerSession {
  public:
    cytransport::PeerId local, remote;
    std::size_t mtu = 100;
    std::vector<Bytes> frames;
    cytransport::DatagramHandler handler;
    bool connected = true;
    cytransport::PeerId localPeerId() const noexcept override {
        return local;
    }
    cytransport::PeerId remotePeerId() const noexcept override {
        return remote;
    }
    bool isConnected() const noexcept override {
        return connected;
    }
    cytransport::LinkMetrics metrics() const override {
        return {};
    }
    cytransport::Result<std::shared_ptr<cytransport::IStream>>
    openStream(std::string_view, cytransport::StreamPriority) override {
        return cytransport::TransportError::NotSupported;
    }
    cytransport::Status sendDatagram(std::uint8_t channel, std::span<const std::uint8_t> p) override {
        check(channel == datagramChannel, "wrong reserved channel");
        if (p.size() > mtu)
            return cytransport::TransportError::MessageTooLarge;
        frames.emplace_back(p.begin(), p.end());
        return {};
    }
    std::size_t maxDatagramSize() const noexcept override {
        return mtu;
    }
    void setDatagramHandler(std::uint8_t, cytransport::DatagramHandler h) override {
        handler = std::move(h);
    }
    void close() override {
        connected = false;
    }
};
void fragmentation() {
    auto s = std::make_shared<CaptureSession>();
    s->remote = cytransport::loopback::makeLoopbackPeerId("fragment-peer");
    auto id = idOf(s->remote);
    TransportAdapter adapter;
    adapter.authorize({&id, 1});
    adapter.attach(s);
    Bytes original(1456);
    for (std::size_t i = 0; i < original.size(); ++i)
        original[i] = static_cast<std::uint8_t>(i);
    check(adapter.send(id, original), "fragment send failed");
    check(s->frames.size() > 1, "fragmentation not exercised");
    for (auto it = s->frames.rbegin(); it != s->frames.rend(); ++it) {
        s->handler(datagramChannel, *it);
        s->handler(datagramChannel, *it);
    }
    WirePacket p;
    check(adapter.receive(p) && p.data == original, "reassembly failed after reordering and duplicates");
    check(!adapter.receive(p), "duplicate delivered");
    s->frames.clear();
    s->mtu = 1183;
    check(adapter.send(id, original) && s->frames.size() == 2, "MTU change not respected");
    s->handler(datagramChannel, s->frames[0]);
    check(!adapter.receive(p), "incomplete assembly delivered");
    std::this_thread::sleep_for(2100ms);
    adapter.receive(p);
    check(adapter.stats().expired == 1, "expiry failed");
    s->mtu = 0;
    check(!adapter.send(id, original), "unsupported capacity accepted");
    rejects([&] { adapter.attach(s); }, ErrorCode::Unsupported);
    s->mtu = 100;
    s->frames.clear();
    for (unsigned i = 0; i < 300; ++i)
        s->handler(datagramChannel, Bytes(30));
    check(adapter.stats().dropped > 0, "congestion not counted");
    adapter.receive(p);
    check(adapter.stats().malformed > 0, "malformed frames not counted");
    adapter.authorize({});
    check(!adapter.send(id, original), "revoked peer accepted");
    std::cout << "fragmentation, reordering, duplicates, loss, expiry, MTU changes, congestion: PASS\n";
}
int main(int argc, char **argv) {
    try {
        check(argc == 3, "bridge and state directory required");
        Runtime runtime(std::filesystem::absolute(argv[1]));
        auto state = std::filesystem::path(argv[2]) /
                     ("run-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(state);
        fragmentation();
        auto keyFile = state / "identity.key";
        auto identity = Identity::loadOrCreate(runtime, keyFile);
        auto again = Identity::loadOrCreate(runtime, keyFile);
        check(identity.publicKey == again.publicKey, "key restart not stable");
        auto hub = cytransport::loopback::createLoopbackHub();
        std::array<std::shared_ptr<cytransport::ITransportBackend>, 3> backends;
        std::array<std::shared_ptr<TransportAdapter>, 3> transports;
        std::array<std::shared_ptr<MemoryInterface>, 3> nics;
        std::array<Identity, 3> identities;
        Config config;
        config.network[0] = 1;
        for (unsigned i = 0; i < 3; ++i) {
            auto id = cytransport::loopback::makeLoopbackPeerId("node" + std::to_string(i));
            backends[i] = cytransport::loopback::createLoopbackBackend(hub, id, {.maxDatagramSize = 1183});
            check(bool(backends[i]->listen()), "listen failed");
            identities[i] = Identity::loadOrCreate(runtime, state / ("node" + std::to_string(i) + ".key"));
            transports[i] = std::make_shared<TransportAdapter>();
            nics[i] = std::make_shared<MemoryInterface>();
            config.peers.push_back({idOf(id), identities[i].publicKey,
                                    Address::parse("10.77.0." + std::to_string(i + 1)),
                                    Address::parse("fd77::" + std::to_string(i + 1))});
        }
        {
            AddressPool pool(state / "leases.state", config.ipv4, config.ipv6);
            auto p = pool.allocate(config.peers[0].id, identities[0].publicKey);
            check(p.ipv4 == config.peers[0].ipv4, "wrong allocation");
            rejects([&] { AddressPool duplicate(state / "leases.state", config.ipv4, config.ipv6); },
                    ErrorCode::Conflict);
            rejects([&] { pool.allocate(p.id, identities[1].publicKey); }, ErrorCode::Conflict);
        }
        {
            AddressPool pool(state / "leases.state", config.ipv4, config.ipv6);
            auto p = pool.allocate(config.peers[0].id, identities[0].publicKey);
            check(p.ipv4 == config.peers[0].ipv4, "lease restart failed");
        }
        std::array<std::unique_ptr<Node>, 3> nodes;
        for (unsigned i = 0; i < 3; ++i)
            nodes[i] = std::make_unique<Node>(runtime, config.peers[i].id, identities[i], config,
                                              transports[i], nics[i]);
        // Adopt both directions of each authenticated physical session.
        struct Observer : cytransport::ISessionObserver {
            std::shared_ptr<TransportAdapter> adapter;
            void onSessionOpened(const std::shared_ptr<cytransport::IPeerSession> &s) override {
                adapter->attach(s);
            }
            void onSessionClosed(const std::shared_ptr<cytransport::IPeerSession> &s,
                                 cytransport::TransportError) override {
                adapter->detach(idOf(s->remotePeerId()));
            }
        };
        std::vector<std::shared_ptr<Observer>> observers;
        for (unsigned i = 0; i < 3; ++i) {
            auto o = std::make_shared<Observer>();
            o->adapter = transports[i];
            backends[i]->addSessionObserver(o);
            observers.push_back(o);
        }
        for (unsigned i = 0; i < 3; ++i)
            for (unsigned j = i + 1; j < 3; ++j)
                connect(backends[i], backends[j]->localPeerId());
        auto transfer = [&](unsigned i, unsigned j, bool v6) {
            auto p = v6 ? ipv6(config.peers[i].ipv6, config.peers[j].ipv6)
                        : ipv4(config.peers[i].ipv4, config.peers[j].ipv4);
            nics[i]->inject(p);
            Bytes got;
            eventually([&] { return nics[j]->take(got); }, "real WireGuard packet transfer failed");
            check(got == p, "decrypted IP packet differs");
        };
        for (unsigned i = 0; i < 3; ++i)
            for (unsigned j = 0; j < 3; ++j)
                if (i != j) {
                    transfer(i, j, false);
                    transfer(i, j, true);
                }
        check(nodes[0]->stats().handshakes >= 2, "real handshake counter missing");
        std::cout << "real WireGuard handshake, 3 peers, IPv4/IPv6, 1280-byte IP packets over 1183-byte "
                     "datagrams: PASS\n";
        auto spoof = ipv4(config.peers[2].ipv4, config.peers[1].ipv4);
        nics[0]->inject(spoof);
        eventually([&] { return nodes[0]->stats().ipRejected > 0; }, "source spoof not rejected");
        Bytes got;
        check(!nics[1]->take(got), "spoof delivered");
        auto collision = config;
        collision.peers[1].ipv4 = collision.peers[0].ipv4;
        rejects([&] { collision.validate(); }, ErrorCode::Conflict);
        auto revoked = config;
        revoked.revision = 2;
        revoked.peers.pop_back();
        nodes[0]->update(revoked);
        nodes[1]->update(revoked);
        auto old = ipv4(config.peers[2].ipv4, config.peers[0].ipv4);
        nics[2]->inject(old);
        std::this_thread::sleep_for(100ms);
        check(!nics[0]->take(got), "excluded peer delivered packet");
        transfer(0, 1, true);
        std::cout << "source spoof, collision, exclusion: PASS\n";
        for (auto &n : nodes) {
            n->stop();
            n->stop();
        }
        for (auto &b : backends)
            b->shutdown();
        std::cout << "idempotent shutdown: PASS\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
