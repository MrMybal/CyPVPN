#include "ExampleSupport.hpp"
int main(int argc, char **argv) {
    try {
        check(argc == 2, "usage: cypvpn_standalone <absolute bridge library>");
        using namespace cypvpn;
        Runtime runtime(std::filesystem::absolute(argv[1]));
        auto hub = cytransport::loopback::createLoopbackHub();
        auto a =
            cytransport::loopback::createLoopbackBackend(hub, cytransport::loopback::makeLoopbackPeerId("a"));
        auto b =
            cytransport::loopback::createLoopbackBackend(hub, cytransport::loopback::makeLoopbackPeerId("b"));
        check(bool(a->listen()) && bool(b->listen()), "listen failed");
        auto ta = std::make_shared<TransportAdapter>(), tb = std::make_shared<TransportAdapter>();
        auto ia = Identity::generate(runtime), ib = Identity::generate(runtime);
        Config c;
        c.network[0] = 1;
        c.peers = {
            {idOf(a->localPeerId()), ia.publicKey, Address::parse("10.77.0.1"), Address::parse("fd77::1")},
            {idOf(b->localPeerId()), ib.publicKey, Address::parse("10.77.0.2"), Address::parse("fd77::2")}};
        auto na = std::make_shared<MemoryInterface>(), nb = std::make_shared<MemoryInterface>();
        Node va(runtime, c.peers[0].id, ia, c, ta, na), vb(runtime, c.peers[1].id, ib, c, tb, nb);
        struct Observer : cytransport::ISessionObserver {
            std::shared_ptr<TransportAdapter> t;
            void onSessionOpened(const std::shared_ptr<cytransport::IPeerSession> &s) override {
                t->attach(s);
            }
            void onSessionClosed(const std::shared_ptr<cytransport::IPeerSession> &,
                                 cytransport::TransportError) override {}
        };
        auto obs = std::make_shared<Observer>();
        obs->t = tb;
        b->addSessionObserver(obs);
        ta->attach(connect(a, b->localPeerId()));
        auto ip = ipv6(c.peers[0].ipv6, c.peers[1].ipv6);
        na->inject(ip);
        Bytes got;
        eventually([&] { return nb->take(got); }, "transfer failed");
        check(got == ip, "packet mismatch");
        std::cout << "WireGuard decrypted " << got.size()
                  << " IPv6 bytes through CyTransport; handshakes=" << va.stats().handshakes << '\n';
        va.stop();
        vb.stop();
        a->shutdown();
        b->shutdown();
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
