#include "Internal.hpp"
#include <CyPVPN/CyLink.hpp>
#include <fstream>
#include <map>
#include <set>
#include <thread>
namespace cypvpn {
namespace {
template <class T> Id bytesOf(const T &p) {
    Id id;
    std::copy(p.bytes().begin(), p.bytes().end(), id.begin());
    return id;
}
} // namespace
cylink::Json toJson(const Config &c) {
    c.validate();
    using J = cylink::Json;
    J peers = J::array();
    for (const auto &p : c.peers)
        peers.push_back(J::object({{"peer", hex(p.id)},
                                   {"key", hex(p.publicKey)},
                                   {"ipv4", p.ipv4.str()},
                                   {"ipv6", p.ipv6.str()}}));
    return J::object({{"version", 1},
                      {"network", hex(c.network)},
                      {"revision", c.revision},
                      {"ipv4", c.ipv4.str()},
                      {"ipv6", c.ipv6.str()},
                      {"mtu", c.mtu},
                      {"peers", peers}});
}
Config configFromJson(const cylink::Json &j) {
    require(j["version"].asInt() == 1 && j["peers"].isArray() && j["peers"].size() <= 64,
            ErrorCode::Unsupported, "invalid VPN config version or roster");
    Config c;
    c.network = unhex(j["network"].asString());
    c.revision = j["revision"].asUInt();
    c.ipv4 = Prefix::parse(j["ipv4"].asString());
    c.ipv6 = Prefix::parse(j["ipv6"].asString());
    auto mtu = j["mtu"].asUInt();
    require(mtu >= 1280 && mtu <= 1420, ErrorCode::Invalid, "invalid MTU");
    c.mtu = static_cast<std::uint16_t>(mtu);
    for (const auto &p : j["peers"].items())
        c.peers.push_back({unhex(p["peer"].asString()), unhex(p["key"].asString()),
                           Address::parse(p["ipv4"].asString()), Address::parse(p["ipv6"].asString())});
    c.validate();
    return c;
}
struct NetworkService::Impl : std::enable_shared_from_this<NetworkService::Impl> {
    std::shared_ptr<cylink::Engine> engine;
    const Runtime *runtime{};
    cylink::NetworkId network;
    std::filesystem::path state;
    Identity identity;
    InterfaceFactory factory;
    std::shared_ptr<cylink::ScopedTransport> scope;
    std::shared_ptr<TransportAdapter> adapter;
    std::unique_ptr<Node> node;
    std::map<Id, std::shared_ptr<cylink::ScopedPeerSession>> sessions;
    mutable std::mutex mutex;
    std::map<Id, Key> pending;
    bool consent{};
    Stats status;
    std::uint64_t revision{};
    std::jthread worker;
    struct Announcement {
        Id peer;
        Key key;
    };
    Queue<Announcement> announcements;
    struct StreamState {
        std::weak_ptr<cytransport::IStream> stream;
        Bytes data;
        std::chrono::steady_clock::time_point created;
    };
    std::mutex streamsMutex;
    std::vector<std::shared_ptr<StreamState>> streams;
    void accept(const std::shared_ptr<cytransport::IPeerSession> &session,
                const std::shared_ptr<cytransport::IStream> &stream) {
        std::unique_lock lock(streamsMutex, std::try_to_lock);
        if (!lock.owns_lock() || streams.size() >= 64) {
            stream->abort();
            return;
        }
        auto s = std::make_shared<StreamState>();
        s->stream = stream;
        s->created = std::chrono::steady_clock::now();
        streams.push_back(s);
        std::weak_ptr<Impl> self = shared_from_this();
        auto id = bytesOf(session->remotePeerId());
        cytransport::StreamCallbacks callbacks;
        callbacks.onData = [self, s, id](std::span<const std::uint8_t> p) noexcept {
            try {
                auto stream = s->stream.lock();
                if (!stream)
                    return;
                if (s->data.size() + p.size() > 36) {
                    stream->abort();
                    return;
                }
                s->data.insert(s->data.end(), p.begin(), p.end());
                if (s->data.size() == 36) {
                    if (s->data[0] == 'C' && s->data[1] == 'P' && s->data[2] == 'K' && s->data[3] == 1) {
                        if (auto v = self.lock()) {
                            Announcement a{id, {}};
                            std::copy_n(s->data.begin() + 4, 32, a.key.begin());
                            std::unique_lock qlock(v->announcements.mutex, std::try_to_lock);
                            if (qlock.owns_lock() && v->announcements.data.size() < 64)
                                v->announcements.data.push_back(a);
                        }
                    }
                    stream->close();
                }
            } catch (...) {
                if (auto stream = s->stream.lock())
                    stream->abort();
            }
        };
        stream->setCallbacks(std::move(callbacks));
    }
    void reset() {
        if (node) {
            node->stop();
            node.reset();
        }
        adapter.reset();
        sessions.clear();
        revision = 0;
    }
    void tick() {
        auto profile = engine->networks().network(network);
        if (!profile) {
            reset();
            return;
        }
        auto *resource = profile->findResource(vpnResourceId);
        if (!resource) {
            reset();
            return;
        }
        require(resource->pluginTypeId == "vpn.wireguard" && resource->localPath.empty(), ErrorCode::Invalid,
                "VPN must be a pathless Network service");
        auto c = configFromJson(resource->config);
        require(c.network == bytesOf(network), ErrorCode::Unauthorized,
                "VPN config belongs to another Network");
        const auto oldSize = c.peers.size();
        // Membership always wins over a stale VPN roster, including during exclusion propagation.
        std::erase_if(c.peers, [&](const Peer &p) {
            auto id = cytransport::PeerId::fromBytes(p.id);
            return !id || !profile->isMember(*id);
        });
        if (c.peers.size() != oldSize && profile->owner == engine->localPeer()) {
            ++c.revision;
            auto changed = engine->updateResourceConfig(network, vpnResourceId, toJson(c));
            require(bool(changed), ErrorCode::System, "cannot persist excluded VPN participants");
        }
        if (!consent) {
            reset();
            return;
        }
        auto me = std::find_if(c.peers.begin(), c.peers.end(), [&](const Peer &p) {
            return p.id == bytesOf(engine->localPeer()) && p.publicKey == identity.publicKey;
        });
        if (me == c.peers.end()) {
            reset();
            return;
        }
        c.revision = profile->revision;
        if (!node) {
            adapter = std::make_shared<TransportAdapter>();
            node = std::make_unique<Node>(*runtime, bytesOf(engine->localPeer()), identity, c, adapter,
                                          factory(c, *me));
            revision = profile->revision;
        } else if (profile->revision != revision) {
            node->update(c);
            revision = profile->revision;
        }
        std::set<Id> allowed;
        for (const auto &p : c.peers)
            if (p.id != bytesOf(engine->localPeer())) {
                allowed.insert(p.id);
                auto peer = cytransport::PeerId::fromBytes(p.id);
                auto session = engine->scopedSession(network, *peer, vpnResourceId);
                if (!session || !session->isConnected()) {
                    adapter->detach(p.id);
                    sessions.erase(p.id);
                    continue;
                }
                if (sessions[p.id] != session) {
                    adapter->attach(session);
                    sessions[p.id] = session;
                }
            }
        for (auto it = sessions.begin(); it != sessions.end();)
            if (!allowed.contains(it->first)) {
                adapter->detach(it->first);
                it = sessions.erase(it);
            } else
                ++it;
    }
    void run(std::stop_token stop) {
        auto announceAt = std::chrono::steady_clock::time_point{};
        while (!stop.stop_requested()) {
            {
                std::lock_guard lock(mutex);
                try {
                    Announcement a;
                    while (announcements.pop(a))
                        if (a.key != Key{}) {
                            auto peer = cytransport::PeerId::fromBytes(a.peer);
                            if (peer && engine->networks().isMember(network, *peer) && pending.size() < 64) {
                                auto it = pending.find(a.peer);
                                if (it == pending.end() || it->second == a.key)
                                    pending[a.peer] = a.key;
                            }
                        }
                    std::erase_if(pending, [&](const auto &entry) {
                        auto peer = cytransport::PeerId::fromBytes(entry.first);
                        return !peer || !engine->networks().isMember(network, *peer);
                    });
                    tick();
                    status = node ? node->stats() : Stats{};
                    auto now = std::chrono::steady_clock::now();
                    if (consent && now - announceAt > std::chrono::seconds(2)) {
                        announceAt = now;
                        for (const auto &member : engine->networks().members(network)) {
                            if (!cylink::canAdminister(member.role) || member.peer == engine->localPeer())
                                continue;
                            auto s = engine->scopedSession(network, member.peer, vpnResourceId);
                            if (!s)
                                continue;
                            auto stream = s->openStream(controlProtocol);
                            if (stream) {
                                Bytes b{'C', 'P', 'K', 1};
                                b.insert(b.end(), identity.publicKey.begin(), identity.publicKey.end());
                                if ((*stream)->send(b))
                                    (*stream)->close();
                                else
                                    (*stream)->abort();
                            }
                        }
                    }
                } catch (const std::exception &e) {
                    reset();
                    status.error = e.what();
                }
            }
            {
                std::lock_guard lock(streamsMutex);
                auto now = std::chrono::steady_clock::now();
                std::erase_if(streams, [&](const auto &s) {
                    auto p = s->stream.lock();
                    if (!p || !p->isOpen())
                        return true;
                    if (now - s->created > std::chrono::seconds(3)) {
                        p->abort();
                        return true;
                    }
                    return false;
                });
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
};
NetworkService::NetworkService(std::shared_ptr<cylink::Engine> e, const Runtime &r, cylink::NetworkId n,
                               std::filesystem::path state, InterfaceFactory f)
    : impl(std::make_shared<Impl>()) {
    require(e && bool(f) && !state.empty() && e->networks().network(n), ErrorCode::Invalid,
            "Network, local state directory and interface factory required");
    std::filesystem::create_directories(state);
    impl->engine = std::move(e);
    impl->runtime = &r;
    impl->network = n;
    impl->state = state;
    impl->factory = std::move(f);
    impl->identity = Identity::loadOrCreate(r, state / (n.toHex() + ".key"));
    impl->consent = std::filesystem::exists(state / (n.toHex() + ".consent"));
    impl->scope = impl->engine->scopedTransport(n, vpnResourceId);
    std::weak_ptr<Impl> weak = impl;
    auto registered = impl->scope->registerProtocolHandler(
        controlProtocol, [weak](const auto &session, const auto &stream) noexcept {
            try {
                if (auto v = weak.lock())
                    v->accept(session, stream);
                else
                    stream->abort();
            } catch (...) {
                stream->abort();
            }
        });
    require(bool(registered), ErrorCode::Conflict, "VPN control protocol already registered in this scope");
    impl->worker = std::jthread([p = impl](std::stop_token s) { p->run(s); });
}
NetworkService::~NetworkService() {
    stop();
}
void NetworkService::participate(bool value) {
    std::lock_guard lock(impl->mutex);
    auto file = impl->state / (impl->network.toHex() + ".consent");
    if (value) {
        if (!std::filesystem::exists(file)) {
            std::uint8_t b = 1;
            secureWriteNew(file, {&b, 1});
        }
    } else
        std::filesystem::remove(file);
    impl->consent = value;
    if (!value)
        impl->reset();
}
Key NetworkService::publicKey() const {
    return impl->identity.publicKey;
}
void NetworkService::configure(Config c) {
    std::lock_guard lock(impl->mutex);
    auto role = impl->engine->networks().roleOf(impl->network, impl->engine->localPeer());
    require(role && cylink::canAdminister(*role), ErrorCode::Unauthorized,
            "VPN administration requires owner/admin");
    c.validate();
    require(c.network == bytesOf(impl->network), ErrorCode::Invalid, "wrong Network");
    auto profile = impl->engine->networks().network(impl->network);
    for (const auto &p : c.peers) {
        auto peer = cytransport::PeerId::fromBytes(p.id);
        require(peer && profile->isMember(*peer), ErrorCode::Unauthorized,
                "VPN roster contains a non-member");
    }
    auto *old = profile->findResource(vpnResourceId);
    if (old) {
        auto previous = configFromJson(old->config);
        require(c.revision > previous.revision, ErrorCode::Conflict, "VPN revision must increase");
        auto s = impl->engine->updateResourceConfig(impl->network, vpnResourceId, toJson(c));
        require(bool(s), ErrorCode::System, s ? "" : s.error().describe());
    } else {
        cylink::SharedResource res;
        res.id = vpnResourceId;
        res.pluginTypeId = "vpn.wireguard";
        res.name = "Private IP network";
        res.config = toJson(c);
        auto result = impl->engine->networks().addResource(impl->network, res);
        require(bool(result), ErrorCode::System, result ? "" : result.error().describe());
    }
}
void NetworkService::disable() {
    auto s = impl->engine->removeResource(impl->network, vpnResourceId);
    require(bool(s), ErrorCode::Unauthorized, s ? "" : s.error().describe());
}
std::vector<std::pair<Id, Key>> NetworkService::pending() const {
    std::lock_guard lock(impl->mutex);
    return {impl->pending.begin(), impl->pending.end()};
}
Stats NetworkService::stats() const {
    std::lock_guard lock(impl->mutex);
    return impl->status;
}
bool NetworkService::active() const {
    std::lock_guard lock(impl->mutex);
    return bool(impl->node);
}
void NetworkService::stop() {
    if (!impl)
        return;
    impl->worker.request_stop();
    if (impl->worker.joinable())
        impl->worker.join();
    impl->scope->unregisterProtocolHandler(controlProtocol);
    {
        std::lock_guard lock(impl->streamsMutex);
        for (auto &state : impl->streams)
            if (auto s = state->stream.lock())
                s->abort();
        impl->streams.clear();
    }
    std::lock_guard lock(impl->mutex);
    impl->reset();
}
} // namespace cypvpn
