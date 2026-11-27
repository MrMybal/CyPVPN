// SPDX-License-Identifier: MIT
#pragma once
#include <CyLink/Engine.hpp>
#include <CyPVPN/Transport.hpp>
#include <functional>
namespace cypvpn {
inline const cylink::ResourceId vpnResourceId{"cypvpn-v1"};
inline constexpr auto controlProtocol = "cypvpn.control/1";
/// Network service; its resource is a public admin configuration with no localPath.
/// Does not implement IShareProvider and does not alter folder.raw or git.p2p lifecycle.
class NetworkService {
  public:
    using InterfaceFactory = std::function<std::shared_ptr<IInterface>(const Config &, const Peer &)>;
    NetworkService(std::shared_ptr<cylink::Engine>, const Runtime &, cylink::NetworkId,
                   std::filesystem::path localState, InterfaceFactory);
    ~NetworkService();
    void participate(bool); // Local consent, independent of member role; persisted locally.
    Key publicKey() const;
    /// Owner/admin only. Installs a complete collision-checked configuration into the Network profile.
    void configure(Config);
    void disable();                                  // Owner/admin only; removes VPN config for every member.
    std::vector<std::pair<Id, Key>> pending() const; // Self-announced keys, awaiting admin approval.
    Stats stats() const;
    bool active() const;
    void stop();

  private:
    struct Impl;
    std::shared_ptr<Impl> impl;
};
cylink::Json toJson(const Config &);
Config configFromJson(const cylink::Json &);
} // namespace cypvpn
