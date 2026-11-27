// SPDX-License-Identifier: MIT
#pragma once
#include <CyPVPN/CyPVPN.hpp>
#include <CyTransport/IPeerSession.hpp>

namespace cypvpn {
/// Reserved on the dedicated cypvpn-v1 resource scope. Never register on a physical CyLink session.
inline constexpr std::uint8_t datagramChannel = 0xD7;
/// Fragment format: CPV1 (4), random incarnation (8), sequence (8), total (2), offset (2).
/// Max WG packet 2048; <=32 fragments; 16 assemblies/peer; 64 peers; 2 s expiry.
class TransportAdapter final : public IWireTransport {
  public:
    TransportAdapter();
    ~TransportAdapter() override;
    /// Attaches an already authenticated session. No connection or discovery is started here.
    /// Throws Unsupported if maxDatagramSize is 0 or < 88 (32-fragment budget).
    void attach(std::shared_ptr<cytransport::IPeerSession>);
    void detach(const Id &);
    void authorize(std::span<const Id>) override;
    bool send(const Id &, std::span<const std::uint8_t>) override;
    bool receive(WirePacket &) override;
    TransportStats stats() const override;

  private:
    struct Impl;
    std::shared_ptr<Impl> impl;
};
} // namespace cypvpn
