#pragma once
#include <CyPVPN/System.hpp>
namespace cypvpn::detail {
std::unique_ptr<IInterface> createNative(const SystemRequest &, const std::filesystem::path &driver);
}
