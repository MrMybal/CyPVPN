#include <CyPVPN/CyPVPN.hpp>
#include <CyPVPN/System.hpp>
#include <CyPVPN/WireGuardABI.h>
#include <iostream>
int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    cypvpn::Runtime runtime(std::filesystem::absolute(argv[1]));
    auto identity = cypvpn::Identity::generate(runtime);
    if (identity.publicKey == cypvpn::Key{})
        return 1;
    std::cout << "Installed independent CyPVPN " << cypvpn::version << ": PASS\n";
}
