#include "Ipc.hpp"
#include "Native.hpp"
#include <iostream>
#ifdef _WIN32
#include <sddl.h>
#else
#include <signal.h>
#include <sys/stat.h>
#endif
using namespace cypvpn;
int main(int argc, char **argv) {
    try {
        require(argc == 4, ErrorCode::Invalid,
                "usage: cypvpn_helper <endpoint> <client-pid> <driver-dll|client-uid>");
        auto endpoint = std::string(argv[1]);
        auto pid = std::stoul(argv[2]);
        require(pid > 0 && pid <= 0xffffffffu, ErrorCode::Invalid, "invalid client PID");
        detail::Channel channel;
#ifdef _WIN32
        require(endpoint.starts_with("\\\\.\\pipe\\CyPVPN-") && endpoint.size() < 200, ErrorCode::Invalid,
                "invalid pipe name");
        PSECURITY_DESCRIPTOR sd = nullptr;
        HANDLE token{};
        require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != 0, ErrorCode::System,
                "cannot inspect helper identity");
        DWORD tokenSize{};
        GetTokenInformation(token, TokenUser, nullptr, 0, &tokenSize);
        Bytes tokenData(tokenSize);
        const bool tokenOk =
            GetTokenInformation(token, TokenUser, tokenData.data(), tokenSize, &tokenSize) != 0;
        CloseHandle(token);
        require(tokenOk, ErrorCode::System, "cannot inspect helper user");
        LPWSTR sidText{};
        require(
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(tokenData.data())->User.Sid, &sidText) != 0,
            ErrorCode::System, "cannot encode helper user");
        const auto acl = std::wstring(L"D:P(A;;GA;;;") + sidText + L")(A;;GA;;;SY)";
        LocalFree(sidText);
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &sd,
                                                                     nullptr) != 0,
                ErrorCode::System, "IPC ACL failed");
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        channel.handle =
            CreateNamedPipeA(endpoint.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                             PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                             1, 65536, 65536, 0, &sa);
        LocalFree(sd);
        require(channel.handle != INVALID_HANDLE_VALUE, ErrorCode::System, "helper pipe creation failed");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!ConnectNamedPipe(channel.handle, nullptr)) {
            auto err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED)
                break;
            require(err == ERROR_PIPE_LISTENING, ErrorCode::System, "helper connection failed");
            require(std::chrono::steady_clock::now() < deadline, ErrorCode::System, "helper client timeout");
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        ULONG client = 0;
        require(GetNamedPipeClientProcessId(channel.handle, &client) && client == pid,
                ErrorCode::Unauthorized, "helper client PID mismatch");
#else
        auto uid = std::stoul(argv[3]);
        require(geteuid() == 0 && uid > 0, ErrorCode::Unauthorized,
                "helper requires root and an unprivileged client UID");
        require(endpoint.starts_with("/run/") && endpoint.size() < sizeof(sockaddr_un::sun_path),
                ErrorCode::Invalid, "socket must be under /run in a private directory");
        struct stat parent {};
        auto dir = std::filesystem::path(endpoint).parent_path();
        require(lstat(dir.c_str(), &parent) == 0 && S_ISDIR(parent.st_mode) && parent.st_uid == uid &&
                    (parent.st_mode & 077) == 0,
                ErrorCode::Unauthorized, "IPC directory must be owned by client with mode 0700");
        int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        require(listener >= 0, ErrorCode::System, "helper socket creation failed");
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::copy(endpoint.begin(), endpoint.end(), a.sun_path);
        require(bind(listener, reinterpret_cast<sockaddr *>(&a), sizeof(a)) == 0, ErrorCode::Conflict,
                "helper socket already exists");
        require(listen(listener, 1) == 0, ErrorCode::System, "helper socket listen failed");
        chmod(endpoint.c_str(), 0600);
        chown(endpoint.c_str(), static_cast<uid_t>(uid), static_cast<gid_t>(-1));
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (channel.handle < 0) {
            channel.handle = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (channel.handle >= 0)
                break;
            require(errno == EAGAIN || errno == EWOULDBLOCK, ErrorCode::System, "helper accept failed");
            require(std::chrono::steady_clock::now() < deadline, ErrorCode::System, "helper client timeout");
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        ::close(listener);
        ::unlink(endpoint.c_str());
        ucred cred{};
        socklen_t size = sizeof(cred);
        require(getsockopt(channel.handle, SOL_SOCKET, SO_PEERCRED, &cred, &size) == 0 &&
                    cred.pid == static_cast<pid_t>(pid) && cred.uid == uid,
                ErrorCode::Unauthorized, "helper client credentials mismatch");
#endif
        try {
            Bytes frame;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (!channel.read(frame)) {
                require(std::chrono::steady_clock::now() < deadline, ErrorCode::System,
                        "helper request timeout");
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            auto request = detail::decode(frame);
            auto nic = detail::createNative(request,
#ifdef _WIN32
                                            std::filesystem::absolute(argv[3])
#else
                                            {}
#endif
            );
            channel.write(Bytes{3});
            for (;;) {
                for (unsigned i = 0; i < 32 && channel.read(frame); ++i) {
                    require(frame[0] == 2 && frame.size() > 1 && frame.size() <= request.config.mtu + 1,
                            ErrorCode::Invalid, "invalid IP frame");
                    Address source, destination;
                    require(
                        packetAddresses(std::span<const std::uint8_t>(frame).subspan(1), source,
                                        destination) &&
                            (destination == request.local.ipv4 || destination == request.local.ipv6) &&
                            (request.config.ipv4.contains(source) || request.config.ipv6.contains(source)),
                        ErrorCode::Unauthorized, "helper refused an IP packet outside its VPN boundary");
                    require(nic->write(std::span<const std::uint8_t>(frame).subspan(1)), ErrorCode::Congested,
                            "TUN write failed");
                }
                for (unsigned i = 0; i < 32 && nic->read(frame); ++i) {
                    Address source, destination;
                    if (!packetAddresses(frame, source, destination) ||
                        (source != request.local.ipv4 && source != request.local.ipv6) ||
                        (!request.config.ipv4.contains(destination) &&
                         !request.config.ipv6.contains(destination)))
                        continue;
                    frame.insert(frame.begin(), 2);
                    channel.write(frame);
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        } catch (const Error &e) {
            if (e.code != ErrorCode::Closed) {
                try {
                    Bytes frame{4};
                    auto text = std::string(e.what());
                    frame.insert(frame.end(), text.begin(), text.end());
                    channel.write(frame);
                } catch (...) {
                }
                throw;
            }
        }
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "CyPVPN helper: " << e.what() << '\n';
        return 1;
    }
}
