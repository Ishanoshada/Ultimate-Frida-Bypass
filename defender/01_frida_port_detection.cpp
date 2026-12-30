// 01_frida_port_detection.cpp
//
// DEFENDER PERSPECTIVE: Detecting a Frida server listening on localhost.
//
// What the bypass script does (see main.js Part 0):
//   - Hooks java.net.ServerSocket / Socket constructors and connect().
//   - Redirects ports 27042-27050 to port 0 or a dummy port (12345).
//   - Redirects native connect() calls to those ports.
//
// Why that bypass works:
//   - It changes what the *app process* sees through Java/libc APIs.
//
// How a defender detects it anyway:
//   - The kernel socket table in /proc/net/tcp and /proc/net/tcp6 is owned by
//     the kernel, not by the app. A listening frida-server on 0.0.0.0:27042 or
//     127.0.0.1:27042 appears there regardless of Java hooks.
//   - Read it through direct syscalls so libc open/read hooks cannot rewrite it.
//   - Cross-check with /proc/net/unix (Frida also uses abstract unix sockets)
//     and with process/thread/memory checks from the other files.
//
// Limitations:
//   - A server started on a non-standard port (e.g. 9999, as in the README)
//     will not match this port list. Consider behavioral signals instead of
//     only hard-coded ports.
//   - Frida Gadget injected into the APK has no listening port at all.
//   - Client-side checks are best-effort; use Play Integrity + server-side
//     attestation for stronger assurance.

#include "defender_common.hpp"

#include <cstdlib>
#include <set>
#include <string>

namespace defender {

namespace {

constexpr int kFridaDefaultPorts[] = {27042, 27043, 27044, 27045,
                                      27046, 27047, 27048, 27049, 27050};

// Parse /proc/net/tcp or /proc/net/tcp6.
// Format: "sl local_address rem_address st ..."
// local_address is HEXIP:HEXPORT, st == 0A means TCP_LISTEN.
bool collect_listening_ports(const char* table_path, std::set<int>& ports) {
    std::string content;
    if (!read_file(table_path, content, 512 * 1024)) return false;

    const auto lines = split_lines(content);
    for (std::size_t i = 1; i < lines.size(); ++i) {  // skip header
        const auto cols = split_ws(lines[i]);
        if (cols.size() < 4) continue;
        if (cols[3] != "0A") continue;  // TCP_LISTEN

        const std::string& local = cols[1];
        const std::size_t colon = local.rfind(':');
        if (colon == std::string::npos) continue;

        const std::string port_hex = local.substr(colon + 1);
        char* end = nullptr;
        const unsigned long value = std::strtoul(port_hex.c_str(), &end, 16);
        if (end == port_hex.c_str() || *end != '\0') continue;
        if (value > 0 && value <= 65535) ports.insert(static_cast<int>(value));
    }
    return true;
}

}  // namespace

CheckResult detect_frida_ports() {
    std::set<int> listening;
    const bool ok4 = collect_listening_ports("/proc/net/tcp", listening);
    const bool ok6 = collect_listening_ports("/proc/net/tcp6", listening);

    if (!ok4 && !ok6) {
        // Hardened kernels or restrictive seccomp may hide /proc/net/*.
        return clean_result("frida_ports", "could not read /proc/net/tcp*");
    }

    std::string found;
    for (int port : kFridaDefaultPorts) {
        if (listening.count(port)) {
            if (!found.empty()) found += ", ";
            found += std::to_string(port);
        }
    }

    if (!found.empty()) {
        detail::log_impl("listening Frida default port(s): %s", found.c_str());
        return hit_result("frida_ports", Severity::High,
                          "listening TCP port(s) in Frida default range: " + found);
    }

    return clean_result("frida_ports",
                        "no listening socket in 27042-27050 (count=" +
                            std::to_string(listening.size()) + ")");
}

}  // namespace defender
