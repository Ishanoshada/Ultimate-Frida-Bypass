// 19_vpn_interface_detection.cpp
//
// DEFENDER PERSPECTIVE: Native VPN / tunnel interface detection.
//
// What main.js does (Part 17):
//   - Hooks android.net.NetworkInfo.isVpn() to return false.
//
// Why that bypass is limited:
//   - Java NetworkInfo hook does not remove kernel network interfaces.
//   - VPN clients create tun/tap/ppp/wg/ipsec interfaces and routes visible in
//     /proc/net/dev and /proc/net/route (subject to kernel visibility).
//
// How a defender detects it:
//   - Parse /proc/net/dev and /proc/net/route with raw syscalls and flag
//     tunnel-like interface names or a default route via such interfaces.
//   - Combine with Java ConnectivityManager checks (which may be hooked).
//
// Limitations:
//   - On Android 10+ some /proc/net files are restricted per-app network
//     namespace; handle failures as telemetry gaps.
//   - Corporate VPNs are legitimate in many apps; use risk scoring/policy.

#include "defender_common.hpp"

#include <string>
#include <vector>

namespace defender {

namespace {

const char* const kVpnPrefixes[] = {
    "tun", "tap", "ppp", "wg", "ipsec", "pptp", "l2tp", "vpn", "utun", "tailscale",
};

bool looks_like_vpn_iface(const std::string& iface) {
    const std::string low = to_lower(iface);
    for (const char* prefix : kVpnPrefixes) {
        if (low.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

std::string collect_vpn_from_dev(const std::string& content) {
    std::string hits;
    bool header_seen = false;
    for (const std::string& line : split_lines(content)) {
        if (!header_seen) {
            if (line.find('|') != std::string::npos) header_seen = true;
            continue;
        }
        std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string iface = line.substr(0, colon);
        // trim spaces
        std::size_t a = 0;
        while (a < iface.size() && (iface[a] == ' ' || iface[a] == '\t')) ++a;
        iface = iface.substr(a);
        if (looks_like_vpn_iface(iface)) {
            if (!hits.empty()) hits += ",";
            hits += iface;
        }
    }
    return hits;
}

std::string collect_vpn_from_route(const std::string& content) {
    std::string hits;
    const auto lines = split_lines(content);
    for (std::size_t i = 1; i < lines.size(); ++i) {
        const auto cols = split_ws(lines[i]);
        if (cols.size() < 8) continue;  // Iface is last column
        const std::string& iface = cols.back();
        if (looks_like_vpn_iface(iface)) {
            if (!hits.empty()) hits += ",";
            hits += iface;
        }
    }
    return hits;
}

std::string collect_vpn_from_if_inet6(const std::string& content) {
    std::string hits;
    for (const std::string& line : split_lines(content)) {
        const auto cols = split_ws(line);
        if (cols.size() < 6) continue;  // last column device name
        const std::string& iface = cols.back();
        if (looks_like_vpn_iface(iface)) {
            if (!hits.empty()) hits += ",";
            hits += iface;
        }
    }
    return hits;
}

}  // namespace

CheckResult detect_vpn_interfaces() {
    std::string hits;
    int readable_sources = 0;

    std::string dev_content;
    if (read_file("/proc/net/dev", dev_content, 256 * 1024)) {
        ++readable_sources;
        std::string h = collect_vpn_from_dev(dev_content);
        if (!h.empty()) hits += (hits.empty() ? "" : ",") + h;
    }

    std::string route_content;
    if (read_file("/proc/net/route", route_content, 256 * 1024)) {
        ++readable_sources;
        std::string h = collect_vpn_from_route(route_content);
        if (!h.empty() && hits.find(h) == std::string::npos) {
            hits += (hits.empty() ? "" : ",") + h;
        }
    }

    std::string route6_content;
    if (read_file("/proc/net/ipv6_route", route6_content, 256 * 1024)) {
        ++readable_sources;
        for (const std::string& line : split_lines(route6_content)) {
            const auto cols = split_ws(line);
            if (!cols.empty() && looks_like_vpn_iface(cols.back())) {
                if (!hits.empty()) hits += ",";
                hits += cols.back();
            }
        }
    }

    std::string if6_content;
    if (read_file("/proc/net/if_inet6", if6_content, 256 * 1024)) {
        ++readable_sources;
        std::string h = collect_vpn_from_if_inet6(if6_content);
        if (!h.empty() && hits.find(h) == std::string::npos) {
            hits += (hits.empty() ? "" : ",") + h;
        }
    }

    // Deduplicate hit list.
    std::string unique_hits;
    const auto hit_parts = split_ws([&]() {
        std::string tmp = hits;
        for (char& c : tmp) if (c == ',') c = ' ';
        return tmp;
    }());
    for (const std::string& part : hit_parts) {
        if (unique_hits.find(part) == std::string::npos) {
            if (!unique_hits.empty()) unique_hits += ",";
            unique_hits += part;
        }
    }

    if (!unique_hits.empty()) {
        detail::log_impl("VPN-like interface(s): %s", unique_hits.c_str());
        return hit_result("vpn_interfaces", Severity::Medium,
                          "VPN/tunnel interface(s) visible in /proc/net: " + unique_hits);
    }

    if (readable_sources == 0) {
        return clean_result("vpn_interfaces", "could not read /proc/net interface tables");
    }
    return clean_result("vpn_interfaces",
                        "checked " + std::to_string(readable_sources) +
                            " /proc/net source(s); no VPN-like interfaces");
}

}  // namespace defender
