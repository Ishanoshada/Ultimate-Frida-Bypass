// 18_native_property_integrity.cpp
//
// DEFENDER PERSPECTIVE: Cross-checking native properties against kernel /
// filesystem sources to detect spoofing.
//
// What main.js does (Parts 3 and 15):
//   - Hooks android.os.SystemProperties.get(String) and Java System.getProperty
//     for a small set of keys.
//   - Spoofs Build.* static fields for emulator detection.
//
// Why that bypass is limited:
//   - It only affects Java APIs; native property reads and build.prop files
//     remain independent sources.
//   - Comparing property keys across sources reveals spoofed values when only
//     one path is hooked.
//
// How a defender detects it:
//   - Read properties via native __system_property_get.
//   - Read raw *_build.prop files and /proc/cmdline androidboot.* values via
//     direct syscalls, then compare consistent keys.
//   - Flag mismatches (e.g. ro.build.fingerprint spoofed to Samsung while
//     /system/build.prop says generic emulator).
//
// Limitations:
//   - Some properties are not present in build.prop or are set by init/vendor;
//     only compare keys that are found in at least one source.
//   - An attacker with native hooking can hook both paths; combine with
//     server-side attestation.

#include "defender_common.hpp"

#include <map>
#include <string>
#include <vector>

namespace defender {

namespace {

const char* const kBuildPropFiles[] = {
    "/system/build.prop",
    "/vendor/build.prop",
    "/system/vendor/build.prop",
    "/product/build.prop",
    "/odm/etc/build.prop",
    "/odm/build.prop",
    "/system_ext/build.prop",
};

const char* const kKeys[] = {
    "ro.build.fingerprint", "ro.product.model", "ro.product.brand",
    "ro.product.device", "ro.hardware", "ro.build.type", "ro.build.tags",
    "ro.debuggable", "ro.secure", "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked", "ro.build.version.release",
};

std::string trim_spaces(const std::string& s) {
    std::size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' ||
                     s[b - 1] == '\r' || s[b - 1] == '\n')) {
        --b;
    }
    return s.substr(a, b - a);
}

void parse_build_prop(const std::string& content,
                      std::map<std::string, std::string>& props) {
    for (const std::string& line : split_lines(content)) {
        std::string l = trim_spaces(line);
        if (l.empty() || l[0] == '#') continue;
        std::size_t eq = l.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim_spaces(l.substr(0, eq));
        std::string value = trim_spaces(l.substr(eq + 1));
        if (!key.empty() && props.find(key) == props.end()) {
            props[key] = value;
        }
    }
}

std::map<std::string, std::string> parse_cmdline_androidboot(const std::string& content) {
    std::map<std::string, std::string> props;
    // /proc/cmdline tokens: key=value. Convert androidboot.foo -> ro.boot.foo.
    for (const std::string& token : split_ws(content)) {
        std::size_t eq = token.find('=');
        if (eq == std::string::npos) continue;
        std::string key = token.substr(0, eq);
        std::string value = token.substr(eq + 1);
        if (key.rfind("androidboot.", 0) == 0) {
            key = "ro.boot." + key.substr(11);
            props[key] = value;
        } else if (key.rfind("androidboot", 0) == 0 && key.size() > 10 && key[10] == '.') {
            key = "ro.boot." + key.substr(11);
            props[key] = value;
        }
    }
    return props;
}

}  // namespace

CheckResult detect_property_integrity() {
    std::map<std::string, std::string> file_props;
    int files_read = 0;
    for (const char* path : kBuildPropFiles) {
        std::string content;
        if (read_file(path, content, 512 * 1024)) {
            ++files_read;
            parse_build_prop(content, file_props);
        }
    }

    std::map<std::string, std::string> boot_props;
    std::string cmdline;
    if (read_file("/proc/cmdline", cmdline, 16 * 1024)) {
        boot_props = parse_cmdline_androidboot(cmdline);
    }

    std::string mismatches;
    int mismatch_count = 0;

    auto record = [&](const std::string& key, const std::string& native_value,
                      const std::string& other_value, const char* source) {
        if (!mismatches.empty()) mismatches += "; ";
        mismatches += key + " native=" + native_value + " " + source + "=" + other_value;
        ++mismatch_count;
    };

    for (const char* key_c : kKeys) {
        const std::string key(key_c);
        const std::string native_value = android_property(key_c);

        auto it_file = file_props.find(key);
        if (it_file != file_props.end() && !native_value.empty() &&
            it_file->second != native_value) {
            record(key, native_value, it_file->second, "build.prop");
        }

        auto it_boot = boot_props.find(key);
        if (it_boot != boot_props.end() && !native_value.empty() &&
            it_boot->second != native_value) {
            record(key, native_value, it_boot->second, "cmdline");
        }
    }

    if (mismatch_count > 0) {
        detail::log_impl("property integrity mismatch(es): %s", mismatches.c_str());
        return hit_result("native_property_integrity", Severity::High,
                          std::to_string(mismatch_count) +
                              " property source mismatch(es): " + mismatches);
    }

    return clean_result("native_property_integrity",
                        "no mismatches across " + std::to_string(files_read) +
                            " build.prop file(s) and /proc/cmdline");
}

}  // namespace defender
