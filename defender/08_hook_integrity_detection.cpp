// 08_hook_integrity_detection.cpp
//
// DEFENDER PERSPECTIVE: Hook / code-integrity detection.
//
// What the bypass script does (see main.js Parts 0, 6, 9, 11, 13):
//   - Hooks Java framework methods and registers Java classes.
//   - Hooks libc open/read/fgets/connect and redirects sockets.
//   - Hooks Talsec/freeRASP callbacks and ClassLoader.loadClass().
//
// How a defender detects it:
//   1. Enumerate loaded ELF modules with dl_iterate_phdr and flag modules
//      loaded from suspicious locations (/data/local/tmp, memfd:, app data)
//      or with known instrumentation names (frida, xposed, lsposed, riru,
//      zygisk, substrate).
//   2. Inspect /proc/self/maps for writable+executable file-backed regions
//      and memfd executable mappings. Inline hook trampolines typically live
//      in writable/executable memory or rewrite function prologues.
//   3. Check GOT/PLT or function prologues against the on-disk ELF if you
//      need deeper integrity (see notes below; omitted for portability).
//   4. Best control: hardware-backed key attestation + Play Integrity verdict
//      checked on the server, plus native TLS pinning (file 09).
//
// Limitations:
//   - Legitimate JIT engines (ART), hot-patching systems, and some GPU drivers
//     create RWX memory. Whitelist known regions and require multiple signals.
//   - An advanced hook can patch the detection code itself. Split checks
//     across native + Java + server and never expose a single "isHooked" flag.

#include "defender_common.hpp"

#if defined(__linux__) || defined(__ANDROID__)
#include <link.h>
#endif

#include <string>
#include <vector>

namespace defender {

namespace {

#if defined(__linux__) || defined(__ANDROID__)
const char* const kSuspiciousModuleNames[] = {
    "frida", "gadget", "gum", "linjector", "xposed", "lsposed",
    "edxposed", "riru", "zygisk", "substrate", "magisk",
};

bool suspicious_module(const std::string& path) {
    if (path.empty()) return false;
    const std::string low = to_lower(path);

    for (const char* kw : kSuspiciousModuleNames) {
        if (low.find(kw) != std::string::npos) return true;
    }

    // Modules loaded from writable app/data locations are unusual for a
    // production app unless you deliberately ship a native plugin loader.
    if (low.find("/data/local/tmp/") == 0) return true;
    if (low.find("/data/user/") == 0 || low.find("/data/data/") == 0) return true;
    if (low.rfind("memfd:", 0) == 0) return true;
    return false;
}

struct PhdrScanState {
    std::string hits;
    int hit_count = 0;
    int module_count = 0;
};

int phdr_callback(struct dl_phdr_info* info, size_t /*size*/, void* data) {
    auto* state = static_cast<PhdrScanState*>(data);
    ++state->module_count;

    const std::string name = info->dlpi_name ? info->dlpi_name : "";
    if (suspicious_module(name)) {
        ++state->hit_count;
        if (state->hits.size() < 500) {
            if (!state->hits.empty()) state->hits += " | ";
            state->hits += name;
        }
        return 0;
    }

    // Check for executable segments that are also writable (rare for normal
    // shared objects and a common sign of injected trampolines).
    bool has_exec = false;
    bool has_write = false;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        if (ph.p_flags & PF_X) has_exec = true;
        if (ph.p_flags & PF_W) has_write = true;
    }
    if (has_exec && has_write && !name.empty() && name.find("[vdso]") == std::string::npos) {
        ++state->hit_count;
        if (state->hits.size() < 500) {
            if (!state->hits.empty()) state->hits += " | ";
            state->hits += "W+X:" + name;
        }
    }
    return 0;
}
#else
struct PhdrScanState {
    std::string hits;
    int hit_count = 0;
    int module_count = 0;
};
#endif

}  // namespace

CheckResult detect_hook_artifacts() {
    PhdrScanState state;
#if defined(__linux__) || defined(__ANDROID__)
    ::dl_iterate_phdr(phdr_callback, &state);
#endif

    // Secondary check: executable memfd/anonymous mappings in /proc/self/maps.
    std::string maps;
    int memfd_exec = 0;
    std::string memfd_names;
    if (read_file("/proc/self/maps", maps, 4 * 1024 * 1024)) {
        for (const std::string& line : split_lines(maps)) {
            const auto fields = split_ws(line);
            if (fields.size() < 6) continue;
            const std::string& perms = fields[1];

            // Extract the pathname (field 6 onward; may contain spaces).
            std::size_t pos = 0;
            for (int i = 0; i < 5 && pos < line.size(); ++i) {
                while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
                while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            }
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
            const std::string path = pos < line.size() ? line.substr(pos) : std::string();

            if (perms.size() >= 3 && perms[2] == 'x' &&
                path.rfind("memfd:", 0) == 0) {
                ++memfd_exec;
                if (memfd_names.size() < 200) {
                    if (!memfd_names.empty()) memfd_names += " | ";
                    memfd_names += path;
                }
            }
        }
    }

    std::string detail;
    if (state.hit_count > 0) {
        detail = std::to_string(state.hit_count) +
                 " suspicious module/mapping(s): " + state.hits;
    }
    if (memfd_exec > 0) {
        if (!detail.empty()) detail += "; ";
        detail += "executable memfd: " + memfd_names;
    }

    if (!detail.empty()) {
        detail::log_impl("hook indicators: %s", detail.c_str());
        return hit_result("hook_artifacts", Severity::High, detail);
    }

    return clean_result("hook_artifacts",
                        "scanned " + std::to_string(state.module_count) +
                            " loaded modules; no suspicious mapping");
}

}  // namespace defender
