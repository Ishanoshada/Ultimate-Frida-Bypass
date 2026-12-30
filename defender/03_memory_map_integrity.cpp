// 03_memory_map_integrity.cpp
//
// DEFENDER PERSPECTIVE: Detecting instrumentation loaded in memory.
//
// What the bypass script does (see main.js Part 13):
//   - Hooks openat/open/read/fopen/fgets and replaces keywords such as
//     "frida", "gum-js-loop", "linjector", "agent" in /proc/self/maps with 'x'.
//
// Why that bypass is incomplete:
//   - It only rewrites a small keyword list and only on a few libc functions.
//   - The real memory map still contains the executable regions; the app can
//     inspect memory permissions and loaded modules without printing text.
//   - Callers using pread/pread64, mmap, syscall(SYS_openat), or the linker
//     (dl_iterate_phdr) are not covered by the libc read hook.
//
// How a defender detects it:
//   - Parse /proc/self/maps via direct syscalls and look for:
//       * paths/names containing frida/gum/linjector/memfd
//       * file-backed writable+executable mappings (W+X)
//       * anonymous executable mappings that are not ART/JIT regions
//   - Cross-check with dl_iterate_phdr (file 08) and thread/process checks.
//
// Limitations:
//   - ART JIT legitimately creates anonymous executable memory; whitelisting
//     those regions is required to avoid false positives.
//   - This is a heuristic layer, not a cryptographic guarantee.

#include "defender_common.hpp"

#include <string>
#include <vector>

namespace defender {

namespace {

const char* const kMemoryArtifacts[] = {
    "frida", "gum-js-loop", "gum-js", "linjector", "re.frida",
    "frida-agent", "frida-gadget", "pool-frida",
};

bool is_art_or_jit_region(const std::string& path) {
    return path.find("[anon:dalvik") != std::string::npos ||
           path.find("[anon:art") != std::string::npos ||
           path.find("[anon:libc_malloc") != std::string::npos ||
           path.find("/apex/") != std::string::npos ||
           path.find("/system/") != std::string::npos;
}

bool is_anonymous_exec_region(const std::string& path, const std::string& perms) {
    if (perms.size() < 3) return false;
    const bool executable = perms[2] == 'x';
    if (!executable) return false;
    // Path is empty for fully anonymous mappings.
    if (!path.empty() && path[0] != '[') return false;
    if (path.empty()) return true;
    return !is_art_or_jit_region(path);
}

}  // namespace

CheckResult detect_memory_map_artifacts() {
    std::string maps;
    if (!read_file("/proc/self/maps", maps, 4 * 1024 * 1024)) {
        return clean_result("memory_map_artifacts", "could not read /proc/self/maps");
    }

    std::string artifact_hits;
    int artifact_count = 0;
    int rwx_count = 0;
    int anon_exec_count = 0;
    std::string anon_examples;

    for (const std::string& line : split_lines(maps)) {
        const auto fields = split_ws(line);
        if (fields.size() < 5) continue;

        const std::string& perms = fields[1];
        // The pathname starts at field 5 and may contain spaces.
        std::string path;
        if (fields.size() >= 6) {
            std::size_t pos = 0;
            // Skip first five whitespace-separated fields.
            for (int i = 0; i < 5 && pos < line.size(); ++i) {
                while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
                while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            }
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
            if (pos < line.size()) path = line.substr(pos);
        }

        const std::string lower_path = to_lower(path);
        for (const char* kw : kMemoryArtifacts) {
            if (lower_path.find(kw) != std::string::npos) {
                ++artifact_count;
                if (artifact_hits.size() < 300) {
                    if (!artifact_hits.empty()) artifact_hits += " | ";
                    artifact_hits += perms + " " + path;
                }
                break;
            }
        }

        if (perms.size() >= 3 && perms[0] == 'r' && perms[1] == 'w' && perms[2] == 'x') {
            ++rwx_count;
        }

        if (is_anonymous_exec_region(path, perms)) {
            ++anon_exec_count;
            if (anon_examples.size() < 200) {
                if (!anon_examples.empty()) anon_examples += " | ";
                anon_examples += perms + " " + path;
            }
        }
    }

    if (artifact_count > 0) {
        return hit_result("memory_map_artifacts", Severity::Critical,
                          std::to_string(artifact_count) +
                              " instrumentation mapping(s): " + artifact_hits);
    }

    // RWX mappings by themselves are common (JIT, some GPU drivers), so only
    // report them as a lower-severity signal combined with other suspicious data.
    if (anon_exec_count > 0 || rwx_count > 0) {
        std::string detail = "rwx_regions=" + std::to_string(rwx_count) +
                             " anonymous_exec=" + std::to_string(anon_exec_count);
        if (!anon_examples.empty()) detail += " examples: " + anon_examples;
        return hit_result("memory_map_artifacts", Severity::Low, detail);
    }

    return clean_result("memory_map_artifacts", "maps clean; no suspicious mappings");
}

}  // namespace defender
