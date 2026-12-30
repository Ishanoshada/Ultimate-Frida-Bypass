// 05_file_and_root_detection.cpp
//
// DEFENDER PERSPECTIVE: Root / file-tampering detection.
//
// What the bypass script does (see main.js Parts 5 and 11):
//   - Hooks java.io.File.exists() and returns false for paths such as
//     /system/bin/su, /data/local/tmp/frida-server, magisk, busybox, etc.
//   - Hooks ClassLoader.loadClass() to patch classes whose names contain
//     keywords like "rootutil"/"rootchecker".
//
// Why that bypass is limited:
//   - It only intercepts the Java File API and a small path list. Direct
//     syscalls from native code (faccessat/stat/openat) bypass the hook.
//   - Root environments leave kernel-level traces (mountinfo, SELinux,
//     writable system partitions) that File.exists cannot hide.
//
// How a defender detects it:
//   - Use raw access/stat on known root artifacts and check mountinfo for
//     Magisk/KernelSU/APatch/overlay traces.
//   - Check SELinux enforcement status and build tags.
//   - Strongest control: Play Integrity / hardware-backed key attestation,
//     evaluated on the server, not just on-device heuristics.
//
// Limitations:
//   - Root hiding tools (DenyList, Zygisk modules) can hide mountinfo and
//     paths from the app.
//   - Custom ROMs may have legitimate su/debuggable builds; risk-score instead
//     of hard-blocking solely on one file.
//   - Never rely on Java PackageManager checks alone: those are hookable.

#include "defender_common.hpp"

#include <string>
#include <vector>

namespace defender {

namespace {

struct FileArtifact {
    const char* path;
    Severity severity;
};

const FileArtifact kRootFiles[] = {
    {"/system/bin/su", Severity::High},
    {"/system/xbin/su", Severity::High},
    {"/sbin/su", Severity::High},
    {"/vendor/bin/su", Severity::High},
    {"/data/adb/magisk", Severity::High},
    {"/sbin/magisk", Severity::High},
    {"/system/bin/magisk", Severity::High},
    {"/data/adb/ksu", Severity::High},
    {"/data/adb/ap", Severity::High},
    {"/system/bin/busybox", Severity::Medium},
    {"/system/xbin/busybox", Severity::Medium},
    {"/data/local/tmp/frida-server", Severity::High},
    {"/data/local/tmp/frida", Severity::High},
    {"/data/local/tmp/re.frida.server", Severity::High},
    {"/data/local/tmp/linjector", Severity::High},
    {"/data/local/tmp/hook.so", Severity::High},
};

const char* const kRootMountMarkers[] = {
    "magisk", "kernelsu", "ksu", "apatch", "riru", "zygisk", "overlay",
};

}  // namespace

CheckResult detect_root_artifacts() {
    std::string hits;
    int hit_count = 0;
    Severity max_sev = Severity::Info;

    // 1. Direct path probes (raw faccessat, not Java File.exists).
    for (const FileArtifact& artifact : kRootFiles) {
        if (raw_path_exists(artifact.path)) {
            ++hit_count;
            if (hit_count <= 6) {
                if (!hits.empty()) hits += "; ";
                hits += artifact.path;
            }
            if (static_cast<int>(artifact.severity) > static_cast<int>(max_sev)) {
                max_sev = artifact.severity;
            }
        }
    }

    // 2. Mount table inspection. Magisk/Zygisk often mount overlayfs/tmpfs in
    //    paths owned by the app or in /system; look for marker strings.
    std::string mountinfo;
    if (read_file("/proc/self/mountinfo", mountinfo, 1024 * 1024)) {
        int mount_hits = 0;
        for (const std::string& line : split_lines(mountinfo)) {
            const std::string low = to_lower(line);
            for (const char* marker : kRootMountMarkers) {
                if (low.find(marker) != std::string::npos) {
                    ++mount_hits;
                    if (mount_hits <= 3) {
                        if (!hits.empty()) hits += "; ";
                        hits += "mount:" + std::string(marker);
                    }
                    if (static_cast<int>(Severity::Medium) > static_cast<int>(max_sev)) {
                        max_sev = Severity::Medium;
                    }
                    break;
                }
            }
        }
        hit_count += mount_hits;
    }

    // 3. SELinux status (best-effort; /sys/fs/selinux may be absent on
    //    production devices depending on kernel config).
    std::string selinux;
    if (read_file("/sys/fs/selinux/enforce", selinux, 64)) {
        if (!selinux.empty() && selinux[0] == '0') {
            ++hit_count;
            if (!hits.empty()) hits += "; ";
            hits += "selinux=permissive";
            if (static_cast<int>(Severity::High) > static_cast<int>(max_sev)) {
                max_sev = Severity::High;
            }
        }
    }

    if (hit_count > 0) {
        detail::log_impl("root artifacts found: %d (%s)", hit_count, hits.c_str());
        return hit_result("root_artifacts", max_sev,
                          std::to_string(hit_count) + " root/tamper indicator(s): " + hits);
    }

    return clean_result("root_artifacts", "no root artifacts found by native checks");
}

}  // namespace defender
