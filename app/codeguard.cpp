#include "lulz/codeguard/CodeGuard.hpp"

#include <iostream>
#include <string>

namespace {
void printUsage() {
    std::cout
        << "LULZ CodeGuard 0.9.1\n"
        << "Usage:\n"
        << "  lulz_codeguard snapshot <project-root> <snapshot-file>\n"
        << "  lulz_codeguard check <project-root> <snapshot-file> [--allow-modified <path>] [--allow-deleted <path>]\n";
}
}

int main(int argc, char** argv) {
    using namespace lulz::codeguard;
    if (argc < 2) {
        printUsage();
        return 1;
    }

    const std::string command = argv[1];
    if (command == "snapshot") {
        if (argc != 4) {
            printUsage();
            return 1;
        }
        const auto snapshot = createSnapshot(argv[2]);
        if (!snapshot) {
            std::cerr << "[ERROR] " << snapshot.error() << '\n';
            return 2;
        }
        const auto written = writeSnapshot(snapshot.value(), argv[3]);
        if (!written) {
            std::cerr << "[ERROR] " << written.error() << '\n';
            return 2;
        }
        std::cout << "[OK] Baseline saved: " << snapshot.value().files.size()
                  << " files\n";
        std::cout << "[OK] Snapshot: " << argv[3] << '\n';
        return 0;
    }

    if (command == "check") {
        if (argc < 4) {
            printUsage();
            return 1;
        }
        ValidationOptions options;
        for (int i = 4; i < argc; ++i) {
            const std::string flag = argv[i];
            if ((flag == "--allow-modified" || flag == "--allow-deleted") && i + 1 < argc) {
                const std::string path = argv[++i];
                (flag == "--allow-modified"
                    ? options.approvedModifiedPaths
                    : options.approvedDeletedPaths).insert(path);
            } else {
                std::cerr << "[ERROR] Unknown or incomplete option: " << flag << '\n';
                return 1;
            }
        }

        const auto baseline = readSnapshot(argv[3]);
        if (!baseline) {
            std::cerr << "[ERROR] " << baseline.error() << '\n';
            return 2;
        }
        const auto current = createSnapshot(argv[2]);
        if (!current) {
            std::cerr << "[ERROR] " << current.error() << '\n';
            return 2;
        }

        const auto report = validateChanges(baseline.value(), current.value(), options);
        for (const auto& item : report.allowed) std::cout << "[ALLOW] " << item << '\n';
        for (const auto& item : report.blocked) std::cout << "[BLOCK] " << item << '\n';
        std::cout << "Changes: " << report.changes.size()
                  << ", blocked: " << report.blocked.size() << '\n';
        return report.safe() ? 0 : 3;
    }

    printUsage();
    return 1;
}
