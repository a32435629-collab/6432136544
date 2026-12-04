#pragma once

#include "lulz/core/Result.hpp"

#include <cstdint>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace lulz::codeguard {

inline constexpr const char* kVersion = "0.9.1";

struct FileRecord {
    std::string relativePath;
    std::uint64_t size = 0;
    std::string sha256;
};

struct Snapshot {
    std::string root;
    std::string backupDirectory;
    std::vector<FileRecord> files;
};

struct ScanOptions {
    std::uint64_t maxFileBytes = 256ull * 1024ull * 1024ull;
    std::set<std::string> excludedDirectories{
        ".git", "build", "dist", "cmake-build-debug", "cmake-build-release",
        "out", ".vs"
    };
    bool rejectSymbolicLinks = true;
};

enum class ChangeKind {
    Added,
    Modified,
    Deleted
};

struct Change {
    ChangeKind kind{};
    std::string relativePath;
    std::string previousHash;
    std::string currentHash;
};

struct ChangeSet {
    std::vector<Change> changes;
    std::vector<std::string> blocked;
    std::vector<std::string> allowed;
    bool safe() const noexcept { return blocked.empty(); }
};

struct ValidationOptions {
    // A changed file is never silently accepted. Each modified/deleted path
    // must be explicitly approved by the caller.
    std::set<std::string> approvedModifiedPaths;
    std::set<std::string> approvedDeletedPaths;
    bool blockAddedFiles = false;
};

std::string sha256File(const std::filesystem::path& path);
Result<Snapshot> createSnapshot(
    const std::filesystem::path& projectRoot,
    const ScanOptions& options = {});
Result<void*> writeSnapshot(
    const Snapshot& snapshot,
    const std::filesystem::path& snapshotPath);
Result<Snapshot> readSnapshot(const std::filesystem::path& snapshotPath);
Result<void*> restoreFile(
    const Snapshot& snapshot,
    const std::filesystem::path& projectRoot,
    const std::string& relativePath,
    bool overwrite = false);
ChangeSet compareSnapshots(const Snapshot& baseline, const Snapshot& current);
ChangeSet validateChanges(
    const Snapshot& baseline,
    const Snapshot& current,
    const ValidationOptions& options = {});

} // namespace lulz::codeguard
