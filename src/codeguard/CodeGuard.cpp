#include "lulz/codeguard/CodeGuard.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>

namespace lulz::codeguard {
namespace {

constexpr std::array<std::uint32_t, 64> kRoundConstants{
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

constexpr std::uint32_t rotateRight(std::uint32_t value, unsigned count) {
    return (value >> count) | (value << (32u - count));
}

class Sha256 {
public:
    void update(const unsigned char* data, std::size_t length) {
        totalBytes_ += length;
        while (length != 0) {
            const auto take = std::min(length, block_.size() - used_);
            std::copy_n(data, take, block_.data() + used_);
            used_ += take;
            data += take;
            length -= take;
            if (used_ == block_.size()) {
                transform(block_.data());
                used_ = 0;
            }
        }
    }

    std::string finish() {
        const std::uint64_t bitLength = static_cast<std::uint64_t>(totalBytes_) * 8u;
        block_[used_++] = 0x80;
        if (used_ > 56) {
            std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.end(), 0);
            transform(block_.data());
            used_ = 0;
        }
        std::fill(block_.begin() + static_cast<std::ptrdiff_t>(used_), block_.begin() + 56, 0);
        for (unsigned i = 0; i < 8; ++i)
            block_[63 - i] = static_cast<unsigned char>(bitLength >> (i * 8));
        transform(block_.data());

        std::ostringstream out;
        out << std::hex << std::setfill('0');
        for (const auto word : state_) out << std::setw(8) << word;
        return out.str();
    }

private:
    void transform(const unsigned char* block) {
        std::array<std::uint32_t, 64> words{};
        for (unsigned i = 0; i < 16; ++i) {
            const auto offset = i * 4;
            words[i] = (std::uint32_t(block[offset]) << 24) |
                       (std::uint32_t(block[offset + 1]) << 16) |
                       (std::uint32_t(block[offset + 2]) << 8) |
                       std::uint32_t(block[offset + 3]);
        }
        for (unsigned i = 16; i < 64; ++i) {
            const auto s0 = rotateRight(words[i - 15], 7) ^
                            rotateRight(words[i - 15], 18) ^ (words[i - 15] >> 3);
            const auto s1 = rotateRight(words[i - 2], 17) ^
                            rotateRight(words[i - 2], 19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16] + s0 + words[i - 7] + s1;
        }

        auto a = state_[0]; auto b = state_[1]; auto c = state_[2]; auto d = state_[3];
        auto e = state_[4]; auto f = state_[5]; auto g = state_[6]; auto h = state_[7];
        for (unsigned i = 0; i < 64; ++i) {
            const auto sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
            const auto choice = (e & f) ^ (~e & g);
            const auto temp1 = h + sum1 + choice + kRoundConstants[i] + words[i];
            const auto sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
            const auto majority = (a & b) ^ (a & c) ^ (b & c);
            const auto temp2 = sum0 + majority;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    std::array<unsigned char, 64> block_{};
    std::size_t used_ = 0;
    std::size_t totalBytes_ = 0;
};

std::string hexEncode(const std::string& value) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size() * 2);
    for (const unsigned char ch : value) {
        out.push_back(digits[ch >> 4]);
        out.push_back(digits[ch & 0x0f]);
    }
    return out;
}

bool hexDecode(const std::string& value, std::string& out) {
    if (value.empty() || value.size() % 2 != 0) return false;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(value.size() / 2);
    for (std::size_t i = 0; i < value.size(); i += 2) {
        const int high = nibble(value[i]);
        const int low = nibble(value[i + 1]);
        if (high < 0 || low < 0) return false;
        out.push_back(static_cast<char>((high << 4) | low));
    }
    return true;
}

bool safeRelativePath(const std::string& value) {
    if (value.empty()) return false;
    const std::filesystem::path path(value);
    if (path.is_absolute() || path.has_root_name() || path.has_root_directory()) return false;
    for (const auto& part : path) if (part == "..") return false;
    return path.generic_string() == value;
}

std::map<std::string, FileRecord> toMap(const Snapshot& snapshot) {
    std::map<std::string, FileRecord> result;
    for (const auto& file : snapshot.files) result.emplace(file.relativePath, file);
    return result;
}

} // namespace

std::string sha256File(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot open file for SHA-256: " + path.string());

    Sha256 hash;
    std::array<unsigned char, 64 * 1024> buffer{};
    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0) hash.update(buffer.data(), static_cast<std::size_t>(count));
    }
    if (!input.eof()) throw std::runtime_error("failed while reading file for SHA-256: " + path.string());
    return hash.finish();
}

Result<Snapshot> createSnapshot(const std::filesystem::path& projectRoot, const ScanOptions& options) {
    try {
        if (options.maxFileBytes == 0)
            return Result<Snapshot>::failure("maxFileBytes must be greater than zero");

        const auto root = std::filesystem::canonical(projectRoot);
        if (!std::filesystem::is_directory(root))
            return Result<Snapshot>::failure("project root is not a directory");

        Snapshot snapshot;
        snapshot.root = root.generic_string();

        std::filesystem::recursive_directory_iterator it(
            root);
        const std::filesystem::recursive_directory_iterator end;
        for (; it != end; ++it) {
            const auto path = it->path();
            const auto status = it->symlink_status();
            if (std::filesystem::is_symlink(status)) {
                if (it->is_directory()) it.disable_recursion_pending();
                if (options.rejectSymbolicLinks)
                    return Result<Snapshot>::failure("symbolic link rejected: " + path.string());
                continue;
            }
            if (std::filesystem::is_directory(status)) {
                const auto name = path.filename().string();
                if (options.excludedDirectories.contains(name)) it.disable_recursion_pending();
                continue;
            }
            if (!std::filesystem::is_regular_file(status)) continue;

            const auto relative = std::filesystem::relative(path, root).generic_string();
            if (!safeRelativePath(relative))
                return Result<Snapshot>::failure("unsafe relative path encountered: " + relative);

            const auto size = std::filesystem::file_size(path);
            if (size > options.maxFileBytes)
                return Result<Snapshot>::failure("file exceeds configured size limit: " + relative);
            const auto modifiedBefore = std::filesystem::last_write_time(path);
            const auto digest = sha256File(path);
            const auto sizeAfter = std::filesystem::file_size(path);
            const auto modifiedAfter = std::filesystem::last_write_time(path);
            if (size != sizeAfter || modifiedBefore != modifiedAfter)
                return Result<Snapshot>::failure("file changed while snapshot was being created: " + relative);

            snapshot.files.push_back({relative, size, digest});
        }

        std::sort(snapshot.files.begin(), snapshot.files.end(),
                  [](const FileRecord& a, const FileRecord& b) {
                      return a.relativePath < b.relativePath;
                  });
        return Result<Snapshot>::success(std::move(snapshot));
    } catch (const std::exception& error) {
        return Result<Snapshot>::failure(error.what());
    }
}

Result<void*> writeSnapshot(const Snapshot& snapshot, const std::filesystem::path& snapshotPath) {
    try {
        if (std::filesystem::exists(snapshotPath))
            return Result<void*>::failure("snapshot already exists; refusing to overwrite baseline");
        const auto backupPath = std::filesystem::path(snapshotPath.string() + ".backup");
        auto temporaryBackup = std::filesystem::path(snapshotPath.string() + ".backup.tmp");
        auto temporaryManifest = std::filesystem::path(snapshotPath.string() + ".tmp");
        if (std::filesystem::exists(backupPath) || std::filesystem::exists(temporaryBackup) ||
            std::filesystem::exists(temporaryManifest))
            return Result<void*>::failure("snapshot or backup output already exists");

        const auto parent = snapshotPath.parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent);
        std::filesystem::create_directories(temporaryBackup);

        const auto root = std::filesystem::canonical(snapshot.root);
        std::set<std::string> seen;
        for (const auto& file : snapshot.files) {
            if (!safeRelativePath(file.relativePath) || file.sha256.size() != 64 ||
                !seen.insert(file.relativePath).second) {
                std::filesystem::remove_all(temporaryBackup);
                return Result<void*>::failure("snapshot contains an invalid or duplicate file record");
            }
            const auto source = root / std::filesystem::path(file.relativePath);
            const auto sourceStatus = std::filesystem::symlink_status(source);
            if (!std::filesystem::is_regular_file(sourceStatus) ||
                std::filesystem::is_symlink(sourceStatus)) {
                std::filesystem::remove_all(temporaryBackup);
                return Result<void*>::failure("source file is missing or is a symbolic link: " + file.relativePath);
            }
            const auto destination = temporaryBackup / std::filesystem::path(file.relativePath);
            std::filesystem::create_directories(destination.parent_path());
            std::filesystem::copy_file(source, destination);
            if (std::filesystem::file_size(destination) != file.size ||
                sha256File(destination) != file.sha256) {
                std::filesystem::remove_all(temporaryBackup);
                return Result<void*>::failure("source changed or backup verification failed: " + file.relativePath);
            }
        }

        std::filesystem::rename(temporaryBackup, backupPath);
        std::ofstream output(temporaryManifest, std::ios::binary | std::ios::out);
        if (!output) {
            std::filesystem::remove_all(backupPath);
            return Result<void*>::failure("cannot create snapshot manifest");
        }

        output << "LULZ-CODEGUARD 1\n";
        output << hexEncode(snapshot.root) << '\n';
        for (const auto& file : snapshot.files)
            output << file.sha256 << ' ' << file.size << ' '
                   << hexEncode(file.relativePath) << '\n';
        output.flush();
        if (!output.good()) {
            output.close();
            std::filesystem::remove(temporaryManifest);
            std::filesystem::remove_all(backupPath);
            return Result<void*>::failure("failed writing snapshot manifest");
        }
        output.close();
        std::filesystem::rename(temporaryManifest, snapshotPath);
        return Result<void*>::success(nullptr);
    } catch (const std::exception& error) {
        return Result<void*>::failure(error.what());
    }
}

Result<Snapshot> readSnapshot(const std::filesystem::path& snapshotPath) {
    try {
        std::ifstream input(snapshotPath, std::ios::binary);
        if (!input) return Result<Snapshot>::failure("cannot open snapshot file");

        std::string line;
        if (!std::getline(input, line) || line != "LULZ-CODEGUARD 1")
            return Result<Snapshot>::failure("unsupported or invalid snapshot header");
        Snapshot snapshot;
        snapshot.backupDirectory = snapshotPath.string() + ".backup";
        if (!std::getline(input, line) || !hexDecode(line, snapshot.root))
            return Result<Snapshot>::failure("invalid snapshot root field");

        std::set<std::string> seen;
        while (std::getline(input, line)) {
            if (line.empty()) continue;
            std::istringstream row(line);
            FileRecord file;
            std::string encodedPath;
            if (!(row >> file.sha256 >> file.size >> encodedPath))
                return Result<Snapshot>::failure("malformed snapshot record");
            std::string extra;
            if (row >> extra) return Result<Snapshot>::failure("unexpected data in snapshot record");
            if (file.sha256.size() != 64 ||
                !std::all_of(file.sha256.begin(), file.sha256.end(),
                    [](unsigned char c) { return std::isxdigit(c) != 0; }) ||
                !hexDecode(encodedPath, file.relativePath) ||
                !safeRelativePath(file.relativePath) ||
                !seen.insert(file.relativePath).second)
                return Result<Snapshot>::failure("invalid or duplicate snapshot record");
            snapshot.files.push_back(std::move(file));
        }
        if (!input.eof()) return Result<Snapshot>::failure("failed reading snapshot file");
        return Result<Snapshot>::success(std::move(snapshot));
    } catch (const std::exception& error) {
        return Result<Snapshot>::failure(error.what());
    }
}


Result<void*> restoreFile(
    const Snapshot& snapshot,
    const std::filesystem::path& projectRoot,
    const std::string& relativePath,
    bool overwrite) {
    try {
        const auto normalizedPath = std::filesystem::path(relativePath).generic_string();
        if (!safeRelativePath(normalizedPath))
            return Result<void*>::failure("unsafe relative path rejected");
        const auto record = std::find_if(snapshot.files.begin(), snapshot.files.end(),
            [&](const FileRecord& file) { return file.relativePath == normalizedPath; });
        if (record == snapshot.files.end())
            return Result<void*>::failure("file is not present in the selected snapshot");

        const auto backupRoot = std::filesystem::canonical(snapshot.backupDirectory);
        const auto backupFile = backupRoot / std::filesystem::path(relativePath);
        const auto backupStatus = std::filesystem::symlink_status(backupFile);
        if (!std::filesystem::is_regular_file(backupStatus) ||
            std::filesystem::is_symlink(backupStatus))
            return Result<void*>::failure("backup file is missing or is not a regular file");
        if (std::filesystem::file_size(backupFile) != record->size ||
            sha256File(backupFile) != record->sha256)
            return Result<void*>::failure("backup integrity verification failed");

        const auto root = std::filesystem::canonical(projectRoot);
        if (!std::filesystem::is_directory(root))
            return Result<void*>::failure("project root is not a directory");
        if (root.generic_string() != snapshot.root)
            return Result<void*>::failure("project root does not match snapshot root");

        const auto relative = std::filesystem::path(normalizedPath);
        auto parent = root;
        for (auto it = relative.begin(); it != relative.end(); ++it) {
            auto next = it;
            ++next;
            if (next == relative.end()) break;
            parent /= *it;
            if (std::filesystem::exists(parent)) {
                const auto status = std::filesystem::symlink_status(parent);
                if (std::filesystem::is_symlink(status) || !std::filesystem::is_directory(status))
                    return Result<void*>::failure("unsafe parent directory in restore path");
            } else {
                std::filesystem::create_directory(parent);
            }
        }

        const auto target = root / relative;
        if (std::filesystem::exists(target)) {
            const auto status = std::filesystem::symlink_status(target);
            if (std::filesystem::is_symlink(status))
                return Result<void*>::failure("refusing to overwrite a symbolic link");
            if (!overwrite)
                return Result<void*>::failure("target already exists; pass overwrite=true to replace it");
        }

        auto temporary = target;
        temporary += ".codeguard.tmp";
        if (std::filesystem::exists(temporary))
            return Result<void*>::failure("restore temporary file already exists");
        std::filesystem::copy_file(backupFile, temporary);
        if (sha256File(temporary) != record->sha256) {
            std::filesystem::remove(temporary);
            return Result<void*>::failure("restored temporary file failed integrity verification");
        }
        if (overwrite && std::filesystem::exists(target)) std::filesystem::remove(target);
        std::filesystem::rename(temporary, target);
        return Result<void*>::success(nullptr);
    } catch (const std::exception& error) {
        return Result<void*>::failure(error.what());
    }
}

ChangeSet compareSnapshots(const Snapshot& baseline, const Snapshot& current) {
    ChangeSet result;
    const auto before = toMap(baseline);
    const auto after = toMap(current);

    for (const auto& [path, oldFile] : before) {
        const auto found = after.find(path);
        if (found == after.end()) {
            result.changes.push_back({ChangeKind::Deleted, path, oldFile.sha256, {}});
        } else if (oldFile.sha256 != found->second.sha256 || oldFile.size != found->second.size) {
            result.changes.push_back({ChangeKind::Modified, path, oldFile.sha256, found->second.sha256});
        }
    }
    for (const auto& [path, newFile] : after) {
        if (!before.contains(path))
            result.changes.push_back({ChangeKind::Added, path, {}, newFile.sha256});
    }
    return result;
}

ChangeSet validateChanges(
    const Snapshot& baseline,
    const Snapshot& current,
    const ValidationOptions& options) {
    auto result = compareSnapshots(baseline, current);
    if (baseline.root != current.root) {
        result.blocked.push_back("PROJECT ROOT MISMATCH: baseline and current scans refer to different roots");
        return result;
    }
    for (const auto& change : result.changes) {
        if (change.kind == ChangeKind::Modified) {
            const bool approved = options.approvedModifiedPaths.contains(change.relativePath);
            (approved ? result.allowed : result.blocked).push_back(
                (approved ? "MODIFIED: " : "UNAPPROVED MODIFICATION: ") + change.relativePath);
        } else if (change.kind == ChangeKind::Deleted) {
            const bool approved = options.approvedDeletedPaths.contains(change.relativePath);
            (approved ? result.allowed : result.blocked).push_back(
                (approved ? "DELETED (approved): " : "BLOCKED DELETION: ") + change.relativePath);
        } else if (options.blockAddedFiles) {
            result.blocked.push_back("UNAPPROVED NEW FILE: " + change.relativePath);
        } else {
            result.allowed.push_back("NEW FILE: " + change.relativePath);
        }
    }
    return result;
}

} // namespace lulz::codeguard
