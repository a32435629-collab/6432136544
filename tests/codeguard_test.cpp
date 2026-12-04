#include "lulz/codeguard/CodeGuard.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <string>

namespace {
void writeText(const std::filesystem::path& path, const std::string& text) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
    assert(output.good());
}
}

int main() {
    using namespace lulz::codeguard;
    namespace fs = std::filesystem;

    const auto root = fs::temp_directory_path() / "lulz_codeguard_test";
    fs::remove_all(root);
    fs::create_directories(root);
    writeText(root / "src" / "main.cpp", "int main() { return 0; }\n");
    writeText(root / "README.md", "baseline\n");

    // SHA-256 known-answer test.
    writeText(root / "abc.txt", "abc");
    assert(sha256File(root / "abc.txt") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    fs::remove(root / "abc.txt");

    const auto baseline = createSnapshot(root);
    assert(baseline && baseline.value().files.size() == 2);

    const auto snapshotPath = root.parent_path() / "lulz_codeguard_test.lzg";
    fs::remove(snapshotPath);
    fs::remove_all(snapshotPath.string() + ".backup");
    fs::remove(snapshotPath.string() + ".backup.tmp");
    fs::remove(snapshotPath.string() + ".tmp");
    const auto saved = writeSnapshot(baseline.value(), snapshotPath);
    assert(saved);
    assert(!writeSnapshot(baseline.value(), snapshotPath)); // immutable baseline

    const auto loaded = readSnapshot(snapshotPath);
    assert(loaded && loaded.value().files.size() == 2);

    writeText(root / "src" / "main.cpp", "int main() { return 1; }\n");
    fs::remove(root / "README.md");
    writeText(root / "src" / "new.cpp", "void added() {}\n");

    const auto current = createSnapshot(root);
    assert(current && current.value().files.size() == 2);
    const auto changes = compareSnapshots(loaded.value(), current.value());
    assert(changes.changes.size() == 3);

    const auto restoredModifiedWithoutForce =
        restoreFile(loaded.value(), root, "src/main.cpp");
    assert(!restoredModifiedWithoutForce);
    const auto restoredModified =
        restoreFile(loaded.value(), root, "src/main.cpp", true);
    assert(restoredModified);
    const auto restoredDeleted =
        restoreFile(loaded.value(), root, "README.md");
    assert(restoredDeleted);
    assert(sha256File(root / "src" / "main.cpp") ==
           sha256File(fs::path(loaded.value().backupDirectory) / "src" / "main.cpp"));
    assert(sha256File(root / "README.md") ==
           sha256File(fs::path(loaded.value().backupDirectory) / "README.md"));

    const auto blocked = validateChanges(loaded.value(), current.value());
    assert(!blocked.safe());
    assert(blocked.blocked.size() == 2); // modification and deletion
    assert(blocked.allowed.size() == 1); // additive change is preserved

    ValidationOptions approved;
    approved.approvedModifiedPaths.insert("src/main.cpp");
    approved.approvedDeletedPaths.insert("README.md");
    const auto accepted = validateChanges(loaded.value(), current.value(), approved);
    assert(accepted.safe());
    assert(accepted.allowed.size() == 3);

    ValidationOptions strictAdditions;
    strictAdditions.blockAddedFiles = true;
    const auto strict = validateChanges(loaded.value(), current.value(), strictAdditions);
    assert(strict.blocked.size() == 3);

    auto wrongRoot = current.value();
    wrongRoot.root += "_different";
    const auto mismatched = validateChanges(loaded.value(), wrongRoot);
    assert(!mismatched.safe());
    assert(mismatched.blocked[0].find("PROJECT ROOT MISMATCH") != std::string::npos);

    // Corrupted manifests must fail closed.
    const auto corruptPath = root.parent_path() / "lulz_codeguard_corrupt.lzg";
    {
        std::ofstream output(corruptPath, std::ios::binary | std::ios::trunc);
        output << "not a CodeGuard manifest\n";
    }
    assert(!readSnapshot(corruptPath));

    fs::remove_all(root);
    fs::remove(snapshotPath);
    fs::remove_all(snapshotPath.string() + ".backup");
    fs::remove(corruptPath);
    return 0;
}
