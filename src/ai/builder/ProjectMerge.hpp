#pragma once
#include <filesystem>
#include <string>
#include <vector>
namespace lulz::ai::builder {
struct ProjectMergeReport {
    bool success = false;
    std::filesystem::path projectDirectory;
    std::filesystem::path backupDirectory;
    std::vector<std::filesystem::path> addedFiles;
    std::vector<std::filesystem::path> updatedFiles;
    std::string error;
};
// Applies only paths listed in JSON. Untouched project files are retained.
// Every overwritten file is copied to backupDirectory before replacement.
class ProjectMerge {
public:
    ProjectMergeReport mergeFromJsonFile(const std::filesystem::path&, const std::filesystem::path&) const;
    ProjectMergeReport mergeFromJson(const std::string&, const std::filesystem::path&) const;
};
}
