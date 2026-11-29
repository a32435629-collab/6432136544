#pragma once

#include "lulz/core/Result.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace lulz::jvm {

struct Member {
    std::uint16_t accessFlags = 0;
    std::string name;
    std::string descriptor;
    std::uint16_t attributeCount = 0;
};

struct ClassFile {
    std::uint16_t minorVersion = 0;
    std::uint16_t majorVersion = 0;
    std::uint16_t accessFlags = 0;
    std::string name;
    std::string superName;
    std::vector<std::string> interfaces;
    std::vector<Member> fields;
    std::vector<Member> methods;
    std::uint16_t constantPoolCount = 0;
    std::uint16_t classAttributeCount = 0;
};

Result<ClassFile> parse(std::span<const std::uint8_t> bytes);

} // namespace lulz::jvm
