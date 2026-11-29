#pragma once

#include "lulz/core/Result.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace lulz::jvm {

struct Instruction {
    std::uint32_t offset = 0;
    std::uint8_t opcode = 0;
    std::string mnemonic;
    std::string operand;
    std::vector<std::int32_t> branchTargets;
    std::string referencedMember;
};

struct ExceptionHandler {
    std::uint16_t startPc = 0;
    std::uint16_t endPc = 0;
    std::uint16_t handlerPc = 0;
    std::string catchType;
};

struct Code {
    std::uint16_t maxStack = 0;
    std::uint16_t maxLocals = 0;
    std::uint32_t codeLength = 0;
    std::vector<std::uint8_t> bytes;
    std::vector<Instruction> instructions;
    std::vector<ExceptionHandler> exceptionHandlers;
    std::uint16_t attributeCount = 0;
};

struct Member {
    std::uint16_t accessFlags = 0;
    std::string name;
    std::string descriptor;
    std::uint16_t attributeCount = 0;
    bool hasCode = false;
    Code code;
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
