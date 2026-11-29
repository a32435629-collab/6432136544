#include "formats/jvm/ClassParser.hpp"

#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace lulz::jvm {
namespace {

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}
    bool u1(std::uint8_t& v) { if (!fits(1)) return false; v=data_[pos_++]; return true; }
    bool u2(std::uint16_t& v) { if (!fits(2)) return false; v=(std::uint16_t(data_[pos_])<<8)|data_[pos_+1]; pos_+=2; return true; }
    bool u4(std::uint32_t& v) { if (!fits(4)) return false; v=(std::uint32_t(data_[pos_])<<24)|(std::uint32_t(data_[pos_+1])<<16)|(std::uint32_t(data_[pos_+2])<<8)|data_[pos_+3]; pos_+=4; return true; }
    bool skip(std::uint64_t n) { if (n > data_.size()-pos_) return false; pos_+=static_cast<std::size_t>(n); return true; }
    bool bytes(std::uint32_t n, std::string& out) { if (!fits(n)) return false; out.assign(reinterpret_cast<const char*>(data_.data()+pos_), n); pos_+=n; return true; }
private:
    bool fits(std::size_t n) const { return pos_<=data_.size() && n<=data_.size()-pos_; }
    std::span<const std::uint8_t> data_;
    std::size_t pos_=0;
};

struct CpEntry { std::uint8_t tag=0; std::string text; std::uint16_t a=0; };

} // namespace

Result<ClassFile> parse(std::span<const std::uint8_t> bytes) {
    Reader r(bytes);
    std::uint32_t magic=0;
    if (!r.u4(magic) || magic != 0xCAFEBABEu)
        return Result<ClassFile>::failure("Invalid Java classfile magic (expected CAFEBABE)");

    ClassFile out;
    if (!r.u2(out.minorVersion) || !r.u2(out.majorVersion))
        return Result<ClassFile>::failure("Truncated classfile version");
    if (out.majorVersion < 45 || out.majorVersion > 100)
        return Result<ClassFile>::failure("Unsupported or invalid classfile major version");

    if (!r.u2(out.constantPoolCount) || out.constantPoolCount == 0)
        return Result<ClassFile>::failure("Invalid constant_pool_count");
    std::vector<CpEntry> cp(out.constantPoolCount);
    for (std::uint32_t i=1; i<out.constantPoolCount; ++i) {
        std::uint8_t tag=0;
        if (!r.u1(tag)) return Result<ClassFile>::failure("Truncated constant pool");
        cp[i].tag=tag;
        std::uint16_t a=0,b=0;
        std::uint32_t wide=0;
        switch(tag) {
        case 1: {
            if (!r.u2(a) || !r.bytes(a,cp[i].text)) return Result<ClassFile>::failure("Truncated CONSTANT_Utf8");
            break;
        }
        case 3: case 4:
            if (!r.u4(wide)) return Result<ClassFile>::failure("Truncated numeric constant");
            break;
        case 5: case 6:
            if (!r.u4(wide) || !r.u4(wide) || i+1>=out.constantPoolCount)
                return Result<ClassFile>::failure("Invalid long/double constant");
            ++i;
            break;
        case 7: case 8: case 16: case 19: case 20:
            if (!r.u2(cp[i].a)) return Result<ClassFile>::failure("Truncated constant pool reference");
            break;
        case 9: case 10: case 11: case 12: case 17: case 18:
            if (!r.u2(a) || !r.u2(b)) return Result<ClassFile>::failure("Truncated constant pool pair");
            cp[i].a=a;
            break;
        case 15: {
            std::uint8_t kind=0;
            if (!r.u1(kind) || !r.u2(cp[i].a)) return Result<ClassFile>::failure("Truncated method handle");
            break;
        }
        default:
            return Result<ClassFile>::failure("Unknown constant pool tag " + std::to_string(tag));
        }
    }

    auto utf8=[&](std::uint16_t index)->std::string {
        return index<cp.size() && cp[index].tag==1 ? cp[index].text : std::string{};
    };
    auto className=[&](std::uint16_t index)->std::string {
        return index<cp.size() && cp[index].tag==7 ? utf8(cp[index].a) : std::string{};
    };

    std::uint16_t thisClass=0, superClass=0, count=0;
    if (!r.u2(out.accessFlags) || !r.u2(thisClass) || !r.u2(superClass) || !r.u2(count))
        return Result<ClassFile>::failure("Truncated class declaration");
    out.name=className(thisClass);
    out.superName=superClass ? className(superClass) : std::string{};
    if (out.name.empty() || (superClass && out.superName.empty()))
        return Result<ClassFile>::failure("Invalid this_class or super_class constant pool index");

    out.interfaces.reserve(count);
    for (std::uint16_t i=0;i<count;++i) {
        std::uint16_t index=0;
        if (!r.u2(index)) return Result<ClassFile>::failure("Truncated interfaces table");
        auto name=className(index);
        if (name.empty()) return Result<ClassFile>::failure("Invalid interface class index");
        out.interfaces.push_back(std::move(name));
    }

    auto readMembers=[&](std::vector<Member>& members)->bool {
        std::uint16_t n=0;
        if (!r.u2(n)) return false;
        members.reserve(n);
        for (std::uint16_t i=0;i<n;++i) {
            Member m; std::uint16_t name=0,desc=0;
            if (!r.u2(m.accessFlags) || !r.u2(name) || !r.u2(desc) || !r.u2(m.attributeCount)) return false;
            m.name=utf8(name); m.descriptor=utf8(desc);
            if (m.name.empty() || m.descriptor.empty()) return false;
            for (std::uint16_t a=0;a<m.attributeCount;++a) {
                std::uint16_t attrName=0; std::uint32_t length=0;
                if (!r.u2(attrName) || utf8(attrName).empty() || !r.u4(length) || !r.skip(length)) return false;
            }
            members.push_back(std::move(m));
        }
        return true;
    };
    if (!readMembers(out.fields)) return Result<ClassFile>::failure("Malformed or truncated fields table");
    if (!readMembers(out.methods)) return Result<ClassFile>::failure("Malformed or truncated methods table");
    if (!r.u2(out.classAttributeCount)) return Result<ClassFile>::failure("Missing class attributes count");
    for (std::uint16_t i=0;i<out.classAttributeCount;++i) {
        std::uint16_t name=0; std::uint32_t length=0;
        if (!r.u2(name) || utf8(name).empty() || !r.u4(length) || !r.skip(length))
            return Result<ClassFile>::failure("Malformed or truncated class attribute");
    }
    return Result<ClassFile>::success(std::move(out));
}

} // namespace lulz::jvm
