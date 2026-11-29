#include "lulz/formats/jvm/ClassParser.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <sstream>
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
    bool take(std::uint32_t n, std::span<const std::uint8_t>& out) { if (!fits(n)) return false; out=data_.subspan(pos_,n); pos_+=n; return true; }
    std::size_t position() const { return pos_; }
    std::size_t remaining() const { return data_.size()-pos_; }
private:
    bool fits(std::size_t n) const { return pos_<=data_.size() && n<=data_.size()-pos_; }
    std::span<const std::uint8_t> data_;
    std::size_t pos_=0;
};

struct CpEntry {
    std::uint8_t tag=0;
    std::string text;
    std::uint16_t a=0;
    std::uint16_t b=0;
};

static std::int16_t s2(std::uint8_t a, std::uint8_t b) {
    return static_cast<std::int16_t>((std::uint16_t(a)<<8)|b);
}
static std::int32_t s4(std::uint8_t a,std::uint8_t b,std::uint8_t c,std::uint8_t d) {
    return static_cast<std::int32_t>((std::uint32_t(a)<<24)|(std::uint32_t(b)<<16)|(std::uint32_t(c)<<8)|d);
}

static const char* opcodeName(std::uint8_t op) {
    static const char* names[202] = {
        "nop","aconst_null","iconst_m1","iconst_0","iconst_1","iconst_2","iconst_3","iconst_4","iconst_5",
        "lconst_0","lconst_1","fconst_0","fconst_1","fconst_2","dconst_0","dconst_1",
        "bipush","sipush","ldc","ldc_w","ldc2_w","iload","lload","fload","dload","aload",
        "iload_0","iload_1","iload_2","iload_3","lload_0","lload_1","lload_2","lload_3",
        "fload_0","fload_1","fload_2","fload_3","dload_0","dload_1","dload_2","dload_3",
        "aload_0","aload_1","aload_2","aload_3","iaload","laload","faload","daload","aaload","baload","caload","saload",
        "istore","lstore","fstore","dstore","astore","istore_0","istore_1","istore_2","istore_3",
        "lstore_0","lstore_1","lstore_2","lstore_3","fstore_0","fstore_1","fstore_2","fstore_3",
        "dstore_0","dstore_1","dstore_2","dstore_3","astore_0","astore_1","astore_2","astore_3",
        "iastore","lastore","fastore","dastore","aastore","bastore","castore","sastore",
        "pop","pop2","dup","dup_x1","dup_x2","dup2","dup2_x1","dup2_x2","swap",
        "iadd","ladd","fadd","dadd","isub","lsub","fsub","dsub","imul","lmul","fmul","dmul",
        "idiv","ldiv","fdiv","ddiv","irem","lrem","frem","drem","ineg","lneg","fneg","dneg",
        "ishl","lshl","ishr","lshr","iushr","lushr","iand","land","ior","lor","ixor","lxor","iinc",
        "i2l","i2f","i2d","l2i","l2f","l2d","f2i","f2l","f2d","d2i","d2l","d2f",
        "i2b","i2c","i2s","lcmp","fcmpl","fcmpg","dcmpl","dcmpg",
        "ifeq","ifne","iflt","ifge","ifgt","ifle","if_icmpeq","if_icmpne","if_icmplt","if_icmpge",
        "if_icmpgt","if_icmple","if_acmpeq","if_acmpne","goto","jsr","ret","tableswitch","lookupswitch",
        "ireturn","lreturn","freturn","dreturn","areturn","return","getstatic","putstatic","getfield","putfield",
        "invokevirtual","invokespecial","invokestatic","invokeinterface","invokedynamic","new","newarray","anewarray",
        "arraylength","athrow","checkcast","instanceof","monitorenter","monitorexit","wide","multianewarray","ifnull","ifnonnull","goto_w","jsr_w"
    };
    return op < 202 ? names[op] : nullptr;
}

static std::string cpMemberName(std::uint16_t index, const std::vector<CpEntry>& cp,
                                const auto& utf8, const auto& className) {
    if (!index || index>=cp.size()) return {};
    const auto& ref=cp[index];
    if (ref.tag!=9 && ref.tag!=10 && ref.tag!=11) return {};
    if (!ref.a || ref.a>=cp.size() || !ref.b || ref.b>=cp.size()) return {};
    const auto& nt=cp[ref.b];
    if (nt.tag!=12) return {};
    return className(ref.a)+"."+utf8(nt.a)+utf8(nt.b);
}

static bool decodeCode(Code& code, const std::vector<CpEntry>& cp,
                       const auto& utf8, const auto& className) {
    const auto& b=code.bytes;
    std::size_t p=0;
    auto need=[&](std::size_t n){return n<=b.size()-p;};
    auto u1=[&](){return b[p++];};
    auto u2=[&](){auto v=std::uint16_t((std::uint16_t(b[p])<<8)|b[p+1]);p+=2;return v;};
    auto u4=[&](){auto v=(std::uint32_t(b[p])<<24)|(std::uint32_t(b[p+1])<<16)|(std::uint32_t(b[p+2])<<8)|b[p+3];p+=4;return v;};
    while(p<b.size()) {
        Instruction ins;
        ins.offset=static_cast<std::uint32_t>(p);
        ins.opcode=u1();
        const auto* name=opcodeName(ins.opcode);
        if(!name) return false;
        ins.mnemonic=name;
        const auto op=ins.opcode;
        auto cpOperand=[&](std::uint16_t idx) {
            ins.operand="#"+std::to_string(idx);
            auto target=cpMemberName(idx,cp,utf8,className);
            if(!target.empty()) { ins.referencedMember=target; ins.operand+=" <"+target+">"; }
        };
        if(op==0x10) { if(!need(1)) return false; ins.operand=std::to_string(static_cast<std::int8_t>(u1())); }
        else if(op==0x11) { if(!need(2)) return false; ins.operand=std::to_string(s2(u1(),u1())); }
        else if(op==0x12) { if(!need(1)) return false; cpOperand(u1()); }
        else if(op==0x13||op==0x14|| (op>=0xb2&&op<=0xb8) || op==0xbb || op==0xbd || op==0xc0 || op==0xc1) {
            if(!need(2)) return false; cpOperand(u2());
        }
        else if(op==0xb9||op==0xba) {
            if(!need(4)) return false; auto idx=u2(); cpOperand(idx); auto x=u1(); auto y=u1();
            if(op==0xb9 && y!=0) return false;
            if(op==0xba && (x!=0||y!=0)) return false;
        }
        else if(op==0xbc) { if(!need(1)) return false; ins.operand=std::to_string(u1()); }
        else if(op==0xc5) { if(!need(3)) return false; auto idx=u2(); cpOperand(idx); ins.operand+=", dimensions="+std::to_string(u1()); }
        else if(op==0x84) { if(!need(2)) return false; ins.operand=std::to_string(u1())+", "+std::to_string(static_cast<std::int8_t>(u1())); }
        else if((op>=0x99&&op<=0xa8)||op==0xc6||op==0xc7) {
            if(!need(2)) return false; auto delta=s2(u1(),u1()); ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+delta); ins.operand=std::to_string(ins.branchTargets.back());
        }
        else if(op==0xc8||op==0xc9) {
            if(!need(4)) return false; auto delta=s4(u1(),u1(),u1(),u1()); ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+delta); ins.operand=std::to_string(ins.branchTargets.back());
        }
        else if(op==0xaa) {
            while(p%4) { if(!need(1)) return false; ++p; }
            if(!need(12)) return false;
            auto def=s4(u1(),u1(),u1(),u1()), low=s4(u1(),u1(),u1(),u1()), high=s4(u1(),u1(),u1(),u1());
            if(high<low || static_cast<std::uint64_t>(high-low)>((b.size()-p)/4)) return false;
            ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+def);
            for(std::int64_t k=low;k<=high;++k) { auto d=s4(u1(),u1(),u1(),u1()); ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+d); }
            ins.operand="low="+std::to_string(low)+", high="+std::to_string(high)+", targets="+std::to_string(ins.branchTargets.size());
        }
        else if(op==0xab) {
            while(p%4) { if(!need(1)) return false; ++p; }
            if(!need(8)) return false;
            auto def=s4(u1(),u1(),u1(),u1()), pairs=s4(u1(),u1(),u1(),u1());
            if(pairs<0 || static_cast<std::uint64_t>(pairs)>(b.size()-p)/8) return false;
            ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+def);
            for(std::int32_t k=0;k<pairs;++k) { auto key=s4(u1(),u1(),u1(),u1()); auto d=s4(u1(),u1(),u1(),u1()); ins.branchTargets.push_back(static_cast<std::int32_t>(ins.offset)+d); (void)key; }
            ins.operand="pairs="+std::to_string(pairs)+", targets="+std::to_string(ins.branchTargets.size());
        }
        else if(op==0xc4) {
            if(!need(1)) return false; auto widened=u1();
            if(widened==0x84) { if(!need(4)) return false; ins.operand=std::string(opcodeName(widened))+" "+std::to_string(u2())+", "+std::to_string(s2(u1(),u1())); }
            else if((widened>=0x15&&widened<=0x19)||(widened>=0x36&&widened<=0x3a)||widened==0xa9) { if(!need(2)) return false; ins.operand=std::string(opcodeName(widened))+" "+std::to_string(u2()); }
            else return false;
        }
        else {
            std::size_t operands=0;
            if((op>=0x15&&op<=0x19)||(op>=0x36&&op<=0x3a)||op==0xa9) operands=1;
            if(!need(operands)) return false;
            if(operands) ins.operand=std::to_string(u1());
        }
        code.instructions.push_back(std::move(ins));
    }
    return p==b.size();
}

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
        case 1: if (!r.u2(a) || !r.bytes(a,cp[i].text)) return Result<ClassFile>::failure("Truncated CONSTANT_Utf8"); break;
        case 3: case 4: if (!r.u4(wide)) return Result<ClassFile>::failure("Truncated numeric constant"); break;
        case 5: case 6: if (!r.u4(wide) || !r.u4(wide) || i+1>=out.constantPoolCount) return Result<ClassFile>::failure("Invalid long/double constant"); ++i; break;
        case 7: case 8: case 16: case 19: case 20: if (!r.u2(cp[i].a)) return Result<ClassFile>::failure("Truncated constant pool reference"); break;
        case 9: case 10: case 11: case 12: case 17: case 18:
            if (!r.u2(a) || !r.u2(b)) return Result<ClassFile>::failure("Truncated constant pool pair");
            cp[i].a=a; cp[i].b=b; break;
        case 15: { std::uint8_t kind=0; if (!r.u1(kind)||!r.u2(cp[i].a)) return Result<ClassFile>::failure("Truncated method handle"); break; }
        default: return Result<ClassFile>::failure("Unknown constant pool tag " + std::to_string(tag));
        }
    }
    auto utf8=[&](std::uint16_t index)->std::string { return index<cp.size() && cp[index].tag==1 ? cp[index].text : std::string{}; };
    auto className=[&](std::uint16_t index)->std::string { return index<cp.size() && cp[index].tag==7 ? utf8(cp[index].a) : std::string{}; };
    std::uint16_t thisClass=0, superClass=0, count=0;
    if (!r.u2(out.accessFlags)||!r.u2(thisClass)||!r.u2(superClass)||!r.u2(count)) return Result<ClassFile>::failure("Truncated class declaration");
    out.name=className(thisClass); out.superName=superClass?className(superClass):std::string{};
    if(out.name.empty()||(superClass&&out.superName.empty())) return Result<ClassFile>::failure("Invalid this_class or super_class constant pool index");
    for(std::uint16_t i=0;i<count;++i) { std::uint16_t index=0; if(!r.u2(index)) return Result<ClassFile>::failure("Truncated interfaces table"); auto n=className(index); if(n.empty()) return Result<ClassFile>::failure("Invalid interface class index"); out.interfaces.push_back(std::move(n)); }

    auto readAttributes=[&](Member* member)->bool {
        std::uint16_t n=0;
        if(!r.u2(n)) return false;
        if(member) member->attributeCount=n;
        for(std::uint16_t a=0;a<n;++a) {
            std::uint16_t nameIndex=0; std::uint32_t length=0; std::span<const std::uint8_t> payload;
            if(!r.u2(nameIndex)||utf8(nameIndex).empty()||!r.u4(length)||!r.take(length,payload)) return false;
            if(member && utf8(nameIndex)=="Code") {
                if(member->hasCode) return false;
                Reader cr(payload); Code code;
                if(!cr.u2(code.maxStack)||!cr.u2(code.maxLocals)||!cr.u4(code.codeLength)||code.codeLength>65535||!cr.take(code.codeLength,payload)) return false;
                code.bytes.assign(payload.begin(),payload.end());
                std::uint16_t handlers=0;
                if(!cr.u2(handlers)) return false;
                for(std::uint16_t h=0;h<handlers;++h) {
                    ExceptionHandler eh; std::uint16_t catchIndex=0;
                    if(!cr.u2(eh.startPc)||!cr.u2(eh.endPc)||!cr.u2(eh.handlerPc)||!cr.u2(catchIndex)) return false;
                    if(eh.startPc>=eh.endPc||eh.endPc>code.codeLength||eh.handlerPc>=code.codeLength) return false;
                    if(catchIndex) { eh.catchType=className(catchIndex); if(eh.catchType.empty()) return false; }
                    code.exceptionHandlers.push_back(std::move(eh));
                }
                if(!cr.u2(code.attributeCount)) return false;
                for(std::uint16_t na=0;na<code.attributeCount;++na) {
                    std::uint16_t an=0; std::uint32_t al=0;
                    if(!cr.u2(an)||utf8(an).empty()||!cr.u4(al)||!cr.skip(al)) return false;
                }
                if(cr.remaining()!=0 || !decodeCode(code,cp,utf8,className)) return false;
                member->code=std::move(code); member->hasCode=true;
            }
        }
        return true;
    };
    auto readMembers=[&](std::vector<Member>& members)->bool {
        std::uint16_t n=0; if(!r.u2(n)) return false; members.reserve(n);
        for(std::uint16_t i=0;i<n;++i) {
            Member m; std::uint16_t name=0,desc=0;
            if(!r.u2(m.accessFlags)||!r.u2(name)||!r.u2(desc)) return false;
            m.name=utf8(name); m.descriptor=utf8(desc);
            if(m.name.empty()||m.descriptor.empty()||!readAttributes(&m)) return false;
            members.push_back(std::move(m));
        }
        return true;
    };
    if(!readMembers(out.fields)) return Result<ClassFile>::failure("Malformed or truncated fields table");
    if(!readMembers(out.methods)) return Result<ClassFile>::failure("Malformed or truncated methods table");
    if(!r.u2(out.classAttributeCount)) return Result<ClassFile>::failure("Missing class attributes count");
    for(std::uint16_t i=0;i<out.classAttributeCount;++i) {
        std::uint16_t name=0; std::uint32_t length=0;
        if(!r.u2(name)||utf8(name).empty()||!r.skip(length=0)) return Result<ClassFile>::failure("Malformed class attribute");
        if(!r.u4(length)||!r.skip(length)) return Result<ClassFile>::failure("Malformed class attribute");
    }
    if(r.remaining()!=0) return Result<ClassFile>::failure("Unexpected trailing bytes after classfile");
    return Result<ClassFile>::success(std::move(out));
}

} // namespace lulz::jvm
