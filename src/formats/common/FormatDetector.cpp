#include "lulz/formats/FormatDetector.hpp"
namespace lulz {
std::string detectFormat(std::span<const std::uint8_t> b) {
    auto starts = [&](std::initializer_list<std::uint8_t> sig) {
        if (b.size()<sig.size()) return false;
        std::size_t i=0; for(auto x:sig) if(b[i++]!=x) return false; return true;
    };
    if (starts({'M','Z'})) return "PE/DOS executable candidate";
    if (starts({0x7f,'E','L','F'})) return "ELF";
    if (starts({0xca,0xfe,0xba,0xbe})) {
        // Java classfiles have minor/major versions at offsets 4 and 6.
        // FAT Mach-O has a small architecture count at offset 4 and a table
        // of 20-byte (32-bit) or 32-byte (64-bit) architecture records.
        if (b.size() >= 10) {
            const std::uint16_t major = (std::uint16_t(b[6]) << 8) | b[7];
            const std::uint16_t cpCount = (std::uint16_t(b[8]) << 8) | b[9];
            if (major >= 45 && major <= 100 && cpCount > 0) return "Java Class";
        }
        return "Mach-O / Universal binary";
    }
    if (starts({0xfe,0xed,0xfa,0xce}) || starts({0xfe,0xed,0xfa,0xcf}) ||
        starts({0xcf,0xfa,0xed,0xfe})) return "Mach-O";
    if (starts({'P','K',0x03,0x04})) return "ZIP";
    if (starts({0x1f,0x8b})) return "GZIP";
    if (starts({'S','Q','L','i','t','e'})) return "SQLite";
    return "Unknown / raw data";
}
}
