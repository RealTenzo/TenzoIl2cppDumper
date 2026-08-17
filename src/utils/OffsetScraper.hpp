#ifndef OFFSET_SCRAPER_HPP
#define OFFSET_SCRAPER_HPP

#include <string>
#include <vector>
#include <cstdint>

struct DumpedOffsetItem
{
    std::string category;
    std::string name;
    uint32_t offset = 0;
    std::string fieldType;
    std::string fieldName;
    std::string className;
    std::string matchedLine;
    std::string status;
};

struct InitBaseCandidate
{
    uint32_t initBaseOffset = 0;
    uint64_t resolvedAddress = 0;
    uint32_t dereferencedClass = 0;
    uint32_t staticClassPtr = 0;
    int score = 0;
    std::string disassemblyLine;
};

struct InitBaseResult
{
    bool success = false;
    uint32_t inputOffset = 0;
    uint32_t initBaseOffset = 0;
    uint64_t resolvedAddress = 0;
    uint32_t dereferencedPointer = 0;
    std::string disassemblyLog;
    std::string statusMessage;
    std::vector<InitBaseCandidate> candidates;
};

class OffsetScraper
{
public:
    static std::vector<DumpedOffsetItem> ScrapeDumpFile(const std::string& dumpCsPath, const std::string& customQuery = "");
    static uint32_t ParseHexOffset(const std::string& text);
    static uint32_t FindSignatureInDumpCs(const std::string& dumpCsPath, std::string& outSignature, std::string& outError);
    static InitBaseResult ResolveInitBase(uint64_t imageBase, uint32_t fnOffset, const class MemoryEngine* mem);

    static std::string GenerateCSharpCode(const std::vector<DumpedOffsetItem>& items);
    static std::string GenerateCppCode(const std::vector<DumpedOffsetItem>& items);
};

#endif
