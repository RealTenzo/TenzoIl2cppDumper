#ifndef DUMP_DECRYPTOR_HPP
#define DUMP_DECRYPTOR_HPP

#include <string>
#include <vector>
#include <unordered_map>
#include <functional>

struct FieldDefLight
{
    std::string type;
    std::string name;
    uint32_t offset = 0;
};

struct ParamDefLight
{
    std::string type;
    std::string name;
};

struct MethodDefLight
{
    std::string returnType;
    std::string name;
    std::vector<ParamDefLight> params;
    uint32_t rva = 0;
};

struct ClassDefLight
{
    std::string className;
    std::string parentName;
    std::vector<FieldDefLight> fields;
    std::vector<MethodDefLight> methods;
    int fieldCount = 0;
    int methodCount = 0;
};

struct DecryptMappingEntry
{
    std::string encryptedToken;
    std::string decryptedToken;
    std::string kind;
    std::string contextClass;
};

struct DecryptStats
{
    int totalEncryptedClasses = 0;
    int totalCleanClasses = 0;
    int mappedClasses = 0;
    int mappedFields = 0;
    int mappedMethods = 0;
    int totalMappings = 0;
    double durationSeconds = 0.0;
};

class DumpDecryptor
{
public:
    DumpDecryptor() = default;
    ~DumpDecryptor() = default;

    static bool DecryptDumpWithEmbeddedMap(
        const std::string& encryptedDumpPath,
        const std::string& outputDecryptedPath,
        int& appliedCount,
        std::function<void(const std::string&)> status = nullptr,
        std::function<void(float)> progress = nullptr
    );

    static bool GenerateMappingJson(
        const std::string& encryptedDumpPath,
        const std::string& cleanReferenceDumpPath,
        const std::string& outputJsonPath,
        DecryptStats& stats,
        std::function<void(const std::string&)> status = nullptr,
        std::function<void(float)> progress = nullptr
    );

    static bool ApplyMappingFromJson(
        const std::string& encryptedDumpPath,
        const std::string& mapJsonPath,
        const std::string& outputDecryptedPath,
        int& appliedCount,
        std::function<void(const std::string&)> status = nullptr,
        std::function<void(float)> progress = nullptr
    );

    static bool IsObfuscatedName(const std::string& name);

private:
    static std::vector<ClassDefLight> FastParseDump(const std::string& filePath, std::function<void(float)> prog = nullptr);
    static void FastExtractTokens(const std::string& line, std::vector<std::string>& tokens);
    static uint32_t ExtractOffsetFromLine(const std::string& line);
    static void ParseMethodSignature(const std::string& line, MethodDefLight& meth);
};

#endif
