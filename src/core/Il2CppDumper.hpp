#ifndef IL2CPP_DUMPER_HPP
#define IL2CPP_DUMPER_HPP

#include <string>
#include <vector>
#include <cstdint>
#include <functional>
#include <unordered_map>
#include <tuple>

struct ScriptMethodInfo
{
    uint64_t address = 0;
    std::string name;
    std::string signature;
    std::string typeSignature;
};

struct ScriptStringLiteralInfo
{
    uint64_t address = 0;
    std::string value;
};

struct ScriptData
{
    std::vector<ScriptMethodInfo> scriptMethods;
    std::vector<ScriptStringLiteralInfo> scriptStringLiterals;
};

struct DumpOptions
{
    std::string metaPath;
    std::string libPath;
    std::string outputDir;
    uint64_t imageBase = 0;
    bool dumpCs = true;
    bool dumpScriptJson = true;
    bool dumpDummyDlls = true;

    std::function<void(const std::string&)> statusCallback;
    std::function<void(float)> progressCallback;
};

struct CodeGenModuleInfo
{
    uint64_t methodPointersVa = 0;
    int32_t methodCount = 0;
};

class Il2CppDumperEngine
{
public:
    Il2CppDumperEngine() = default;
    ~Il2CppDumperEngine() = default;

    bool ExecuteDump(const DumpOptions& options);
    const ScriptData& GetScriptData() const { return m_scriptData; }

private:
    bool LoadFiles(const std::string& metaPath, const std::string& libPath);
    void ParseElfSegments();
    uint64_t VAddrToOffset(uint64_t va) const;
    uint64_t OffsetToVAddr(uint64_t off) const;
    void LocateRegistrations(uint64_t imageBase);
    bool GenerateDumpCs(const std::string& outputPath, uint64_t imageBase);
    bool GenerateScriptJson(const std::string& outputPath);
    bool GenerateStringLiteralJson(const std::string& outputPath);
    bool GenerateIl2CppHeader(const std::string& outputPath);
    bool GenerateDummyDlls(const std::string& outputDir);

    std::string GetString(int32_t index) const;
    std::tuple<uint8_t, uint64_t, uint32_t> GetTypeInfo(int32_t typeIdx) const;
    std::string GetTypeNameByPtr(uint64_t tPtr) const;
    std::string ResolveTypeName(uint8_t typeEnum, uint64_t datapoint) const;
    std::string GetTypeName(int32_t typeIdx) const;
    std::string GetTypeVisibility(uint32_t flags) const;
    std::string GetFieldVisibility(uint32_t attrs) const;
    std::string GetMethodModifiers(uint32_t flags) const;

    DumpOptions m_options;
    std::vector<uint8_t> m_metaBytes;
    std::vector<uint8_t> m_libBytes;

    bool m_is64Bit = false;
    int32_t m_version = 0;
    uint64_t m_imageBase = 0;
    uint64_t m_metaReg = 0;

    int32_t m_slitOff = 0;
    int32_t m_slitBytes = 0;
    int32_t m_sdataOff = 0;
    int32_t m_sdataBytes = 0;
    int32_t m_strOff = 0;
    int32_t m_propOff = 0;
    int32_t m_propBytes = 0;
    int32_t m_methodOff = 0;
    int32_t m_methodBytes = 0;
    int32_t m_paramsOff = 0;
    int32_t m_paramsBytes = 0;
    int32_t m_fieldOff = 0;
    int32_t m_fieldBytes = 0;
    int32_t m_ifaceOff = 0;
    int32_t m_typeOff = 0;
    int32_t m_typeBytes = 0;
    int32_t m_imgOff = 0;
    int32_t m_imgBytes = 0;

    int32_t m_typesCount = 0;
    int64_t m_typesTblOff = -1;
    int64_t m_foTblOff = -1;

    std::vector<std::tuple<uint64_t, uint64_t, uint64_t>> m_elfSegments;
    std::unordered_map<std::string, CodeGenModuleInfo> m_cgmMap;
    ScriptData m_scriptData;
};

#endif
