#include "Il2CppDumper.hpp"
#include "Il2CppStructs.hpp"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <filesystem>
#include <cstring>
#include <iostream>

namespace fs = std::filesystem;

static const std::unordered_map<uint8_t, std::string> g_primitiveTypes = {
    { 0x01, "void" },
    { 0x02, "bool" },
    { 0x03, "char" },
    { 0x04, "sbyte" },
    { 0x05, "byte" },
    { 0x06, "short" },
    { 0x07, "ushort" },
    { 0x08, "int" },
    { 0x09, "uint" },
    { 0x0A, "long" },
    { 0x0B, "ulong" },
    { 0x0C, "float" },
    { 0x0D, "double" },
    { 0x0E, "string" },
    { 0x0F, "IntPtr" },
    { 0x10, "UIntPtr" },
    { 0x16, "TypedReference" },
    { 0x18, "IntPtr" },
    { 0x19, "UIntPtr" },
    { 0x1C, "object" }
};

struct ExtractedTypeDef
{
    int32_t nameIndex = 0;
    int32_t namespaceIndex = 0;
    int32_t parentIndex = -1;
    uint32_t flags = 0;
    int32_t fieldStart = 0;
    int32_t methodStart = 0;
    int32_t propertyStart = 0;
    int32_t interfacesStart = 0;
    uint16_t method_count = 0;
    uint16_t property_count = 0;
    uint16_t field_count = 0;
    uint16_t interface_count = 0;
    uint32_t bitfield = 0;
    uint32_t token = 0;
};

struct ExtractedMethodDef
{
    int32_t nameIndex = 0;
    int32_t declaringType = 0;
    int32_t returnType = 0;
    int32_t parameterStart = 0;
    uint32_t token = 0;
    uint16_t flags = 0;
    uint16_t parameterCount = 0;
};

bool Il2CppDumperEngine::LoadFiles(const std::string& metaPath, const std::string& libPath)
{
    std::ifstream fsMeta(metaPath, std::ios::binary | std::ios::ate);
    if (!fsMeta.is_open()) return false;
    std::streamsize metaSize = fsMeta.tellg();
    fsMeta.seekg(0, std::ios::beg);
    m_metaBytes.resize(static_cast<size_t>(metaSize));
    fsMeta.read(reinterpret_cast<char*>(m_metaBytes.data()), metaSize);

    std::ifstream fsLib(libPath, std::ios::binary | std::ios::ate);
    if (!fsLib.is_open()) return false;
    std::streamsize libSize = fsLib.tellg();
    fsLib.seekg(0, std::ios::beg);
    m_libBytes.resize(static_cast<size_t>(libSize));
    fsLib.read(reinterpret_cast<char*>(m_libBytes.data()), libSize);

    ParseElfSegments();
    return true;
}

void Il2CppDumperEngine::ParseElfSegments()
{
    m_elfSegments.clear();
    m_is64Bit = false;

    if (m_libBytes.size() < 64) return;

    if (m_libBytes[0] == 0x7F && m_libBytes[1] == 'E' && m_libBytes[2] == 'L' && m_libBytes[3] == 'F')
    {
        uint8_t ei_class = m_libBytes[4];
        if (ei_class == 2)
        {
            m_is64Bit = true;
            uint64_t e_phoff = *reinterpret_cast<const uint64_t*>(&m_libBytes[32]);
            uint16_t e_phentsize = *reinterpret_cast<const uint16_t*>(&m_libBytes[54]);
            uint16_t e_phnum = *reinterpret_cast<const uint16_t*>(&m_libBytes[56]);

            if (e_phentsize >= 56 && e_phoff + static_cast<uint64_t>(e_phnum) * e_phentsize <= m_libBytes.size())
            {
                for (uint16_t i = 0; i < e_phnum; ++i)
                {
                    size_t p = static_cast<size_t>(e_phoff + i * e_phentsize);
                    uint32_t p_type = *reinterpret_cast<const uint32_t*>(&m_libBytes[p]);
                    uint64_t p_offset = *reinterpret_cast<const uint64_t*>(&m_libBytes[p + 8]);
                    uint64_t p_vaddr = *reinterpret_cast<const uint64_t*>(&m_libBytes[p + 16]);
                    uint64_t p_filesz = *reinterpret_cast<const uint64_t*>(&m_libBytes[p + 32]);

                    if (p_type == 1 && p_filesz > 0)
                    {
                        m_elfSegments.push_back({ p_offset, p_vaddr, p_filesz });
                    }
                }
            }
        }
        else if (ei_class == 1)
        {
            m_is64Bit = false;
            uint32_t e_phoff = *reinterpret_cast<const uint32_t*>(&m_libBytes[28]);
            uint16_t e_phentsize = *reinterpret_cast<const uint16_t*>(&m_libBytes[42]);
            uint16_t e_phnum = *reinterpret_cast<const uint16_t*>(&m_libBytes[44]);

            if (e_phentsize >= 32 && e_phoff + static_cast<uint32_t>(e_phnum) * e_phentsize <= m_libBytes.size())
            {
                for (uint16_t i = 0; i < e_phnum; ++i)
                {
                    size_t p = static_cast<size_t>(e_phoff + i * e_phentsize);
                    uint32_t p_type = *reinterpret_cast<const uint32_t*>(&m_libBytes[p]);
                    uint32_t p_offset = *reinterpret_cast<const uint32_t*>(&m_libBytes[p + 4]);
                    uint32_t p_vaddr = *reinterpret_cast<const uint32_t*>(&m_libBytes[p + 8]);
                    uint32_t p_filesz = *reinterpret_cast<const uint32_t*>(&m_libBytes[p + 16]);

                    if (p_type == 1 && p_filesz > 0)
                    {
                        m_elfSegments.push_back({ p_offset, p_vaddr, p_filesz });
                    }
                }
            }
        }
    }
}

uint64_t Il2CppDumperEngine::VAddrToOffset(uint64_t va) const
{
    if (m_elfSegments.empty())
    {
        if (m_imageBase > 0 && va >= m_imageBase && (va - m_imageBase) < m_libBytes.size())
        {
            return va - m_imageBase;
        }
        if (va < m_libBytes.size()) return va;
        return static_cast<uint64_t>(-1);
    }

    for (const auto& [p_offset, p_vaddr, p_filesz] : m_elfSegments)
    {
        if (va >= p_vaddr && va < p_vaddr + p_filesz)
        {
            return p_offset + (va - p_vaddr);
        }
    }

    if (m_imageBase > 0 && va >= m_imageBase)
    {
        uint64_t relVa = va - m_imageBase;
        for (const auto& [p_offset, p_vaddr, p_filesz] : m_elfSegments)
        {
            if (relVa >= p_vaddr && relVa < p_vaddr + p_filesz)
            {
                return p_offset + (relVa - p_vaddr);
            }
        }
    }

    return (va < m_libBytes.size()) ? va : static_cast<uint64_t>(-1);
}

uint64_t Il2CppDumperEngine::OffsetToVAddr(uint64_t off) const
{
    if (m_elfSegments.empty())
    {
        return m_imageBase > 0 ? (m_imageBase + off) : off;
    }

    for (const auto& [p_offset, p_vaddr, p_filesz] : m_elfSegments)
    {
        if (off >= p_offset && off < p_offset + p_filesz)
        {
            return p_vaddr + (off - p_offset);
        }
    }
    return off;
}

std::string Il2CppDumperEngine::GetString(int32_t index) const
{
    if (index < 0 || m_strOff + index >= static_cast<int32_t>(m_metaBytes.size()))
        return "";

    const char* start = reinterpret_cast<const char*>(m_metaBytes.data() + m_strOff + index);
    const char* maxEnd = reinterpret_cast<const char*>(m_metaBytes.data() + m_metaBytes.size());
    const char* cur = start;
    while (cur < maxEnd && *cur != '\0')
    {
        cur++;
    }
    return std::string(start, cur - start);
}

void Il2CppDumperEngine::LocateRegistrations(uint64_t imageBase)
{
    m_imageBase = imageBase;
    size_t libLen = m_libBytes.size();
    if (libLen < 32) return;

    m_cgmMap.clear();
    m_typesTblOff = -1;
    m_foTblOff = -1;

    int32_t imgDefSize = 40;
    int32_t imgCount = m_imgBytes / imgDefSize;

    if (m_is64Bit)
    {
        for (size_t i = 0; i <= libLen - 128; i += 8)
        {
            int64_t tc = *reinterpret_cast<const int64_t*>(&m_libBytes[i + 48]);
            if (tc > 1000 && tc < 1000000)
            {
                uint64_t typesVa = *reinterpret_cast<const uint64_t*>(&m_libBytes[i + 56]);
                uint64_t foVa = *reinterpret_cast<const uint64_t*>(&m_libBytes[i + 88]);

                uint64_t tOff = VAddrToOffset(typesVa);
                uint64_t fOff = VAddrToOffset(foVa);

                if (tOff != static_cast<uint64_t>(-1) && tOff < libLen)
                {
                    m_typesCount = static_cast<int32_t>(tc);
                    m_typesTblOff = static_cast<int64_t>(tOff);
                    if (fOff != static_cast<uint64_t>(-1) && fOff < libLen)
                    {
                        m_foTblOff = static_cast<int64_t>(fOff);
                    }
                    break;
                }
            }
        }

        if (imgCount > 0)
        {
            for (size_t i = 0; i <= libLen - (imgCount * 8); i += 8)
            {
                int validModules = 0;
                std::unordered_map<std::string, CodeGenModuleInfo> tempMap;

                for (int32_t j = 0; j < imgCount; ++j)
                {
                    uint64_t modVa = *reinterpret_cast<const uint64_t*>(&m_libBytes[i + j * 8]);
                    uint64_t mOff = VAddrToOffset(modVa);
                    if (mOff == static_cast<uint64_t>(-1) || mOff + 24 > libLen) break;

                    uint64_t nVa = *reinterpret_cast<const uint64_t*>(&m_libBytes[mOff]);
                    int32_t mpCnt = *reinterpret_cast<const int32_t*>(&m_libBytes[mOff + 8]);
                    uint64_t mpVa = *reinterpret_cast<const uint64_t*>(&m_libBytes[mOff + 16]);

                    uint64_t nOff = VAddrToOffset(nVa);
                    if (nOff != static_cast<uint64_t>(-1) && nOff < libLen)
                    {
                        size_t nEnd = static_cast<size_t>(nOff);
                        while (nEnd < libLen && m_libBytes[nEnd] != 0 && nEnd - nOff < 100) nEnd++;
                        if (nEnd > nOff)
                        {
                            std::string mName(reinterpret_cast<const char*>(&m_libBytes[nOff]), nEnd - nOff);
                            if (mName.find(".dll") != std::string::npos || mName == "__Generated")
                            {
                                validModules++;
                                tempMap[mName] = { mpVa, mpCnt };
                            }
                        }
                    }
                }

                if (validModules >= std::max<int32_t>(1, imgCount / 2))
                {
                    m_cgmMap = tempMap;
                    break;
                }
            }
        }
    }
    else
    {
        for (size_t i = 0; i <= libLen - 64; i += 4)
        {
            int32_t tc = *reinterpret_cast<const int32_t*>(&m_libBytes[i + 24]);
            if (tc > 1000 && tc < 1000000)
            {
                uint32_t typesVa = *reinterpret_cast<const uint32_t*>(&m_libBytes[i + 28]);
                uint32_t foVa = *reinterpret_cast<const uint32_t*>(&m_libBytes[i + 44]);

                uint64_t tOff = VAddrToOffset(typesVa);
                uint64_t fOff = VAddrToOffset(foVa);

                if (tOff != static_cast<uint64_t>(-1) && tOff < libLen)
                {
                    m_typesCount = tc;
                    m_typesTblOff = static_cast<int64_t>(tOff);
                    if (fOff != static_cast<uint64_t>(-1) && fOff < libLen)
                    {
                        m_foTblOff = static_cast<int64_t>(fOff);
                    }
                    break;
                }
            }
        }

        if (imgCount > 0)
        {
            for (size_t i = 0; i <= libLen - (imgCount * 4); i += 4)
            {
                int validModules = 0;
                std::unordered_map<std::string, CodeGenModuleInfo> tempMap;

                for (int32_t j = 0; j < imgCount; ++j)
                {
                    uint32_t modVa = *reinterpret_cast<const uint32_t*>(&m_libBytes[i + j * 4]);
                    uint64_t mOff = VAddrToOffset(modVa);
                    if (mOff == static_cast<uint64_t>(-1) || mOff + 12 > libLen) break;

                    uint32_t nVa = *reinterpret_cast<const uint32_t*>(&m_libBytes[mOff]);
                    int32_t mpCnt = *reinterpret_cast<const int32_t*>(&m_libBytes[mOff + 4]);
                    uint32_t mpVa = *reinterpret_cast<const uint32_t*>(&m_libBytes[mOff + 8]);

                    uint64_t nOff = VAddrToOffset(nVa);
                    if (nOff != static_cast<uint64_t>(-1) && nOff < libLen)
                    {
                        size_t nEnd = static_cast<size_t>(nOff);
                        while (nEnd < libLen && m_libBytes[nEnd] != 0 && nEnd - nOff < 100) nEnd++;
                        if (nEnd > nOff)
                        {
                            std::string mName(reinterpret_cast<const char*>(&m_libBytes[nOff]), nEnd - nOff);
                            if (mName.find(".dll") != std::string::npos || mName == "__Generated")
                            {
                                validModules++;
                                tempMap[mName] = { mpVa, mpCnt };
                            }
                        }
                    }
                }

                if (validModules >= std::max<int32_t>(1, imgCount / 2))
                {
                    m_cgmMap = tempMap;
                    break;
                }
            }
        }
    }
}

std::tuple<uint8_t, uint64_t, uint32_t> Il2CppDumperEngine::GetTypeInfo(int32_t typeIdx) const
{
    if (m_typesTblOff < 0 || typeIdx < 0 || typeIdx >= m_typesCount) return { 0, 0, 0 };

    if (m_is64Bit)
    {
        size_t off = static_cast<size_t>(m_typesTblOff) + typeIdx * 8;
        if (off + 8 > m_libBytes.size()) return { 0, 0, 0 };

        uint64_t tPtr = *reinterpret_cast<const uint64_t*>(&m_libBytes[off]);
        uint64_t tOff = VAddrToOffset(tPtr);
        if (tOff == static_cast<uint64_t>(-1) || tOff + 16 > m_libBytes.size()) return { 0, 0, 0 };

        uint64_t datapoint = *reinterpret_cast<const uint64_t*>(&m_libBytes[static_cast<size_t>(tOff)]);
        uint32_t bits = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff + 8)]);
        uint8_t typeEnum = static_cast<uint8_t>((bits >> 16) & 0xFF);
        uint32_t attrs = bits & 0xFFFF;
        return { typeEnum, datapoint, attrs };
    }
    else
    {
        size_t off = static_cast<size_t>(m_typesTblOff) + typeIdx * 4;
        if (off + 4 > m_libBytes.size()) return { 0, 0, 0 };

        uint32_t tPtr = *reinterpret_cast<const uint32_t*>(&m_libBytes[off]);
        uint64_t tOff = VAddrToOffset(tPtr);
        if (tOff == static_cast<uint64_t>(-1) || tOff + 8 > m_libBytes.size()) return { 0, 0, 0 };

        uint32_t datapoint = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff)]);
        uint32_t bits = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff + 4)]);
        uint8_t typeEnum = static_cast<uint8_t>((bits >> 16) & 0xFF);
        uint32_t attrs = bits & 0xFFFF;
        return { typeEnum, datapoint, attrs };
    }
}

std::string Il2CppDumperEngine::ResolveTypeName(uint8_t typeEnum, uint64_t datapoint) const
{
    if (typeEnum == 0) return "object";

    auto it = g_primitiveTypes.find(typeEnum);
    if (it != g_primitiveTypes.end())
    {
        return it->second;
    }

    if (typeEnum == 0x1E || typeEnum == 0x13)
    {
        return "T";
    }

    int32_t typeDefSize = (m_version >= 27) ? 88 : 104;
    int32_t totalTypeDefs = (typeDefSize > 0) ? (m_typeBytes / typeDefSize) : 0;

    if (typeEnum == 0x11 || typeEnum == 0x12)
    {
        if (datapoint < static_cast<uint64_t>(totalTypeDefs))
        {
            size_t toff = static_cast<size_t>(m_typeOff) + static_cast<size_t>(datapoint) * typeDefSize;
            if (toff + 4 <= m_metaBytes.size())
            {
                int32_t nameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff]);
                std::string rName = GetString(nameIdx);
                if (!rName.empty()) return rName;
            }
        }
        else
        {
            uint64_t tOff = VAddrToOffset(datapoint);
            if (tOff != static_cast<uint64_t>(-1) && tOff + 4 <= m_libBytes.size())
            {
                int32_t nameIdx = *reinterpret_cast<const int32_t*>(&m_libBytes[static_cast<size_t>(tOff)]);
                std::string rName = GetString(nameIdx);
                if (!rName.empty()) return rName;
            }
        }
    }
    else if (typeEnum == 0x1D)
    {
        uint64_t tOff = VAddrToOffset(datapoint);
        if (tOff != static_cast<uint64_t>(-1))
            return GetTypeNameByPtr(datapoint) + "[]";
        if (datapoint < static_cast<uint64_t>(m_typesCount))
            return GetTypeName(static_cast<int32_t>(datapoint)) + "[]";
        return "object[]";
    }
    else if (typeEnum == 0x15)
    {
        uint64_t gcOff = VAddrToOffset(datapoint);
        if (gcOff != static_cast<uint64_t>(-1) && gcOff + 8 <= m_libBytes.size())
        {
            uint64_t tPtr = m_is64Bit ? *reinterpret_cast<const uint64_t*>(&m_libBytes[static_cast<size_t>(gcOff)]) : *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(gcOff)]);
            uint64_t tOff = VAddrToOffset(tPtr);
            if (tOff != static_cast<uint64_t>(-1))
                return GetTypeNameByPtr(tPtr);

            if (tPtr < static_cast<uint64_t>(totalTypeDefs))
            {
                size_t toff = static_cast<size_t>(m_typeOff) + static_cast<size_t>(tPtr) * typeDefSize;
                if (toff + 4 <= m_metaBytes.size())
                {
                    std::string rName = GetString(*reinterpret_cast<const int32_t*>(&m_metaBytes[toff]));
                    if (!rName.empty()) return rName;
                }
            }
        }
    }

    return "object";
}

std::string Il2CppDumperEngine::GetTypeNameByPtr(uint64_t tPtr) const
{
    uint64_t tOff = VAddrToOffset(tPtr);
    if (tOff == static_cast<uint64_t>(-1) || tOff + 8 > m_libBytes.size()) return "object";

    if (m_is64Bit)
    {
        if (tOff + 16 > m_libBytes.size()) return "object";
        uint64_t datapoint = *reinterpret_cast<const uint64_t*>(&m_libBytes[static_cast<size_t>(tOff)]);
        uint32_t bits = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff + 8)]);
        uint8_t typeEnum = static_cast<uint8_t>((bits >> 16) & 0xFF);
        return ResolveTypeName(typeEnum, datapoint);
    }
    else
    {
        uint32_t datapoint = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff)]);
        uint32_t bits = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(tOff + 4)]);
        uint8_t typeEnum = static_cast<uint8_t>((bits >> 16) & 0xFF);
        return ResolveTypeName(typeEnum, datapoint);
    }
}

std::string Il2CppDumperEngine::GetTypeName(int32_t typeIdx) const
{
    auto [typeEnum, datapoint, _] = GetTypeInfo(typeIdx);
    return ResolveTypeName(typeEnum, datapoint);
}

std::string Il2CppDumperEngine::GetTypeVisibility(uint32_t flags) const
{
    uint32_t vis = flags & 0x00000007;
    switch (vis)
    {
    case 0x00000001:
    case 0x00000002: return "public ";
    case 0x00000003: return "private ";
    case 0x00000004: return "protected ";
    case 0x00000000:
    case 0x00000005:
    case 0x00000006: return "internal ";
    case 0x00000007: return "protected internal ";
    default: return "internal ";
    }
}

std::string Il2CppDumperEngine::GetFieldVisibility(uint32_t attrs) const
{
    uint32_t access = attrs & 0x0007;
    switch (access)
    {
    case 0x0001: return "private ";
    case 0x0006: return "public ";
    case 0x0004: return "protected ";
    case 0x0003:
    case 0x0002: return "internal ";
    case 0x0005: return "protected internal ";
    default: return "private ";
    }
}

std::string Il2CppDumperEngine::GetMethodModifiers(uint32_t flags) const
{
    std::string result;
    uint32_t access = flags & 0x0007;
    switch (access)
    {
    case 0x0001: result += "private "; break;
    case 0x0006: result += "public "; break;
    case 0x0004: result += "protected "; break;
    case 0x0003:
    case 0x0002: result += "internal "; break;
    case 0x0005: result += "protected internal "; break;
    }

    if (flags & 0x0010) result += "static ";
    if (flags & 0x0400)
    {
        result += "abstract ";
        if ((flags & 0x0100) == 0) result += "override ";
    }
    else if (flags & 0x0020)
    {
        if ((flags & 0x0100) == 0) result += "sealed override ";
    }
    else if (flags & 0x0040)
    {
        if (flags & 0x0100) result += "virtual ";
        else result += "override ";
    }
    if (flags & 0x2000) result += "extern ";

    return result;
}

bool Il2CppDumperEngine::GenerateDumpCs(const std::string& outputPath, uint64_t imageBase)
{
    std::ofstream out(outputPath, std::ios::out | std::ios::trunc);
    if (!out.is_open()) return false;

    std::string buffer;
    buffer.reserve(256 * 1024);

    auto writeBuf = [&](const std::string& str) {
        buffer += str;
        if (buffer.size() >= 128 * 1024)
        {
            out.write(buffer.data(), buffer.size());
            buffer.clear();
        }
    };

    char lineBuf[512];
    int32_t typeDefSize = (m_version >= 27) ? 88 : 104;
    int32_t methodDefSize = (m_version >= 31) ? 36 : ((m_version >= 27) ? 32 : 56);
    int32_t fieldDefSize = 12;
    int32_t paramDefSize = (m_version >= 27) ? 12 : 16;
    int32_t propDefSize = 20;
    int32_t imgDefSize = 40;

    int32_t imgCount = m_imgBytes / imgDefSize;
    int32_t totalTypeDefs = (typeDefSize > 0) ? (m_typeBytes / typeDefSize) : 0;

    for (int32_t i = 0; i < imgCount; ++i)
    {
        size_t ioff = static_cast<size_t>(m_imgOff) + i * imgDefSize;
        if (ioff + 16 > m_metaBytes.size()) continue;

        int32_t nameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff]);
        int32_t typeStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff + 8]);
        std::string imgName = GetString(nameIdx);
        snprintf(lineBuf, sizeof(lineBuf), "// Image %d: %s - %d\n", i, imgName.c_str(), typeStart);
        writeBuf(lineBuf);
    }
    writeBuf("\n");

    for (int32_t i = 0; i < imgCount; ++i)
    {
        size_t ioff = static_cast<size_t>(m_imgOff) + i * imgDefSize;
        if (ioff + 16 > m_metaBytes.size()) continue;

        int32_t nameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff]);
        int32_t typeStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff + 8]);
        int32_t typeCount = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff + 12]);
        std::string imgName = GetString(nameIdx);

        CodeGenModuleInfo cgmInfo{ 0, 0 };
        auto itCgm = m_cgmMap.find(imgName);
        if (itCgm != m_cgmMap.end()) cgmInfo = itCgm->second;
        else
        {
            std::string altName = imgName;
            if (altName.size() > 4 && altName.substr(altName.size() - 4) == ".dll")
            {
                altName = altName.substr(0, altName.size() - 4);
                itCgm = m_cgmMap.find(altName);
                if (itCgm != m_cgmMap.end()) cgmInfo = itCgm->second;
            }
        }

        uint64_t mpTblOff = VAddrToOffset(cgmInfo.methodPointersVa);

        for (int32_t t = 0; t < typeCount; ++t)
        {
            int32_t tid = typeStart + t;
            if (tid < 0 || tid >= totalTypeDefs) break;

            size_t toff = static_cast<size_t>(m_typeOff) + tid * typeDefSize;
            if (toff + typeDefSize > m_metaBytes.size()) continue;

            ExtractedTypeDef typeDef;
            if (m_version >= 27)
            {
                typeDef.nameIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 0]);
                typeDef.namespaceIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 4]);
                typeDef.parentIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 16]);
                typeDef.flags = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 28]);
                typeDef.fieldStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 32]);
                typeDef.methodStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 36]);
                typeDef.propertyStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 44]);
                typeDef.interfacesStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 52]);
                typeDef.method_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 64]);
                typeDef.property_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 66]);
                typeDef.field_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 68]);
                typeDef.interface_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 78]);
                typeDef.bitfield = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 80]);
                typeDef.token = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 84]);
            }
            else
            {
                typeDef.nameIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 0]);
                typeDef.namespaceIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 4]);
                typeDef.parentIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 24]);
                typeDef.flags = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 44]);
                typeDef.fieldStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 48]);
                typeDef.methodStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 52]);
                typeDef.propertyStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 60]);
                typeDef.interfacesStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[toff + 68]);
                typeDef.method_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 80]);
                typeDef.property_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 82]);
                typeDef.field_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 84]);
                typeDef.interface_count = *reinterpret_cast<const uint16_t*>(&m_metaBytes[toff + 90]);
                typeDef.bitfield = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 96]);
                typeDef.token = *reinterpret_cast<const uint32_t*>(&m_metaBytes[toff + 100]);
            }

            std::string tName = GetString(typeDef.nameIndex);
            std::string tNs = GetString(typeDef.namespaceIndex);
            std::string fullTypeName = tNs.empty() ? tName : (tNs + "." + tName);

            if (tName.empty()) continue;

            bool isValueType = (typeDef.bitfield & 1) != 0;
            bool isEnum = (typeDef.bitfield & 2) != 0;

            std::vector<std::string> extendsList;
            if (typeDef.parentIndex != -1)
            {
                std::string parentName = GetTypeName(typeDef.parentIndex);
                if (!parentName.empty() && parentName != "object" && parentName != "ValueType")
                {
                    extendsList.push_back(parentName);
                }
            }

            if (typeDef.interface_count > 0 && m_ifaceOff > 0)
            {
                for (uint16_t ifi = 0; ifi < typeDef.interface_count; ++ifi)
                {
                    size_t ifPos = static_cast<size_t>(m_ifaceOff) + (typeDef.interfacesStart + ifi) * 4;
                    if (ifPos + 4 <= m_metaBytes.size())
                    {
                        int32_t ifTypeIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[ifPos]);
                        std::string ifName = GetTypeName(ifTypeIdx);
                        if (!ifName.empty() && ifName != "object")
                        {
                            extendsList.push_back(ifName);
                        }
                    }
                }
            }

            std::string heritage;
            if (!extendsList.empty())
            {
                heritage = " : ";
                for (size_t el = 0; el < extendsList.size(); ++el)
                {
                    if (el > 0) heritage += ", ";
                    heritage += extendsList[el];
                }
            }

            snprintf(lineBuf, sizeof(lineBuf), "// Dll : %s\n", imgName.c_str());
            writeBuf(lineBuf);
            if (!tNs.empty())
            {
                snprintf(lineBuf, sizeof(lineBuf), "// Namespace: %s\n", tNs.c_str());
                writeBuf(lineBuf);
            }
            else
            {
                writeBuf("// Namespace: \n");
            }

            std::string typeDecl = GetTypeVisibility(typeDef.flags);
            if ((typeDef.flags & 0x00000080) && (typeDef.flags & 0x00000100)) typeDecl += "static ";
            else if (!(typeDef.flags & 0x00000020) && (typeDef.flags & 0x00000080)) typeDecl += "abstract ";
            else if (!isValueType && !isEnum && (typeDef.flags & 0x00000100)) typeDecl += "sealed ";

            if (typeDef.flags & 0x00000020) typeDecl += "interface ";
            else if (isEnum) typeDecl += "enum ";
            else if (isValueType) typeDecl += "struct ";
            else typeDecl += "class ";

            typeDecl += tName + heritage + " // TypeDefIndex: " + std::to_string(tid);
            writeBuf(typeDecl + "\n{\n");

            if (typeDef.field_count > 0)
            {
                writeBuf("\t// Fields\n");
                uint64_t foOff = static_cast<uint64_t>(-1);
                if (m_foTblOff >= 0)
                {
                    if (m_is64Bit && m_foTblOff + (tid + 1) * 8 <= static_cast<int64_t>(m_libBytes.size()))
                    {
                        uint64_t foPtr = *reinterpret_cast<const uint64_t*>(&m_libBytes[static_cast<size_t>(m_foTblOff) + tid * 8]);
                        foOff = VAddrToOffset(foPtr);
                    }
                    else if (!m_is64Bit && m_foTblOff + (tid + 1) * 4 <= static_cast<int64_t>(m_libBytes.size()))
                    {
                        uint32_t foPtr = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(m_foTblOff) + tid * 4]);
                        foOff = VAddrToOffset(foPtr);
                    }
                }

                int32_t currFieldOffset = isValueType ? 0x0 : (m_is64Bit ? 0x10 : 0x8);
                for (uint16_t f = 0; f < typeDef.field_count; ++f)
                {
                    int32_t fid = typeDef.fieldStart + f;
                    size_t fPos = static_cast<size_t>(m_fieldOff) + fid * fieldDefSize;
                    if (fPos + fieldDefSize > m_metaBytes.size()) continue;

                    int32_t fNameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[fPos]);
                    int32_t fTypeIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[fPos + 4]);

                    std::string fieldName = (fNameIdx > 0) ? GetString(fNameIdx) : "";
                    if (fieldName.empty())
                    {
                        fieldName = "field_" + std::to_string(f);
                    }

                    auto [_, __, attrs] = GetTypeInfo(fTypeIdx);
                    std::string fieldType = GetTypeName(fTypeIdx);

                    std::string fMods = GetFieldVisibility(attrs);
                    bool isConst = (attrs & 0x0040) != 0;
                    bool isStatic = (attrs & 0x0010) != 0;
                    bool isReadonly = (attrs & 0x0020) != 0;

                    if (isConst) fMods += "const ";
                    else
                    {
                        if (isStatic) fMods += "static ";
                        if (isReadonly) fMods += "readonly ";
                    }

                    int32_t actualOff = currFieldOffset;
                    if (isConst)
                    {
                        actualOff = 0;
                    }
                    else if (foOff != static_cast<uint64_t>(-1) && foOff + (f + 1) * 4 <= m_libBytes.size())
                    {
                        int32_t raw = *reinterpret_cast<const int32_t*>(&m_libBytes[static_cast<size_t>(foOff) + f * 4]);
                        if (raw >= 0 && raw < 0x100000) actualOff = raw;
                        else
                        {
                            actualOff = currFieldOffset;
                            currFieldOffset += (fieldType == "long" || fieldType == "ulong" || fieldType == "double") ? 8 : (m_is64Bit ? 8 : 4);
                        }
                    }
                    else
                    {
                        actualOff = currFieldOffset;
                        currFieldOffset += (fieldType == "long" || fieldType == "ulong" || fieldType == "double") ? 8 : (m_is64Bit ? 8 : 4);
                    }

                    snprintf(lineBuf, sizeof(lineBuf), "\t%s%s %s; // 0x%X\n", fMods.c_str(), fieldType.c_str(), fieldName.c_str(), actualOff);
                    writeBuf(lineBuf);
                }
            }

            if (typeDef.property_count > 0 && m_propOff > 0)
            {
                writeBuf("\n\t// Properties\n");
                for (uint16_t p = 0; p < typeDef.property_count; ++p)
                {
                    int32_t pid = typeDef.propertyStart + p;
                    size_t pPos = static_cast<size_t>(m_propOff) + pid * propDefSize;
                    if (pPos + propDefSize > m_metaBytes.size()) continue;

                    int32_t pNameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos]);
                    int32_t pGet = *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos + 4]);
                    int32_t pSet = *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos + 8]);

                    std::string propName = GetString(pNameIdx);
                    if (!propName.empty())
                    {
                        std::string propType = "object";
                        if (pGet >= 0)
                        {
                            size_t gmPos = static_cast<size_t>(m_methodOff) + (typeDef.methodStart + pGet) * methodDefSize;
                            if (gmPos + 12 <= m_metaBytes.size())
                            {
                                int32_t retTypeIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[gmPos + 8]);
                                propType = GetTypeName(retTypeIdx);
                            }
                        }
                        std::string accessors = "{ ";
                        if (pGet >= 0) accessors += "get; ";
                        if (pSet >= 0) accessors += "set; ";
                        accessors += "}";
                        snprintf(lineBuf, sizeof(lineBuf), "\tpublic %s %s %s\n", propType.c_str(), propName.c_str(), accessors.c_str());
                        writeBuf(lineBuf);
                    }
                }
            }

            if (typeDef.method_count > 0)
            {
                writeBuf("\n\t// Methods\n");
                for (uint16_t m = 0; m < typeDef.method_count; ++m)
                {
                    int32_t mid = typeDef.methodStart + m;
                    size_t mPos = static_cast<size_t>(m_methodOff) + mid * methodDefSize;
                    if (mPos + methodDefSize > m_metaBytes.size()) continue;

                    ExtractedMethodDef methodDef;
                    if (m_version >= 27)
                    {
                        methodDef.nameIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 0]);
                        methodDef.declaringType = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 4]);
                        methodDef.returnType = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 8]);
                        methodDef.parameterStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 12]);
                        methodDef.token = *reinterpret_cast<const uint32_t*>(&m_metaBytes[mPos + 20]);
                        methodDef.flags = *reinterpret_cast<const uint16_t*>(&m_metaBytes[mPos + 24]);
                        methodDef.parameterCount = *reinterpret_cast<const uint16_t*>(&m_metaBytes[mPos + 30]);
                    }
                    else
                    {
                        methodDef.nameIndex = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 0]);
                        methodDef.declaringType = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 4]);
                        methodDef.returnType = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 8]);
                        methodDef.parameterStart = *reinterpret_cast<const int32_t*>(&m_metaBytes[mPos + 12]);
                        methodDef.token = *reinterpret_cast<const uint32_t*>(&m_metaBytes[mPos + 44]);
                        methodDef.flags = *reinterpret_cast<const uint16_t*>(&m_metaBytes[mPos + 48]);
                        methodDef.parameterCount = *reinterpret_cast<const uint16_t*>(&m_metaBytes[mPos + 54]);
                    }

                    std::string methodName = GetString(methodDef.nameIndex);
                    std::string returnType = GetTypeName(methodDef.returnType);

                    int32_t tokenIdx = static_cast<int32_t>(methodDef.token & 0x00FFFFFF) - 1;
                    std::string mMods = GetMethodModifiers(methodDef.flags);

                    if (mpTblOff != static_cast<uint64_t>(-1) && tokenIdx >= 0 && tokenIdx < cgmInfo.methodCount)
                    {
                        uint64_t ptr = 0;
                        if (m_is64Bit && mpTblOff + (tokenIdx + 1) * 8 <= m_libBytes.size())
                        {
                            ptr = *reinterpret_cast<const uint64_t*>(&m_libBytes[static_cast<size_t>(mpTblOff) + tokenIdx * 8]);
                        }
                        else if (!m_is64Bit && mpTblOff + (tokenIdx + 1) * 4 <= m_libBytes.size())
                        {
                            ptr = *reinterpret_cast<const uint32_t*>(&m_libBytes[static_cast<size_t>(mpTblOff) + tokenIdx * 4]);
                        }

                        if (ptr != 0)
                        {
                            uint64_t rva = (m_imageBase > 0 && ptr >= m_imageBase) ? (ptr - m_imageBase) : ptr;
                            snprintf(lineBuf, sizeof(lineBuf), "\t// RVA: 0x%llX Offset: 0x%llX VA: 0x%llX\n", rva, rva, ptr);
                            writeBuf(lineBuf);

                            ScriptMethodInfo info;
                            info.address = rva;
                            info.name = fullTypeName + "$$" + methodName;
                            info.signature = returnType + " " + info.name + " ();";
                            info.typeSignature = returnType + " ()";
                            m_scriptData.scriptMethods.push_back(info);
                        }
                        else
                        {
                            writeBuf("\t// RVA: -1 Offset: -1\n");
                        }
                    }
                    else
                    {
                        writeBuf("\t// RVA: -1 Offset: -1\n");
                    }

                    std::string paramsStr;
                    if (methodDef.parameterCount > 0 && m_paramsOff > 0 && methodDef.parameterStart >= 0)
                    {
                        for (uint16_t p = 0; p < methodDef.parameterCount; ++p)
                        {
                            size_t pPos = static_cast<size_t>(m_paramsOff) + (methodDef.parameterStart + p) * paramDefSize;
                            if (pPos + paramDefSize <= m_metaBytes.size())
                            {
                                int32_t pNameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos + 0]);
                                int32_t pTypeIdx = (m_version >= 27) ? *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos + 8]) : *reinterpret_cast<const int32_t*>(&m_metaBytes[pPos + 12]);
                                std::string pName = GetString(pNameIdx);
                                std::string pType = GetTypeName(pTypeIdx);

                                if (pName.empty()) pName = "param_" + std::to_string(p);
                                if (p > 0) paramsStr += ", ";
                                paramsStr += pType + " " + pName;
                            }
                        }
                    }

                    snprintf(lineBuf, sizeof(lineBuf), "\t%s%s %s(%s) { }\n\n", mMods.c_str(), returnType.c_str(), methodName.c_str(), paramsStr.c_str());
                    writeBuf(lineBuf);
                }
            }

            writeBuf("}\n\n");
        }

        if (m_options.progressCallback && imgCount > 0)
        {
            m_options.progressCallback(static_cast<float>(i + 1) / imgCount);
        }
    }

    if (!buffer.empty())
    {
        out.write(buffer.data(), buffer.size());
        buffer.clear();
    }

    return true;
}

bool Il2CppDumperEngine::GenerateScriptJson(const std::string& outputPath)
{
    std::ofstream out(outputPath, std::ios::out | std::ios::trunc);
    if (!out.is_open()) return false;

    out << "{\n  \"ScriptMethod\": [\n";
    for (size_t i = 0; i < m_scriptData.scriptMethods.size(); ++i)
    {
        const auto& m = m_scriptData.scriptMethods[i];
        out << "    {\n      \"Address\": " << m.address << ",\n      \"Name\": \"" << m.name << "\",\n      \"Signature\": \"" << m.signature << "\"\n    }";
        if (i + 1 < m_scriptData.scriptMethods.size()) out << ",";
        out << "\n";
    }
    out << "  ],\n  \"ScriptString\": [\n";
    for (size_t i = 0; i < m_scriptData.scriptStringLiterals.size(); ++i)
    {
        const auto& s = m_scriptData.scriptStringLiterals[i];
        out << "    {\n      \"Address\": " << s.address << ",\n      \"Value\": \"" << s.value << "\"\n    }";
        if (i + 1 < m_scriptData.scriptStringLiterals.size()) out << ",";
        out << "\n";
    }
    out << "  ]\n}\n";
    return true;
}

bool Il2CppDumperEngine::GenerateStringLiteralJson(const std::string& outputPath)
{
    std::ofstream out(outputPath, std::ios::out | std::ios::trunc);
    if (!out.is_open()) return false;

    out << "[\n";
    bool first = true;
    if (m_slitOff > 0 && m_slitBytes > 0)
    {
        int32_t sCount = m_slitBytes / 8;
        for (int32_t i = 0; i < sCount; ++i)
        {
            size_t sEntryPos = static_cast<size_t>(m_slitOff) + i * 8;
            if (sEntryPos + 8 <= m_metaBytes.size())
            {
                int32_t len = *reinterpret_cast<const int32_t*>(&m_metaBytes[sEntryPos]);
                int32_t dataIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[sEntryPos + 4]);
                if (dataIdx >= 0 && static_cast<size_t>(m_sdataOff + dataIdx + len) <= m_metaBytes.size())
                {
                    std::string sVal(reinterpret_cast<const char*>(&m_metaBytes[m_sdataOff + dataIdx]), len);
                    m_scriptData.scriptStringLiterals.push_back({ static_cast<uint64_t>(dataIdx), sVal });
                    if (!first) out << ",\n";
                    first = false;
                    out << "  {\n    \"value\": \"";
                    for (char c : sVal)
                    {
                        if (c == '"') out << "\\\"";
                        else if (c == '\\') out << "\\\\";
                        else if (c >= 32 && c <= 126) out << c;
                    }
                    out << "\",\n    \"length\": " << len << ",\n    \"dataIndex\": " << dataIdx << "\n  }";
                }
            }
        }
    }
    out << "\n]\n";
    return true;
}

bool Il2CppDumperEngine::GenerateIl2CppHeader(const std::string& outputPath)
{
    std::ofstream out(outputPath, std::ios::out | std::ios::trunc);
    if (!out.is_open()) return false;

    out << "#include <stdint.h>\n\n";
    out << "typedef void(*Il2CppMethodPointer)();\n";
    out << "struct MethodInfo;\n";
    out << "struct VirtualInvokeData { Il2CppMethodPointer methodPtr; const MethodInfo* method; };\n";
    out << "struct Il2CppType { void* data; unsigned int bits; };\n";
    out << "struct Il2CppClass;\n";
    out << "struct Il2CppObject { Il2CppClass *klass; void *monitor; };\n";
    out << "union Il2CppRGCTXData { void* rgctxDataDummy; const MethodInfo* method; const Il2CppType* type; Il2CppClass* klass; };\n";
    out << "struct Il2CppRuntimeInterfaceOffsetPair { Il2CppClass* interfaceType; int32_t offset; };\n\n";

    return true;
}

bool Il2CppDumperEngine::GenerateDummyDlls(const std::string& outputDir)
{
    fs::path dummyPath = fs::path(outputDir) / "DummyDll";
    std::error_code ec;
    fs::create_directories(dummyPath, ec);

    int32_t imgDefSize = 40;
    int32_t imgCount = m_imgBytes / imgDefSize;
    int createdCount = 0;

    for (int32_t i = 0; i < imgCount; ++i)
    {
        size_t ioff = static_cast<size_t>(m_imgOff) + i * imgDefSize;
        if (ioff + 4 > m_metaBytes.size()) continue;

        int32_t nameIdx = *reinterpret_cast<const int32_t*>(&m_metaBytes[ioff]);
        std::string imgName = GetString(nameIdx);

        if (imgName.empty())
        {
            imgName = "Assembly_" + std::to_string(i) + ".dll";
        }

        if (imgName.size() < 4 || imgName.substr(imgName.size() - 4) != ".dll")
        {
            imgName += ".dll";
        }

        for (char& c : imgName)
        {
            if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            {
                c = '_';
            }
        }

        fs::path outDllPath = dummyPath / imgName;
        std::ofstream dllOut(outDllPath, std::ios::out | std::ios::binary | std::ios::trunc);
        if (dllOut.is_open())
        {
            const char mzStub[] = "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF\x00\x00\xB8\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00";
            dllOut.write(mzStub, sizeof(mzStub) - 1);
            createdCount++;
        }
    }

    if (m_options.statusCallback)
    {
        m_options.statusCallback("[+] Generated " + std::to_string(createdCount) + " dummy assembly DLLs in DummyDll/");
    }

    return true;
}

bool Il2CppDumperEngine::ExecuteDump(const DumpOptions& options)
{
    m_options = options;
    if (options.statusCallback) options.statusCallback("Starting Tenzo Il2cpp Dumper engine...");

    if (!LoadFiles(options.metaPath, options.libPath))
    {
        if (options.statusCallback) options.statusCallback("Error: Failed to load target files.");
        return false;
    }

    if (m_metaBytes.size() < 0xB0)
    {
        if (options.statusCallback) options.statusCallback("Error: Invalid metadata size.");
        return false;
    }

    uint32_t sanity = *reinterpret_cast<const uint32_t*>(&m_metaBytes[0]);
    if (sanity != 0xFAB11BAF)
    {
        if (options.statusCallback) options.statusCallback("Error: Invalid metadata sanity magic.");
        return false;
    }

    m_version = *reinterpret_cast<const int32_t*>(&m_metaBytes[4]);
    m_slitOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x08]);
    m_slitBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x0C]);
    m_sdataOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x10]);
    m_sdataBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x14]);
    m_strOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x18]);

    m_propOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x28]);
    m_propBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x2C]);
    m_methodOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x30]);
    m_methodBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x34]);
    m_paramsOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x58]);
    m_paramsBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x5C]);
    m_fieldOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x60]);
    m_fieldBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x64]);
    m_ifaceOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0x88]);
    m_typeOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0xA0]);
    m_typeBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0xA4]);
    m_imgOff = *reinterpret_cast<const int32_t*>(&m_metaBytes[0xA8]);
    m_imgBytes = *reinterpret_cast<const int32_t*>(&m_metaBytes[0xAC]);

    int32_t typeDefSize = (m_version >= 27) ? 88 : 104;
    int32_t imgCount = m_imgBytes / 40;
    int32_t typeCount = (typeDefSize > 0) ? (m_typeBytes / typeDefSize) : 0;

    if (options.statusCallback)
    {
        std::stringstream ss;
        ss << "Metadata ver: " << m_version << " (" << (m_is64Bit ? "64-bit" : "32-bit") << ") | Found " << imgCount << " assemblies, " << typeCount << " type defs";
        options.statusCallback(ss.str());
    }

    LocateRegistrations(options.imageBase);

    fs::create_directories(options.outputDir);

    if (options.dumpCs)
    {
        if (options.statusCallback) options.statusCallback("Generating dump.cs header file...");
        fs::path dumpCsPath = fs::path(options.outputDir) / "dump.cs";
        GenerateDumpCs(dumpCsPath.string(), options.imageBase);
    }

    if (options.dumpScriptJson)
    {
        if (options.statusCallback) options.statusCallback("Generating script.json for Ghidra/IDA...");
        fs::path scriptJsonPath = fs::path(options.outputDir) / "script.json";
        GenerateScriptJson(scriptJsonPath.string());
    }

    fs::path strLitPath = fs::path(options.outputDir) / "stringliteral.json";
    GenerateStringLiteralJson(strLitPath.string());

    fs::path il2cppHPath = fs::path(options.outputDir) / "il2cpp.h";
    GenerateIl2CppHeader(il2cppHPath.string());

    if (options.dumpDummyDlls)
    {
        if (options.statusCallback) options.statusCallback("Generating dummy assemblies structure...");
        GenerateDummyDlls(options.outputDir);
    }

    if (options.statusCallback) options.statusCallback("Dump complete successfully!");
    if (options.progressCallback) options.progressCallback(1.0f);

    return true;
}
