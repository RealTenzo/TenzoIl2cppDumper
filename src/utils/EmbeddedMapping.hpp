#ifndef EMBEDDED_MAPPING_HPP
#define EMBEDDED_MAPPING_HPP

#include <unordered_map>
#include <string>

struct EmbeddedMappingEntry
{
    const char* encrypted;
    const char* decrypted;
    const char* decryptedType;
    const char* kind;
    const char* context;
};

extern const EmbeddedMappingEntry g_EmbeddedMappings[];
extern const size_t g_EmbeddedMappingsCount;

struct FieldDecryptionInfo
{
    std::string decryptedName;
    std::string decryptedType;
};

inline const std::unordered_map<std::string, FieldDecryptionInfo>& GetEmbeddedMappingLookup()
{
    static std::unordered_map<std::string, FieldDecryptionInfo> lookup;
    if (lookup.empty())
    {
        lookup.reserve(g_EmbeddedMappingsCount);
        for (size_t i = 0; i < g_EmbeddedMappingsCount; ++i)
        {
            lookup[g_EmbeddedMappings[i].encrypted] = {
                g_EmbeddedMappings[i].decrypted,
                g_EmbeddedMappings[i].decryptedType ? g_EmbeddedMappings[i].decryptedType : ""
            };
        }
    }
    return lookup;
}

inline const std::unordered_map<std::string, std::string>& GetDecryptedToEncryptedLookup()
{
    static std::unordered_map<std::string, std::string> lookup;
    if (lookup.empty())
    {
        lookup.reserve(g_EmbeddedMappingsCount);
        for (size_t i = 0; i < g_EmbeddedMappingsCount; ++i)
        {
            lookup[g_EmbeddedMappings[i].decrypted] = g_EmbeddedMappings[i].encrypted;
        }
    }
    return lookup;
}

#endif
