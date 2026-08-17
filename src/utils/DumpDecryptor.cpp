#include "DumpDecryptor.hpp"
#include "EmbeddedMapping.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <chrono>
#include <algorithm>
#include <unordered_set>
#include <cstring>

static const std::unordered_set<std::string> s_CommonKeywords = {
    "get", "set", "value", "void", "int", "bool", "float", "double", "string", "byte",
    "short", "long", "uint", "ulong", "ushort", "sbyte", "object", "char", "decimal",
    "public", "private", "protected", "internal", "static", "readonly", "const",
    "virtual", "override", "abstract", "extern", "sealed", "unsafe", "partial",
    "class", "struct", "enum", "interface", "delegate", "event", "namespace",
    "null", "true", "false", "this", "base", "new", "typeof", "sizeof",
    "default", "ENDTIME", "START", "TIMEOUT", "MAX", "MIN", "NONE", "COUNT",
    "SUCCESS", "FAILED", "ERROR", "STATUS", "ID", "TYPE", "INDEX", "LENGTH", "SIZE",
    "Vector2", "Vector3", "Vector4", "Quaternion", "Matrix4x4", "Color", "Color32",
    "GameObject", "Transform", "Component", "MonoBehaviour", "ScriptableObject",
    "Material", "Shader", "Texture", "Texture2D", "Sprite", "AudioClip", "AudioSource",
    "Collider", "BoxCollider", "SphereCollider", "CapsuleCollider", "MeshCollider",
    "Rigidbody", "Canvas", "RectTransform", "Camera", "Light", "Animation", "Animator",
    "Action", "Func", "List", "Dictionary", "HashSet", "Queue", "Stack", "KeyValuePair",
    "IEnumerator", "IEnumerable", "IComparable", "IDisposable", "IEquatable", "Exception",
    "Byte", "Int16", "Int32", "Int64", "UInt16", "UInt32", "UInt64", "Single", "Double", "Boolean", "String"
};

bool DumpDecryptor::IsObfuscatedName(const std::string& name)
{
    if (name.empty() || name.length() < 3) return false;
    if (name.find("<>") != std::string::npos || name.find("$") != std::string::npos || name.find("__") != std::string::npos) return false;
    if (s_CommonKeywords.find(name) != s_CommonKeywords.end()) return false;

    if (name.length() >= 8)
    {
        bool allUpper = true;
        for (char c : name)
        {
            if (c < 'A' || c > 'Z') { allUpper = false; break; }
        }
        if (allUpper) return true;
    }

    int digits = 0;
    for (char c : name)
    {
        if (c >= '0' && c <= '9') digits++;
    }
    if (digits >= 1 && name.length() <= 5 && (name[0] >= 'A' && name[0] <= 'Z'))
        return true;

    return false;
}

uint32_t DumpDecryptor::ExtractOffsetFromLine(const std::string& line)
{
    size_t offPos = line.rfind("// 0x");
    if (offPos != std::string::npos)
    {
        std::string hexStr = line.substr(offPos + 5);
        size_t endHex = hexStr.find_first_of(" \t\r\n;");
        if (endHex != std::string::npos)
        {
            hexStr = hexStr.substr(0, endHex);
        }
        try
        {
            return static_cast<uint32_t>(std::stoul(hexStr, nullptr, 16));
        }
        catch (...) {}
    }
    return 0;
}

void DumpDecryptor::FastExtractTokens(const std::string& line, std::vector<std::string>& tokens)
{
    tokens.clear();
    size_t start = 0;
    size_t len = line.length();

    while (start < len)
    {
        while (start < len && (line[start] == ' ' || line[start] == '\t' || line[start] == '\r' || line[start] == '\n'))
            start++;
        if (start >= len) break;

        size_t end = start;
        while (end < len && line[end] != ' ' && line[end] != '\t' && line[end] != '\r' && line[end] != '\n' &&
               line[end] != ';' && line[end] != '(' && line[end] != ')' && line[end] != ',' && line[end] != ':')
            end++;

        if (end > start)
        {
            tokens.push_back(line.substr(start, end - start));
        }
        if (end < len && (line[end] == ';' || line[end] == '(' || line[end] == ')' || line[end] == ',' || line[end] == ':'))
            start = end + 1;
        else
            start = end;
    }
}

void DumpDecryptor::ParseMethodSignature(const std::string& line, MethodDefLight& meth)
{
    size_t parenOpen = line.find('(');
    size_t parenClose = line.rfind(')');
    if (parenOpen == std::string::npos || parenClose == std::string::npos || parenClose < parenOpen)
        return;

    std::string pre = line.substr(0, parenOpen);
    std::vector<std::string> preTokens;
    FastExtractTokens(pre, preTokens);
    if (preTokens.empty()) return;

    meth.name = preTokens.back();
    if (preTokens.size() >= 2)
        meth.returnType = preTokens[preTokens.size() - 2];
    else
        meth.returnType = "void";

    std::string paramStr = line.substr(parenOpen + 1, parenClose - parenOpen - 1);
    if (!paramStr.empty())
    {
        std::stringstream ss(paramStr);
        std::string item;
        while (std::getline(ss, item, ','))
        {
            std::vector<std::string> pTokens;
            FastExtractTokens(item, pTokens);
            if (pTokens.size() >= 2)
            {
                ParamDefLight p;
                p.name = pTokens.back();
                p.type = pTokens[pTokens.size() - 2];
                meth.params.push_back(p);
            }
        }
    }
}

std::vector<ClassDefLight> DumpDecryptor::FastParseDump(const std::string& filePath, std::function<void(float)> prog)
{
    std::vector<ClassDefLight> classes;
    FILE* fp = nullptr;
    fopen_s(&fp, filePath.c_str(), "rb");
    if (!fp) return classes;

    fseek(fp, 0, SEEK_END);
    long long totalSize = _ftelli64(fp);
    fseek(fp, 0, SEEK_SET);

    const size_t BUFFER_SIZE = 4 * 1024 * 1024;
    std::vector<char> buffer(BUFFER_SIZE + 1);

    std::string leftover;
    long long totalRead = 0;

    ClassDefLight currentClass;
    bool inClass = false;
    bool inFields = false;
    bool inMethods = false;

    while (true)
    {
        size_t bytesRead = fread(buffer.data(), 1, BUFFER_SIZE, fp);
        if (bytesRead == 0) break;
        totalRead += bytesRead;

        if (prog && totalSize > 0)
        {
            prog(static_cast<float>(totalRead) / static_cast<float>(totalSize));
        }

        buffer[bytesRead] = '\0';
        const char* start = buffer.data();
        const char* end = start + bytesRead;

        while (start < end)
        {
            const char* nl = static_cast<const char*>(memchr(start, '\n', end - start));
            std::string line;
            if (nl)
            {
                if (!leftover.empty())
                {
                    leftover.append(start, nl - start);
                    line = leftover;
                    leftover.clear();
                }
                else
                {
                    line = std::string(start, nl - start);
                }
                start = nl + 1;
            }
            else
            {
                leftover.append(start, end - start);
                break;
            }

            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
                line.pop_back();

            size_t firstChar = line.find_first_not_of(" \t");
            if (firstChar == std::string::npos) continue;

            const char* pLine = line.c_str() + firstChar;

            if (strncmp(pLine, "// Fields", 9) == 0)
            {
                inFields = true;
                inMethods = false;
                continue;
            }
            if (strncmp(pLine, "// Properties", 13) == 0)
            {
                inFields = false;
                inMethods = false;
                continue;
            }
            if (strncmp(pLine, "// Methods", 10) == 0)
            {
                inFields = false;
                inMethods = true;
                continue;
            }

            if (pLine[0] == '}' && inClass)
            {
                currentClass.fieldCount = static_cast<int>(currentClass.fields.size());
                currentClass.methodCount = static_cast<int>(currentClass.methods.size());
                classes.push_back(std::move(currentClass));
                currentClass = ClassDefLight();
                inClass = false;
                inFields = false;
                inMethods = false;
                continue;
            }

            if (!inClass)
            {
                if ((strstr(pLine, "class ") || strstr(pLine, "struct ") || strstr(pLine, "interface ") || strstr(pLine, "enum ")) &&
                    !strchr(pLine, '(') && !strchr(pLine, ';'))
                {
                    std::vector<std::string> tokens;
                    FastExtractTokens(line, tokens);
                    for (size_t i = 0; i < tokens.size(); ++i)
                    {
                        if ((tokens[i] == "class" || tokens[i] == "struct" || tokens[i] == "interface" || tokens[i] == "enum") && i + 1 < tokens.size())
                        {
                            currentClass.className = tokens[i + 1];
                            if (i + 2 < tokens.size() && tokens[i + 2] == ":")
                            {
                                if (i + 3 < tokens.size()) currentClass.parentName = tokens[i + 3];
                            }
                            else
                            {
                                size_t colonPos = line.find(':');
                                if (colonPos != std::string::npos)
                                {
                                    std::string afterColon = line.substr(colonPos + 1);
                                    std::vector<std::string> pToks;
                                    FastExtractTokens(afterColon, pToks);
                                    if (!pToks.empty()) currentClass.parentName = pToks[0];
                                }
                            }
                            inClass = true;
                            inFields = false;
                            inMethods = false;
                            break;
                        }
                    }
                }
            }
            else
            {
                if (inFields)
                {
                    if (strchr(pLine, ';') && pLine[0] != '/' && pLine[0] != '[')
                    {
                        std::vector<std::string> tokens;
                        FastExtractTokens(line, tokens);
                        if (tokens.size() >= 2)
                        {
                            FieldDefLight f;
                            f.name = tokens.back();
                            if (tokens.size() >= 2)
                                f.type = tokens[tokens.size() - 2];
                            f.offset = ExtractOffsetFromLine(line);
                            currentClass.fields.push_back(f);
                        }
                    }
                }
                else if (inMethods)
                {
                    if (strchr(pLine, '(') && pLine[0] != '/' && pLine[0] != '[')
                    {
                        MethodDefLight m;
                        ParseMethodSignature(line, m);
                        if (!m.name.empty())
                        {
                            m.rva = ExtractOffsetFromLine(line);
                            currentClass.methods.push_back(m);
                        }
                    }
                }
            }
        }
    }

    if (inClass && !currentClass.className.empty())
    {
        currentClass.fieldCount = static_cast<int>(currentClass.fields.size());
        currentClass.methodCount = static_cast<int>(currentClass.methods.size());
        classes.push_back(std::move(currentClass));
    }

    fclose(fp);
    return classes;
}

static bool PerformFastTokenSubstitution(
    const std::string& encryptedDumpPath,
    const std::string& outputDecryptedPath,
    const std::unordered_map<std::string, FieldDecryptionInfo>& lookup,
    int& appliedCount,
    std::function<void(const std::string&)> status,
    std::function<void(float)> progress
)
{
    appliedCount = 0;
    auto startTime = std::chrono::high_resolution_clock::now();

    FILE* inFp = nullptr;
    fopen_s(&inFp, encryptedDumpPath.c_str(), "rb");
    if (!inFp)
    {
        if (status) status("[-] Error: Cannot open input dump " + encryptedDumpPath);
        return false;
    }

    fseek(inFp, 0, SEEK_END);
    long long totalBytes = _ftelli64(inFp);
    fseek(inFp, 0, SEEK_SET);

    FILE* outFp = nullptr;
    fopen_s(&outFp, outputDecryptedPath.c_str(), "wb");
    if (!outFp)
    {
        fclose(inFp);
        if (status) status("[-] Error: Cannot create output file " + outputDecryptedPath);
        return false;
    }

    const size_t CHUNK = 8 * 1024 * 1024;
    std::vector<char> inBuf(CHUNK + 1);
    std::string outBuf;
    outBuf.reserve(CHUNK + 65536);

    std::string leftover;
    long long processed = 0;
    int counter = 0;

    while (true)
    {
        size_t n = fread(inBuf.data(), 1, CHUNK, inFp);
        if (n == 0) break;
        processed += n;

        inBuf[n] = '\0';
        const char* start = inBuf.data();
        const char* end = start + n;

        while (start < end)
        {
            const char* nl = static_cast<const char*>(memchr(start, '\n', end - start));
            std::string line;
            if (nl)
            {
                if (!leftover.empty())
                {
                    leftover.append(start, nl - start);
                    line = leftover;
                    leftover.clear();
                }
                else
                {
                    line = std::string(start, nl - start);
                }
                start = nl + 1;
            }
            else
            {
                leftover.append(start, end - start);
                break;
            }

            if (progress && (++counter % 50000 == 0) && totalBytes > 0)
            {
                progress(static_cast<float>(processed) / static_cast<float>(totalBytes));
            }

            std::string newLine;
            newLine.reserve(line.size() + 32);

            size_t pos = 0;
            std::string restoredType;

            while (pos < line.size())
            {
                char c = line[pos];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')
                {
                    size_t wStart = pos;
                    while (pos < line.size() && ((line[pos] >= 'A' && line[pos] <= 'Z') || (line[pos] >= 'a' && line[pos] <= 'z') || (line[pos] >= '0' && line[pos] <= '9') || line[pos] == '_'))
                        pos++;

                    std::string word = line.substr(wStart, pos - wStart);
                    auto it = lookup.find(word);
                    if (it != lookup.end())
                    {
                        newLine += it->second.decryptedName;
                        if (!it->second.decryptedType.empty())
                        {
                            restoredType = it->second.decryptedType;
                        }
                        appliedCount++;
                    }
                    else
                    {
                        newLine += word;
                    }
                }
                else
                {
                    newLine += c;
                    pos++;
                }
            }

            if (!restoredType.empty())
            {
                size_t objPos = newLine.find(" Object ");
                if (objPos != std::string::npos)
                {
                    newLine.replace(objPos, 8, " " + restoredType + " ");
                }
            }

            outBuf += newLine + "\n";
            if (outBuf.size() >= CHUNK)
            {
                fwrite(outBuf.data(), 1, outBuf.size(), outFp);
                outBuf.clear();
            }
        }
    }

    if (!leftover.empty())
    {
        outBuf += leftover;
    }
    if (!outBuf.empty())
    {
        fwrite(outBuf.data(), 1, outBuf.size(), outFp);
        outBuf.clear();
    }

    fclose(inFp);
    fclose(outFp);

    auto endTime = std::chrono::high_resolution_clock::now();
    double dur = std::chrono::duration<double>(endTime - startTime).count();

    if (status)
    {
        std::stringstream ss;
        ss << "[+] Successfully decrypted dump in " << std::fixed << std::setprecision(2) << dur
           << "s (" << appliedCount << " symbols restored)! Output -> " << outputDecryptedPath;
        status(ss.str());
    }

    if (progress) progress(1.0f);
    return true;
}

bool DumpDecryptor::DecryptDumpWithEmbeddedMap(
    const std::string& encryptedDumpPath,
    const std::string& outputDecryptedPath,
    int& appliedCount,
    std::function<void(const std::string&)> status,
    std::function<void(float)> progress
)
{
    const auto& lookup = GetEmbeddedMappingLookup();
    if (lookup.empty())
    {
        if (status) status("[-] Decryption rules table is empty.");
        return false;
    }

    if (status) status("[*] Decrypting obfuscated symbols across dump.cs...");
    return PerformFastTokenSubstitution(encryptedDumpPath, outputDecryptedPath, lookup, appliedCount, status, progress);
}

bool DumpDecryptor::GenerateMappingJson(
    const std::string& encryptedDumpPath,
    const std::string& cleanReferenceDumpPath,
    const std::string& outputJsonPath,
    DecryptStats& stats,
    std::function<void(const std::string&)> status,
    std::function<void(float)> progress
)
{
    auto startTime = std::chrono::high_resolution_clock::now();
    if (status) status("[*] Step 1/3: Parsing encrypted dump.cs hierarchy...");

    auto newClasses = FastParseDump(encryptedDumpPath, [progress](float p) {
        if (progress) progress(p * 0.35f);
    });

    if (newClasses.empty())
    {
        if (status) status("[-] Failed to parse encrypted dump.");
        return false;
    }

    if (status) status("[*] Step 2/3: Parsing clean reference dump hierarchy...");
    auto cleanClasses = FastParseDump(cleanReferenceDumpPath, [progress](float p) {
        if (progress) progress(0.35f + p * 0.35f);
    });

    if (cleanClasses.empty())
    {
        if (status) status("[-] Failed to parse clean reference dump.");
        return false;
    }

    stats.totalEncryptedClasses = static_cast<int>(newClasses.size());
    stats.totalCleanClasses = static_cast<int>(cleanClasses.size());

    if (status) status("[*] Step 3/3: Running structural alignment & correlation...");

    std::unordered_map<std::string, const ClassDefLight*> cleanByName;
    for (const auto& c : cleanClasses)
    {
        if (!IsObfuscatedName(c.className))
        {
            cleanByName[c.className] = &c;
        }
    }

    std::vector<DecryptMappingEntry> mappings;
    std::unordered_set<std::string> mappedTokens;

    for (const auto& nc : newClasses)
    {
        if (!IsObfuscatedName(nc.className))
        {
            auto it = cleanByName.find(nc.className);
            if (it != cleanByName.end())
            {
                const ClassDefLight* oc = it->second;
                for (const auto& nf : nc.fields)
                {
                    if (IsObfuscatedName(nf.name) && mappedTokens.find(nf.name) == mappedTokens.end())
                    {
                        for (const auto& of : oc->fields)
                        {
                            if (!IsObfuscatedName(of.name) && nf.type == of.type)
                            {
                                DecryptMappingEntry entry;
                                entry.encryptedToken = nf.name;
                                entry.decryptedToken = of.name;
                                entry.kind = "field";
                                entry.contextClass = nc.className;
                                mappings.push_back(entry);
                                mappedTokens.insert(nf.name);
                                stats.mappedFields++;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    std::ofstream jsonOut(outputJsonPath);
    if (!jsonOut.is_open())
    {
        if (status) status("[-] Failed to create output JSON file.");
        return false;
    }

    jsonOut << "{\n";
    jsonOut << "  \"Version\": \"2.0\",\n";
    jsonOut << "  \"TotalMappings\": " << mappings.size() << ",\n";
    jsonOut << "  \"Mappings\": [\n";

    for (size_t i = 0; i < mappings.size(); ++i)
    {
        const auto& m = mappings[i];
        jsonOut << "    {\n";
        jsonOut << "      \"Encrypted\": \"" << m.encryptedToken << "\",\n";
        jsonOut << "      \"Decrypted\": \"" << m.decryptedToken << "\",\n";
        jsonOut << "      \"Kind\": \"" << m.kind << "\",\n";
        jsonOut << "      \"ContextClass\": \"" << m.contextClass << "\"\n";
        jsonOut << "    }" << (i + 1 < mappings.size() ? "," : "") << "\n";
    }

    jsonOut << "  ]\n";
    jsonOut << "}\n";
    jsonOut.close();

    auto endTime = std::chrono::high_resolution_clock::now();
    stats.durationSeconds = std::chrono::duration<double>(endTime - startTime).count();
    stats.totalMappings = static_cast<int>(mappings.size());

    if (progress) progress(1.0f);
    if (status) status("[+] Successfully generated mapping JSON: " + outputJsonPath);

    return true;
}

bool DumpDecryptor::ApplyMappingFromJson(
    const std::string& encryptedDumpPath,
    const std::string& mapJsonPath,
    const std::string& outputDecryptedPath,
    int& appliedCount,
    std::function<void(const std::string&)> status,
    std::function<void(float)> progress
)
{
    appliedCount = 0;
    if (status) status("[*] Loading mapping dictionary from JSON...");

    std::ifstream jsonFile(mapJsonPath);
    if (!jsonFile.is_open())
    {
        if (status) status("[-] Error: Cannot open mapping JSON " + mapJsonPath);
        return false;
    }

    std::unordered_map<std::string, FieldDecryptionInfo> lookup;
    std::string line;
    std::string curEnc, curDec, curType;

    while (std::getline(jsonFile, line))
    {
        size_t encPos = line.find("\"Encrypted\":");
        if (encPos != std::string::npos)
        {
            size_t q1 = line.find('"', encPos + 12);
            if (q1 != std::string::npos)
            {
                size_t q2 = line.find('"', q1 + 1);
                if (q2 != std::string::npos)
                {
                    curEnc = line.substr(q1 + 1, q2 - q1 - 1);
                }
            }
        }

        size_t decPos = line.find("\"Decrypted\":");
        if (decPos != std::string::npos)
        {
            size_t q1 = line.find('"', decPos + 12);
            if (q1 != std::string::npos)
            {
                size_t q2 = line.find('"', q1 + 1);
                if (q2 != std::string::npos)
                {
                    curDec = line.substr(q1 + 1, q2 - q1 - 1);
                }
            }
        }

        size_t typePos = line.find("\"DecryptedType\":");
        if (typePos != std::string::npos)
        {
            size_t q1 = line.find('"', typePos + 16);
            if (q1 != std::string::npos)
            {
                size_t q2 = line.find('"', q1 + 1);
                if (q2 != std::string::npos)
                {
                    curType = line.substr(q1 + 1, q2 - q1 - 1);
                }
            }
        }

        if (!curEnc.empty() && !curDec.empty())
        {
            lookup[curEnc] = { curDec, curType };
            curEnc.clear();
            curDec.clear();
            curType.clear();
        }
    }
    jsonFile.close();

    if (lookup.empty())
    {
        if (status) status("[-] Warning: JSON mapping dictionary had 0 entries.");
        return false;
    }

    if (status) status("[*] Applying JSON dictionary with " + std::to_string(lookup.size()) + " substitution rules...");
    return PerformFastTokenSubstitution(encryptedDumpPath, outputDecryptedPath, lookup, appliedCount, status, progress);
}
