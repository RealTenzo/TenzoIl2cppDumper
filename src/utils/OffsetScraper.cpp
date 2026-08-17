#include "OffsetScraper.hpp"
#include "EmbeddedMapping.hpp"
#include "../core/MemoryEngine.hpp"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <unordered_map>
#include <map>
#include <iomanip>

uint32_t OffsetScraper::ParseHexOffset(const std::string& text)
{
    if (text.empty()) return 0;

    size_t offPos = text.find("Offset: 0x");
    if (offPos == std::string::npos) offPos = text.find("Offset: 0X");
    if (offPos != std::string::npos)
    {
        return static_cast<uint32_t>(std::strtoul(text.c_str() + offPos + 10, nullptr, 16));
    }

    size_t rvaPos = text.find("RVA: 0x");
    if (rvaPos == std::string::npos) rvaPos = text.find("RVA: 0X");
    if (rvaPos != std::string::npos)
    {
        return static_cast<uint32_t>(std::strtoul(text.c_str() + rvaPos + 7, nullptr, 16));
    }

    std::string clean = text;
    clean.erase(0, clean.find_first_not_of(" \t\r\n"));
    clean.erase(clean.find_last_not_of(" \t\r\n") + 1);
    if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0)
    {
        clean = clean.substr(2);
    }

    try
    {
        return static_cast<uint32_t>(std::stoul(clean, nullptr, 16));
    }
    catch (...)
    {
        return 0;
    }
}

std::vector<DumpedOffsetItem> OffsetScraper::ScrapeDumpFile(const std::string& dumpCsPath, const std::string& customQuery)
{
    std::vector<DumpedOffsetItem> results;
    std::ifstream fs(dumpCsPath, std::ios::binary);
    if (!fs.is_open()) return results;

    struct FieldData
    {
        uint32_t offset = 0;
        std::string type;
        std::string name;
        std::string line;
    };

    std::unordered_map<std::string, std::vector<FieldData>> classMap;
    std::unordered_map<std::string, FieldData> globalFieldLookup;
    std::string currentClass;
    std::string line;

    const auto& encToDec = GetEmbeddedMappingLookup();
    const auto& decToEnc = GetDecryptedToEncryptedLookup();

    while (std::getline(fs, line))
    {
        if (line.empty()) continue;

        size_t clsPos = line.find("class ");
        if (clsPos != std::string::npos && (clsPos == 0 || line[clsPos - 1] == ' '))
        {
            size_t nameStart = clsPos + 6;
            while (nameStart < line.size() && (line[nameStart] == ' ' || line[nameStart] == '\t')) nameStart++;
            size_t nameEnd = nameStart;
            while (nameEnd < line.size() && line[nameEnd] != ' ' && line[nameEnd] != '\t' && line[nameEnd] != ':' && line[nameEnd] != '\r' && line[nameEnd] != '\n' && line[nameEnd] != '{') nameEnd++;
            if (nameEnd > nameStart)
            {
                currentClass = line.substr(nameStart, nameEnd - nameStart);
                continue;
            }
        }

        size_t offIdx = line.find("// 0x");
        if (offIdx == std::string::npos) offIdx = line.find("// 0X");
        if (offIdx != std::string::npos)
        {
            uint32_t fOff = static_cast<uint32_t>(std::strtoul(line.c_str() + offIdx + 5, nullptr, 16));

            size_t semiIdx = line.rfind(';', offIdx);
            if (semiIdx != std::string::npos)
            {
                size_t nameEnd = semiIdx;
                while (nameEnd > 0 && (line[nameEnd - 1] == ' ' || line[nameEnd - 1] == '\t')) nameEnd--;
                size_t nameStart = nameEnd;
                while (nameStart > 0 && line[nameStart - 1] != ' ' && line[nameStart - 1] != '\t') nameStart--;

                std::string fName = line.substr(nameStart, nameEnd - nameStart);

                size_t typeEnd = nameStart;
                while (typeEnd > 0 && (line[typeEnd - 1] == ' ' || line[typeEnd - 1] == '\t')) typeEnd--;
                size_t typeStart = 0;
                size_t visPub = line.find("public ");
                size_t visProt = line.find("protected ");
                size_t visPriv = line.find("private ");
                size_t visInt = line.find("internal ");
                if (visPub != std::string::npos && visPub < typeEnd) typeStart = visPub + 7;
                else if (visProt != std::string::npos && visProt < typeEnd) typeStart = visProt + 10;
                else if (visPriv != std::string::npos && visPriv < typeEnd) typeStart = visPriv + 8;
                else if (visInt != std::string::npos && visInt < typeEnd) typeStart = visInt + 9;

                std::string fType = (typeEnd > typeStart) ? line.substr(typeStart, typeEnd - typeStart) : "";
                fType.erase(0, fType.find_first_not_of(" \t\r\n"));
                fType.erase(fType.find_last_not_of(" \t\r\n") + 1);

                std::string trmLine = line;
                trmLine.erase(0, trmLine.find_first_not_of(" \t\r\n"));
                trmLine.erase(trmLine.find_last_not_of(" \t\r\n") + 1);

                FieldData fd{ fOff, fType, fName, trmLine };
                if (!currentClass.empty())
                {
                    classMap[currentClass].push_back(fd);
                }
                globalFieldLookup[fName] = fd;
            }
        }
    }

    if (!customQuery.empty())
    {
        std::string q = customQuery;
        std::transform(q.begin(), q.end(), q.begin(), ::tolower);

        for (const auto& [cName, fields] : classMap)
        {
            std::string cLower = cName;
            std::transform(cLower.begin(), cLower.end(), cLower.begin(), ::tolower);

            for (const auto& f : fields)
            {
                std::string fNameLower = f.name;
                std::transform(fNameLower.begin(), fNameLower.end(), fNameLower.begin(), ::tolower);

                std::stringstream ssHex;
                ssHex << "0x" << std::hex << f.offset;
                std::string hexStr = ssHex.str();

                if (cLower.find(q) != std::string::npos ||
                    fNameLower.find(q) != std::string::npos ||
                    hexStr == q)
                {
                    DumpedOffsetItem item;
                    item.category = "Search";
                    item.name = f.name;
                    item.offset = f.offset;
                    item.fieldType = f.type;
                    item.fieldName = f.name;
                    item.className = cName;
                    item.matchedLine = f.line;
                    item.status = "Matched";
                    results.push_back(item);
                }
            }
        }
        return results;
    }

    std::vector<DumpedOffsetItem> outItems;

    auto resolveCandidateOffset = [&](const std::vector<std::string>& classCandidates, const std::vector<std::string>& fieldCandidates, std::string& outType, std::string& outLine, std::string& outClass, std::string& outField) -> uint32_t {
        for (const auto& cCandidate : classCandidates)
        {
            std::string encClass;
            auto cIt = decToEnc.find(cCandidate);
            if (cIt != decToEnc.end()) encClass = cIt->second;

            for (const auto& [cName, fields] : classMap)
            {
                bool classMatched = (cName == cCandidate || (!encClass.empty() && cName == encClass) || cName.find(cCandidate) != std::string::npos);
                if (!classMatched) continue;

                for (const auto& fCandidate : fieldCandidates)
                {
                    std::string encField;
                    auto fIt = decToEnc.find(fCandidate);
                    if (fIt != decToEnc.end()) encField = fIt->second;

                    for (const auto& f : fields)
                    {
                        bool fieldMatched = (f.name == fCandidate || (!encField.empty() && f.name == encField) || f.name.find(fCandidate) != std::string::npos);
                        if (!fieldMatched)
                        {
                            auto decIt = encToDec.find(f.name);
                            if (decIt != encToDec.end() && (decIt->second.decryptedName == fCandidate || decIt->second.decryptedName.find(fCandidate) != std::string::npos))
                            {
                                fieldMatched = true;
                            }
                        }

                        if (fieldMatched && f.offset != 0)
                        {
                            outType = f.type;
                            outLine = f.line;
                            outClass = cName;
                            outField = f.name;
                            return f.offset;
                        }
                    }
                }
            }
        }

        for (const auto& fCandidate : fieldCandidates)
        {
            std::string encField;
            auto fIt = decToEnc.find(fCandidate);
            if (fIt != decToEnc.end()) encField = fIt->second;

            for (const auto& [fName, fData] : globalFieldLookup)
            {
                bool fieldMatched = (fName == fCandidate || (!encField.empty() && fName == encField));
                if (!fieldMatched)
                {
                    auto decIt = encToDec.find(fName);
                    if (decIt != encToDec.end() && decIt->second.decryptedName == fCandidate)
                    {
                        fieldMatched = true;
                    }
                }

                if (fieldMatched && fData.offset != 0)
                {
                    outType = fData.type;
                    outLine = fData.line;
                    outClass = "";
                    outField = fData.name;
                    return fData.offset;
                }
            }
        }

        return 0;
    };

    auto addOffset = [&](const std::string& cat, const std::string& name, const std::vector<std::string>& classes, const std::vector<std::string>& fields, const std::string& defaultType, uint32_t fallbackValue = 0) {
        std::string matchedType = defaultType;
        std::string matchedLine;
        std::string matchedClass = classes.empty() ? "" : classes[0];
        std::string matchedField = fields.empty() ? "" : fields[0];
        uint32_t off = resolveCandidateOffset(classes, fields, matchedType, matchedLine, matchedClass, matchedField);
        if (off == 0 && fallbackValue != 0)
        {
            off = fallbackValue;
        }
        outItems.push_back({ cat, name, off, matchedType, matchedField, matchedClass, matchedLine.empty() ? (matchedClass + "." + matchedField + "; // 0x" + std::to_string(off)) : matchedLine, off != 0 ? "Found" : "Not Found" });
    };

    addOffset("Core", "StaticClass", { "Engine", "Class", "Il2CppClass" }, { "StaticClass", "m_StaticClass", "staticClass", "ClassOffset" }, "uint32", 0x5C);

    addOffset("Match", "CurrentMatch", { "MatchGame", "EMKJHAJNPDH", "Match" }, { "m_Match", "Match", "CurrentMatch", "m_CurrentMatch" }, "Match", 0x50);
    addOffset("Match", "MatchStatus", { "EMKJHAJNPDH", "MatchGame", "Match" }, { "MatchStatus", "m_MatchStatus", "m_Status", "Status", "matchStatus" }, "uint32", 0x8C);
    addOffset("Match", "LocalPlayer", { "EMKJHAJNPDH", "MatchGame", "Match" }, { "LocalPlayer", "m_LocalPlayer", "localPlayer", "Player" }, "Player", 0x94);
    addOffset("Match", "DictionaryEntities", { "EMKJHAJNPDH", "MatchGame", "Match" }, { "DictionaryEntities", "m_DictionaryEntities", "Entities", "Dictionary", "m_Entities" }, "Dictionary", 0x68);

    addOffset("Player", "Player_IsDead", { "AttackableEntity", "Player", "Entity" }, { "isDead", "m_IsDead", "IsDead", "dead", "m_Dead" }, "bool", 0x50);
    addOffset("Player", "Player_Name", { "Player", "AttackableEntity", "PlayerNetwork" }, { "OriginalNickName", "m_Name", "name", "Name", "PlayerName", "m_PlayerName", "TeamColorStr" }, "string", 0x2E0);
    addOffset("Player", "Player_Data", { "ReplicationEntity", "Player", "Entity" }, { "PRIDataPool", "m_PRIDataPool", "DataPool", "Player_Data", "m_Data" }, "PRIDataPool", 0x48);
    addOffset("Player", "Player_ShadowBase", { "PlayerNetwork", "Player" }, { "m_ShadowState", "ShadowState", "Player_ShadowBase", "ShadowBase", "LJBAALIHDEE", "m_Shadow" }, "PlayerNetwork", 0x18B8);
    addOffset("Player", "XPose", { "Player" }, { "XPose", "m_XPose", "xpose", "m_xpose" }, "uint32", 0x78);

    addOffset("Avatar", "AvatarManager", { "Player" }, { "KPMDIPJINJO", "AvatarManager", "m_AvatarManager", "avatarManager" }, "AvatarManager", 0x4C0);
    addOffset("Avatar", "Avatar", { "AvatarManager", "Player" }, { "Avatar", "m_Avatar", "avatar", "IUmaAvatar" }, "Avatar", 0xA8);
    addOffset("Avatar", "Avatar_IsVisible", { "UmaAvatarSimple", "Avatar", "IUmaAvatar", "Player" }, { "IsVisible", "m_IsVisible", "isVisible", "m_isVisible", "Visible" }, "bool", 0x95);
    addOffset("Avatar", "Avatar_Data", { "Avatar", "UmaAvatarSimple", "Player" }, { "Avatar_Data", "m_AvatarData", "UMAData", "Data", "m_Data" }, "UMAData", 0x14);
    addOffset("Avatar", "Avatar_Data_IsTeam", { "UMAData", "Avatar", "Player" }, { "isTeammate", "m_isTeammate", "IsTeam", "isTeam", "IsTeammate" }, "bool", 0x59);

    addOffset("Camera", "FollowCamera", { "Player" }, { "OHEPMNHMJMK", "FollowCamera", "m_FollowCamera", "followCamera" }, "FollowCamera", 0x450);
    addOffset("Camera", "Camera", { "CameraControllerBase", "FollowCamera", "Player" }, { "Camera", "m_Camera", "camera" }, "Camera", 0x18);
    addOffset("Camera", "AimRotation", { "Player" }, { "<MDCADLIAJIH>k__BackingField", "AimRotation", "m_AimRotation", "aimRotation", "AimRot" }, "Quaternion", 0x400);
    addOffset("Camera", "MainCameraTransform", { "Player", "Camera", "CameraControllerBase" }, { "MainCameraTransform", "m_MainCameraTransform", "Transform", "m_Transform" }, "Transform", 0x24C);

    addOffset("Weapon", "Weapon", { "Player" }, { "Weapon", "m_Weapon", "FDAEPHMIEPC", "weapon" }, "Weapon", 0x348);
    addOffset("Weapon", "WeaponData", { "FDAEPHMIEPC", "Weapon" }, { "JFPPEJHPMNH", "WeaponData", "m_WeaponData", "weaponData" }, "WeaponData", 0x50);
    addOffset("Weapon", "WeaponName", { "FDAEPHMIEPC", "Weapon" }, { "WeaponName", "m_WeaponName", "weaponName", "name" }, "string", 0x38);
    addOffset("Weapon", "WeaponRecoil", { "FDAEPHMIEPC", "Weapon" }, { "WeaponRecoil", "m_WeaponRecoil", "weaponRecoil", "Recoil", "recoil" }, "float", 0xC);

    addOffset("Weapon", "Player_WeaponOnHand", { "Player" }, { "GFKMKMIPOPI", "WeaponOnHand", "m_WeaponOnHand", "Player_WeaponOnHand" }, "Weapon", 0x102C);
    addOffset("Weapon", "Player_ActiveUISightingWeapon", { "Player" }, { "ActiveUISightingWeapon", "m_ActiveUISightingWeapon", "activeUISightingWeapon" }, "Weapon", 0x3F4);
    addOffset("Weapon", "Weapon_Data", { "FDAEPHMIEPC" }, { "DJMMOHAJFPB", "Weapon_Data", "m_WeaponData", "AGACNOCEEFP" }, "WeaponData", 0x64);
    addOffset("WeaponData", "WeaponData_Type", { "AGACNOCEEFP" }, { "HEAGNMLDJLA", "WeaponData_Type", "Type", "WeaponType", "weaponType" }, "int", 0x50);
    addOffset("WeaponData", "WeaponData_AimType", { "AGACNOCEEFP" }, { "EJKCLOFONLG", "WeaponData_AimType", "AimType", "aimType" }, "int", 0xB8);

    addOffset("SniperScope", "Scope_Start", { "MOFILAHBLIF", "SightAttachmentParams" }, { "PMKBCNGACEN", "Scope_Start", "sight_ui_center_heal" }, "uint32", 0x24);
    addOffset("SniperScope", "Scope_SnapRange", { "MOFILAHBLIF", "SightAttachmentParams" }, { "FFOCLLBINDI", "Scope_SnapRange", "sight_aim_assist_snap_range" }, "float", 0x40);
    addOffset("SniperScope", "Scope_DistPrioCoef", { "MOFILAHBLIF", "SightAttachmentParams" }, { "NDONLNHDBEN", "Scope_DistPrioCoef", "sight_aim_assist_distprio_coef" }, "float", 0x50);

    addOffset("Core", "ViewMatrix", { "Camera", "Player", "Engine" }, { "ViewMatrix", "m_ViewMatrix", "viewMatrix" }, "uint32", 0xE8);
    addOffset("Observer", "CurrentObserver", { "Match", "Observer", "EMKJHAJNPDH" }, { "CurrentObserver", "m_CurrentObserver", "Observer", "m_Observer" }, "Observer", 0xB4);
    addOffset("Observer", "ObserverPlayer", { "Observer", "Match" }, { "ObserverPlayer", "m_ObserverPlayer", "Player", "m_Player" }, "Player", 0x28);

    addOffset("Attributes", "LocalPlayerAttributes", { "Player" }, { "LocalPlayerAttributes", "m_LocalPlayerAttributes", "PlayerAttributes", "Attributes" }, "PlayerAttributes", 0x13CC);
    addOffset("Attributes", "NoReload", { "PlayerAttributes", "Player" }, { "NoReload", "m_NoReload", "noReload" }, "bool", 0x99);

    addOffset("Aim", "sAim1", { "Player", "AimSystem", "FDAEPHMIEPC" }, { "<NNFKGNCILNK>k__BackingField", "sAim1", "m_sAim1" }, "uint32", 0x540);
    addOffset("Aim", "sAim2", { "Player", "AimSystem", "FDAEPHMIEPC" }, { "sAim2", "m_sAim2" }, "uint32", 0x978);
    addOffset("Aim", "sAim3", { "Player", "AimSystem", "FDAEPHMIEPC" }, { "sAim3", "m_sAim3" }, "uint32", 0x38);
    addOffset("Aim", "sAim4", { "Player", "AimSystem", "FDAEPHMIEPC" }, { "sAim4", "m_sAim4" }, "uint32", 0x2C);
    addOffset("Aim", "porul", { "Player", "AimSystem" }, { "porul", "m_porul" }, "uint32", 0x54);

    addOffset("Aim", "pomba", { "Player", "AimSystem" }, { "OKOLMFJKGEC", "pomba", "m_pomba" }, "uint32", 0x488);
    addOffset("Aim", "bisteca", { "Player", "AimSystem" }, { "bisteca", "m_bisteca" }, "uint32", 0x808);
    addOffset("Aim", "arma", { "Player", "AimSystem" }, { "OKOLMFJKGEC", "arma", "m_arma" }, "uint32", 0x488);
    addOffset("Aim", "tiro", { "Player", "AimSystem" }, { "tiro", "m_tiro" }, "uint32", 0x38);

    addOffset("Bone", "Head", { "Player" }, { "PEMOFNFCLFB", "m_BloodEffectNode", "BloodEffect", "m_HeadNode", "HeadNode", "Head", "m_Head" }, "ITransformNode", 0x458);
    addOffset("Bone", "Breast", { "Player" }, { "GOLAIKOPNJK", "m_BreastNode", "BreastNode", "Breast", "m_Breast" }, "ITransformNode", 0x454);
    addOffset("Bone", "Chest", { "Player" }, { "DIDHPFKMJJE", "m_SkateboardNode", "SkateboardNode", "m_ChestNode", "ChestNode", "Chest", "m_Chest", "Skateboard" }, "ITransformNode", 0x45C);
    addOffset("Bone", "Neck", { "Player" }, { "KAKOKIHEPCF", "m_FlightNode", "FlightNode", "m_NeckNode", "NeckNode", "Neck", "m_Neck", "Flight" }, "ITransformNode", 0x460);
    addOffset("Bone", "Root", { "Player" }, { "GCEICMOOFIA", "CLOEKEADCHD", "m_RootNode", "m_BoneRootNode", "BoneRootNode", "RootNode", "Root", "m_Root" }, "ITransformNode", 0x464);
    addOffset("Bone", "Hip", { "Player" }, { "HNFBCFKKCJP", "m_PelvisNode", "PelvisNode", "m_HipNode", "HipNode", "Hip", "Pelvis", "m_Pelvis" }, "ITransformNode", 0x470);

    addOffset("Bone", "LeftShoulder", { "Player" }, { "NBHOEOOCIIG", "m_LeftShoulderNode", "LeftShoulderNode", "LeftShoulder", "LeftClavicle", "m_LeftClavicleNode" }, "ITransformNode", 0x48C);
    addOffset("Bone", "RightShoulder", { "Player" }, { "OEJFBHIIBBG", "m_RightShoulderNode", "RightShoulderNode", "RightShoulder", "RightClavicle", "m_RightClavicleNode" }, "ITransformNode", 0x490);
    addOffset("Bone", "LeftHand", { "Player" }, { "OEHAGFIGILO", "JLLMBADGKJP", "m_LeftHandNode", "LeftHandNode", "m_LeftWeaponNode", "LeftWeaponNode", "LeftHand", "LeftWeapon" }, "ITransformNode", 0x484);
    addOffset("Bone", "RightHand", { "Player" }, { "INHGPBHOKPF", "m_RightHandNode", "RightHandNode", "m_RightWeaponNode", "RightWeaponNode", "RightHand", "RightWeapon" }, "ITransformNode", 0x480);

    addOffset("Bone", "LeftFoot", { "Player" }, { "BOHFCEHMJBD", "m_LeftFootNode", "LeftFootNode", "m_LeftToeNode", "LeftToeNode", "LeftFoot", "LeftToe" }, "ITransformNode", 0x474);
    addOffset("Bone", "RightFoot", { "Player" }, { "BIPBNNIFCNO", "m_RightFootNode", "RightFootNode", "m_RightToeNode", "RightToeNode", "RightFoot", "RightToe" }, "ITransformNode", 0x478);
    addOffset("Bone", "LeftLeg", { "Player" }, { "KMIANNCLNOJ", "PNPBBNDANEM", "m_LeftLegNode", "LeftLegNode", "m_LeftKneeNode", "LeftKneeNode", "LeftLeg", "LeftKnee" }, "ITransformNode", 0x49C);
    addOffset("Bone", "RightLeg", { "Player" }, { "KNBJLEHOPIL", "DIHJDDNIJHP", "m_RightLegNode", "RightLegNode", "m_RightKneeNode", "RightKneeNode", "RightLeg", "RightKnee" }, "ITransformNode", 0x4A0);
    addOffset("Bone", "RightAnkle", { "Player" }, { "HNFBCFKKCJP", "DIHJDDNIJHP", "m_RightAnkleNode", "RightAnkleNode", "RightAnkle" }, "ITransformNode", 0x470);
    addOffset("Bone", "LeftAnkle", { "Player" }, { "KNFKIDHJCCO", "PNPBBNDANEM", "m_LeftAnkleNode", "LeftAnkleNode", "LeftAnkle" }, "ITransformNode", 0x46C);

    addOffset("Bone", "Eye", { "Player" }, { "GLAHJFDDNJC", "m_EyeNode", "EyeNode", "Eye", "m_CameraTarget", "CameraTarget" }, "ITransformNode", 0x3D0);

    return outItems;
}

uint32_t OffsetScraper::FindSignatureInDumpCs(const std::string& dumpCsPath, std::string& outSignature, std::string& outError)
{
    outSignature.clear();
    outError.clear();

    std::ifstream fs(dumpCsPath);
    if (!fs.is_open())
    {
        outError = "dump.cs file not found. Run dumping first.";
        return 0;
    }

    std::string lastComment;
    std::string line;

    while (std::getline(fs, line))
    {
        std::string trm = line;
        trm.erase(0, trm.find_first_not_of(" \t\r\n"));
        trm.erase(trm.find_last_not_of(" \t\r\n") + 1);

        if (trm.rfind("// RVA:", 0) == 0 || trm.find("Offset: 0x") != std::string::npos)
        {
            lastComment = trm;
            continue;
        }

        if (trm.find("CurrentCSRandomBuffManager") != std::string::npos ||
            (trm.rfind("public static", 0) == 0 && trm.find("Current") != std::string::npos && (trm.find("Manager") != std::string::npos || trm.find("Facade") != std::string::npos)))
        {
            if (!lastComment.empty())
            {
                uint32_t off = ParseHexOffset(lastComment);
                if (off != 0)
                {
                    outSignature = lastComment + "\n\t" + trm;
                    return off;
                }
            }
        }
    }

    outError = "Could not find signature in dump.cs.";
    return 0;
}

InitBaseResult OffsetScraper::ResolveInitBase(uint64_t imageBase, uint32_t fnOffset, const MemoryEngine* mem)
{
    InitBaseResult rslt;
    rslt.inputOffset = fnOffset;

    if (imageBase == 0 || !mem || !mem->IsAttached())
    {
        rslt.statusMessage = "Not Connected";
        rslt.disassemblyLog = "[-] Error: Emulator process is not attached or Il2CppBase is 0x0. Attach to emulator first.";
        return rslt;
    }

    uint64_t fnAdr = imageBase + fnOffset;
    uint8_t cd[200];
    if (!mem->ReadBytes(fnAdr, cd, sizeof(cd)))
    {
        rslt.statusMessage = "Read Failed";
        rslt.disassemblyLog = "[-] Error: Failed to read memory at target function offset.";
        return rslt;
    }

    std::stringstream logBldr;
    logBldr << "[>] Disassembling Function at 0x" << std::hex << std::uppercase << fnAdr << " (Offset: 0x" << fnOffset << "):\n";

    std::vector<InitBaseCandidate> cndList;

    for (size_t i = 0; i < sizeof(cd) - 12; i += 4)
    {
        uint32_t insn = *reinterpret_cast<const uint32_t*>(&cd[i]);
        uint32_t insnAdr = fnOffset + static_cast<uint32_t>(i);

        if ((insn & 0xFFF00000) == 0xE5900000 && (insn & 0x000F0000) == 0x000F0000)
        {
            uint32_t regD = (insn >> 12) & 0xF;
            uint32_t imm = insn & 0xFFF;
            bool isAdd = (insn & (1 << 23)) != 0;
            uint32_t pcLdr = insnAdr + 8;
            uint32_t litPoolOff = isAdd ? (pcLdr + imm) : (pcLdr - imm);

            uint32_t nxtInsn = *reinterpret_cast<const uint32_t*>(&cd[i + 4]);
            bool isAddPc = (nxtInsn & 0xFFF000F0) == 0xE0800000 && ((nxtInsn >> 16) & 0xF) == 0xF;
            uint32_t pcAdd = insnAdr + 4 + 8;

            uint64_t litPoolAdr = imageBase + litPoolOff;
            uint32_t litVal = 0;

            if (mem->Read(litPoolAdr, litVal))
            {
                uint32_t cndInitBase = 0;

                if (isAddPc || litVal < 0x20000000)
                {
                    cndInitBase = pcAdd + litVal;
                }
                else if (litVal >= imageBase)
                {
                    cndInitBase = static_cast<uint32_t>(litVal - imageBase);
                }

                if (cndInitBase != 0)
                {
                    uint64_t trgAdr = imageBase + cndInitBase;
                    uint32_t drfCls = 0;
                    mem->Read(trgAdr, drfCls);

                    uint32_t stCls = 0;
                    if (drfCls > 0x10000000)
                    {
                        mem->Read(drfCls + 0x5C, stCls);
                        if (stCls == 0) mem->Read(drfCls + 0x48, stCls);
                    }

                    int scr = 0;
                    if (drfCls == 0 || drfCls == 1)
                    {
                        scr = 0;
                        logBldr << "  +0x" << std::hex << std::uppercase << i << ": LDR R" << std::dec << regD << ", [PC, #0x" << std::hex << imm << "] -> Offset 0x" << cndInitBase << " (Flag = 0x" << drfCls << ") [Ignored]\n";
                    }
                    else if (drfCls > 0x10000000)
                    {
                        scr = 50;
                        if (stCls > 0x10000000) scr += 100;

                        logBldr << "  +0x" << std::hex << std::uppercase << i << ": LDR R" << std::dec << regD << ", [PC, #0x" << std::hex << imm << "] -> Candidate 0x" << cndInitBase << " (Class: 0x" << drfCls << ", StaticClass: 0x" << stCls << ", Score=" << std::dec << scr << ")\n";

                        InitBaseCandidate cand;
                        cand.initBaseOffset = cndInitBase;
                        cand.resolvedAddress = trgAdr;
                        cand.dereferencedClass = drfCls;
                        cand.staticClassPtr = stCls;
                        cand.score = scr;
                        std::stringstream disLine;
                        disLine << "+0x" << std::hex << std::uppercase << i << ": LDR R" << std::dec << regD << ", [PC, #0x" << std::hex << imm << "]";
                        cand.disassemblyLine = disLine.str();
                        cndList.push_back(cand);
                    }
                }
            }
        }
    }

    if (!cndList.empty())
    {
        InitBaseCandidate bst = cndList[0];
        for (const auto& c : cndList)
        {
            if (c.score > bst.score) bst = c;
        }

        rslt.success = true;
        rslt.initBaseOffset = bst.initBaseOffset;
        rslt.resolvedAddress = bst.resolvedAddress;
        rslt.dereferencedPointer = bst.dereferencedClass;
        rslt.candidates = cndList;
        rslt.statusMessage = "Verified & Valid";

        logBldr << "\n[+] Resolved InitBase Offset: 0x" << std::hex << std::uppercase << bst.initBaseOffset << "\n";
        logBldr << "[+] Target Address: 0x" << bst.resolvedAddress << " -> Class: 0x" << bst.dereferencedClass << " -> StaticClass: 0x" << bst.staticClassPtr << "\n";
        rslt.disassemblyLog = logBldr.str();
        return rslt;
    }

    rslt.statusMessage = "Not Found";
    logBldr << "[-] No valid Il2CppClass InitBase pointer found in function prologue.\n";
    rslt.disassemblyLog = logBldr.str();
    return rslt;
}

std::string OffsetScraper::GenerateCSharpCode(const std::vector<DumpedOffsetItem>& items)
{
    std::stringstream sb;
    sb << "namespace TenzoXCode\n{\n";
    sb << "    internal static class Offsets\n    {\n";
    sb << "        internal static ulong Il2CppBase = 0;\n";
    sb << "        internal static ulong Il2CppSize = 0;\n";

    std::vector<DumpedOffsetItem> bones;
    std::vector<DumpedOffsetItem> others;

    for (const auto& item : items)
    {
        if (item.category == "Bone") bones.push_back(item);
        else others.push_back(item);
    }

    for (const auto& o : others)
    {
        sb << "        internal static uint " << o.name << " = 0x" << std::hex << std::uppercase << o.offset << ";\n";
    }

    sb << "    }\n}\n\n";

    if (!bones.empty())
    {
        sb << "namespace TenzoXCode\n{\n";
        sb << "    public enum Bones : uint\n    {\n";
        for (size_t i = 0; i < bones.size(); ++i)
        {
            sb << "        " << bones[i].name << " = 0x" << std::hex << std::uppercase << bones[i].offset;
            if (i + 1 < bones.size()) sb << ",";
            sb << "\n";
        }
        sb << "    }\n}\n";
    }

    return sb.str();
}

std::string OffsetScraper::GenerateCppCode(const std::vector<DumpedOffsetItem>& items)
{
    std::stringstream sb;
    sb << "#pragma once\n#include <cstdint>\n\n";
    sb << "namespace TenzoXCode\n{\n";
    sb << "    namespace Offsets\n    {\n";
    sb << "        inline uint64_t Il2CppBase = 0;\n";
    sb << "        inline uint64_t Il2CppSize = 0;\n";

    std::vector<DumpedOffsetItem> bones;
    std::vector<DumpedOffsetItem> others;

    for (const auto& item : items)
    {
        if (item.category == "Bone") bones.push_back(item);
        else others.push_back(item);
    }

    for (const auto& o : others)
    {
        sb << "        constexpr uint32_t " << o.name << " = 0x" << std::hex << std::uppercase << o.offset << ";\n";
    }
    sb << "    }\n\n";

    if (!bones.empty())
    {
        sb << "    enum class Bones : uint32_t\n    {\n";
        for (size_t i = 0; i < bones.size(); ++i)
        {
            sb << "        " << bones[i].name << " = 0x" << std::hex << std::uppercase << bones[i].offset;
            if (i + 1 < bones.size()) sb << ",";
            sb << "\n";
        }
        sb << "    };\n";
    }

    sb << "}\n";
    return sb.str();
}
