#include "UI.hpp"
#include "Animations.hpp"
#include <windows.h>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <thread>
#include <filesystem>
#include <cmath>

namespace fs = std::filesystem;

UserInterface::UserInterface()
{
    char exePathBuf[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exePathBuf, MAX_PATH);
    fs::path p(exePathBuf);
    m_exeDir = p.parent_path().string();

    fs::path dumpFolder = fs::path(m_exeDir) / "TenzoDump";
    std::error_code ec;
    fs::create_directories(dumpFolder, ec);
    m_dumpOutputDir = dumpFolder.string();

    strncpy_s(m_outputDir, m_dumpOutputDir.c_str(), sizeof(m_outputDir));

    std::vector<std::string> dumpCsCandidates = {
        (fs::path(m_dumpOutputDir) / "dump.cs").string(),
        (fs::path(m_exeDir) / "TenzoDump" / "dump.cs").string(),
        (fs::current_path() / "TenzoDump" / "dump.cs").string(),
        (fs::path(m_outputDir) / "dump.cs").string(),
        (fs::path(m_exeDir) / "dump.cs").string(),
        (fs::path(m_exeDir).parent_path() / "dump.cs").string(),
        (fs::current_path() / "dump.cs").string()
    };

    std::string defaultDumpCs = "";
    for (const auto& cPath : dumpCsCandidates)
    {
        if (fs::exists(cPath))
        {
            defaultDumpCs = cPath;
            break;
        }
    }
    if (defaultDumpCs.empty()) defaultDumpCs = (fs::path(m_dumpOutputDir) / "dump.cs").string();
    strncpy_s(m_decryptTargetDumpPath, defaultDumpCs.c_str(), sizeof(m_decryptTargetDumpPath));

    std::string defaultRefCs = (fs::path(m_exeDir) / "old_p.cs").string();
    if (!fs::exists(defaultRefCs)) defaultRefCs = (fs::path(m_exeDir).parent_path() / "old_p.cs").string();
    if (!fs::exists(defaultRefCs)) defaultRefCs = (fs::path(m_dumpOutputDir) / "dump_clean.cs").string();
    strncpy_s(m_decryptRefCleanDumpPath, defaultRefCs.c_str(), sizeof(m_decryptRefCleanDumpPath));

    std::string defaultMapJson = (fs::path(m_dumpOutputDir) / "dump_mapping.json").string();
    strncpy_s(m_decryptMapJsonPath, defaultMapJson.c_str(), sizeof(m_decryptMapJsonPath));

    std::string defaultDecryptedCs = (fs::path(m_dumpOutputDir) / "dump_decrypted.cs").string();
    strncpy_s(m_decryptOutputPath, defaultDecryptedCs.c_str(), sizeof(m_decryptOutputPath));

    ApplyTheme();
    AddLog("[+] Tenzo Il2cpp Dumper Engine Ready.");
    AddLog("[+] Output Folder: " + m_dumpOutputDir);

    if (fs::exists(defaultDumpCs))
    {
        AddLog("[+] Selected dump file: " + defaultDumpCs);
    }
}

void UserInterface::CopyToClipboard(const std::string& text)
{
    if (OpenClipboard(NULL))
    {
        EmptyClipboard();
        HGLOBAL hGlob = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
        if (hGlob)
        {
            memcpy(GlobalLock(hGlob), text.c_str(), text.size() + 1);
            GlobalUnlock(hGlob);
            SetClipboardData(CF_TEXT, hGlob);
        }
        CloseClipboard();
    }
}

void UserInterface::LoadFonts()
{
    ImGuiIO& io = ImGui::GetIO();
    std::string fontMainPath = "C:\\Windows\\Fonts\\segoeui.ttf";
    std::string fontBoldPath = "C:\\Windows\\Fonts\\segoeuib.ttf";
    std::string fontMonoPath = "C:\\Windows\\Fonts\\consola.ttf";

    if (!fs::exists(fontMainPath)) fontMainPath = "C:\\Windows\\Fonts\\tahoma.ttf";
    if (!fs::exists(fontBoldPath)) fontBoldPath = "C:\\Windows\\Fonts\\tahomabd.ttf";

    if (fs::exists(fontMainPath)) m_fontMain = io.Fonts->AddFontFromFileTTF(fontMainPath.c_str(), 15.0f);
    else m_fontMain = io.Fonts->AddFontDefault();

    if (fs::exists(fontBoldPath))
    {
        m_fontBold = io.Fonts->AddFontFromFileTTF(fontBoldPath.c_str(), 17.0f);
        m_fontTitle = io.Fonts->AddFontFromFileTTF(fontBoldPath.c_str(), 20.0f);
    }
    else
    {
        m_fontBold = m_fontMain;
        m_fontTitle = m_fontMain;
    }

    if (fs::exists(fontMonoPath)) m_fontMono = io.Fonts->AddFontFromFileTTF(fontMonoPath.c_str(), 14.0f);
    else m_fontMono = m_fontMain;
}

void UserInterface::ApplyTheme()
{
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.FrameRounding = 6.0f;
    style.ChildRounding = 6.0f;
    style.PopupRounding = 6.0f;
    style.ScrollbarRounding = 4.0f;
    style.GrabRounding = 4.0f;
    style.TabRounding = 4.0f;

    style.WindowPadding = ImVec2(14, 14);
    style.FramePadding = ImVec2(10, 7);
    style.ItemSpacing = ImVec2(10, 10);
    style.ItemInnerSpacing = ImVec2(6, 6);

    ImVec4* colors = style.Colors;
    colors[ImGuiCol_Text] = ImVec4(0.96f, 0.97f, 0.98f, 1.00f);
    colors[ImGuiCol_TextDisabled] = ImVec4(0.45f, 0.49f, 0.55f, 1.00f);
    colors[ImGuiCol_WindowBg] = ImVec4(0.06f, 0.07f, 0.09f, 1.00f);
    colors[ImGuiCol_ChildBg] = ImVec4(0.09f, 0.10f, 0.13f, 1.00f);
    colors[ImGuiCol_PopupBg] = ImVec4(0.09f, 0.10f, 0.13f, 1.00f);
    colors[ImGuiCol_Border] = ImVec4(0.16f, 0.19f, 0.25f, 1.00f);
    colors[ImGuiCol_BorderShadow] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
    colors[ImGuiCol_FrameBg] = ImVec4(0.12f, 0.14f, 0.18f, 1.00f);
    colors[ImGuiCol_FrameBgHovered] = ImVec4(0.16f, 0.19f, 0.26f, 1.00f);
    colors[ImGuiCol_FrameBgActive] = ImVec4(0.20f, 0.24f, 0.32f, 1.00f);
    colors[ImGuiCol_TitleBg] = ImVec4(0.05f, 0.06f, 0.08f, 1.00f);
    colors[ImGuiCol_TitleBgActive] = ImVec4(0.05f, 0.06f, 0.08f, 1.00f);
    colors[ImGuiCol_TitleBgCollapsed] = ImVec4(0.05f, 0.06f, 0.08f, 1.00f);
    colors[ImGuiCol_MenuBarBg] = ImVec4(0.08f, 0.09f, 0.12f, 1.00f);
    colors[ImGuiCol_ScrollbarBg] = ImVec4(0.07f, 0.08f, 0.10f, 1.00f);
    colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.20f, 0.24f, 0.32f, 1.00f);
    colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.26f, 0.31f, 0.40f, 1.00f);
    colors[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.32f, 0.38f, 0.48f, 1.00f);
    colors[ImGuiCol_CheckMark] = ImVec4(0.00f, 0.94f, 0.85f, 1.00f);
    colors[ImGuiCol_SliderGrab] = ImVec4(0.00f, 0.85f, 0.80f, 1.00f);
    colors[ImGuiCol_SliderGrabActive] = ImVec4(0.00f, 1.00f, 0.95f, 1.00f);
    colors[ImGuiCol_Button] = ImVec4(0.12f, 0.15f, 0.20f, 1.00f);
    colors[ImGuiCol_ButtonHovered] = ImVec4(0.17f, 0.22f, 0.30f, 1.00f);
    colors[ImGuiCol_ButtonActive] = ImVec4(0.22f, 0.28f, 0.38f, 1.00f);
    colors[ImGuiCol_Header] = ImVec4(0.13f, 0.17f, 0.23f, 1.00f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.18f, 0.23f, 0.32f, 1.00f);
    colors[ImGuiCol_HeaderActive] = ImVec4(0.24f, 0.30f, 0.40f, 1.00f);
    colors[ImGuiCol_Separator] = ImVec4(0.16f, 0.19f, 0.25f, 1.00f);
    colors[ImGuiCol_SeparatorHovered] = ImVec4(0.24f, 0.30f, 0.40f, 1.00f);
    colors[ImGuiCol_SeparatorActive] = ImVec4(0.00f, 0.94f, 0.85f, 1.00f);
    colors[ImGuiCol_PlotLines] = ImVec4(0.00f, 0.94f, 0.85f, 1.00f);
    colors[ImGuiCol_PlotHistogram] = ImVec4(0.00f, 0.94f, 0.85f, 1.00f);
    colors[ImGuiCol_PlotHistogramHovered] = ImVec4(0.20f, 1.00f, 0.90f, 1.00f);
    colors[ImGuiCol_TextSelectedBg] = ImVec4(0.00f, 0.70f, 0.75f, 0.35f);
}

void UserInterface::AddLog(const std::string& msg)
{
    m_logs.push_back(msg);
}

void UserInterface::RenderCustomTitleBar(bool* pOpen, void* hwnd)
{
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(10, 6));
    ImGui::BeginChild("CustomTitleBar", ImVec2(0, 42), false, ImGuiWindowFlags_NoScrollbar);

    float availWidth = ImGui::GetContentRegionAvail().x;
    HWND hWindow = static_cast<HWND>(hwnd);

    if (ImGui::IsWindowHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left))
    {
        if (ImGui::GetMousePos().x > 90 && ImGui::GetMousePos().x < availWidth - 140)
        {
            ::ReleaseCapture();
            ::SendMessageA(hWindow, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        }
    }

    ImDrawList* drawList = ImGui::GetWindowDrawList();
    ImVec2 winPos = ImGui::GetWindowPos();

    struct MacButton { ImVec2 pos; ImColor color; ImColor hoverColor; };
    MacButton btns[] = {
        { ImVec2(winPos.x + 18, winPos.y + 21), ImColor(255, 95, 86), ImColor(255, 120, 110) },
        { ImVec2(winPos.x + 38, winPos.y + 21), ImColor(255, 189, 46), ImColor(255, 210, 70) },
        { ImVec2(winPos.x + 58, winPos.y + 21), ImColor(39, 201, 63), ImColor(70, 220, 90) }
    };

    for (int i = 0; i < 3; ++i)
    {
        ImVec2 mousePos = ImGui::GetMousePos();
        float dist = std::sqrt((mousePos.x - btns[i].pos.x) * (mousePos.x - btns[i].pos.x) + (mousePos.y - btns[i].pos.y) * (mousePos.y - btns[i].pos.y));
        bool isHovered = (dist <= 7.0f);

        drawList->AddCircleFilled(btns[i].pos, 6.0f, isHovered ? btns[i].hoverColor : btns[i].color);

        if (isHovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left))
        {
            if (i == 0)
            {
                if (pOpen) *pOpen = false;
                ::PostQuitMessage(0);
            }
            else if (i == 1)
            {
                ::ShowWindow(hWindow, SW_MINIMIZE);
            }
        }
    }

    if (m_fontTitle) ImGui::PushFont(m_fontTitle);
    const char* titleText = "TENZO IL2CPP DUMPER";
    ImVec2 titleSize = ImGui::CalcTextSize(titleText);
    ImGui::SetCursorPosY((42.0f - titleSize.y) * 0.5f);
    ImGui::SetCursorPosX((availWidth - titleSize.x) * 0.5f);
    ImGui::TextColored(ImVec4(0.96f, 0.97f, 0.98f, 1.00f), "%s", titleText);
    if (m_fontTitle) ImGui::PopFont();

    ImGui::SameLine();
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::SetCursorPosY((42.0f - ImGui::GetFontSize()) * 0.5f);
    ImGui::SetCursorPosX(availWidth - 110);
    float fps = ImGui::GetIO().Framerate;
    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "%.1f FPS", fps);
    if (m_fontBold) ImGui::PopFont();

    ImGui::EndChild();
    ImGui::PopStyleVar();

    ImGui::Separator();
}

void UserInterface::RenderSidebar()
{
    ImGui::BeginChild("Sidebar", ImVec2(150, 0), true);

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 8));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(12, 10));

    struct TabItem { AppTab tab; const char* label; };
    TabItem tabs[] = {
        { AppTab::Dumping, "DUMPING" },
        { AppTab::Settings, "SETTINGS" },
        { AppTab::Offsets, "OFFSETS" },
        { AppTab::Decryptor, "DECRYPTOR" },
        { AppTab::About, "ABOUT" }
    };

    ImDrawList* drawList = ImGui::GetWindowDrawList();
    ImVec2 childPos = ImGui::GetWindowPos();

    for (int i = 0; i < 5; ++i)
    {
        bool isSelected = (m_activeTab == tabs[i].tab);
        float targetAlpha = isSelected ? 1.0f : 0.0f;
        m_tabAlpha[i] = UIAnimation::Lerp(m_tabAlpha[i], targetAlpha, ImGui::GetIO().DeltaTime * 16.0f);

        ImVec4 baseColor = ImVec4(0.12f, 0.15f, 0.20f, 1.00f);
        ImVec4 activeColor = ImVec4(0.18f, 0.24f, 0.33f, 1.00f);
        ImVec4 currentColor = UIAnimation::LerpColor(baseColor, activeColor, m_tabAlpha[i]);

        ImGui::PushStyleColor(ImGuiCol_Button, currentColor);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.16f, 0.21f, 0.29f, 1.00f));
        ImGui::PushStyleColor(ImGuiCol_Text, isSelected ? ImVec4(0.00f, 0.94f, 0.85f, 1.00f) : ImVec4(0.85f, 0.88f, 0.92f, 1.00f));

        if (m_fontBold) ImGui::PushFont(m_fontBold);
        if (ImGui::Button(tabs[i].label, ImVec2(126, 38)))
        {
            m_activeTab = tabs[i].tab;
        }
        if (m_fontBold) ImGui::PopFont();

        if (m_tabAlpha[i] > 0.01f)
        {
            float barY = childPos.y + 12 + i * 46;
            drawList->AddRectFilled(ImVec2(childPos.x + 3, barY), ImVec2(childPos.x + 7, barY + 38), ImColor(0, 240, 216, static_cast<int>(m_tabAlpha[i] * 255)), 2.0f);
        }

        ImGui::PopStyleColor(3);
    }

    ImGui::PopStyleVar(2);
    ImGui::EndChild();
}

void UserInterface::ExecuteAutoDump()
{
    if (m_isDumping) return;

    if (!m_memory.IsAttached())
    {
        if (!m_memory.AutoAttachHDPlayer())
        {
            AddLog("[-] Error: Target emulator process not found.");
            m_statusText = "Emulator Not Attached";
            return;
        }
        AddLog("[+] Attached to " + m_memory.GetAttachedName());
    }

    m_isDumping = true;
    m_targetProgress = 0.05f;
    m_statusText = "Locating Game Memory...";

    std::thread([this]() {
        fs::create_directories(m_outputDir);

        uint64_t libBase = 0, libSize = 0;
        AddLog("[*] Step 1/3: Reading libil2cpp.so...");

        bool foundLib = m_memory.FindLibil2cppRegion(libBase, libSize, [this](const std::string& msg) { AddLog(msg); });
        if (foundLib && libBase != 0 && libSize >= 0x100000)
        {
            std::stringstream ss;
            ss << "[+] Found libil2cpp.so at 0x" << std::hex << std::uppercase << libBase << " (" << std::dec << (libSize / 1024 / 1024) << " MB)";
            AddLog(ss.str());

            std::string libOut = (fs::path(m_outputDir) / "libil2cpp.so").string();
            AddLog("[*] Dumping libil2cpp.so -> " + libOut);
            m_memory.DumpRegionToFile(libBase, libSize, libOut, [this](float p) { m_targetProgress = 0.05f + p * 0.40f; });
            strncpy_s(m_libPath, libOut.c_str(), sizeof(m_libPath));

            std::stringstream ssBase;
            ssBase << "0x" << std::hex << std::uppercase << libBase;
            strncpy_s(m_imageBaseHex, ssBase.str().c_str(), sizeof(m_imageBaseHex));
        }
        else
        {
            AddLog("[-] Error: Failed to locate libil2cpp.so.");
            m_statusText = "libil2cpp Not Found";
            m_isDumping = false;
            return;
        }

        uint64_t metaBase = 0, metaSize = 0;
        m_statusText = "Reading Metadata...";
        AddLog("[*] Step 2/3: Reading global-metadata.dat...");

        bool foundMeta = m_memory.FindMetadataRegion(metaBase, metaSize, [this](const std::string& msg) { AddLog(msg); });
        if (foundMeta && metaBase != 0 && metaSize >= 0x40000)
        {
            std::stringstream ss;
            ss << "[+] Found global-metadata.dat at 0x" << std::hex << std::uppercase << metaBase << " (" << std::dec << (metaSize / 1024) << " KB)";
            AddLog(ss.str());

            std::string metaOut = (fs::path(m_outputDir) / "global-metadata.dat").string();
            AddLog("[*] Dumping global-metadata.dat -> " + metaOut);
            m_memory.DumpRegionToFile(metaBase, metaSize, metaOut, [this](float p) { m_targetProgress = 0.45f + p * 0.35f; });
            strncpy_s(m_metaPath, metaOut.c_str(), sizeof(m_metaPath));
        }
        else
        {
            AddLog("[-] Error: Failed to locate global-metadata.dat in memory.");
            m_statusText = "Metadata Not Found";
            m_isDumping = false;
            return;
        }

        if (strlen(m_metaPath) > 0 && strlen(m_libPath) > 0)
        {
            m_statusText = "Generating dump.cs & structures...";
            AddLog("[*] Step 3/3: Parsing IL2CPP & generating dump.cs...");

            DumpOptions opts;
            opts.metaPath = m_metaPath;
            opts.libPath = m_libPath;
            opts.outputDir = m_outputDir;
            opts.imageBase = OffsetScraper::ParseHexOffset(m_imageBaseHex);
            opts.dumpCs = m_dumpCs;
            opts.dumpScriptJson = m_dumpScriptJson;
            opts.dumpDummyDlls = m_dumpDummyDlls;
            opts.statusCallback = [this](const std::string& s) { AddLog(s); };
            opts.progressCallback = [this](float p) { m_targetProgress = 0.80f + p * 0.20f; };

            bool ok = m_dumperEngine.ExecuteDump(opts);
            if (ok)
            {
                m_statusText = "Dump Complete!";
                m_targetProgress = 1.0f;
                AddLog("[+] Dump finished successfully! Output in: " + std::string(m_outputDir));
            }
            else
            {
                m_statusText = "Parsing Failed";
                AddLog("[-] IL2CPP parsing failed.");
            }
        }

        m_isDumping = false;
    }).detach();
}

void UserInterface::ExecuteScrapeOffsetsAsync()
{
    if (m_isScraping) return;
    m_isScraping = true;

    std::thread([this]() {
        std::vector<std::string> searchPaths = {
            (fs::path(m_dumpOutputDir) / "dump.cs").string(),
            (fs::path(m_exeDir) / "TenzoDump" / "dump.cs").string(),
            (fs::current_path() / "TenzoDump" / "dump.cs").string(),
            (fs::path(m_outputDir) / "dump.cs").string(),
            (fs::path(m_exeDir) / "dump.cs").string(),
            (fs::path(m_exeDir).parent_path() / "dump.cs").string(),
            (fs::current_path() / "dump.cs").string()
        };

        std::string dumpCsPath;
        for (const auto& p : searchPaths)
        {
            if (fs::exists(p))
            {
                dumpCsPath = p;
                break;
            }
        }

        if (!dumpCsPath.empty())
        {
            auto offsets = OffsetScraper::ScrapeDumpFile(dumpCsPath, m_searchQuery);
            m_scrapedOffsets = offsets;
            AddLog("[+] Scraped " + std::to_string(m_scrapedOffsets.size()) + " game offsets from: " + dumpCsPath);
        }
        else
        {
            AddLog("[-] dump.cs not found in TenzoDump or output directory.");
        }
        m_isScraping = false;
    }).detach();
}

void UserInterface::ExecuteGenerateMapJsonAsync()
{
    if (m_isProcessingDecrypt) return;
    m_isProcessingDecrypt = true;
    m_decryptProgress = 0.05f;
    m_decryptStatusText = "Building JSON Map...";

    std::thread([this]() {
        std::string targetDump = m_decryptTargetDumpPath;
        std::string cleanDump = m_decryptRefCleanDumpPath;
        std::string outJson = m_decryptMapJsonPath;

        AddLog("[*] JSON Map Generator: Parsing hierarchies...");
        AddLog("[*] Encrypted: " + targetDump);
        AddLog("[*] Clean Reference: " + cleanDump);

        bool ok = DumpDecryptor::GenerateMappingJson(
            targetDump,
            cleanDump,
            outJson,
            m_decryptStats,
            [this](const std::string& msg) {
                m_decryptStatusText = msg;
                AddLog(msg);
            },
            [this](float p) {
                m_decryptProgress = p;
            }
        );

        if (ok)
        {
            m_decryptStatusText = "JSON Map Created Successfully!";
            m_decryptProgress = 1.0f;
            AddLog("[+] SUCCESS: Saved mapping JSON -> " + outJson);
        }
        else
        {
            m_decryptStatusText = "Map Generation Failed";
            AddLog("[-] Failed to create JSON map. Verify dump paths.");
        }

        m_isProcessingDecrypt = false;
    }).detach();
}

void UserInterface::ExecuteDecryptEmbeddedAsync()
{
    if (m_isProcessingDecrypt) return;
    m_isProcessingDecrypt = true;
    m_decryptProgress = 0.05f;
    m_decryptStatusText = "Decrypting dump...";

    std::thread([this]() {
        std::string targetDump = m_decryptTargetDumpPath;
        std::string outDump = m_decryptOutputPath;

        if (!fs::exists(targetDump))
        {
            if (fs::exists(targetDump + ".cs"))
            {
                targetDump += ".cs";
            }
            else if (fs::exists(fs::path(m_dumpOutputDir) / "dump.cs"))
            {
                targetDump = (fs::path(m_dumpOutputDir) / "dump.cs").string();
            }
            else if (fs::exists(fs::path(m_outputDir) / "dump.cs"))
            {
                targetDump = (fs::path(m_outputDir) / "dump.cs").string();
            }
            else if (fs::exists(fs::path(m_exeDir).parent_path() / "dump.cs"))
            {
                targetDump = (fs::path(m_exeDir).parent_path() / "dump.cs").string();
            }
            else if (fs::exists(fs::path(m_exeDir) / "dump.cs"))
            {
                targetDump = (fs::path(m_exeDir) / "dump.cs").string();
            }
            else if (fs::exists(fs::current_path() / "dump.cs"))
            {
                targetDump = (fs::current_path() / "dump.cs").string();
            }
        }

        if (outDump.empty() || outDump == targetDump)
        {
            fs::path tp(targetDump);
            outDump = (tp.parent_path() / "dump_decrypted.cs").string();
        }

        strncpy_s(m_decryptTargetDumpPath, targetDump.c_str(), sizeof(m_decryptTargetDumpPath));
        strncpy_s(m_decryptOutputPath, outDump.c_str(), sizeof(m_decryptOutputPath));

        AddLog("[*] Decryptor: Decrypting obfuscated symbols in dump...");
        AddLog("[*] Input File: " + targetDump);
        AddLog("[*] Output File: " + outDump);

        bool ok = DumpDecryptor::DecryptDumpWithEmbeddedMap(
            targetDump,
            outDump,
            m_appliedCount,
            [this](const std::string& msg) {
                m_decryptStatusText = msg;
                AddLog(msg);
            },
            [this](float p) {
                m_decryptProgress = p;
            }
        );

        if (ok)
        {
            m_decryptStatusText = "Dump Decrypted Successfully!";
            m_decryptProgress = 1.0f;
            AddLog("[+] SUCCESS: Generated decrypted dump -> " + outDump);
        }
        else
        {
            m_decryptStatusText = "Decryption Failed";
            AddLog("[-] Decryption failed. Please verify input dump path.");
        }

        m_isProcessingDecrypt = false;
    }).detach();
}

void UserInterface::ExecuteApplyMapJsonAsync()
{
    if (m_isProcessingDecrypt) return;
    m_isProcessingDecrypt = true;
    m_decryptProgress = 0.05f;
    m_decryptStatusText = "Applying JSON Map...";

    std::thread([this]() {
        std::string targetDump = m_decryptTargetDumpPath;
        std::string inJson = m_decryptMapJsonPath;
        std::string outDump = m_decryptOutputPath;

        AddLog("[*] Decryptor: Applying mapping dictionary...");
        AddLog("[*] Encrypted Dump: " + targetDump);
        AddLog("[*] Mapping JSON: " + inJson);
        AddLog("[*] Output File: " + outDump);

        bool ok = DumpDecryptor::ApplyMappingFromJson(
            targetDump,
            inJson,
            outDump,
            m_appliedCount,
            [this](const std::string& msg) {
                m_decryptStatusText = msg;
                AddLog(msg);
            },
            [this](float p) {
                m_decryptProgress = p;
            }
        );

        if (ok)
        {
            m_decryptStatusText = "Dump Decrypted Successfully!";
            m_decryptProgress = 1.0f;
            AddLog("[+] SUCCESS: Decrypted dump generated -> " + outDump);
        }
        else
        {
            m_decryptStatusText = "Decryption Failed";
            AddLog("[-] Decryption failed. Verify input files.");
        }

        m_isProcessingDecrypt = false;
    }).detach();
}

void UserInterface::ExecuteDumpingTask()
{
    ExecuteAutoDump();
}

void UserInterface::RenderTabDumping()
{
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "IL2CPP DUMPING & RAM EXTRACTION");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("DumpingControlPanel", ImVec2(0, 60), true);

    float pulseAlpha = UIAnimation::Pulse(3.0f, 0.75f, 1.00f);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.18f, 0.28f, 0.32f, pulseAlpha));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.24f, 0.36f, 0.40f, 1.00f));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(16, 8));

    if (m_fontBold) ImGui::PushFont(m_fontBold);
    if (ImGui::Button("[#] Start Full Auto Dump", ImVec2(200, 36)))
    {
        ExecuteAutoDump();
    }
    if (m_fontBold) ImGui::PopFont();

    ImGui::SameLine();
    ImGui::TextColored(ImVec4(0.85f, 0.88f, 0.92f, 1.00f), "Status: %s", m_statusText.c_str());

    ImGui::PopStyleVar();
    ImGui::PopStyleColor(2);
    ImGui::EndChild();

    ImGui::Spacing();

    m_currentProgress = UIAnimation::Lerp(m_currentProgress, m_targetProgress, ImGui::GetIO().DeltaTime * 6.0f);
    ImGui::PushStyleColor(ImGuiCol_PlotHistogram, ImVec4(0.00f, 0.85f, 0.80f, 1.00f));
    char pctBuf[32];
    snprintf(pctBuf, sizeof(pctBuf), "%.0f%%", m_currentProgress * 100.0f);
    ImGui::ProgressBar(m_currentProgress, ImVec2(-1, 24), pctBuf);
    ImGui::PopStyleColor();

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "EXECUTION LOGS");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("LogViewer", ImVec2(0, 0), true);
    if (m_fontMono) ImGui::PushFont(m_fontMono);

    for (const auto& log : m_logs)
    {
        if (log.rfind("[+]", 0) == 0)
        {
            ImGui::TextColored(ImVec4(0.35f, 0.95f, 0.55f, 1.00f), "%s", log.c_str());
        }
        else if (log.rfind("[-]", 0) == 0)
        {
            ImGui::TextColored(ImVec4(1.00f, 0.40f, 0.40f, 1.00f), "%s", log.c_str());
        }
        else if (log.rfind("[!]", 0) == 0)
        {
            ImGui::TextColored(ImVec4(1.00f, 0.80f, 0.30f, 1.00f), "%s", log.c_str());
        }
        else
        {
            ImGui::TextColored(ImVec4(0.80f, 0.85f, 0.90f, 1.00f), "%s", log.c_str());
        }
    }

    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY())
    {
        ImGui::SetScrollHereY(1.0f);
    }

    if (m_fontMono) ImGui::PopFont();
    ImGui::EndChild();
}

void UserInterface::RenderTabSettings()
{
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "DUMPING CONFIGURATION & PATHS");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("SettingsChild", ImVec2(0, 0), true);

    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "Target Package Name:");
    ImGui::SetNextItemWidth(380);
    ImGui::InputText("##PackageNameInput", m_packageName, sizeof(m_packageName));

    ImGui::SameLine();
    if (ImGui::Button("Apply Package", ImVec2(130, 30)))
    {
        m_memory.SetTargetPackage(m_packageName);
        AddLog("[+] Target package configured: " + std::string(m_packageName));
    }

    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "Target Paths:");
    ImGui::InputText("Output Folder", m_outputDir, sizeof(m_outputDir));
    ImGui::InputText("global-metadata.dat", m_metaPath, sizeof(m_metaPath));
    ImGui::InputText("libil2cpp.so", m_libPath, sizeof(m_libPath));
    ImGui::InputText("ImageBase (Hex)", m_imageBaseHex, sizeof(m_imageBaseHex));

    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "Generator Outputs:");
    ImGui::Checkbox("Dump CS (dump.cs)", &m_dumpCs);
    ImGui::Checkbox("Generate script.json (IDA / Ghidra)", &m_dumpScriptJson);
    ImGui::Checkbox("Generate Dummy DLLs", &m_dumpDummyDlls);

    ImGui::EndChild();
}

void UserInterface::RenderTabOffsets()
{
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "OFFSETS & INITBASE SOLVER");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("OffsetsChild", ImVec2(0, 0), true);

    if (ImGui::CollapsingHeader("1. INITBASE SOLVER (ARM PROLOGUE)", ImGuiTreeNodeFlags_DefaultOpen))
    {
        ImGui::Spacing();
        ImGui::Text("Enter ImageBase and Target Function Offset (or scan dump.cs signature):");

        ImGui::InputText("ImageBase", m_imageBaseHex, sizeof(m_imageBaseHex));
        ImGui::InputText("Target Func Offset", m_initBaseOffsetHex, sizeof(m_initBaseOffsetHex));

        ImGui::Spacing();

        if (ImGui::Button("Find Signature in dump.cs", ImVec2(210, 32)))
        {
            std::string dumpCsPath = (fs::path(m_dumpOutputDir) / "dump.cs").string();
            if (!fs::exists(dumpCsPath)) dumpCsPath = (fs::path(m_exeDir) / "dump.cs").string();
            if (!fs::exists(dumpCsPath)) dumpCsPath = (fs::path(m_outputDir) / "dump.cs").string();

            std::string sigMatched, sigErr;
            uint32_t off = OffsetScraper::FindSignatureInDumpCs(dumpCsPath, sigMatched, sigErr);
            if (off != 0)
            {
                std::stringstream ss;
                ss << "0x" << std::hex << std::uppercase << off;
                strncpy_s(m_initBaseOffsetHex, ss.str().c_str(), sizeof(m_initBaseOffsetHex));
                m_initBaseSigMatched = sigMatched;
                AddLog("[+] Found signature in dump.cs at offset: " + ss.str());
            }
            else
            {
                AddLog("[-] " + sigErr);
            }
        }

        ImGui::SameLine();
        if (ImGui::Button("Resolve InitBase", ImVec2(160, 32)))
        {
            uint32_t fnOff = OffsetScraper::ParseHexOffset(m_initBaseOffsetHex);
            uint64_t imageBase = OffsetScraper::ParseHexOffset(m_imageBaseHex);
            m_initBaseResult = OffsetScraper::ResolveInitBase(imageBase, fnOff, &m_memory);
            AddLog("[+] Disassembled function 0x" + std::string(m_initBaseOffsetHex) + ", Status: " + m_initBaseResult.statusMessage);
        }

        if (m_initBaseResult.success && m_initBaseResult.initBaseOffset != 0)
        {
            ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.12f, 0.22f, 0.20f, 1.00f));
            ImGui::BeginChild("InitBaseSuccessBox", ImVec2(0, 75), true);

            std::stringstream ssInit;
            ssInit << "0x" << std::hex << std::uppercase << m_initBaseResult.initBaseOffset;

            if (m_fontBold) ImGui::PushFont(m_fontBold);
            ImGui::TextColored(ImVec4(0.00f, 1.00f, 0.85f, 1.00f), "RESOLVED INITBASE: %s", ssInit.str().c_str());
            if (m_fontBold) ImGui::PopFont();

            ImGui::Text("Target Address: 0x%llX | Class: 0x%X", m_initBaseResult.resolvedAddress, m_initBaseResult.dereferencedPointer);

            ImGui::SameLine();
            if (ImGui::Button("Copy InitBase"))
            {
                CopyToClipboard(ssInit.str());
                AddLog("[+] Copied InitBase " + ssInit.str() + " to clipboard.");
            }

            ImGui::EndChild();
            ImGui::PopStyleColor();
        }

        if (!m_initBaseResult.disassemblyLog.empty())
        {
            ImGui::Spacing();
            ImGui::Text("Disassembly Trace:");
            ImGui::BeginChild("DisassemblyLogView", ImVec2(0, 110), true);
            if (m_fontMono) ImGui::PushFont(m_fontMono);
            ImGui::TextUnformatted(m_initBaseResult.disassemblyLog.c_str());
            if (m_fontMono) ImGui::PopFont();
            ImGui::EndChild();
        }

        ImGui::Spacing();
    }

    ImGui::Separator();
    ImGui::Spacing();

    if (ImGui::CollapsingHeader("2. SCRAPED GAME OFFSETS & BONES", ImGuiTreeNodeFlags_DefaultOpen))
    {
        ImGui::Spacing();

        if (ImGui::Button(m_isScraping ? "Scraping..." : "Scrape Offsets from dump.cs", ImVec2(220, 30)))
        {
            ExecuteScrapeOffsetsAsync();
        }

        ImGui::SameLine();
        ImGui::SetNextItemWidth(220);
        ImGui::InputText("Search Filter", m_searchQuery, sizeof(m_searchQuery));

        ImGui::SameLine();
        if (ImGui::Button("Export C# Code"))
        {
            m_generatedCodeText = OffsetScraper::GenerateCSharpCode(m_scrapedOffsets);
            m_showCodeViewer = true;
            CopyToClipboard(m_generatedCodeText);
            AddLog("[+] Generated & copied C# Offsets code to clipboard.");
        }

        ImGui::SameLine();
        if (ImGui::Button("Export C++ Header"))
        {
            m_generatedCodeText = OffsetScraper::GenerateCppCode(m_scrapedOffsets);
            m_showCodeViewer = true;
            CopyToClipboard(m_generatedCodeText);
            AddLog("[+] Generated & copied C++ Offsets code to clipboard.");
        }

        ImGui::Spacing();

        ImGui::Text("Category Filters:");
        ImGui::SameLine();

        const char* cats[] = { "ALL", "Player", "Bone", "Match", "Weapon", "SniperScope", "Avatar", "Camera", "Observer", "Attributes", "Aim" };
        for (int i = 0; i < 11; ++i)
        {
            bool isCatActive = (m_selectedCategory == cats[i]);
            if (isCatActive) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.00f, 0.65f, 0.70f, 1.00f));

            if (ImGui::Button(cats[i]))
            {
                m_selectedCategory = cats[i];
            }

            if (isCatActive) ImGui::PopStyleColor();
            ImGui::SameLine();
        }
        ImGui::NewLine();

        if (m_showCodeViewer && !m_generatedCodeText.empty())
        {
            ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.12f, 0.14f, 0.16f, 1.00f));
            ImGui::BeginChild("CodeViewerChild", ImVec2(0, 140), true);

            ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "Generated Code Preview (Copied to Clipboard):");
            ImGui::SameLine();
            if (ImGui::Button("Close Preview"))
            {
                m_showCodeViewer = false;
            }

            if (m_fontMono) ImGui::PushFont(m_fontMono);
            ImGui::TextUnformatted(m_generatedCodeText.c_str());
            if (m_fontMono) ImGui::PopFont();

            ImGui::EndChild();
            ImGui::PopStyleColor();
            ImGui::Spacing();
        }

        std::vector<DumpedOffsetItem> filtered;
        for (const auto& item : m_scrapedOffsets)
        {
            if (m_selectedCategory == "ALL" || item.category == m_selectedCategory)
            {
                filtered.push_back(item);
            }
        }

        ImGui::Text("Showing %d items:", static_cast<int>(filtered.size()));

        if (ImGui::BeginTable("OffsetTable", 6, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0, 300)))
        {
            ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 90.0f);
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 180.0f);
            ImGui::TableSetupColumn("Offset (Hex)", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableSetupColumn("Offset (Dec)", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableSetupColumn("Type / Class", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 80.0f);
            ImGui::TableHeadersRow();

            for (const auto& item : filtered)
            {
                ImGui::TableNextRow();

                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(item.category.c_str());

                ImGui::TableSetColumnIndex(1);
                if (m_fontBold) ImGui::PushFont(m_fontBold);
                ImGui::TextUnformatted(item.name.c_str());
                if (m_fontBold) ImGui::PopFont();

                ImGui::TableSetColumnIndex(2);
                if (m_fontMono) ImGui::PushFont(m_fontMono);
                ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "0x%X", item.offset);
                if (m_fontMono) ImGui::PopFont();

                ImGui::TableSetColumnIndex(3);
                if (m_fontMono) ImGui::PushFont(m_fontMono);
                ImGui::Text("%u", item.offset);
                if (m_fontMono) ImGui::PopFont();

                ImGui::TableSetColumnIndex(4);
                ImGui::Text("%s (%s)", item.fieldType.c_str(), item.className.c_str());

                ImGui::TableSetColumnIndex(5);
                ImGui::TextColored(item.offset != 0 ? ImVec4(0.4f, 1.0f, 0.4f, 1.0f) : ImVec4(0.8f, 0.4f, 0.4f, 1.0f), "%s", item.status.c_str());
            }
            ImGui::EndTable();
        }
    }

    ImGui::EndChild();
}

void UserInterface::RenderTabDecryptor()
{
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.90f, 0.85f, 1.00f), "DUMP DECRYPTOR");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("DecryptorChild", ImVec2(0, 0), true);

    ImGui::Text("Restore original class names, function names, and field offsets in dump.cs:");
    ImGui::Spacing();

    ImGui::InputText("Target Encrypted Dump (dump.cs)", m_decryptTargetDumpPath, sizeof(m_decryptTargetDumpPath));
    ImGui::InputText("Decrypted Output File", m_decryptOutputPath, sizeof(m_decryptOutputPath));

    ImGui::Spacing();
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    if (ImGui::Button(m_isProcessingDecrypt ? "Decrypting..." : "Decrypt Dump", ImVec2(240, 36)))
    {
        ExecuteDecryptEmbeddedAsync();
    }
    if (m_fontBold) ImGui::PopFont();

    if (m_appliedCount > 0)
    {
        ImGui::Spacing();
        ImGui::TextColored(ImVec4(0.4f, 1.0f, 0.4f, 1.0f), "[+] Successfully decrypted %d symbols across dump.cs!", m_appliedCount);
    }

    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored(ImVec4(0.85f, 0.85f, 0.85f, 1.00f), "Status: %s", m_decryptStatusText.c_str());

    if (m_isProcessingDecrypt || m_decryptProgress > 0.0f)
    {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, ImVec4(0.00f, 0.85f, 0.80f, 1.00f));
        char pctBuf[32];
        snprintf(pctBuf, sizeof(pctBuf), "%.0f%%", m_decryptProgress * 100.0f);
        ImGui::ProgressBar(m_decryptProgress, ImVec2(-1, 22), pctBuf);
        ImGui::PopStyleColor();
    }

    ImGui::EndChild();
}

void UserInterface::RenderTabAbout()
{
    if (m_fontBold) ImGui::PushFont(m_fontBold);
    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "ABOUT TENZO IL2CPP DUMPER");
    if (m_fontBold) ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("AboutChild", ImVec2(0, 0), true);
    ImGui::TextColored(ImVec4(0.00f, 0.94f, 0.85f, 1.00f), "Tenzo Il2cpp Dumper v1.0  By @Tenzo_Aoki");
    ImGui::Text("High-performance Unity IL2CPP memory dumper, offset finder & ARM disassembler solver.");
    ImGui::Separator();
    ImGui::Spacing();
    ImGui::TextColored(ImVec4(0.96f, 0.97f, 0.98f, 1.00f), "Core Engine Capabilities:");
    ImGui::Text(" - Clean dedicated TenzoDump output folder");
    ImGui::Text(" - High-precision offset scraper with full TenzoXCode Offsets & Bones extraction");
    ImGui::Text(" - Full ARM InitBase disassembler solver with real-time score verification");
    ImGui::Text(" - Built-in Dump Decryptor with exact strong types (ITransformNode, Transform, etc.)");
    ImGui::Text(" - Instant C# (TenzoXCode Offsets / Bones) & C++ code generator with clipboard export");
    ImGui::EndChild();
}

void UserInterface::Render(bool* pOpen, void* hwnd)
{
    if (m_fontMain) ImGui::PushFont(m_fontMain);

    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                             ImGuiWindowFlags_NoBringToFrontOnFocus;

    ImGui::Begin("MainContainer", pOpen, flags);

    RenderCustomTitleBar(pOpen, hwnd);

    RenderSidebar();
    ImGui::SameLine();

    ImGui::BeginChild("MainContentArea", ImVec2(0, 0), true);

    switch (m_activeTab)
    {
    case AppTab::Dumping: RenderTabDumping(); break;
    case AppTab::Settings: RenderTabSettings(); break;
    case AppTab::Offsets: RenderTabOffsets(); break;
    case AppTab::Decryptor: RenderTabDecryptor(); break;
    case AppTab::About: RenderTabAbout(); break;
    }

    ImGui::EndChild();

    ImGui::End();

    if (m_fontMain) ImGui::PopFont();
}
