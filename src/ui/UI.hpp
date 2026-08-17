#ifndef UI_HPP
#define UI_HPP

#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include "imgui.h"
#include "../core/MemoryEngine.hpp"
#include "../core/Il2CppDumper.hpp"
#include "../utils/OffsetScraper.hpp"
#include "../utils/DumpDecryptor.hpp"

enum class AppTab
{
    Dumping,
    Settings,
    Offsets,
    Decryptor,
    About
};

class UserInterface
{
public:
    UserInterface();
    ~UserInterface() = default;

    void ApplyTheme();
    void LoadFonts();
    void Render(bool* pOpen, void* hwnd);
    void AddLog(const std::string& msg);

private:
    void RenderCustomTitleBar(bool* pOpen, void* hwnd);
    void RenderSidebar();
    void RenderTabDumping();
    void RenderTabSettings();
    void RenderTabOffsets();
    void RenderTabDecryptor();
    void RenderTabAbout();

    void ExecuteAutoDump();
    void ExecuteDumpingTask();
    void ExecuteScrapeOffsetsAsync();
    void ExecuteDecryptEmbeddedAsync();
    void ExecuteGenerateMapJsonAsync();
    void ExecuteApplyMapJsonAsync();
    void CopyToClipboard(const std::string& text);

    AppTab m_activeTab = AppTab::Dumping;
    float m_tabAlpha[5] = { 1.0f, 0.0f, 0.0f, 0.0f, 0.0f };

    char m_packageName[256] = "com.dts.freefireth";
    char m_libPath[512] = "";
    char m_metaPath[512] = "";
    char m_outputDir[512] = "";
    char m_imageBaseHex[64] = "0x0";
    char m_searchQuery[256] = "";
    char m_initBaseOffsetHex[64] = "";
    std::string m_selectedCategory = "ALL";

    char m_decryptTargetDumpPath[512] = "";
    char m_decryptRefCleanDumpPath[512] = "";
    char m_decryptMapJsonPath[512] = "";
    char m_decryptOutputPath[512] = "";
    std::atomic<bool> m_isProcessingDecrypt = false;
    float m_decryptProgress = 0.0f;
    std::string m_decryptStatusText = "Idle";
    DecryptStats m_decryptStats;
    int m_appliedCount = 0;

    bool m_dumpCs = true;
    bool m_dumpScriptJson = true;
    bool m_dumpDummyDlls = true;

    std::atomic<bool> m_isDumping = false;
    std::atomic<bool> m_isScraping = false;
    float m_targetProgress = 0.0f;
    float m_currentProgress = 0.0f;
    std::string m_statusText = "Idle";
    std::vector<std::string> m_logs;

    MemoryEngine m_memory;
    Il2CppDumperEngine m_dumperEngine;

    std::vector<DumpedOffsetItem> m_scrapedOffsets;
    InitBaseResult m_initBaseResult;
    std::string m_initBaseSigMatched;
    std::string m_generatedCodeText;
    bool m_showCodeViewer = false;
    std::string m_exeDir;
    std::string m_dumpOutputDir;

    ImFont* m_fontMain = nullptr;
    ImFont* m_fontBold = nullptr;
    ImFont* m_fontTitle = nullptr;
    ImFont* m_fontMono = nullptr;
};

#endif
