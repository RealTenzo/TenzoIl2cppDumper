#ifndef BSTK_MEM_HPP
#define BSTK_MEM_HPP

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <functional>
#include <mutex>
#include <optional>

struct VmInfo
{
    uint64_t pvm = 0;
    uint64_t pvcpu0 = 0;
    uint32_t cpuCount = 0;
    uint64_t readCounter = 0;
    uint64_t regionSize = 0;
};

struct GuestTask
{
    uint64_t taskAddr = 0;
    uint64_t mm = 0;
    uint32_t pid = 0;
    uint32_t tgid = 0;
    std::string comm;
    std::string cmdline;
};

struct GuestMemoryRegion
{
    uint64_t start = 0;
    uint64_t end = 0;
    std::string name;
    uint64_t GetSize() const { return end > start ? end - start : 0; }
};

class BstkEngine
{
public:
    BstkEngine() = default;
    ~BstkEngine();

    bool Initialize(DWORD pid, bool verbose = false);
    void Shutdown();
    bool IsInitialized() const;

    bool SetupTask(const std::string& packageName = "com.dts.freefireth", bool verbose = false, std::function<void(const std::string&)> status = nullptr);
    uint64_t GetActiveCr3() const { return m_guestCr3; }
    void SetActiveCr3(uint64_t cr3) { m_guestCr3 = cr3; }
    const GuestTask& GetTask() const { return m_task; }

    uint64_t GetModuleBase(const std::string& moduleName, int mapIndex = 1);
    std::vector<GuestMemoryRegion> GetMemoryRegions();

    bool ReadGuestPhysical(uint64_t guestPhys, void* buffer, size_t size);
    bool ReadGuestKernel(uint64_t kernelVa, void* buffer, size_t size);
    bool ReadGuestUser(uint64_t guestCr3, uint64_t guestVa, void* buffer, size_t size);
    bool ReadGuestUser(uint64_t guestVa, void* buffer, size_t size)
    {
        return ReadGuestUser(m_guestCr3, guestVa, buffer, size);
    }

    template<typename T>
    bool ReadGuest(uint64_t address, T& value)
    {
        if (m_guestCr3 != 0 && address < 0xFFFF000000000000ULL)
            return ReadGuestUser(m_guestCr3, address, &value, sizeof(T));
        if (address >= 0xFFFF000000000000ULL)
            return ReadGuestKernel(address, &value, sizeof(T));
        return ReadGuestPhysical(address, &value, sizeof(T));
    }

    bool ReadBytes(uint64_t address, void* buffer, size_t size)
    {
        if (m_guestCr3 != 0 && address < 0xFFFF000000000000ULL)
            return ReadGuestUser(m_guestCr3, address, buffer, size);
        if (address >= 0xFFFF000000000000ULL)
            return ReadGuestKernel(address, buffer, size);
        return ReadGuestPhysical(address, buffer, size);
    }

    std::string ReadKernelString(uint64_t address, size_t maxLength);
    std::string ReadFileName(uint64_t file);

    static bool TryConvertKernelVirtualToPhysical(uint64_t kernelVa, uint64_t& outPhys);

private:
    std::optional<VmInfo> LocateVmInfo(bool verbose);
    std::pair<uint64_t, uint32_t> FindModuleInProcess(DWORD pid, const std::string& moduleName);
    bool ReadHostBytes(uint64_t address, void* buffer, size_t size);
    bool MapChunkViaBstkVmm(uint32_t chunkId, uint64_t& outChunkPointer);

    std::optional<uint64_t> FindChunkFromCache(uint32_t chunkId);
    std::optional<uint64_t> FindChunkFromTree(uint32_t chunkId);
    std::optional<uint64_t> FindPhysicalRange(uint64_t guestPhys);
    std::optional<uint64_t> TryPageMapCache(uint64_t guestPhys);
    std::optional<uint64_t> MapPhysicalPageToHostBase(uint64_t guestPhys);
    std::optional<uint64_t> MapPhysicalToHost(uint64_t guestPhys);
    std::optional<uint64_t> TranslateGuestVa(uint64_t guestCr3, uint64_t guestVa);

    bool FindTask(const std::string& packageName, GuestTask& outTask);
    bool ReadTask(uint64_t taskAddr, GuestTask& outTask);
    int ScoreTask(const GuestTask& task, const std::string& packageName);
    std::string ReadTaskComm(uint64_t taskAddr);
    std::string ReadTaskCmdline(uint64_t mm, uint64_t guestCr3);
    std::string ReadDentryName(uint64_t dentry);
    std::optional<uint64_t> ReadMmCr3(uint64_t mmVa);

    HANDLE m_hProcess = NULL;
    DWORD m_pid = 0;
    uint64_t m_moduleBase = 0;
    VmInfo m_vmInfo{};
    uint64_t m_guestCr3 = 0;
    GuestTask m_task{};
    std::string m_packageName;

    std::mutex m_cacheLock;
    struct PairHash {
        size_t operator()(const std::pair<uint64_t, uint64_t>& p) const {
            return std::hash<uint64_t>()(p.first) ^ (std::hash<uint64_t>()(p.second) << 1);
        }
    };
    std::unordered_map<std::pair<uint64_t, uint64_t>, uint64_t, PairHash> m_gvaToPhysicalCache;
    std::unordered_map<std::pair<uint64_t, uint64_t>, uint64_t, PairHash> m_gvaToHostCache;
    std::unordered_map<uint64_t, uint64_t> m_physToHostCache;
};

#endif
