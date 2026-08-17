#ifndef MEMORY_ENGINE_HPP
#define MEMORY_ENGINE_HPP

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <functional>
#include <cstdint>
#include "BstkMem.hpp"

struct MemoryRegion
{
    uint64_t start = 0;
    uint64_t end = 0;
    uint32_t state = 0;
    uint32_t protect = 0;
    uint32_t type = 0;
    std::string name;

    uint64_t GetSize() const { return end > start ? end - start : 0; }
};

struct ProcessInfo
{
    DWORD pid = 0;
    std::string name;
};

class MemoryEngine
{
public:
    MemoryEngine() = default;
    ~MemoryEngine();

    static std::vector<ProcessInfo> GetRunningProcesses();
    bool AttachProcess(DWORD pid);
    bool AttachProcessByName(const std::string& processName);
    bool AutoAttachHDPlayer();
    void Detach();
    bool IsAttached() const { return m_hProcess != NULL; }
    DWORD GetAttachedPid() const { return m_pid; }
    std::string GetAttachedName() const { return m_attachedName; }

    bool ReadBytes(uint64_t address, void* buffer, size_t size) const;

    template<typename T>
    bool Read(uint64_t address, T& value) const
    {
        return ReadBytes(address, &value, sizeof(T));
    }

    std::vector<MemoryRegion> QueryMemoryRegions() const;

    bool FindLibil2cppRegion(uint64_t& outBase, uint64_t& outSize, std::function<void(const std::string&)> status = nullptr);
    bool FindMetadataRegion(uint64_t& outBase, uint64_t& outSize, std::function<void(const std::string&)> status = nullptr);

    bool DumpRegionToFile(uint64_t startAddress, uint64_t size, const std::string& outputPath, std::function<void(float)> progress = nullptr);

    uint64_t GetElfMemorySize(uint64_t elfBase) const;
    uint64_t ComputeMetadataSize(uint64_t metadataBase) const;
    bool IsLibil2cppElf(uint64_t elfBase, uint64_t elfSize) const;

    bool IsBstkActive() const { return m_bstk.IsInitialized() && m_bstk.GetActiveCr3() != 0; }
    BstkEngine& GetBstk() { return m_bstk; }
    const BstkEngine& GetBstk() const { return m_bstk; }

    void SetTargetPackage(const std::string& pkg) { m_targetPackage = pkg; }
    std::string GetTargetPackage() const { return m_targetPackage; }

private:
    HANDLE m_hProcess = NULL;
    DWORD m_pid = 0;
    std::string m_attachedName;
    std::string m_targetPackage = "com.dts.freefireth";
    mutable BstkEngine m_bstk;
};

#endif
