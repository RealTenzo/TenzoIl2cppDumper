#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "BstkMem.hpp"
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <iostream>
#include <sstream>

namespace Offsets
{
    constexpr uint64_t VmCpuCount = 0x3C;
    constexpr uint64_t VmReadCounter = 0x10AFF0;
    constexpr uint64_t VmDirectRamWindow = 0x104000;
    constexpr uint64_t VmDirectRamTag = 0x106000;
    constexpr uint64_t VmRamRangeMode = 0x106019;
    constexpr uint64_t VmRangeCache = 0x106050;
    constexpr uint64_t VmRangeTreeRoot = 0x106098;
    constexpr uint64_t VmMmio2Table = 0x1060B0;
    constexpr uint64_t VmChunkCache = 0x106860;
    constexpr uint64_t VmChunkTreeRoot = 0x106C60;
    constexpr uint64_t VmPageMapCache = 0x106C80;
    constexpr uint64_t VmCpuArray = 0x11FE00;
    constexpr uint64_t BstkMapChunkRva = 0xDA070;
    constexpr uint64_t ExpectedPvcpuDelta = 0x120000;

    constexpr uint64_t RangeStart = 0x0;
    constexpr uint64_t RangeSize = 0x8;
    constexpr uint64_t RangeHostBase = 0x30;
    constexpr uint64_t RangeLeft = 0x50;
    constexpr uint64_t RangeRight = 0x58;
    constexpr uint64_t RangePageDescTable = 0x70;
    constexpr uint64_t RangePageDescStride = 0x10;
    constexpr uint64_t PageDescState = 0x0;
    constexpr uint64_t PageDescInfo = 0x8;

    constexpr uint64_t ChunkNodeLeft = 0x0;
    constexpr uint64_t ChunkNodeRight = 0x8;
    constexpr uint64_t ChunkNodeKey = 0x10;
    constexpr uint64_t ChunkHostBase = 0x28;
    constexpr uint64_t MmioRangeHostBase = 0x70;

    constexpr uint64_t PageMapCacheStride = 0x20;
    constexpr uint64_t PageMapCachedTag = 0x0;
    constexpr uint64_t PageMapPageDesc = 0x8;
    constexpr uint64_t PageMapHostBase = 0x18;
}

namespace LinuxOffsets
{
    constexpr uint64_t InitTask = 0xFFFFFFFF822147C0ULL;
    constexpr int Task_Mm = 0x4C0;
    constexpr int Task_Tasks = 0x470;
    constexpr int Task_Pid = 0x570;
    constexpr int Task_Tgid = 0x574;
    constexpr int Task_Comm = 0x720;

    constexpr int ListHead_Next = 0x0;
    constexpr int ListHead_Prev = 0x8;

    constexpr int Mm_Mmap = 0x0;
    constexpr int Mm_Pgd = 0x50;
    constexpr int Mm_ArgStart = 0x138;
    constexpr int Mm_ArgEnd = 0x140;

    constexpr int Vma_VmStart = 0x0;
    constexpr int Vma_VmEnd = 0x8;
    constexpr int Vma_VmNext = 0x10;
    constexpr int Vma_VmFile = 0xA0;

    constexpr int Dentry_DName = 0x20;
    constexpr int Dentry_DNameLen = 0x24;
    constexpr int Dentry_DNameName = 0x28;
    constexpr int Dentry_DIname = 0x38;
}

namespace Util
{
    constexpr uint64_t LongModePageFrameMask = 0x000FFFFFFFFFF000ULL;
    constexpr uint64_t PageSize = 0x1000ULL;
    constexpr uint64_t LargePage1GbMask = 0x000FFFFFFFE00000ULL;
    constexpr uint64_t LargePage2MbMask = 0x000FFFFFFFE00000ULL;
    constexpr uint64_t UserPointerMin = 0x10000ULL;
    constexpr uint64_t UserPointerMax = 0x00007FFFFFFFFFFFULL;
    constexpr uint64_t ReadCounterLimit = 1000000000000ULL;
    constexpr uint64_t DirectStateMaskHigh = 0x7000000000000ULL;
    constexpr uint64_t DirectStateMaskLow = 0x0FFFFFFFFFF000ULL;
    constexpr uint64_t PresentBit = 1ULL << 0;
    constexpr uint64_t PageSizeBit = 1ULL << 7;
    constexpr uint64_t PageMask = ~0xFFFULL;
    constexpr uint64_t PageOffsetMask = 0xFFFULL;
    constexpr uint32_t ChunkCacheMask = 0x3F;
    constexpr uint64_t RangeCacheMask = 0x7ULL;
    constexpr uint64_t PageMapCacheMask = 0xFFULL;
    constexpr int RemoteStubSize = 64;

    inline bool IsLikelyUserPointer(uint64_t value)
    {
        return value >= UserPointerMin && value < UserPointerMax;
    }

    inline bool IsLikelyGuestKernelPointer(uint64_t value)
    {
        return value >= 0xFFFF000000000000ULL;
    }
}

BstkEngine::~BstkEngine()
{
    Shutdown();
}

void BstkEngine::Shutdown()
{
    {
        std::lock_guard<std::mutex> lock(m_cacheLock);
        m_gvaToPhysicalCache.clear();
        m_gvaToHostCache.clear();
        m_physToHostCache.clear();
    }
    if (m_hProcess)
    {
        CloseHandle(m_hProcess);
        m_hProcess = NULL;
    }
    m_pid = 0;
    m_moduleBase = 0;
    m_vmInfo = {};
    m_guestCr3 = 0;
    m_task = {};
    m_packageName.clear();
}

bool BstkEngine::IsInitialized() const
{
    return m_hProcess != NULL && m_pid != 0 && m_vmInfo.pvm != 0 && m_vmInfo.pvcpu0 != 0;
}

std::pair<uint64_t, uint32_t> BstkEngine::FindModuleInProcess(DWORD pid, const std::string& moduleName)
{
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) return { 0, 0 };

    MODULEENTRY32W me;
    me.dwSize = sizeof(me);

    if (Module32FirstW(hSnap, &me))
    {
        do
        {
            char nameBuf[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, nameBuf, MAX_PATH, NULL, NULL);
            if (_stricmp(nameBuf, moduleName.c_str()) == 0)
            {
                CloseHandle(hSnap);
                return { reinterpret_cast<uint64_t>(me.modBaseAddr), me.modBaseSize };
            }
        } while (Module32NextW(hSnap, &me));
    }

    CloseHandle(hSnap);
    return { 0, 0 };
}

bool BstkEngine::ReadHostBytes(uint64_t address, void* buffer, size_t size)
{
    if (!m_hProcess || !buffer || size == 0) return false;
    SIZE_T bytesRead = 0;
    return ReadProcessMemory(m_hProcess, reinterpret_cast<LPCVOID>(address), buffer, size, &bytesRead) && (bytesRead == size);
}

std::optional<VmInfo> BstkEngine::LocateVmInfo(bool verbose)
{
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t currentAddress = 0;
    std::optional<VmInfo> fallback;

    while (VirtualQueryEx(m_hProcess, reinterpret_cast<LPCVOID>(currentAddress), &mbi, sizeof(mbi)))
    {
        uint32_t protection = mbi.Protect & 0xFF;
        bool rw = (protection == PAGE_READWRITE || protection == PAGE_EXECUTE_READWRITE);

        if (mbi.State == MEM_COMMIT && rw && mbi.RegionSize >= 128 * 1024)
        {
            uint64_t candidate = reinterpret_cast<uint64_t>(mbi.BaseAddress);

            uint32_t cpuCount = 0;
            ReadHostBytes(candidate + Offsets::VmCpuCount, &cpuCount, sizeof(cpuCount));
            bool cpuCountOk = (cpuCount >= 1 && cpuCount <= 8);

            bool cpuWindowOk = (Offsets::VmCpuArray + sizeof(uint64_t) <= mbi.RegionSize);

            uint64_t cpu0 = 0;
            ReadHostBytes(candidate + Offsets::VmCpuArray, &cpu0, sizeof(cpu0));
            bool cpu0Ok = (cpu0 != 0 && cpu0 == candidate + Offsets::ExpectedPvcpuDelta);

            uint64_t readCounter = 0;
            ReadHostBytes(candidate + Offsets::VmReadCounter, &readCounter, sizeof(readCounter));
            bool readCounterOk = (readCounter != 0 && readCounter <= Util::ReadCounterLimit);

            if (cpuCountOk && cpuWindowOk && cpu0Ok && readCounterOk)
            {
                return VmInfo{ candidate, cpu0, cpuCount, readCounter, static_cast<uint64_t>(mbi.RegionSize) };
            }

            if (!fallback.has_value() && cpuCountOk && cpuWindowOk && cpu0 != 0 && readCounterOk && mbi.RegionSize == Offsets::ExpectedPvcpuDelta)
            {
                fallback = VmInfo{ candidate, cpu0, cpuCount, readCounter, static_cast<uint64_t>(mbi.RegionSize) };
            }
        }

        uint64_t nextAddr = currentAddress + mbi.RegionSize;
        if (nextAddr <= currentAddress) break;
        currentAddress = nextAddr;
    }

    return fallback;
}

bool BstkEngine::Initialize(DWORD pid, bool verbose)
{
    Shutdown();

    m_hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!m_hProcess) return false;
    m_pid = pid;

    auto [modBase, modSize] = FindModuleInProcess(pid, "BstkVMM.dll");
    if (modBase == 0)
    {
        Shutdown();
        return false;
    }
    m_moduleBase = modBase;

    auto vmi = LocateVmInfo(verbose);
    if (!vmi.has_value())
    {
        Shutdown();
        return false;
    }
    m_vmInfo = vmi.value();

    return true;
}

bool BstkEngine::MapChunkViaBstkVmm(uint32_t chunkId, uint64_t& outChunkPointer)
{
    outChunkPointer = 0;
    if (m_moduleBase == 0 || m_pid == 0) return false;

    HANDLE remoteProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, m_pid);
    if (!remoteProc) return false;

    size_t resultSize = sizeof(uint64_t) + sizeof(int64_t);
    size_t totalSize = resultSize + Util::RemoteStubSize;
    LPVOID remoteMem = VirtualAllocEx(remoteProc, NULL, totalSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remoteMem)
    {
        CloseHandle(remoteProc);
        return false;
    }

    uint64_t remoteResult = reinterpret_cast<uint64_t>(remoteMem);
    uint64_t remoteCode = remoteResult + resultSize;
    uint64_t remoteFn = m_moduleBase + Offsets::BstkMapChunkRva;

    uint8_t stub[Util::RemoteStubSize] = { 0 };
    stub[0] = 0x48; stub[1] = 0x83; stub[2] = 0xEC; stub[3] = 0x28;
    stub[4] = 0x48; stub[5] = 0xB9;
    memcpy(&stub[6], &m_vmInfo.pvm, sizeof(uint64_t));
    stub[14] = 0xBA;
    memcpy(&stub[15], &chunkId, sizeof(uint32_t));
    stub[19] = 0x49; stub[20] = 0xB8;
    memcpy(&stub[21], &remoteResult, sizeof(uint64_t));
    stub[29] = 0x48; stub[30] = 0xB8;
    memcpy(&stub[31], &remoteFn, sizeof(uint64_t));
    stub[39] = 0xFF; stub[40] = 0xD0;
    stub[41] = 0x48; stub[42] = 0xB9;
    memcpy(&stub[43], &remoteResult, sizeof(uint64_t));
    stub[51] = 0x48; stub[52] = 0x63; stub[53] = 0xC0;
    stub[54] = 0x48; stub[55] = 0x89; stub[56] = 0x41; stub[57] = 0x08;
    stub[58] = 0x48; stub[59] = 0x83; stub[60] = 0xC4; stub[61] = 0x28;
    stub[62] = 0xC3;

    SIZE_T written = 0;
    WriteProcessMemory(remoteProc, reinterpret_cast<LPVOID>(remoteCode), stub, Util::RemoteStubSize, &written);

    HANDLE remoteThread = CreateRemoteThread(remoteProc, NULL, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteCode), NULL, 0, NULL);
    if (!remoteThread)
    {
        VirtualFreeEx(remoteProc, remoteMem, 0, MEM_RELEASE);
        CloseHandle(remoteProc);
        return false;
    }

    WaitForSingleObject(remoteThread, 5000);
    CloseHandle(remoteThread);

    uint8_t finalResult[16] = { 0 };
    SIZE_T bytesRead = 0;
    ReadProcessMemory(remoteProc, remoteMem, finalResult, sizeof(finalResult), &bytesRead);
    VirtualFreeEx(remoteProc, remoteMem, 0, MEM_RELEASE);
    CloseHandle(remoteProc);

    uint64_t chunkPointer = *reinterpret_cast<uint64_t*>(&finalResult[0]);
    int64_t status = *reinterpret_cast<int64_t*>(&finalResult[8]);

    if (status < 0 || chunkPointer == 0) return false;

    outChunkPointer = chunkPointer;
    return true;
}

std::optional<uint64_t> BstkEngine::FindChunkFromCache(uint32_t chunkId)
{
    uint32_t slot = chunkId & Util::ChunkCacheMask;
    uint64_t slotAddress = m_vmInfo.pvm + Offsets::VmChunkCache + static_cast<uint64_t>(slot) * 0x10;

    uint32_t cachedId = 0;
    uint64_t chunkPointer = 0;
    ReadHostBytes(slotAddress, &cachedId, sizeof(cachedId));
    ReadHostBytes(slotAddress + 0x8, &chunkPointer, sizeof(chunkPointer));

    if (cachedId != chunkId || !Util::IsLikelyUserPointer(chunkPointer))
        return std::nullopt;

    return chunkPointer;
}

std::optional<uint64_t> BstkEngine::FindChunkFromTree(uint32_t chunkId)
{
    uint64_t node = 0;
    ReadHostBytes(m_vmInfo.pvm + Offsets::VmChunkTreeRoot, &node, sizeof(node));

    while (node != 0)
    {
        uint32_t key = 0;
        ReadHostBytes(node + Offsets::ChunkNodeKey, &key, sizeof(key));

        if (key == chunkId) return node;

        uint64_t nextOffset = (chunkId < key) ? Offsets::ChunkNodeLeft : Offsets::ChunkNodeRight;
        uint64_t nextNode = 0;
        ReadHostBytes(node + nextOffset, &nextNode, sizeof(nextNode));
        node = nextNode;
    }
    return std::nullopt;
}

std::optional<uint64_t> BstkEngine::FindPhysicalRange(uint64_t guestPhys)
{
    uint64_t slot = (guestPhys >> 20) & Util::RangeCacheMask;
    uint64_t cacheAddress = m_vmInfo.pvm + Offsets::VmRangeCache + slot * sizeof(uint64_t);
    uint64_t node = 0;
    ReadHostBytes(cacheAddress, &node, sizeof(node));

    if (node != 0)
    {
        uint64_t rStart = 0, rSize = 0;
        ReadHostBytes(node + Offsets::RangeStart, &rStart, sizeof(rStart));
        ReadHostBytes(node + Offsets::RangeSize, &rSize, sizeof(rSize));
        if (guestPhys >= rStart && guestPhys - rStart < rSize)
            return node;
    }

    ReadHostBytes(m_vmInfo.pvm + Offsets::VmRangeTreeRoot, &node, sizeof(node));
    while (node != 0)
    {
        uint64_t rStart = 0, rSize = 0;
        ReadHostBytes(node + Offsets::RangeStart, &rStart, sizeof(rStart));
        ReadHostBytes(node + Offsets::RangeSize, &rSize, sizeof(rSize));

        if (guestPhys >= rStart && guestPhys - rStart < rSize)
            return node;

        uint64_t nextOffset = (guestPhys < rStart) ? Offsets::RangeLeft : Offsets::RangeRight;
        uint64_t nextNode = 0;
        ReadHostBytes(node + nextOffset, &nextNode, sizeof(nextNode));
        node = nextNode;
    }
    return std::nullopt;
}

std::optional<uint64_t> BstkEngine::TryPageMapCache(uint64_t guestPhys)
{
    uint64_t slot = (guestPhys >> 12) & Util::PageMapCacheMask;
    uint64_t entryAddress = m_vmInfo.pvm + Offsets::VmPageMapCache + slot * Offsets::PageMapCacheStride;
    uint64_t pageTag = guestPhys & Util::PageMask;

    uint64_t cachedTag = 0, hostBase = 0;
    ReadHostBytes(entryAddress + Offsets::PageMapCachedTag, &cachedTag, sizeof(cachedTag));
    ReadHostBytes(entryAddress + Offsets::PageMapHostBase, &hostBase, sizeof(hostBase));

    if (cachedTag == pageTag && Util::IsLikelyUserPointer(hostBase))
        return hostBase | (guestPhys & Util::PageOffsetMask);

    return std::nullopt;
}

std::optional<uint64_t> BstkEngine::MapPhysicalPageToHostBase(uint64_t guestPhys)
{
    auto rangeResult = FindPhysicalRange(guestPhys);
    if (!rangeResult.has_value()) return std::nullopt;

    uint64_t rangeNode = rangeResult.value();
    uint64_t rangeStart = 0;
    ReadHostBytes(rangeNode + Offsets::RangeStart, &rangeStart, sizeof(rangeStart));

    uint64_t pageIndex = (guestPhys - rangeStart) >> 12;
    uint64_t pageDescAddr = rangeNode + Offsets::RangePageDescTable + pageIndex * Offsets::RangePageDescStride;

    uint64_t state = 0;
    uint32_t info = 0;
    ReadHostBytes(pageDescAddr + Offsets::PageDescState, &state, sizeof(state));
    ReadHostBytes(pageDescAddr + Offsets::PageDescInfo, &info, sizeof(info));

    uint32_t pageClass = static_cast<uint32_t>((state >> 51) & 0x7);
    uint32_t readMapKind = static_cast<uint32_t>((state >> 48) & 0x3);

    uint8_t ramRangeMode = 0;
    ReadHostBytes(m_vmInfo.pvm + Offsets::VmRamRangeMode, &ramRangeMode, sizeof(ramRangeMode));

    if (pageClass != 2 && pageClass != 3 && ramRangeMode != 0)
    {
        uint64_t rangeHostBase = 0;
        ReadHostBytes(rangeNode + Offsets::RangeHostBase, &rangeHostBase, sizeof(rangeHostBase));
        if (!Util::IsLikelyUserPointer(rangeHostBase)) return std::nullopt;
        return rangeHostBase + ((guestPhys - rangeStart) & Util::PageMask);
    }

    if (readMapKind == 0)
        return m_vmInfo.pvm + Offsets::VmDirectRamWindow;

    if (pageClass == 2 || pageClass == 3)
    {
        uint32_t mmioId = info >> 24;
        uint32_t mmioPage = info & 0x00FFFFFF;

        uint64_t mmioRange = 0;
        ReadHostBytes(m_vmInfo.pvm + Offsets::VmMmio2Table + static_cast<uint64_t>(mmioId) * sizeof(uint64_t), &mmioRange, sizeof(mmioRange));
        if (!Util::IsLikelyUserPointer(mmioRange)) return std::nullopt;

        uint64_t hostBase = 0;
        ReadHostBytes(mmioRange + Offsets::MmioRangeHostBase, &hostBase, sizeof(hostBase));
        return hostBase + (static_cast<uint64_t>(mmioPage) << 12);
    }

    uint32_t chunkId = info >> 9;
    uint32_t pageInChunk = info & 0x1FF;

    if (chunkId != 0)
    {
        auto chunkResult = FindChunkFromCache(chunkId);
        if (!chunkResult.has_value())
        {
            chunkResult = FindChunkFromTree(chunkId);
            if (!chunkResult.has_value())
            {
                uint64_t remoteChunk = 0;
                if (MapChunkViaBstkVmm(chunkId, remoteChunk))
                    chunkResult = remoteChunk;
            }
            if (!chunkResult.has_value()) return std::nullopt;
        }

        uint64_t chunkHostBase = 0;
        ReadHostBytes(chunkResult.value() + Offsets::ChunkHostBase, &chunkHostBase, sizeof(chunkHostBase));
        return chunkHostBase + (static_cast<uint64_t>(pageInChunk) << 12);
    }

    if (info == 0)
    {
        uint64_t directTag = 0;
        ReadHostBytes(m_vmInfo.pvm + Offsets::VmDirectRamTag, &directTag, sizeof(directTag));
        bool directClass = (pageClass == 4);
        bool directStateMatch = ((state & Util::DirectStateMaskHigh) == 0 && (state & Util::DirectStateMaskLow) == directTag);
        if (directClass || directStateMatch)
            return m_vmInfo.pvm + Offsets::VmDirectRamWindow;
    }

    return std::nullopt;
}

std::optional<uint64_t> BstkEngine::MapPhysicalToHost(uint64_t guestPhys)
{
    uint64_t guestPhysPage = guestPhys & Util::PageMask;
    {
        std::lock_guard<std::mutex> lock(m_cacheLock);
        auto it = m_physToHostCache.find(guestPhysPage);
        if (it != m_physToHostCache.end())
            return it->second | (guestPhys & Util::PageOffsetMask);
    }

    auto pageMapResult = TryPageMapCache(guestPhys);
    if (pageMapResult.has_value())
    {
        std::lock_guard<std::mutex> lock(m_cacheLock);
        m_physToHostCache[guestPhysPage] = pageMapResult.value() & Util::PageMask;
        return pageMapResult;
    }

    auto pageBase = MapPhysicalPageToHostBase(guestPhys);
    if (!pageBase.has_value()) return std::nullopt;

    {
        std::lock_guard<std::mutex> lock(m_cacheLock);
        m_physToHostCache[guestPhysPage] = pageBase.value();
    }
    return pageBase.value() | (guestPhys & Util::PageOffsetMask);
}

bool BstkEngine::ReadGuestPhysical(uint64_t guestPhys, void* buffer, size_t size)
{
    size_t copied = 0;
    uint8_t* dst = reinterpret_cast<uint8_t*>(buffer);

    while (copied < size)
    {
        uint64_t currentPhys = guestPhys + copied;
        size_t chunkSize = std::min<size_t>(size - copied, static_cast<size_t>(Util::PageSize - (currentPhys & Util::PageOffsetMask)));

        auto hostPtr = MapPhysicalToHost(currentPhys);
        if (!hostPtr.has_value()) return false;

        if (!ReadHostBytes(hostPtr.value(), dst + copied, chunkSize))
        {
            {
                std::lock_guard<std::mutex> lock(m_cacheLock);
                m_physToHostCache.erase(currentPhys & Util::PageMask);
            }
            auto retry = MapPhysicalToHost(currentPhys);
            if (!retry.has_value() || !ReadHostBytes(retry.value(), dst + copied, chunkSize))
                return false;
        }
        copied += chunkSize;
    }
    return true;
}

bool BstkEngine::TryConvertKernelVirtualToPhysical(uint64_t kernelVa, uint64_t& outPhys)
{
    outPhys = 0;
    if (kernelVa >= 0xFFFF888000000000ULL && kernelVa < 0xFFFFC88000000000ULL)
    {
        outPhys = kernelVa - 0xFFFF888000000000ULL;
        return true;
    }
    if (kernelVa >= 0xFFFF880000000000ULL && kernelVa < 0xFFFFC80000000000ULL)
    {
        outPhys = kernelVa - 0xFFFF880000000000ULL;
        return true;
    }
    if (kernelVa >= 0xFFFFFFFF80000000ULL && kernelVa < 0xFFFFFFFFFF000000ULL)
    {
        outPhys = kernelVa - 0xFFFFFFFF80000000ULL;
        return true;
    }
    return false;
}

bool BstkEngine::ReadGuestKernel(uint64_t kernelVa, void* buffer, size_t size)
{
    size_t copied = 0;
    uint8_t* dst = reinterpret_cast<uint8_t*>(buffer);

    while (copied < size)
    {
        uint64_t currentVa = kernelVa + copied;
        size_t chunkSize = std::min<size_t>(size - copied, static_cast<size_t>(Util::PageSize - (currentVa & Util::PageOffsetMask)));

        uint64_t currentPhys = 0;
        if (!TryConvertKernelVirtualToPhysical(currentVa, currentPhys))
            return false;

        if (!ReadGuestPhysical(currentPhys, dst + copied, chunkSize))
            return false;

        copied += chunkSize;
    }
    return true;
}

std::optional<uint64_t> BstkEngine::TranslateGuestVa(uint64_t guestCr3, uint64_t guestVa)
{
    uint64_t canonicalCheck = guestVa >> 47;
    if (canonicalCheck != 0 && canonicalCheck != 0x1FFFFULL) return std::nullopt;

    uint64_t cr3Page = guestCr3 & Util::LongModePageFrameMask;
    uint64_t vaPage = guestVa & Util::PageMask;

    {
        std::lock_guard<std::mutex> lock(m_cacheLock);
        auto it = m_gvaToPhysicalCache.find({ cr3Page, vaPage });
        if (it != m_gvaToPhysicalCache.end())
            return it->second | (guestVa & Util::PageOffsetMask);
    }

    uint64_t pml4e = 0;
    if (!ReadGuestPhysical(cr3Page + ((guestVa >> 39) & 0x1FFULL) * sizeof(uint64_t), &pml4e, sizeof(pml4e)) || (pml4e & Util::PresentBit) == 0)
        return std::nullopt;

    uint64_t pdptBase = pml4e & Util::LongModePageFrameMask;
    uint64_t pdpte = 0;
    if (!ReadGuestPhysical(pdptBase + ((guestVa >> 30) & 0x1FFULL) * sizeof(uint64_t), &pdpte, sizeof(pdpte)) || (pdpte & Util::PresentBit) == 0)
        return std::nullopt;

    if ((pdpte & Util::PageSizeBit) != 0)
    {
        uint64_t resolved = (pdpte & Util::LargePage1GbMask) | (guestVa & 0x3FFFFFFFULL);
        std::lock_guard<std::mutex> lock(m_cacheLock);
        m_gvaToPhysicalCache[{ cr3Page, vaPage }] = resolved & Util::PageMask;
        return resolved;
    }

    uint64_t pdBase = pdpte & Util::LongModePageFrameMask;
    uint64_t pde = 0;
    if (!ReadGuestPhysical(pdBase + ((guestVa >> 21) & 0x1FFULL) * sizeof(uint64_t), &pde, sizeof(pde)) || (pde & Util::PresentBit) == 0)
        return std::nullopt;

    if ((pde & Util::PageSizeBit) != 0)
    {
        uint64_t resolved = (pde & Util::LargePage2MbMask) | (guestVa & 0x1FFFFFULL);
        std::lock_guard<std::mutex> lock(m_cacheLock);
        m_gvaToPhysicalCache[{ cr3Page, vaPage }] = resolved & Util::PageMask;
        return resolved;
    }

    uint64_t ptBase = pde & Util::LongModePageFrameMask;
    uint64_t pte = 0;
    if (!ReadGuestPhysical(ptBase + ((guestVa >> 12) & 0x1FFULL) * sizeof(uint64_t), &pte, sizeof(pte)) || (pte & Util::PresentBit) == 0)
        return std::nullopt;

    uint64_t resolvedFinal = (pte & Util::LongModePageFrameMask) | (guestVa & Util::PageOffsetMask);
    std::lock_guard<std::mutex> lock(m_cacheLock);
    m_gvaToPhysicalCache[{ cr3Page, vaPage }] = resolvedFinal & Util::PageMask;
    return resolvedFinal;
}

bool BstkEngine::ReadGuestUser(uint64_t guestCr3, uint64_t guestVa, void* buffer, size_t size)
{
    size_t copied = 0;
    uint8_t* dst = reinterpret_cast<uint8_t*>(buffer);

    while (copied < size)
    {
        uint64_t currentVa = guestVa + copied;
        uint64_t pageOffset = currentVa & Util::PageOffsetMask;
        size_t chunkSize = std::min<size_t>(size - copied, static_cast<size_t>(Util::PageSize - pageOffset));
        uint64_t currentVaPage = currentVa & Util::PageMask;
        uint64_t cr3Page = guestCr3 & Util::LongModePageFrameMask;

        uint64_t cachedHostPage = 0;
        bool cacheHit = false;
        {
            std::lock_guard<std::mutex> lock(m_cacheLock);
            auto it = m_gvaToHostCache.find({ cr3Page, currentVaPage });
            if (it != m_gvaToHostCache.end())
            {
                cachedHostPage = it->second;
                cacheHit = true;
            }
        }

        if (cacheHit)
        {
            if (ReadHostBytes(cachedHostPage + pageOffset, dst + copied, chunkSize))
            {
                copied += chunkSize;
                continue;
            }
            std::lock_guard<std::mutex> lock(m_cacheLock);
            m_gvaToHostCache.erase({ cr3Page, currentVaPage });
        }

        bool readOk = false;
        for (int attempt = 0; attempt < 2 && !readOk; ++attempt)
        {
            auto physResult = TranslateGuestVa(guestCr3, currentVa);
            if (!physResult.has_value())
            {
                std::lock_guard<std::mutex> lock(m_cacheLock);
                m_gvaToPhysicalCache.erase({ cr3Page, currentVaPage });
                continue;
            }

            auto hostResult = MapPhysicalToHost(physResult.value());
            if (!hostResult.has_value())
            {
                std::lock_guard<std::mutex> lock(m_cacheLock);
                m_gvaToPhysicalCache.erase({ cr3Page, currentVaPage });
                m_physToHostCache.erase(physResult.value());
                continue;
            }

            if (ReadHostBytes(hostResult.value(), dst + copied, chunkSize))
            {
                std::lock_guard<std::mutex> lock(m_cacheLock);
                m_gvaToHostCache[{ cr3Page, currentVaPage }] = hostResult.value() & Util::PageMask;
                readOk = true;
                break;
            }

            std::lock_guard<std::mutex> lock(m_cacheLock);
            m_gvaToHostCache.erase({ cr3Page, currentVaPage });
            m_gvaToPhysicalCache.erase({ cr3Page, currentVaPage });
            m_physToHostCache.erase(physResult.value());
        }

        if (!readOk) return false;
        copied += chunkSize;
    }
    return true;
}

std::optional<uint64_t> BstkEngine::ReadMmCr3(uint64_t mmVa)
{
    uint64_t pgdKernelVa = 0;
    if (!ReadGuestKernel(mmVa + LinuxOffsets::Mm_Pgd, &pgdKernelVa, sizeof(pgdKernelVa)) || pgdKernelVa == 0)
        return std::nullopt;

    uint64_t pgdPhys = 0;
    if (!TryConvertKernelVirtualToPhysical(pgdKernelVa, pgdPhys))
        return std::nullopt;

    return pgdPhys;
}

std::string BstkEngine::ReadKernelString(uint64_t address, size_t maxLength)
{
    if (address == 0 || maxLength == 0) return "";
    std::vector<char> data(maxLength + 1, 0);
    if (!ReadGuestKernel(address, data.data(), maxLength)) return "";
    return std::string(data.data());
}

std::string BstkEngine::ReadDentryName(uint64_t dentry)
{
    uint8_t buf[128] = { 0 };
    if (!ReadGuestKernel(dentry, buf, sizeof(buf))) return "";

    uint32_t dNameLen = *reinterpret_cast<const uint32_t*>(&buf[LinuxOffsets::Dentry_DNameLen]);
    uint64_t dNameName = *reinterpret_cast<const uint64_t*>(&buf[LinuxOffsets::Dentry_DNameName]);

    if (dNameLen > 0 && dNameLen <= 256 && dNameName != 0)
    {
        std::string name = ReadKernelString(dNameName, dNameLen);
        if (!name.empty()) return name;
    }

    char iname[33] = { 0 };
    memcpy(iname, &buf[LinuxOffsets::Dentry_DIname], 32);
    return std::string(iname);
}

std::string BstkEngine::ReadFileName(uint64_t file)
{
    uint8_t fileBuf[128] = { 0 };
    if (!ReadGuestKernel(file, fileBuf, sizeof(fileBuf))) return "";

    uint64_t dentry = *reinterpret_cast<const uint64_t*>(&fileBuf[0x18]);
    if (dentry == 0) return "";

    return ReadDentryName(dentry);
}

std::string BstkEngine::ReadTaskComm(uint64_t taskAddr)
{
    char comm[17] = { 0 };
    if (!ReadGuestKernel(taskAddr + LinuxOffsets::Task_Comm, comm, 16)) return "";
    return std::string(comm);
}

std::string BstkEngine::ReadTaskCmdline(uint64_t mm, uint64_t guestCr3)
{
    uint64_t argStart = 0, argEnd = 0;
    if (!ReadGuestKernel(mm + LinuxOffsets::Mm_ArgStart, &argStart, sizeof(argStart)) ||
        !ReadGuestKernel(mm + LinuxOffsets::Mm_ArgEnd, &argEnd, sizeof(argEnd)) ||
        argStart == 0 || argEnd == 0 || argEnd <= argStart)
        return "";

    uint64_t span = std::min<uint64_t>(0x2000, argEnd - argStart);
    if (span == 0) return "";

    std::vector<char> data(static_cast<size_t>(span) + 1, 0);
    if (!ReadGuestUser(guestCr3, argStart, data.data(), static_cast<size_t>(span)))
        return "";

    return std::string(data.data());
}

bool BstkEngine::ReadTask(uint64_t taskAddr, GuestTask& outTask)
{
    outTask.taskAddr = taskAddr;

    if (!ReadGuestKernel(taskAddr + LinuxOffsets::Task_Mm, &outTask.mm, sizeof(outTask.mm)) ||
        !ReadGuestKernel(taskAddr + LinuxOffsets::Task_Pid, &outTask.pid, sizeof(outTask.pid)) ||
        !ReadGuestKernel(taskAddr + LinuxOffsets::Task_Tgid, &outTask.tgid, sizeof(outTask.tgid)))
        return false;

    outTask.comm = ReadTaskComm(taskAddr);
    if (outTask.comm.empty()) return false;

    if (outTask.mm != 0 && Util::IsLikelyGuestKernelPointer(outTask.mm))
    {
        auto taskCr3 = ReadMmCr3(outTask.mm);
        if (taskCr3.has_value())
        {
            outTask.cmdline = ReadTaskCmdline(outTask.mm, taskCr3.value());
        }
    }

    return true;
}

int BstkEngine::ScoreTask(const GuestTask& task, const std::string& packageName)
{
    if (packageName.empty()) return 1;

    int score = 0;
    if (!task.cmdline.empty())
    {
        if (_stricmp(task.cmdline.c_str(), packageName.c_str()) == 0)
            score = (std::max)(score, 100);
        else if (task.cmdline.find(packageName) != std::string::npos)
            score = (std::max)(score, 90);
        else if (packageName.find(task.cmdline) != std::string::npos)
            score = (std::max)(score, 80);
    }

    if (_stricmp(task.comm.c_str(), packageName.c_str()) == 0)
        score = (std::max)(score, 60);
    else if (!task.comm.empty() && packageName.find(task.comm) != std::string::npos)
        score = (std::max)(score, 50);

    if (task.pid == task.tgid && score > 0)
        score++;

    return score;
}

bool BstkEngine::FindTask(const std::string& packageName, GuestTask& outTask)
{
    uint64_t initTasksHead = LinuxOffsets::InitTask + LinuxOffsets::Task_Tasks;

    uint64_t initTasksNext = 0, initTasksPrev = 0;
    if (!ReadGuestKernel(initTasksHead + LinuxOffsets::ListHead_Next, &initTasksNext, sizeof(initTasksNext)) ||
        !ReadGuestKernel(initTasksHead + LinuxOffsets::ListHead_Prev, &initTasksPrev, sizeof(initTasksPrev)))
        return false;

    std::vector<uint64_t> seenHeads;
    GuestTask bestTask{};
    int bestScore = 0;

    auto walk = [&](uint64_t startHead, bool reverse) {
        uint64_t currentHead = startHead;
        while (currentHead != 0 && currentHead != initTasksHead && seenHeads.size() < 4096)
        {
            if (currentHead < static_cast<uint64_t>(LinuxOffsets::Task_Tasks)) break;
            if (std::find(seenHeads.begin(), seenHeads.end(), currentHead) != seenHeads.end()) break;

            seenHeads.push_back(currentHead);
            uint64_t taskAddr = currentHead - LinuxOffsets::Task_Tasks;

            GuestTask currentTask{};
            if (ReadTask(taskAddr, currentTask) && currentTask.mm != 0 && Util::IsLikelyGuestKernelPointer(currentTask.mm))
            {
                int currentScore = ScoreTask(currentTask, packageName);
                if (currentScore > bestScore)
                {
                    bestScore = currentScore;
                    bestTask = currentTask;
                }
            }

            uint64_t nextHead = 0;
            int linkOffset = reverse ? LinuxOffsets::ListHead_Prev : LinuxOffsets::ListHead_Next;
            if (!ReadGuestKernel(currentHead + linkOffset, &nextHead, sizeof(nextHead)))
                break;

            if (nextHead == 0 || nextHead == currentHead) break;
            currentHead = nextHead;
        }
    };

    walk(initTasksNext, false);
    walk(initTasksPrev, true);

    if (bestScore == 0 || bestTask.mm == 0 || !Util::IsLikelyGuestKernelPointer(bestTask.mm))
        return false;

    outTask = bestTask;
    return true;
}

bool BstkEngine::SetupTask(const std::string& packageName, bool verbose, std::function<void(const std::string&)> status)
{
    m_packageName = packageName;
    m_task = {};
    m_guestCr3 = 0;

    std::vector<std::string> candidatePackages = {
        packageName,
        "com.dts.freefireth",
        "com.dts.freefiremax",
        "com.dts.freefire",
        "freefire",
        "UnityMain"
    };

    for (const auto& pkg : candidatePackages)
    {
        if (pkg.empty()) continue;
        if (status) status("Searching guest Linux kernel task list for: " + pkg);

        GuestTask task{};
        if (FindTask(pkg, task))
        {
            auto cr3 = ReadMmCr3(task.mm);
            if (cr3.has_value() && cr3.value() != 0)
            {
                m_task = task;
                m_guestCr3 = cr3.value();
                if (status) status("Found game task: " + task.comm + " (PID: " + std::to_string(task.pid) + "), Guest CR3: 0x" + std::to_string(m_guestCr3));
                return true;
            }
        }
    }

    return false;
}

uint64_t BstkEngine::GetModuleBase(const std::string& moduleName, int mapIndex)
{
    if (m_task.mm == 0 || m_guestCr3 == 0 || mapIndex <= 0) return 0;

    uint64_t currentVma = 0;
    if (!ReadGuestKernel(m_task.mm + LinuxOffsets::Mm_Mmap, &currentVma, sizeof(currentVma)))
        return 0;

    std::vector<uint64_t> seenVmas;
    std::vector<uint64_t> moduleBases;
    uint64_t matchedFile = 0;

    while (currentVma != 0 && seenVmas.size() < 8192)
    {
        if (std::find(seenVmas.begin(), seenVmas.end(), currentVma) != seenVmas.end()) break;
        seenVmas.push_back(currentVma);

        uint64_t vmStart = 0, vmNext = 0, vmFile = 0;
        if (!ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmStart, &vmStart, sizeof(vmStart)) ||
            !ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmNext, &vmNext, sizeof(vmNext)) ||
            !ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmFile, &vmFile, sizeof(vmFile)))
            break;

        if (vmFile != 0)
        {
            std::string fileName = ReadFileName(vmFile);
            bool fileMatch = (fileName.find(moduleName) != std::string::npos || _stricmp(fileName.c_str(), moduleName.c_str()) == 0);

            if (fileMatch && matchedFile == 0)
                matchedFile = vmFile;

            if (fileMatch || (matchedFile != 0 && vmFile == matchedFile))
            {
                if (std::find(moduleBases.begin(), moduleBases.end(), vmStart) == moduleBases.end())
                    moduleBases.push_back(vmStart);
            }
        }

        if (vmNext == 0 || vmNext == currentVma) break;
        currentVma = vmNext;
    }

    if (static_cast<int>(moduleBases.size()) < mapIndex) return 0;
    return moduleBases[mapIndex - 1];
}

std::vector<GuestMemoryRegion> BstkEngine::GetMemoryRegions()
{
    std::vector<GuestMemoryRegion> regions;
    if (m_task.mm == 0 || m_guestCr3 == 0) return regions;

    uint64_t currentVma = 0;
    if (!ReadGuestKernel(m_task.mm + LinuxOffsets::Mm_Mmap, &currentVma, sizeof(currentVma)))
        return regions;

    std::vector<uint64_t> seen;

    while (currentVma != 0 && seen.size() < 8192)
    {
        if (std::find(seen.begin(), seen.end(), currentVma) != seen.end()) break;
        seen.push_back(currentVma);

        uint64_t vmStart = 0, vmEnd = 0, vmNext = 0, vmFile = 0;
        if (!ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmStart, &vmStart, sizeof(vmStart)) ||
            !ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmNext, &vmNext, sizeof(vmNext)))
            break;

        ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmEnd, &vmEnd, sizeof(vmEnd));
        if (vmEnd <= vmStart || vmEnd - vmStart > 0x40000000)
            vmEnd = vmStart + 0x2000000;

        std::string name;
        if (ReadGuestKernel(currentVma + LinuxOffsets::Vma_VmFile, &vmFile, sizeof(vmFile)) && vmFile != 0)
        {
            name = ReadFileName(vmFile);
        }

        if (vmStart >= 0x10000000 && vmStart < 0xFFFFFFFF00000000ULL)
        {
            regions.push_back({ vmStart, vmEnd > vmStart ? vmEnd : vmStart + 0x100000, name.empty() ? "[Heap/Anon]" : name });
        }

        if (vmNext == 0 || vmNext == currentVma) break;
        currentVma = vmNext;
    }

    return regions;
}
