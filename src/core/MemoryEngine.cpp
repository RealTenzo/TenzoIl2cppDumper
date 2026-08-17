#include "MemoryEngine.hpp"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <psapi.h>
#include <iostream>

MemoryEngine::~MemoryEngine()
{
    Detach();
}

void MemoryEngine::Detach()
{
    m_bstk.Shutdown();
    if (m_hProcess)
    {
        CloseHandle(m_hProcess);
        m_hProcess = NULL;
    }
    m_pid = 0;
    m_attachedName.clear();
}

std::vector<ProcessInfo> MemoryEngine::GetRunningProcesses()
{
    std::vector<ProcessInfo> list;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return list;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(hSnap, &pe))
    {
        do
        {
            char nameBuf[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nameBuf, MAX_PATH, NULL, NULL);
            list.push_back({ pe.th32ProcessID, std::string(nameBuf) });
        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);
    return list;
}

bool MemoryEngine::AttachProcess(DWORD pid)
{
    Detach();
    m_hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (m_hProcess)
    {
        m_pid = pid;
        char nameBuf[MAX_PATH] = { 0 };
        if (GetProcessImageFileNameA(m_hProcess, nameBuf, MAX_PATH) > 0)
        {
            std::string fullPath(nameBuf);
            size_t lastSlash = fullPath.find_last_of("\\/");
            m_attachedName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;
        }
        else
        {
            m_attachedName = "PID " + std::to_string(pid);
        }

        std::string nameLower = m_attachedName;
        std::transform(nameLower.begin(), nameLower.end(), nameLower.begin(), ::tolower);
        if (nameLower.find("hd-player") != std::string::npos || nameLower.find("bluestacks") != std::string::npos)
        {
            m_bstk.Initialize(pid);
            std::string pkg = m_targetPackage.empty() ? "com.dts.freefireth" : m_targetPackage;
            m_bstk.SetupTask(pkg);
        }

        return true;
    }
    return false;
}

bool MemoryEngine::AttachProcessByName(const std::string& processName)
{
    auto processes = GetRunningProcesses();
    for (const auto& proc : processes)
    {
        if (_stricmp(proc.name.c_str(), processName.c_str()) == 0)
        {
            return AttachProcess(proc.pid);
        }
    }
    return false;
}

bool MemoryEngine::AutoAttachHDPlayer()
{
    if (AttachProcessByName("HD-Player.exe")) return true;
    if (AttachProcessByName("BlueStacks.exe")) return true;
    if (AttachProcessByName("LdPlayer.exe")) return true;
    if (AttachProcessByName("dnplayer.exe")) return true;
    if (AttachProcessByName("Nox.exe")) return true;
    if (AttachProcessByName("MEmu.exe")) return true;

    auto processes = GetRunningProcesses();
    for (const auto& proc : processes)
    {
        std::string nameLower = proc.name;
        std::transform(nameLower.begin(), nameLower.end(), nameLower.begin(), ::tolower);
        if (nameLower.find("player") != std::string::npos || nameLower.find("emulator") != std::string::npos)
        {
            if (AttachProcess(proc.pid)) return true;
        }
    }
    return false;
}

bool MemoryEngine::ReadBytes(uint64_t address, void* buffer, size_t size) const
{
    if (m_bstk.IsInitialized() && m_bstk.GetActiveCr3() != 0)
    {
        return m_bstk.ReadBytes(address, buffer, size);
    }

    if (!m_hProcess || !buffer || size == 0) return false;
    SIZE_T bytesRead = 0;
    return ReadProcessMemory(m_hProcess, reinterpret_cast<LPCVOID>(address), buffer, size, &bytesRead) && (bytesRead == size);
}

std::vector<MemoryRegion> MemoryEngine::QueryMemoryRegions() const
{
    std::vector<MemoryRegion> regions;

    if (m_bstk.IsInitialized() && m_bstk.GetActiveCr3() != 0)
    {
        auto bstkRegions = m_bstk.GetMemoryRegions();
        for (const auto& br : bstkRegions)
        {
            MemoryRegion r;
            r.start = br.start;
            r.end = br.end;
            r.name = br.name;
            r.state = MEM_COMMIT;
            r.protect = PAGE_READWRITE;
            regions.push_back(r);
        }
        return regions;
    }

    if (!m_hProcess) return regions;

    MEMORY_BASIC_INFORMATION mbi;
    uint64_t addr = 0;

    while (VirtualQueryEx(m_hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)))
    {
        MemoryRegion reg;
        reg.start = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        reg.end = reg.start + mbi.RegionSize;
        reg.state = mbi.State;
        reg.protect = mbi.Protect;
        reg.type = mbi.Type;

        if (mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_NOACCESS) && !(mbi.Protect & PAGE_GUARD))
        {
            char modName[MAX_PATH] = { 0 };
            if (GetMappedFileNameA(m_hProcess, mbi.BaseAddress, modName, MAX_PATH) > 0)
            {
                reg.name = modName;
            }
            regions.push_back(reg);
        }

        addr += mbi.RegionSize;
        if (addr >= 0x7FFFFFFFFFFF) break;
    }

    return regions;
}

uint64_t MemoryEngine::GetElfMemorySize(uint64_t elfBase) const
{
    uint8_t ident[16];
    if (!ReadBytes(elfBase, ident, 16) || ident[0] != 0x7F || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F')
    {
        return 0;
    }

    uint8_t eiClass = ident[4];
    uint64_t maxEnd = 0;

    if (eiClass == 1)
    {
        uint8_t hdr[0x34];
        if (!ReadBytes(elfBase, hdr, 0x34)) return 0;
        uint32_t phOff = *reinterpret_cast<const uint32_t*>(&hdr[0x1C]);
        uint16_t phEntSize = *reinterpret_cast<const uint16_t*>(&hdr[0x2A]);
        uint16_t phNum = *reinterpret_cast<const uint16_t*>(&hdr[0x2C]);

        if (phEntSize < 0x20 || phNum == 0 || phNum > 128) return 0;

        size_t totalBytes = phNum * phEntSize;
        std::vector<uint8_t> phBuf(totalBytes);
        if (ReadBytes(elfBase + phOff, phBuf.data(), totalBytes))
        {
            for (uint16_t i = 0; i < phNum; ++i)
            {
                size_t off = i * phEntSize;
                uint32_t pType = *reinterpret_cast<const uint32_t*>(&phBuf[off]);
                if (pType == 1)
                {
                    uint32_t pVAddr = *reinterpret_cast<const uint32_t*>(&phBuf[off + 0x08]);
                    uint32_t pMemSz = *reinterpret_cast<const uint32_t*>(&phBuf[off + 0x14]);
                    uint64_t segEnd = static_cast<uint64_t>(pVAddr) + pMemSz;
                    if (segEnd > maxEnd) maxEnd = segEnd;
                }
            }
        }
    }
    else if (eiClass == 2)
    {
        uint8_t hdr[0x40];
        if (!ReadBytes(elfBase, hdr, 0x40)) return 0;
        uint64_t phOff = *reinterpret_cast<const uint64_t*>(&hdr[0x20]);
        uint16_t phEntSize = *reinterpret_cast<const uint16_t*>(&hdr[0x36]);
        uint16_t phNum = *reinterpret_cast<const uint16_t*>(&hdr[0x38]);

        if (phEntSize < 0x38 || phNum == 0 || phNum > 128) return 0;

        size_t totalBytes = phNum * phEntSize;
        std::vector<uint8_t> phBuf(totalBytes);
        if (ReadBytes(elfBase + phOff, phBuf.data(), totalBytes))
        {
            for (uint16_t i = 0; i < phNum; ++i)
            {
                size_t off = i * phEntSize;
                uint32_t pType = *reinterpret_cast<const uint32_t*>(&phBuf[off]);
                if (pType == 1)
                {
                    uint64_t pVAddr = *reinterpret_cast<const uint64_t*>(&phBuf[off + 0x10]);
                    uint64_t pMemSz = *reinterpret_cast<const uint64_t*>(&phBuf[off + 0x28]);
                    uint64_t segEnd = pVAddr + pMemSz;
                    if (segEnd > maxEnd) maxEnd = segEnd;
                }
            }
        }
    }

    return maxEnd;
}

uint64_t MemoryEngine::ComputeMetadataSize(uint64_t metadataBase) const
{
    uint8_t hdr[512];
    if (!ReadBytes(metadataBase, hdr, 512)) return 0;

    uint32_t sanity = *reinterpret_cast<const uint32_t*>(&hdr[0]);
    if (sanity != 0xFAB11BAF) return 0;

    int32_t version = *reinterpret_cast<const int32_t*>(&hdr[4]);
    if (version < 16 || version > 40) return 0;

    uint64_t maxEnd = 0;
    for (size_t off = 8; off + 8 <= 512; off += 8)
    {
        int32_t tableOff = *reinterpret_cast<const int32_t*>(&hdr[off]);
        int32_t tableBytes = *reinterpret_cast<const int32_t*>(&hdr[off + 4]);

        if (tableOff < 256 || tableBytes <= 0) continue;
        if (tableOff > 200 * 1024 * 1024) continue;

        uint64_t end = static_cast<uint64_t>(tableOff) + tableBytes;
        if (end > maxEnd) maxEnd = end;
    }

    return maxEnd;
}

bool MemoryEngine::IsLibil2cppElf(uint64_t elfBase, uint64_t elfSize) const
{
    size_t checkSz = static_cast<size_t>(std::min<uint64_t>(0x80000, elfSize > 0 ? elfSize : 0x80000));
    std::vector<char> buf(checkSz);
    if (!ReadBytes(elfBase, buf.data(), checkSz)) return false;

    std::string content(buf.data(), checkSz);
    if (content.find("il2cpp") != std::string::npos ||
        content.find("Il2Cpp") != std::string::npos ||
        content.find("MetadataRegistration") != std::string::npos ||
        content.find("il2cpp_init") != std::string::npos ||
        content.find("il2cpp_domain_get") != std::string::npos ||
        content.find("Assembly-CSharp") != std::string::npos ||
        content.find("global-metadata") != std::string::npos)
    {
        return true;
    }
    return false;
}

bool MemoryEngine::FindLibil2cppRegion(uint64_t& outBase, uint64_t& outSize, std::function<void(const std::string&)> status)
{
    outBase = 0;
    outSize = 0;

    if (m_bstk.IsInitialized())
    {
        if (m_bstk.GetActiveCr3() == 0)
        {
            if (status) status("Setting up BlueStacks task memory bridge...");
            std::string pkg = m_targetPackage.empty() ? "com.dts.freefireth" : m_targetPackage;
            m_bstk.SetupTask(pkg, false, status);
        }

        if (m_bstk.GetActiveCr3() != 0)
        {
            if (status) status("Querying Linux guest VMAs for libil2cpp.so...");
            uint64_t modBase = m_bstk.GetModuleBase("libil2cpp.so");
            if (modBase != 0)
            {
                uint32_t magic = 0;
                if (ReadBytes(modBase, &magic, sizeof(magic)) && magic == 0x464C457F)
                {
                    uint64_t elfSize = GetElfMemorySize(modBase);
                    outBase = modBase;
                    outSize = (elfSize >= 0x100000 && elfSize < 0x20000000) ? elfSize : 0x4000000;
                    if (status) status("Found libil2cpp.so via BlueStacks task VMA mapping.");
                    return true;
                }
            }

            auto guestRegions = m_bstk.GetMemoryRegions();
            for (const auto& gr : guestRegions)
            {
                if (gr.name.find("libil2cpp.so") != std::string::npos)
                {
                    uint32_t magic = 0;
                    if (ReadBytes(gr.start, &magic, sizeof(magic)) && magic == 0x464C457F)
                    {
                        uint64_t elfSize = GetElfMemorySize(gr.start);
                        outBase = gr.start;
                        outSize = (elfSize >= 0x100000 && elfSize < 0x20000000) ? elfSize : gr.GetSize();
                        if (status) status("Found libil2cpp.so via guest VMA name.");
                        return true;
                    }
                }
            }
        }
    }

    auto regions = QueryMemoryRegions();

    for (const auto& reg : regions)
    {
        if (!reg.name.empty() && reg.name.find("libil2cpp") != std::string::npos)
        {
            uint32_t magic = 0;
            if (ReadBytes(reg.start, &magic, sizeof(magic)) && magic == 0x464C457F)
            {
                uint64_t elfSize = GetElfMemorySize(reg.start);
                outBase = reg.start;
                outSize = (elfSize >= 0x100000 && elfSize < 0x20000000) ? elfSize : reg.GetSize();
                if (status) status("Found libil2cpp.so via Windows module name.");
                return true;
            }
        }
    }

    if (status) status("Scanning RAM pages for libil2cpp ELF binary...");

    uint64_t bestFallbackBase = 0;
    uint64_t bestFallbackSize = 0;

    for (const auto& reg : regions)
    {
        if (reg.GetSize() < 4 * 1024 * 1024) continue;

        uint64_t pos = reg.start;
        const size_t SCAN_CHUNK = 0x20000;
        while (pos + 0x1000 <= reg.end)
        {
            size_t readSz = static_cast<size_t>(std::min<uint64_t>(SCAN_CHUNK, reg.end - pos));
            std::vector<uint8_t> buf(readSz);
            if (!ReadBytes(pos, buf.data(), readSz))
            {
                pos += readSz;
                continue;
            }

            for (size_t i = 0; i + 4 <= readSz; i += 0x1000)
            {
                uint32_t magic = *reinterpret_cast<const uint32_t*>(&buf[i]);
                if (magic == 0x464C457F)
                {
                    uint64_t candidateBase = pos + i;
                    uint64_t elfSize = GetElfMemorySize(candidateBase);
                    uint64_t validSize = (elfSize >= 0x100000 && elfSize < 0x20000000) ? elfSize : 0x4000000;

                    if (IsLibil2cppElf(candidateBase, validSize))
                    {
                        outBase = candidateBase;
                        outSize = validSize;
                        if (status) status("Found verified libil2cpp.so inside RAM via page scan.");
                        return true;
                    }

                    if (elfSize > bestFallbackSize && elfSize >= 10 * 1024 * 1024)
                    {
                        bestFallbackBase = candidateBase;
                        bestFallbackSize = validSize;
                    }
                }
            }

            pos += readSz;
        }
    }

    if (bestFallbackBase != 0)
    {
        outBase = bestFallbackBase;
        outSize = bestFallbackSize > 0 ? bestFallbackSize : 0x4000000;
        if (status) status("Selected candidate libil2cpp ELF by size.");
        return true;
    }

    return false;
}

bool MemoryEngine::FindMetadataRegion(uint64_t& outBase, uint64_t& outSize, std::function<void(const std::string&)> status)
{
    outBase = 0;
    outSize = 0;

    if (m_bstk.IsInitialized() && m_bstk.GetActiveCr3() != 0)
    {
        auto guestRegions = m_bstk.GetMemoryRegions();

        for (const auto& gr : guestRegions)
        {
            if (gr.name.find("global-metadata") != std::string::npos)
            {
                uint32_t magic = 0;
                if (ReadBytes(gr.start, &magic, sizeof(magic)) && magic == 0xFAB11BAF)
                {
                    uint64_t metaSize = ComputeMetadataSize(gr.start);
                    outBase = gr.start;
                    outSize = metaSize > 0 ? metaSize : gr.GetSize();
                    if (status) status("Found global-metadata.dat via guest VMA name.");
                    return true;
                }
            }
        }

        if (status) status("Scanning guest user memory for decrypted global-metadata.dat magic...");

        const size_t CHUNK = 0x20000;
        for (const auto& gr : guestRegions)
        {
            if (gr.GetSize() < 512 * 1024 || gr.name.find("libil2cpp") != std::string::npos) continue;

            uint64_t pos = gr.start;
            while (pos + 4 <= gr.end)
            {
                size_t readSz = static_cast<size_t>(std::min<uint64_t>(CHUNK, gr.end - pos));
                std::vector<uint8_t> buf(readSz);
                if (!ReadBytes(pos, buf.data(), readSz))
                {
                    pos += readSz;
                    continue;
                }

                for (size_t i = 0; i + 3 < readSz; ++i)
                {
                    if (buf[i] == 0xAF && buf[i + 1] == 0x1B && buf[i + 2] == 0xB1 && buf[i + 3] == 0xFA)
                    {
                        uint64_t addr = pos + i;
                        uint64_t metaSize = ComputeMetadataSize(addr);
                        if (metaSize >= 256 * 1024 && metaSize <= 200 * 1024 * 1024)
                        {
                            outBase = addr;
                            outSize = metaSize;
                            if (status) status("Found global-metadata.dat decrypted in guest RAM.");
                            return true;
                        }
                    }
                }
                pos += readSz;
            }
        }
    }

    auto regions = QueryMemoryRegions();

    for (const auto& reg : regions)
    {
        if (!reg.name.empty() && reg.name.find("global-metadata.dat") != std::string::npos)
        {
            uint32_t magic = 0;
            if (ReadBytes(reg.start, &magic, sizeof(magic)) && magic == 0xFAB11BAF)
            {
                uint64_t metaSize = ComputeMetadataSize(reg.start);
                outBase = reg.start;
                outSize = metaSize > 0 ? metaSize : reg.GetSize();
                if (status) status("Found global-metadata.dat via mapped file name.");
                return true;
            }
        }
    }

    if (status) status("Scanning emulator RAM for decrypted global-metadata.dat magic (0xFAB11BAF)...");

    const size_t CHUNK = 0x20000;
    for (const auto& reg : regions)
    {
        if (reg.GetSize() < 512 * 1024) continue;

        uint64_t pos = reg.start;
        while (pos + 4 <= reg.end)
        {
            size_t readSz = static_cast<size_t>(std::min<uint64_t>(CHUNK, reg.end - pos));
            std::vector<uint8_t> buf(readSz);
            if (!ReadBytes(pos, buf.data(), readSz))
            {
                pos += readSz;
                continue;
            }

            for (size_t i = 0; i + 3 < readSz; ++i)
            {
                if (buf[i] == 0xAF && buf[i + 1] == 0x1B && buf[i + 2] == 0xB1 && buf[i + 3] == 0xFA)
                {
                    uint64_t addr = pos + i;
                    uint64_t metaSize = ComputeMetadataSize(addr);
                    if (metaSize >= 256 * 1024 && metaSize <= 200 * 1024 * 1024)
                    {
                        outBase = addr;
                        outSize = metaSize;
                        if (status) status("Found global-metadata.dat decrypted in RAM.");
                        return true;
                    }
                }
            }
            pos += readSz;
        }
    }

    return false;
}

bool MemoryEngine::DumpRegionToFile(uint64_t startAddress, uint64_t size, const std::string& outputPath, std::function<void(float)> progress)
{
    if (size == 0) return false;

    std::ofstream out(outputPath, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;

    const size_t CHUNK = 0x10000;
    uint64_t readTotal = 0;
    std::vector<uint8_t> buffer(CHUNK);

    while (readTotal < size)
    {
        size_t toRead = static_cast<size_t>(std::min<uint64_t>(CHUNK, size - readTotal));
        if (ReadBytes(startAddress + readTotal, buffer.data(), toRead))
        {
            out.write(reinterpret_cast<const char*>(buffer.data()), toRead);
        }
        else
        {
            std::vector<uint8_t> zeroBuf(toRead, 0);
            out.write(reinterpret_cast<const char*>(zeroBuf.data()), toRead);
        }
        readTotal += toRead;
        if (progress && size > 0) progress(static_cast<float>(readTotal) / static_cast<float>(size));
    }

    out.flush();
    return true;
}
