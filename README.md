<div align="center">

# Tenzo Il2Cpp Dumper

A custom C++20 tool made specially for Free Fire (and Free Fire MAX) running inside Android emulators (BlueStacks / HD-Player, LDPlayer, MEmu, Nox, etc.).

[![Platform](https://img.shields.io/badge/Windows-x64-blue?style=flat-square)](https://github.com)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue?style=flat-square)](https://github.com)
[![Target](https://img.shields.io/badge/Game-Free%20Fire-red?style=flat-square)](https://github.com)
[![GUI](https://img.shields.io/badge/GUI-ImGui%20DirectX11-darkgreen?style=flat-square)](https://github.com)
[![License](https://img.shields.io/badge/License-MIT-orange?style=flat-square)](LICENSE)

</div>

---

### What it does

Free Fire encrypts and obfuscates its `global-metadata.dat` and `libil2cpp.so` to prevent standard dumpers from working. Tenzo Dumper hooks directly into emulator RAM, grabs the active decrypted memory buffers during runtime, reconstructs the C# class structures, and includes automated offset scraping and name decryption tailored specifically for Free Fire updates.

- **Live Memory Dumper**: Auto-attaches to emulator processes (`HD-Player.exe`, `dnplayer.exe`) to pull live `libil2cpp.so` and `global-metadata.dat` buffers straight from memory.
- **Built-in Free Fire Dump Decryptor**: Built-in deobfuscation engine that decrypts obfuscated class names, method tokens, and field hashes using embedded game mapping dictionaries.
- **Automatic Offset Finder (From Strings & Structures)**: Scrapes all critical Free Fire gameplay offsets automatically by scanning string references and class hierarchies (LocalPlayer, CurrentMatch, Camera, WeaponOnHand, AimAssist, Scope, IsDead, PlayerData, Recoil, etc.).
- **Skeleton Bone Hashes**: Maps all 3D character bone IDs and hashes (Head, Neck, Spine, LeftHand, RightFoot, etc.) with one-click export into C++ SDK headers.
- **Full Dumper Outputs**: Generates standard `dump.cs`, `script.json` (for Ghidra / IDA Pro), `stringliteral.json`, `il2cpp.h`, and `DummyDll/` assemblies for dnSpy.

---

### Output Files

When dumping, the tool outputs everything into `TenzoDump/`:

```
TenzoDump/
├── dump.cs              # Reconstructed C# structures, methods, fields & RVAs
├── dump_decrypted.cs    # Fully decrypted Free Fire class names & methods
├── script.json           # Method and string addresses for IDA / Ghidra scripts
├── stringliteral.json    # Metadata string literals index
├── il2cpp.h              # C/C++ runtime struct header
├── libil2cpp.so          # Extracted binary from memory
├── global-metadata.dat   # Extracted metadata buffer from memory
└── DummyDll/             # Dummy assembly DLLs for dnSpy inspection
```

---

### Building

Requirements:
- Windows 10 / 11 (64-bit)
- Visual Studio 2022 (MSVC with C++ desktop workload)
- Windows SDK / DirectX 11

Run `build.bat` from Developer Command Prompt:

```cmd
build.bat
```

The output binary will be generated at `bin\TenzoIl2cppDumper.exe`.

---

### Credits & Acknowledgments

- **[il2cpp-dumper-rs](https://github.com/rodroidmods/il2cpp-dumper-rs)** by [@rodroidmods](https://github.com/rodroidmods) : Core dumping pipeline, dynamic metadata struct extraction logic, and method/parameter layout architecture.
- **[Il2CppDumper](https://github.com/Perfare/Il2CppDumper)** by [@Perfare](https://github.com/Perfare) : Original IL2CPP metadata parsing concept and reverse engineering work.
- **[Dear ImGui](https://github.com/ocornut/imgui)** by Omar Cornut : Bloat-free immediate mode GUI.
