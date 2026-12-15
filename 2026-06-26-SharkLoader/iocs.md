# SharkLoader

Published: 2026-06-26

References:
- https://x.com/ThreatrayLabs/status/2070484723252805892
- https://www.linkedin.com/feed/update/urn:li:activity:7477345262806577152

## Summary

Earlier this week, @Securelist published a writeup on SharkLoader — a loader delivering Cobalt Strike through DLL sideloading: hxxps://securelist[.]com/strikeshark-campaign/120326/

Through our code similarity engine, we found strong code overlap on the Behavior.dll stage with the "MinHook sideloading attack (and Sweden too)" that @SophosXOps described in April 2025: hxxps://www[.]sophos[.]com/en-us/blog/finding-minhook-in-a-sideloading-attack-and-sweden-too

We identified four variants where the full execution chain is consistent as follows:

Installer.exe -> SystemSettings.exe (legit, sideload target) -> SystemSettings.dll (malicious) -> DscCoreR.mui (StartRun.dll, decoded in memory) -> SyncRes.dat (Behavior.dll, decoded in memory) -> MinHook + Cobalt Strike beacon

Behavior.dll carries the same code across all four variants; the two upstream stages — SystemSettings.dll and DscCoreR.mui — change with each variant:

Variant A (2024-01-17): SystemSettings.dll uses Twofish for payload decryption. DscCoreR.mui carries no payload cipher of its own — the next stage is loaded from a plaintext PE on disk.

Analysis report: https://reports.threatray.com/48732e11-7325-4687-a110-80397b24ce81

Variant B (2024-02-22): SystemSettings.dll keeps Twofish (CBC mode) but the build leaks its source-file paths: EnTwoFish.cpp, LdrpLoaderLock.cpp, SharkData.cpp, all under `E:\2023\NewHookDll\Shark\`. DscCoreR.mui switches to standard AES-128-CTR.

Analysis report: https://reports.threatray.com/b59adb9e-b7d7-4090-85dd-6acfe8f20356

Variant C (2024-09-25): SystemSettings.dll switches to MD5-derived AES-128 via the Windows CryptoAPI. DscCoreR.mui switches to XTEA with an additional rolling-XOR pass. This is the build seen contacting bostik.cmsnet[.]se — the C2 documented later by Sophos.

Analysis report: https://reports.threatray.com/0e3b8482-ee6b-4f18-8120-ba1a7b38b670

Variant D (2025-11-04): Significant rewrite of SystemSettings.dll: Blowfish + xxHash32/64, Vectored Exception Handler anti-analysis. Debug WriteFile to C:\Users\28409\Desktop\test\test.txt and string "VectoredHandlerSkip1" left in the build. DscCoreR.mui returns to standard AES-128. This is the installer Securelist documented in June 2026.

Analysis report: https://reports.threatray.com/a77cfd9e-1ed2-40f4-90a0-a5493e0d76cd

Despite the cipher diversity, every DscCoreR.mui variant reads the same next-stage file SyncRes.dat (Behavior.dll) and resolves the same export StartEngineData.

## IOCs

### Samples

| First Seen | SHA256 | Notes |
| --- | --- | --- |
| 2024-01-17 | `f87cb46cac1fa44c9f1430123fb23e179e3d653a0e4094e0c133fa48a924924f` | Sophos's Swedish case. Twofish at the loader stage, plaintext-PE payload. Signed with stolen Gala Lab Corp. certificate. |
| 2024-02-22 | `e534d9032141555d21be8b23f30d8f6dd156d61e986bbeed019d9316973b1ba9` | Twofish CBC loader, AES-128-CTR payload. Leaks PDB path `E:\2023\NewHookDll\Shark\` plus source filenames `EnTwoFish.cpp`, `LdrpLoaderLock.cpp`, `SharkData.cpp`. |
| 2024-09-25 | `c8d5ded9c78fa5cd8ea2ec956064e7aab3e04fab95e9b2c4611f9370c0b28323` | CryptoAPI MD5+AES loader, XTEA payload. C2 `bostik.cmsnet[.]se` (Sophos) + `ms-record[.]com` (Securelist). |
| 2025-11-04 | `6a5f9bd0e4a0c385b98cc7b528be53a95ff9c4ccffa8c1f65448ab792a46186c` | Securelist's published installer. Loader rewritten: Blowfish + xxHash + Vectored Exception Handler anti-analysis, payload back to standard AES-128. Dev username `28409` leaked via debug `WriteFile`. |
