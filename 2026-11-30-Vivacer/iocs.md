# Vivacer

Published: 2026-11-30

References:
- https://x.com/ThreatrayLabs/status/2127410355961774532
- https://www.linkedin.com/feed/update/urn:li:activity:7533175807188426752

## Summary

We discovered Vivacer, a malware toolset combining loaders with a Rust infostealer targeting browser data, credentials and local secrets (https://reports.threatray.com/d4f20986-3668-4162-ad4d-70b678567382). We tracked hundreds of related samples, uncovering a development trail that appears to reflect agent-assisted loader development and testing.

The explicit experiment trail is in the loaders and their controls:
- Multiple languages: predominantly Rust, alongside C, Go and Zig implementations.
- Explicit experiment labels: embedded build paths include config-matrix-production-input-synthetic-url, isolate-real-mirror-host-only and direct-seed-sweep. Alongside numbered detection-ablation-static-refine batches, these names expose input/URL isolation tests, seeded rebuilds and successive refinements. https://reports.threatray.com/13456cad-460c-4aa6-a6d0-134628f8f9e9
- Rapid submission cycles: related variants appear on VirusTotal minutes—and sometimes less than a minute—apart.
- Targeted binary changes: variants retain identical executable .text bytes while changing other sections. API-labelled variants remove individual Windows API names from their parsed imports.
- Variable detection: related loader builds range from substantial AV detection to 0 detections on VirusTotal.

Together, the language diversity, experiment-labelled builds and rapid iteration suggest coding-agent assistance in developing loader variations and testing detection outcomes.

The stealer itself has a broad collection scope:
- Chromium- and Firefox-family passwords, cookies, autofill, history and profile data, with a bundled ChromElevator helper for Chromium app-bound collection. https://reports.threatray.com/6a583ef2-00a7-437c-ad2d-7f02596a4c33
- Windows Credential Manager, Discord tokens, Telegram sessions, gaming accounts and application credentials, including FileZilla, WinSCP and MobaXterm targets.
- Local cryptocurrency-wallet data, including Exodus, Electrum, Atomic, Coinomi and Ledger/Trezor application directories.
- Developer and cloud secrets: SSH, Git credentials, GitHub CLI, AWS, Azure, Google Cloud, Kubernetes and Docker configuration.
- AI-tool credentials and configuration, including Claude Code, OpenAI, Cursor and Windsurf. Newer builds add target markers for Gemini CLI, Hugging Face tokens, Kimi, GPT4All, Jan, AnythingLLM and LM Studio’s cache.
- Screenshots, webcam capture, keylogging, system information, public IP and hardware identifiers.

Results are packaged into fast/full encrypted RAR archives, with Gofile/Catbox delivery and Telegram reporting or relay infrastructure. Recent runs contact a dedicated Cloudflare Workers relay; newer builds also introduce structured secrets-collection manifests and additional archive-integrity checks.

## IOCs

### SHA256

| SHA256                                                       | First seen in VT | Category        | Variant                                 | Report                                                       |
| ------------------------------------------------------------ | ---------------- | --------------- | --------------------------------------- | ------------------------------------------------------------ |
| `887045fd830921f57fcc650a9ac44578a5f7cc8e926624c141b0a4613fd4e434` | 2026-11-05       | Stealer payload | Rust DLL                                | [Link](https://reports.threatray.com/dcbf670b-60a5-4844-b5c1-dc5c32efde97) |
| `536a0675728fe09b3628c45051b3ea3ff3bd31bb6c94171a6cfab1ab4de4a33a` | 2026-11-06       | Loader          | C loader                                | [Link](https://reports.threatray.com/934ab8dd-d7ae-42d9-adb0-c559577f0965) |
| `849dd95bfa3a3c34311b222fdc7014f45b2bf0b233c1f6d1133199662825685e` | 2026-11-14       | Stealer payload | Rust DLL                                | [Link](https://reports.threatray.com/258e50b3-4489-4c32-a6fd-d3930084e7ba) |
| `36e086b57152c2a11ea9a22295a7bcace598c87468a1f5fb8d05b21b5960b01c` | 2026-11-15       | Stealer payload | Rust EXE                                | [Link](https://reports.threatray.com/6a583ef2-00a7-437c-ad2d-7f02596a4c33) |
| `309c161e873f681b6346231cc557b2e69fb5d05f10ddf18a1f69efc42269ab9b` | 2026-11-17       | Stealer payload | Rust EXE                                | [Link](https://reports.threatray.com/c6420546-90d5-4b3e-a677-9bd2a6a1cc53) |
| `1f7750c3ebe35d40223c56805427e6ad74c635c6a4c999f1a076123d763de53e` | 2026-11-18       | Stealer payload | Rust EXE                                | [Link](https://reports.threatray.com/61740394-5e51-4e91-84e6-ec9ed8190489) |
| `5473b9398d4b95cb73ff088372283f5691c4486e2839249062285d022e2ac1b3` | 2026-11-18       | Loader          | Go loader                               | [Link](https://reports.threatray.com/eb7cfbbf-ca13-47b2-90fe-a3bdc7611474) |
| `72266ed55e9ee9498d3850bb673053af5272652112ba8d06cc1b1ba8c984e712` | 2026-11-18       | Loader          | Zig loader                              | [Link](https://reports.threatray.com/05cbc856-1dd6-4ca5-97c7-a760b3ee5c7e) |
| `2a23b35cd5b89ea24a9670c4d2a2f8a90f0e2fea6bf22404702eddad898c514a` | 2026-11-24       | Loader          | Rust — Ablation control                 | [Link](https://reports.threatray.com/13456cad-460c-4aa6-a6d0-134628f8f9e9) |
| `8353a2b54a70e3293f0f2c3eac69275166e03741e09f83eed915534c89ca4e12` | 2026-11-24       | Loader          | Rust — no-analysis                      | [Link](https://reports.threatray.com/c7719737-d81d-4990-8127-3139ee26f59c) |
| `0533a4533a511789209e044322a7f0e2e92e244ed22c269db7be55b1387bfed8` | 2026-11-24       | Loader          | Rust — Reference loader                 | [Link](https://reports.threatray.com/cd60c6f0-2e47-4633-9a51-6f60d83ab89b) |
| `448f108a4c043d80cb1fb32c90203ea497c212fd9f877a52c130b21eb1edaac6` | 2026-11-27       | Loader          | Rust — Direct control                   | [Link](https://reports.threatray.com/3c1a5d92-24a0-4219-ba75-1822622fa7e9) |
| `b4628e767c6974a450644f8fc7839158bed423a180bf18ebd943aaee56c28300` | 2026-11-27       | Loader          | Rust — Static LTO refinement            | [Link](https://reports.threatray.com/c33b39da-0f02-42b2-803b-fe4e5643d752) |
| `910e3b1c5d94abea2407a35c57a4c5695eeb65ee8064a7e66a80bd053f996390` | 2026-11-27       | Stealer payload | Rust EXE                                | [Link](https://reports.threatray.com/a32a4f61-5612-45ff-807c-b05fe0eca32c) |
| `15ab9397c601cb2fdfe5800bcb5929bcbdbbc88bab13af78262c14557070346c` | 2026-11-27       | Loader          | Rust — Mutation-test baseline           | [Link](https://reports.threatray.com/d4f20986-3668-4162-ad4d-70b678567382) |
| `efc48d43501b384268804d415035132d6ecc52ae1442ee01bf26c89ce74dd4e3` | 2026-11-27       | Loader          | Rust — human-gate                       | [Link](https://reports.threatray.com/f762ad07-e815-433f-8016-71b10fa947ee) |
| `7b725d645904ef1674d8893e887dda0f864042031058770072741c88ac5ab168` | 2026-11-27       | Loader          | Rust — Production input / synthetic URL | [Link](https://reports.threatray.com/b23e2de3-b22f-4b8c-aa38-c01fcc2b2312) |
| `c100421595f514dced9cb78b7faebe2143209f28074e2ab0c28749e86b32a9d0` | 2026-11-27       | Loader          | Rust — Synthetic input / production URL | [Link](https://reports.threatray.com/104e189b-e983-46b2-81f4-efa097d56cff) |
| `93f9a77e192ced827bb06bb575d5dfba40368bbaeec1aed7620a876ead859ec4` | 2026-11-27       | Stealer payload | Rust EXE                                | [Link](https://reports.threatray.com/2ae42cfa-1283-4544-a749-c92f6411ca04) |

### Network indicators

| Indicator                                                   | Role           |
| ----------------------------------------------------------- | -------------- |
| `vivacer-telegram-relay[.]vivacer-cb76c461[.]workers[.]dev` | Telegram relay |

### Host artifacts

| Indicator                                                    | Role                               |
| ------------------------------------------------------------ | ---------------------------------- |
| `Local\VivacerCollector`                                     | Collector mutex                    |
| `%LOCALAPPDATA%\Vivacer\vivacer-last-error.txt`              | Error log                          |
| `%LOCALAPPDATA%\Vivacer\outbox`                              | Delivery outbox                    |
| `%LOCALAPPDATA%\Vivacer\.vvc-install-*\new-loader.exe`       | Installation-stage stealer payload |
| `*vivacer-report-fast_*.rar` / `*vivacer-report-full_*.rar`  | Fast/full report archives          |
| `vvc_vivacer-report-fast.rar` / `vvc_vivacer-report-full.rar` | Earlier fast/full report archives  |
| `.vivacer-organized.json`                                    | Output organization manifest       |

### Strings

| String                          | Description                                 |
| ------------------------------- | ------------------------------------------- |
| `vivacer-collector-manifest-v1` | Newer secrets-collector manifest identifier |
| `vivacer-last-error.txt`        | Payload error-log filename                  |
| `----vivacerX9f2Qm7Lw`          | Multipart boundary                          |
| `VivacerBuilder/1.0`            | HTTP user-agent; loaders and payloads       |