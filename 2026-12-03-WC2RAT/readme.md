# WC2RAT

Published: 2026-12-03

References:
- https://x.com/ThreatrayLabs/status/2128488631274729655
- https://www.linkedin.com/feed/update/urn:li:share:7534254326035169280/

## Summary

We discovered **WC2RAT**, a Windows remote-access trojan that steals credentials and collects session data from **LINE, the messaging app**. Its built-in tooling targets login tokens and encryption-key material on the victim’s device, then packages them for transfer.

The delivery chain starts with document- and software-themed disk images containing a renamed **NVIDIA Debug Dump** executable, a sideloaded `nvml.dll` and an encrypted DAT file. The DLL decrypts and launches a bootstrap, which downloads or reuses an encrypted cache and manually maps the native x64 RAT into its own process.

**LINE collection is part of the RAT's collection workflow:**

- **LINE login and encryption data:** the collection tool attempts to extract a login token from the running LINE application and separately searches for locally stored end-to-end encryption keys.

- **Expanded collection in newer builds:** the tool also imports existing encryption-key files and data from LINE Web’s browser storage, merging the recovered records for export.

- **Integrated packaging:** the reviewed native worker writes `pack-web.ps1`, invokes PowerShell with `-SessionOnly`, and collects the resulting package as `line-session.lps`. The `.lps` file is a ZIP containing session/account data and available key material; the packaging step does not encrypt it.

The surrounding RAT provides a broader collection and remote-control toolset:

- **Saved browser logins:** targets Chrome, Edge, Brave, Vivaldi, 360, QQ Browser and Sogou Browser, with DPAPI and AES-GCM decryption paths.

- **Wallet secrets:** collects encrypted wallet-vault data, scans files for seed/secret candidates and monitors the clipboard for secret candidates.

- **Keyboard and text capture:** combines a low-level keyboard hook with a separate Windows UI Automation helper for text changes exposed by the focused control.

- **Screenshots and audio:** supports JPEG screenshot collection, live audio transport and a separate WAV-recording path for later retrieval.

- **Remote control and persistence:** includes shell, file and process operations, hidden-desktop control, multiple persistence/elevation paths and a plugin loader that verifies signed manifests and module hashes.

Observed infrastructure and recovered configurations reference `nexs[.]my` and `dxsw[.]cc` for command-and-control and payload staging.

Sample report: [https://reports.threatray.com/503518e7-f889-46be-8523-fe95e4f71b65](https://reports.threatray.com/503518e7-f889-46be-8523-fe95e4f71b65)

## IOCs

### SHA256

| SHA256 | First seen in VT | Category | Notes | Report |
| --- | --- | --- | --- | --- |
| `9931d0f0fe136c8f7a8339af64ca7d6684ea3ff043cc35703b8930c6f6051f35` | 2026-11-09 | Delivery image | `241-20261109F184B6jpg.img` | — |
| `a950e8efe918591e542f0c04b66bc51177826a58b50b05f369ec6f6b3246f7bd` | 2026-11-10 | Delivery image | `241-202611108363.PDF.img` | — |
| `0433f2fc156c4f98779d95f890670f5f45d5869f1d53fa88fc315dd046425c5d` | 2026-11-10 | Delivery image | `Notice_11101.img` | — |
| `9c22f72fe2a5b7bccf70a123ec2d71ec46d123e445427167d3d5c74a51553a16` | 2026-11-10 | Delivery image | `Pemberitahuan.img` | — |
| `ea3d8fdc0a3ef87ec77014801f733d2db5e3df6fdbb30cbcd4789931cda74033` | 2026-11-10 | Delivery image | `sample.img` | — |
| `498324e27cc77e63492788095db0e585440964ea1b4516cb8243916dc5f4dbbf` | 2026-11-11 | Delivery image | `OfficeSetup.img` | — |
| `d7cea7d876973247c91eac3a3f302bca29a519227c823834169e37aed952d510` | 2026-11-11 | Delivery image | `WpsUpdate.img` | — |
| `493639ba3a4c0ae6bb6a424c578369cdf8d8dfba2214e285ac150b70c1c2de17` | 2026-11-12 | RAT payload | Older LINE collector | [Link](https://reports.threatray.com/b1ffe5bd-c743-494f-a3c2-963cdd741456) |
| `9a963765a26794102097b479a81f3953d9f1920c12e1881bf7f99fcbf672c31b` | 2026-11-12 | Delivery image | `Invoice_2026.11.11PDF.img` | — |
| `19cc620fdcbf0a5f9de8a915b7e90f4865b7f5e4abd63354a58e18f29ad4735b` | 2026-11-13 | RAT payload | Older LINE collector | [Link](https://reports.threatray.com/503518e7-f889-46be-8523-fe95e4f71b65) |
| `67e1c3765b504c84b31d5a1924c94dc83b493163d423ff2935c39abf0ce2907a` | 2026-11-20 | Bootstrap | `MeetingHelper.exe` | — |
| `fd98ac367c5cc5bd6d636f764170c05647cd415a67491716947faa856903a87e` | 2026-11-20 | Encrypted payload cache | RC4-encrypted native payload | — |
| `6db60c015a5eec008e1eb8a8ac44027d7fa19e08d5ef1e5205632d9dadbc02a0` | 2026-11-20 | RAT payload | `PrintSpool.exe` | — |
| `f5aad206e9ab8f9e22867436a5f95772ecc37535f8f9cca4bc07758802f397ae` | 2026-11-22 | RAT payload | `WpsUpdate.exe` | — |
| `253257818eae72b4139c77bbb4ac685148625a3fbc2fcda49f2c32dde2e50612` | 2026-11-26 | RAT payload | `DocSync.exe` | — |
| `38d2140cef4d2d40bb067e9521bc4c33ca18617757260c3f40399af0429f0aad` | 2026-11-26 | RAT payload | `OfficeSetup.exe` | — |
| `b1c4bf774c8481baefcd141f88d0e0f548fdcc32fe93389896d5a83dcb411649` | 2026-11-27 | Delivery image | `Open_to_view.img` | — |
| `af76ec693905e10aa5edeb64582490256caa8e908216542aa3b6c5e5d9efa337` | 2026-11-27 | Sideloading DLL | `nvml.dll` | — |
| `49cafa1c4f7a8b6343fa1d1407bae4c4c6d9e8ec8ba5320400e484270b6ce4f2` | 2026-11-27 | RAT payload | Expanded LINE collector | [Link](https://reports.threatray.com/39cdc985-c115-4454-9645-d357a3426e35) |
| `f3e9c5f1d0b4ec175dafd742ccde317f25d17b60bbcb83f5f028bdbb65731802` | 2026-11-28 | RAT payload | Expanded LINE collector | [Link](https://reports.threatray.com/cf0484fd-ca33-43d7-afa9-7dea2e70143b) |

### Network indicators

| Indicator | Role |
| --- | --- |
| `nexs[.]my` | C2 / payload staging |
| `dxsw[.]cc` | C2 / payload staging |
| `143[.]109[.]37[.]31` | C2 / staging fallback; also observed in sandbox records |
| `45[.]221[.]97[.]86` | Configured HTTP staging fallback |
| `hxxps://dxsw[.]cc/p/9e0e1c7813dbc992065fb23993825a25.bin` | Encrypted payload (`fd98ac36…`) |
| `hxxps://nexs[.]my/p/d2c81b218e2e7003887eda77ea8d8a7e.bin` | MeetingHelper payload URL |
| `hxxps://dxsw[.]cc/api/client/cupdate` | Client updates |
| `hxxps://dxsw[.]cc/ws` | WebSocket C2 |

### Host artifacts

| Indicator | Role |
| --- | --- |
| `pack-web.ps1` | LINE collection script |
| `-SessionOnly` | PowerShell argument for LINE session collection |
| `%TEMP%\linepack-*` | LINE collection directory |
| `line-session.lps` | LINE session/account and key-material package |
| `wc2cache.bin` | Encrypted payload cache |

### Strings

| String | Description |
| --- | --- |
| `SPARK_LINE_ROOT`, `spark-linepack` | LINE toolkit markers |
| `WC2_NO_SINGLE`, `WC2_DEBUG`, `WC2_WS_PROFILE` | Bootstrap / client markers |
| `SparkPluginEntry` | Plugin entry-point marker |

Filenames and strings require corroborating context.
