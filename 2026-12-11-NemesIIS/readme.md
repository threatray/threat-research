# Inside the malware deployed through NemesIIS

Published: 2026-12-11

## References

- [Inside the malware deployed through NemesIIS](https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis)

## Summary

NemesIIS exploitation has brought backdoors, security-disabling tools and ransomware to exposed IIS servers. We analyzed four payload families and found additional samples and configurations.

- DSHBackdoor: shared application code connected 19 samples, including November submissions. We recovered different C2 configurations and a fallback endpoint embedded in ten samples.
- RustAVKiller: we traced the December AV-killer core to an April sample. Both retain identical ordered target lists for 14 security products and matching removal routines; the December build adds embedded kernel drivers.
- TDGate: five Windows builds reveal configuration changes and persistence through scheduled tasks and a Run key.
- WeaXOR: the Mallox-labelled ransomware is a newer WeaXOR build, sharing encryption and reporting code with K7 Labs’ August reference. Its free-space-zeroing routine was already present in an October sample.

## IOCs

| Family | Type | Indicator | Role / affected variants | First seen |
| --- | --- | --- | --- | --- |
| DSHBackdoor | Domain | `www.ll0c[.]top:24819` | DSH C2 endpoint | — |
| DSHBackdoor | Domain | `yk.bjgdgn[.]com:24819` | DSH C2 endpoint | — |
| DSHBackdoor | Domain | `24357.6skw[.]com:24357` | Embedded fallback C2 over TCP in ten variants | — |
| DSHBackdoor | URL | `hxxp://45.248.9[.]172:8518/image/tools/cve.exe` | DSH delivery URL reported by Field Effect | — |
| DSHBackdoor | Host artifact | `PhotoFrame.scr` / `wscript-host.cmd` | DSH-related variants: screensaver and logon-script persistence | — |
| DSHBackdoor | Registry | `Microsoft\Windows\CurrentVersion\AppID\Config` | DSH-related variants: configuration storage | — |
| DSHBackdoor | SHA-256 | `02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `10c7282e532752ef9914d8d6d3ba4b7ad070a1a212914332c0e9c29f71df2392` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd` | DSHBackdoor variant | 2026-12-06 |
| DSHBackdoor | SHA-256 | `28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9` | DSHBackdoor variant | 2026-11-23 |
| DSHBackdoor | SHA-256 | `5a4deeaaf20897c1afa4404d9790db4ca57a81580db090bb0618c3b3152034a4` | DSHBackdoor variant | 2026-11-29 |
| DSHBackdoor | SHA-256 | `662d062a08f454955ae13557bd74e4dab423104757b03ba206097421e0304349` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `7084b5fae414e06cd6f5e04d5793fd84375ae444623d5a3d83ccf2f596905200` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `75e2ed10afc31d1e88dae2d276aedbe667b41a9105611225c346c32bc453c3c5` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `8640260dadb3e5531dbb57033da69cf2c5af7351bfd758b34bbcdf5ffcba8fe3` | DSHBackdoor variant | 2026-12-06 |
| DSHBackdoor | SHA-256 | `91a28e8c6ebf8ec31e49bb5ce175d81ed1e539dc37b54450f739a551c51b058b` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f` | DSHBackdoor variant | 2026-12-11 |
| DSHBackdoor | SHA-256 | `9d7e89002b02d1e235183a0c1956894301475f9094e4e9f65fb56b690d5b31b9` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `a0c7332672bf798d43c396d311b9bfc239871206ed0f42333b0abe3f91be36bf` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `bca583bd862502c4840108c6f5e545a124972ec302e9a082ed25cbaf2cb5b6eb` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `ce1e0d82f14af85fa3a275a0391f77b60ec60aa22ca8cd60b9ab8bb57426ef22` | DSHBackdoor variant | 2026-12-10 |
| DSHBackdoor | SHA-256 | `b54101adc58235c3b58330b9be2a54d1be3081586a3e676114142c27282be515` | DSHBackdoor variant | 2026-12-06 |
| DSHBackdoor | SHA-256 | `6182af5049da253038d9fba57d4c5b9094a6d6c05726bfa34f9badc8331787ef` | DSHBackdoor variant | 2026-12-06 |
| RustAVKiller | URL | `hxxps://179.43.175.22.nip[.]io/dl/avkiller_2d.zip` | AV-killer package delivery reported by Field Effect and Acronis | — |
| RustAVKiller | Host artifact | `\\.\HWAudioX64` / `HWAudioOs2Ec.pdb` | Device path and build marker of the Huawei driver used for process termination | — |
| RustAVKiller | Host artifact | `\\.\BootRepair` | Driver device used by the December process-termination code | — |
| RustAVKiller | SHA-256 | `543379e43bf62ccb4e702b46a5d37edc93ffe7fbc3c9a01efeb7ceee0ac96127` | April executable delivering AV-killer component and Remcos | 2026-04-20 |
| RustAVKiller | SHA-256 | `f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579` | December ZIP archive containing the AV-killer loading chain | — |
| RustAVKiller | SHA-256 | `64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb` | December `WINMM.dll` loader | — |
| RustAVKiller | Driver SHA-256 | `5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946` | BootRepair dropped-driver hash reported by Acronis | — |
| RustAVKiller | Driver SHA-256 | `70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64` | Huawei HWAudio driver embedded in December core | — |
| RustAVKiller | Driver SHA-256 | `f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b` | Driver with biontdrv.pdb marker embedded in December core | — |
| RustAVKiller | SHA-256 (memory image) | `23102658b120fe638274e2e4f0205901783674c54f6bf5099b7319d5423fb229` | April AV-killer core | — |
| RustAVKiller | SHA-256 (memory image) | `eef1ca2ae270e90fbe28f659bc1336de10d200966a40ef310d2c25935ebfb8e8` | December AV-killer core | — |
| RustAVKiller | SHA-256 (memory image) | `42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7` | December in-memory mapper | — |
| TDGate | Domain | `888317[.]xyz:443` | Configured primary endpoint in four Windows builds | — |
| TDGate | URL | `hxxps://td-pool-01.f1push-eino.workers[.]dev/pool` | TDGate bootstrap infrastructure | — |
| TDGate | URL | `hxxp://149.104.111[.]71/nw.exe` | TDGate Windows payload delivery | — |
| TDGate | Domain | `123872[.]xyz:443` | Configured primary endpoint in `6324a862…` | — |
| TDGate | URL | `hxxps://pub-9f713b44098e49fc88246a955a24dd58.r2[.]dev/bootstrap.txt` | Bootstrap URL in `6324a862…` | — |
| TDGate | Scheduled task | `winnetcachesvc` | TDGate sample `60db43c2…`: runs every ten minutes with `--bypass` | — |
| TDGate | Scheduled task | `winnetcachesvcboot` | Same sample: startup task, launches with `--bypass` | — |
| TDGate | Registry value | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WinNetCacheSvc` | Same sample: autorun value pointing to the agent with `--bypass` | — |
| TDGate | Mutex | `Global\TdAgentSingleInstance` | Observed in `9b37d451…`, `241e5259…` and `60db43c2…` | — |
| TDGate | SHA-256 | `9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b` | Windows TDGate variant | 2026-12-10 |
| TDGate | SHA-256 | `241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f` | Windows TDGate variant | 2026-12-11 |
| TDGate | SHA-256 | `6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5` | Windows TDGate variant | 2026-12-11 |
| TDGate | SHA-256 | `60db43c2b735e6c9287eb11e2c2127f9873e7868754831e86388af1d76a9ea35` | Windows TDGate variant | 2026-12-11 |
| TDGate | SHA-256 | `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41` | Windows TDGate, distributed as nw.exe | 2026-12-09 |
| WeaXOR | URL | `hxxp://193.143.1[.]163/Ujdu8jjooue/biweax.php` | WeaXOR infection-reporting endpoint | — |
| WeaXOR | Email | `datahelper@cyberfear[.]com` | Ransom contact in K7 reference and NemesIIS-linked build | — |
| WeaXOR | Onion hostname | `weaxorpemwzoxg5cdvvfd77p3qczkxqii37ww4foo2n4jcft3mytbpyd[.]onion` | Ransom portal | — |
| WeaXOR | File extension | `.weax / .wex / .rox` | Encrypted-file extensions across the compared variants | — |
| WeaXOR | SHA-256 | `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7` | NemesIIS-linked WeaXOR | 2026-11-30 |
| WeaXOR | SHA-256 | `70d8275a4e3f8b3d99d3b3397d108087e96ac8902cc5eb6a75c05a0ea8ccd87d` | K7 WeaXOR reference | 2026-07-15 |
| WeaXOR | SHA-256 | `27bb1f59916d8688fa901a66a7b8ab6ed721456cdece7fb2c485db06be60bbfd` | WeaXOR variant, .wex | 2026-08-31 |
| WeaXOR | SHA-256 | `46c447852825f49b87f2334633d5d4473248184424a1ccb85f5eee9483182689` | WeaXOR variant, .rox | 2026-10-15 |
