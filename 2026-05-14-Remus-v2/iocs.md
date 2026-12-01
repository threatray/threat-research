# REMUS v2

Published: 2026-05-14

References:
- https://x.com/ThreatrayLabs/status/2054882244641042902

## Summary

We discovered a new iteration of REMUS through Threatray’s code reuse capabilities.

Recent samples show improvements in OPSEC and obfuscation while preserving the same core functionality and infrastructure design.

The new samples still share multiple components with earlier REMUS variants:
- Same ChaCha20 config structure (expand 32-byte k anchor + 256-bit key + UTF-16LE C2 URL)
- Same EtherHiding-style C2 resolution via eth[.]llamarpc[.]com
- Same HTTP exfiltration header (application/x-www-form-urlencoded), re-obfuscated with a new XOR key

The updated iteration introduces several packaging and delivery changes:
- Added DLL sideloading via a fake MpClient.dll alongside the existing standalone EXE delivery
- Switched to Authenticode-signed payloads using stolen certificates (Walmart, iTunes, freecodecamp[.]org, others)
- Removed the "# REMUS LOG" self-identification string and build timestamp that previously made REMUS samples easy to track

The progression from earlier REMUS samples reflects a clear effort to improve stealth, complicate tracking, and harden the malware against analysis.

Sample analysis report: https://reports.threatray.com/92b8b4ae-c913-4c63-8f7f-b80f05813672

## IOCs

### Samples

| **First Seen** | **SHA256** | **C2** |
| --- | --- | --- |
| 2026-04-26 | `119722e6e370e280de412860f429a037caf0d86d19d88100510423334638ea1b` | `iuta.today:8521` **(EH)** |
| 2026-04-27 | `cbd623c8155afafef79eb8939b94fccabe2dad5237813a10e05d64eca79405ed` | `firewai.biz:48261` **(EH)** |
| 2026-04-27 | `d9dd1702cf4396cb65dd321582dc644c44f4d4258d770abd5c8577d25b6ff34e` | `firewai.biz:48261`, `hazydvs.surf:3499` **(EH)** |
| 2026-04-27 | `df9dcd5d8873661504de9f43c747aeedaa1b67cf3fd7dc265c23800e9ecdee21` | `firewai.biz:48261` **(EH)** |
| 2026-04-27 | `b66657df206db8db1a9068b544e20f8046fcecfe596c5c76479d2fe2fcca5a18` | `hazydvs.surf:3499` **(EH)** |
| 2026-04-29 | `3e855577b9bd542d77129340d789b302b9cf67677e02fe778fa3c9e9e156a075` | `firewai.biz:48261` **(EH)** |
| 2026-04-29 | `52b3008dbbc06f7408145d46b92241b75b56d62908db5783f97dd555b1569863` | `diggero.biz` **(EH)** |
| 2026-04-29 | `75729bc82a25434c0ecff58ebdefcdc0f461f5c8381e5088ffaaa2403a6bc061` | `firewai.biz:48261` **(EH)** |
| 2026-04-29 | `79c6d3c9a85c4dd9d1156718f0087e6012d7b332d316c56945be704c6442cb5b` | `iuta.today:8521` **(EH)** |
| 2026-05-01 | `5a08dc997da87d4695bbe37f0047f80f4f9809c520c68d6620ec23d41a8d9a2d` | `firewai.biz:48261` **(EH)** |
| 2026-05-01 | `c2ff4567d5c9b07e006cc6dac9f53b4d59a481d97d69176433c4b92fc396d0c3` | `woodfez.biz:7582` **(EH)** |
| 2026-05-01 | `f1378a789639c803bf381f529a968ddd25e7137cf477811bc0db64dceadfe04a` | `firewai.biz:48261` **(EH)** |
| 2026-05-01 | `000a9a0d53e6440d6d398e8249714bb057d9647c328232e16e9472693e1897eb` | `losslvs.surf:7802` **(EH)** |
| 2026-05-02 | `4e49801ddec08de825baf255c439cc1aa2bf7928ace9ecf596f1ad8f159423a1` | `comples.biz:8768` **(EH)** |
| 2026-05-02 | `525092f5dcc21bec2ffae729e546a63fe3bd2b865333bfdcce946f5cc23ed79b` | `broadswordcallingdannyboy.com:4219` (hardcoded fallback) |
| 2026-05-02 | `8d800202cd98627217958e00949d2f005dcef3dad0628cd77cb15f54046ca993` | `broadswordcallingdannyboy.com:4219` (hardcoded fallback) |
| 2026-05-02 | `105987492bef48ec9dce03ad6ada29ce8d3b71622cd8110e75f6aa6d55f24538` | `losslvs.surf:7802` **(EH)** |
| 2026-05-02 | `203858a2a480b9efc8e97209a38731941d985960eaa9fcf6045bb972f34b0761` | `62.60.226.159`  |
| 2026-05-02 | `d49f69b555858ae50827b2df8af7b14b6674f9f1dcc83c158edf9db90339d9ad` | `firewai.biz:48261` **(EH)** |
| 2026-05-02 | `b99c55db31c2cf5b342397c8a0a49b8eb240f53c777a90c07ebd3b7ec99d2a5e` | `firewai.biz:48261` **(EH)** |
| 2026-05-02 | `cd9681de96c369cac354e7bedabf892f1b7e612aef2cc1ccaa9eecebadf1e41e` | `firewai.biz:48261` **(EH)** |
| 2026-05-02 | `889a9431fef75f804d3f268d3c7eb24b5e7d758fcbe477f8d89489adce2dc863` | `servif.shop:6382` **(EH)** |
| 2026-05-03 | `6e73fb325d2739912940012f8fa9465814e91a3ad8f0cea547c738bd40df5419` | `diggero.biz` **(EH)** |
| 2026-05-05 | `b3f17bd8189a6e12081d35aaa7e235b00e1518b5c627880bbffa9d8a66f04766` | `diggero.biz` **(EH)** |
| 2026-05-06 | `75fce6ec4b0815d7ccc9d87c2687c3c379c8e446739b3302b72688dd632c9f9e` | `havelbeenpwned.net:4219` (hardcoded) |
| 2026-05-06 | `0c659aebe2bd9098f1d9a731deafdf83e8643bcad7562529f0d2582ff06f4c3d` | `sunderani.com:6589` **(EH)** |
| 2026-05-07 | `8cd25acc83f9acfb55c6b8dc2507629109c999fe36d74f50ae9302fabcf18a22` | `firewai.biz:48261` **(EH)** |
| 2026-05-07 | `46b6659b988b2b5c28b65f792332ca08a6b55e9f272dae9d582c50155aeed528` | `losslvs.surf:7802` **(EH)** |
| 2026-05-07 | `6962a1510a40f710744674d4221453001b3dff947d3f2d5a04a18349e920259a` | `losslvs.surf:7802` **(EH)** |
| 2026-05-08 | `d0ef45ea264fb69a52b68e6801a343ca4e59dfc0d4221ae05ea57f6c6379dcaf` | `callmn.lol:4662` **(EH)** |
| 2026-05-07 | `c91b1caf17db49cefb01198ae48acf760f4b628fefe7157afe4ad36c88b50751` | `merrywannainq.com:5782` **(EH)** |
| 2026-05-08 | `d8ee987cee099ea00d1b5621afac4903d8836f8c91438a42a8dad1d1bc6850e8` | `outcrol.biz:4895` **(EH)** (prev. REMUS C2) |
| 2026-05-08 | `eb92d8de901d811ed682bb9f51227a71574aca041f91eb4619b7c6d50a68098d` | `kinderplow.com:5782` **(EH)** |
| 2026-05-08 | `1bd70488fbf257b992c272348bd05d994a7cafc2c69a15005d5546ace127b670` | `europaspremna.com:5632` **(EH)** |
| 2026-05-08 | `b309fc0c20c6b0a61e561ab073485dc7163d9380fda0691f23d5da9f8fdcf683` | `fightwa.biz:5902`, `firewai.biz:48261`, `woodfez.biz:7582` **(EH)** [DLL] |
| 2026-05-09 | `48dcff08757c13ce3164fab9f01787cde588a7b67a45390bdde78927313f22d8` | `fightwa.biz:5902`, `firewai.biz:48261`, `kinderplow.com:5782`, `woodfez.biz:7582` **(EH)** [DLL] |
| 2026-05-09 | `be2ce3dfb4cb37cfaaced0488cebb01fa066cdb7dc702424f160be92a6501f1a` | `losslvs.surf:7802` **(EH)** |
| 2026-05-09 | `3a96724448f1b86cb6024e6b2ad190b0e87752733176116c3df346af880c5145` | `fightwa.biz:5902`, `solidgma.biz:8299`, `woodfez.biz:7582` **(EH)** [DLL] |
| 2026-05-09 | `addbbade404322f4beab57544058c5c24fef469c1fb2ab8c42477620ec8b6fb2` | `woodfez.biz:7582` **(EH)** |
| 2026-05-09 | `4d499d3a99fab53e3393eff3bcf9b5410e62112c003306c6efa0240382789d93` | `comples.biz:8768` **(EH)** |
| 2026-05-09 | `6d4ac4fab3ba6300532f552d595f3a3042a359c9c3f344528228f7cfe80e39a7` | `woodfez.biz:7582` **(EH)** |
| 2026-05-10 | `7b9739fa0a51fb0f8ce0287c6f00e6b9ac3f3ff302abb6ed6de7e25efb1e8f3a` | `merrywannainq.com:5782` **(EH)** |
| 2026-05-10 | `ba86dcd8a3078ab0dc50bf933950702e511cc1ec9c811682c83aeb576f454a83` | `196.251.107.130` |
| 2026-05-10 | `05c605c364c2465d765d7e4bd0d80459b2d230491399ffbb2a9085891531498f` | `woodfez.biz:7582` **(EH)** |
| 2026-05-10 | `bac560d77f3bc2f5a05e2861d0d51892aa28a7681066fcaf5fde64a4503cd2e3` | `beltka.shop:5003` **(EH)** |
| 2026-05-10 | `79adb4750d81e041d3b8e2bb22442087aba9049bad429f484c15110f9a540528` | `comples.biz:8768` **(EH)** |
| 2026-05-11 | `58bf25f7467cbd579cfad45763d02813154ce7bf51523aad746bed01d7f9394c` | `merrywannainq.com:5782` **(EH)** |
| 2026-05-11 | `b6a726a043d6e20a9bf4cb24df6d735e9d908380db92190b2462cbd4c787801d` | `woodfez.biz:7582` **(EH)** |