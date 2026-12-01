# AsyncRAT Max Burn

Published: 2026-04-28

References:
- https://x.com/ThreatrayLabs/status/2049143187847950710

## Summary

We uncovered a new AsyncRAT strain experimenting with ransomware-style functionality.

The variant, ASYNCRAT MAX BURN ULTRA v0.7.0, contains simulated file-encryption routines, test destructive commands, and shared infrastructure across multiple related samples.

Using our code similarity engine, we traced the earliest activity back to early April 2026 and linked 23 samples sharing the same configuration.

Importantly, the ransomware component does not appear fully operational. The code encrypts only specific test files in predefined directories, strongly suggesting these features are still in development or being used for experimentation.

We also identified several additional simulation functions for mass encryption, credential theft, mining, screenshots, and noisy command execution — indicating active feature testing or attempts to probe detection engines.

We’ll keep watching.

## IOCs

### Samples

| **First Seen** | **SHA256** | **C2** |
| --- | --- | --- |
| 2026-04-01 | `5d20df009a03db5de41320f16acf70fc43137ea774db84b2bd22885ce5a5ced3` | `oqnpjz.za.com` |
| 2026-04-03 | `c4a11391f44853cf8783e17c14eeb379299d9137e3facf7f32a8cf5aea3b9767` | `rjgruf.za.com` |
| 2026-04-05 | `37962d265ce4c3d6b0e1a2479522dc2bfc835b23552cdb24c35747d0c22bdd13` | `oqb.uk.com` |
| 2026-04-09 | `8bcc386e1c2d7054051912494c30137126876ac42c2fb5fac19a767a20350373` | `nooz.gr.com` |
| 2026-04-12 | `9d384f83db3748761029b525d4f24933a9e31ac6095995423dda9a3eb3854095` | `vnnzcf.za.com` |
| 2026-04-12 | `90b61043155e4846aa4ba2acae38ca65ab72db396682de076725b8a82bbf57d2` | `apkcombo.it.com` |
| 2026-04-15 | `768893f53c6ccbd06a8ce5b4006423cd72d2e2e33c858a315e4557b070b9f537` | `xn--80aaafbn.ru.com` |
| 2026-04-15 | `551ece23da03e5d1c3e64eee6fa371f88bf730c73381f11df7a582e67fb874ed` | `handbook-write.za.com` |
| 2026-04-16 | `afe7f0736483fa304bfde77d330e109c6137338d1a1da31735de02485d9d2ce1` | `55club.9clubi.in.net` |
| 2026-04-16 | `523aa798da02b5d1e1f294068d22bd112eee24030ad263a28fb955b28db428f6` | `ucuhmv.za.com` |
| 2026-04-17 | `e909025a5a6a3a8b41bbbb8097178e30e2b79e74709fc1711cdcbbbb997ff342` | `stormfilesygioc.za.com` |
| 2026-04-17 | `44448fe3da8fb987dc5cffefe2002dfeaa6e592a908198d518d5f7bd53a7341e` | `jci.it.com` |
| 2026-04-17 | `360867fb034a42164b811bfb92a9a26e793554d8618d484118d0ed81a83cf473` | `qvw.uk.com` |
| 2026-04-17 | `504610a43ee4e0005e657e1657ecad590faf93de739d429f5cc9ea4360f0d1a2` | `chess.us.com` |
| 2026-04-17 | `8ac699aabcf29110b4e97f7f18600ff78eddd617a782e904d7395d67389894d3` | `xn--80aaafbn.ru.com` |
| 2026-04-17 | `7d00b4845fb8ad2ba4be4b7534257a2c6f227fd66840d8524dd12d1c6c825fe8` | `hermnj.za.com` |
| 2026-04-19 | `874ca534669c559d4ebad4278c0934497356a99a6c10e4aecff1b1238be32242` | `leighton.it.com` |
| 2026-04-19 | `9cd074c7107837447039806c403da5014d50cfb4ced643e57adc846c17d3f53e` | `p3bet.digital` |
| 2026-04-20 | `b51627bfdae764031650028e93c654a3abaf503a5964614ce83cb0febbc5c51c` | `wakanda33.it.com` |
| 2026-04-20 | `da6546f251345864e2e70ae5a3f4c20ca7b095bd153e73880ddc06c156e628da` | `jackiearnett.com` |
| 2026-04-20 | `3bae2e5e103f4cf404f34ed84a58e55bd44d9fb9ba6f9638b125c4dd81e9794c` | `ricaricacellulare.it.com` |
| 2026-04-20 | `86d2cd69b2349bdf674036d348bab06d23b308e877ce737fa684d1d56daea314` | `vfdxru.za.com` |
| 2026-04-20 | `1874515028259be1483fa4c47f10ed3e740e4578a96223a6c4339001de3ba7b6` | `dora77info.it.com` |

### Config shared by all samples

| Field | Value |
| --- | --- |
| Version | `0.7.0-MAX_BURN_ULTRA` |
| Group | `VT_MAX_BURN_ULTRA_2026` |
| Mutex (MTX) | `AsyncRAT_ULTRA_2026` |
| AES Key | `MySuperSecretKey2026!@#456` |
| Ports | `443` |
| InstallFolder | `AppData` |
| InstallFile | `AsyncRAT.exe` |
| Install | `false` |
| Anti | `false` |
| BDOS | `false` |
| Delay | `0` |
| Pastebin | `null` |
| Certificate | `%Certificate%` |
| Serversignature | `%Serversignature%` |
