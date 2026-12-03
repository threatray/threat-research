This repository contains IoCs and YARA rules related to Threatray's threat research, which can be found here:
https://www.threatray.com/blog

For updates, research highlights, and analysis insights, follow us on X (Twitter):
https://x.com/ThreatrayLabs

The repository is organized per post, which includes the research-specific IoCs, rules, and any associated scripts.

All rules provided are subject to the Detection Rule License (DRL) found in `LICENSE.md`.

## Contents

- [ThreatrayTuesday](./ThreatrayTuesday/) — weekly IoC lists of newly observed malware families, one file per week
- [WC2RAT](./2026-12-03-WC2RAT/readme.md) — Windows RAT with an integrated LINE session exporter, credential theft and remote-control capabilities.
- [Vivacer](./2026-11-30-Vivacer/iocs.md) — Malware toolset of loaders and a Rust infostealer, with traces of agent-assisted loader development.
- [Mikedor](./2026-11-20-Mikedor/iocs.md) — Go RAT with a new campaign of 60+ builds and code shared with a fake Zscaler tunnel backdoor.
- [Ky9Agent](./2026-11-12-Ky9Agent/iocs.md) — Builder-generated .NET RAT and stealer kit with LAN/USB worm, locker and r77-based rootkit.
- [RRCfg](./2026-11-04-RRCfg/iocs.md) — Additional RRCfg implant samples and staging infrastructure.
- [NIKRAT](./2026-10-30-NIKRAT/iocs.md) — Go RAT with an AI module, tracked since September 2026.
- [SparroWocky](./2026-09-17-SparroWocky/iocs.md) — FamousSparrow backdoor replacing SparrowDoor, with a new DNS-based variant.
- [VeilStealer](./2026-07-16-VeilStealer/iocs.md) — Go infostealer distributed as a trojanized Equicord installer that also hunts LLM API keys.
- [SharkLoader](./2026-06-26-SharkLoader/iocs.md) — Cobalt Strike sideloading loader with four variants sharing one final stage.
- [KuinaExtractor](./2026-06-25-KuinaExtractor/iocs.md) — Rust infostealer and six months of its evolution.
- [REMUS v2](./2026-05-14-Remus-v2/iocs.md) — New REMUS infostealer variant with EtherHiding C2 resolution and stolen code-signing certificates.
- [NanoCore Fake Ransomware](./2026-05-06-NanoCore-Fake-Ransomware/iocs.md) — NanoCore-branded .NET RAT with non-functional ransomware features.
- [AsyncRAT Max Burn](./2026-04-29-Asyncrat-Max-Burn/iocs.md) — AsyncRAT variant with simulated ransomware, credential theft and mining functions.
- [.NET Gulf RedTeam Loader (PhantomCLR)](./2026-04-23-DotNet-Gulf-RedTeam-Loader/iocs.txt) — Upgraded .NET loader used in lures against Gulf organizations.
- [Shanya Packer](./2025-12-11-Shanya-Packer/iocs.txt) — Indicators and a hunting rule for the Shanya packer-as-a-service.
- [Kimsuky APT](./2025-11-18-Kimsuky-APT/iocs.txt) — Timeline and indicators for Kimsuky's Golang dropper, Memloader loaders and HttpSpy/HttpTroy backdoors.
- [Lazarus CookiePlus Loader](./2025-11-11-Lazarus-CookiePlus-Loader/iocs.txt) — Hashes and a hunting rule for the CookiePlus loader used by Lazarus.
- [OceanLotus Loader](./2025-10-30-OceanLotus-Loader/iocs.txt) — Hashes and a hunting rule for a loader associated with OceanLotus.
- [Bitter APT](./2025-06-04-Bitter-APT/iocs.csv) — Eight years of Bitter espionage tooling, delivery methods and attribution. ([blog post](https://www.threatray.com/blog/the-bitter-end-unraveling-eight-years-of-espionage-antics-part-two))
- [Multi-stage .NET loader](./2025-05-14-.NET-multi-staged-delivery/iocs.csv) — Multi-layer .NET loader delivering commodity stealers, RATs and keyloggers. ([blog post](https://www.threatray.com/blog/a-net-multi-stage-malware-delivery-system))
- [AidLocker, Frag and the HellCat/Morpheus ransomware](./2025-02-07-Aidlocker-Hellcat/iocs.csv) — Code overlap between AidLocker, Frag, HellCat and Morpheus ransomware. ([blog post](https://www.threatray.com/blog/threat-updates---aidlocker-frag---new-variants-of-hellcat-morpheus-ransomware))
- [IcedID GZipLoader variant](./2022-02-25-IcedID-GZipLoader-variant/iocs.csv) — Hashes of a variant of the IcedID loader. ([blog post](https://www.threatray.com/blog/a-new-icedid-gziploader-variant))
