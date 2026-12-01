# Mikedor

Published: 2026-11-20

References:

- https://x.com/ThreatrayLabs/status/2123770842874007890

In May, akajhon reported Mikedor, a Go RAT associated with targeting Brazilian financial infrastructure: hxxps://akajhon[.]github[.]io/rascunhos/2026-05-20-Mikedor-Campaign/

In November, Rogue Authority @SquiblydooBlog  analysed a backdoor disguised as Zscaler, signed with an EV certificate issued to MARQUEE AUDIO VISUAL LIMITED: hxxps://rogueauthority[.]org/signed-fake-zscaler-tunnel-go-backdoor

Our code reuse analysis connects the two. We identified 13 matching malware functions between the fake Zscaler backdoor (https://reports.threatray.com/2d9e1f05-59c7-43d7-8cc3-e67ac11b1a7b) and the May Mikedor sample (https://reports.threatray.com/29db583c-39ee-4c11-87dd-d86eefa0a039). Retrohunting expanded the investigation to at least 60 Mikedor-linked samples.

Function and package names vary across these samples. The fake Zscaler executable contains names such as main.hashtag and main.streakTunnel, while a 32-bit Mikedor variant uses random-looking names under github[.]com/cepakikot/internal/ziba. Comparing the underlying code reveals the connection.

Our findings include:
- Samples impersonating Lenovo Vantage, SAP Business One, Samsung Magician, Corsair iCUE and FortiClient
- Both 32-bit and 64-bit variants
- Samples signed with EV certificates issued to Hangzhou Onar Technology Co., Ltd. and MARQUEE AUDIO VISUAL LIMITED

Additional C2 domains observed in related samples:
- cache-provider[.]com — 34 samples
- mainsearchtools[.]com
- developdatum[.]com
- swiftops7[.]com
- nexttools2022[.]com
- workstation0422[.]com

# Samples

| SHA256                                                       | First seen in VT | Lure                                                         | C2                                        | Report                                                       |
| ------------------------------------------------------------ | ---------------- | ------------------------------------------------------------ | ----------------------------------------- | ------------------------------------------------------------ |
| a73af14bc4b1e5a91a6329fe2f9ad4d971c61894d39ce0ab97bd17e788b4cfa7 | 2026-10-13       | SAP Business One (`b1s_agent.exe`)                           | workstation0422[.]com                     | [Link](https://reports.threatray.com/a7302b32-836b-48a9-b6bf-0d498fd29b10) |
| b850932fad7e2d0e0dacd2fec42207094a8e9b6bab83c3006dd507324a0c006d | 2026-10-13       | SAP Business One (`b1s_agent.exe`)                           | swiftops7[.]com                           | [Link](https://reports.threatray.com/a31e8e8b-e7af-4c91-b81c-935f51c18846) |
| 596c255e219c6a35bebed84a517d17cd76f6fec82948a951b575fe51adeab5b8 | 2026-10-16       | FortiClient (`FCDBLog.exe`)                                  | nexttools2022[.]com                       | [Link](https://reports.threatray.com/5e556cdf-575d-4253-abd1-b473cc07fdd1) |
| 8ba245e2c7defaff72cd34842002a39cb3ac6961ac491986af18bf5557e58804 | 2026-10-21       | Corsair iCUE (`CorsairService.exe`)                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/dacc4c27-752f-4b73-a4dc-a3fd80ae6fd7) |
| 37aabc490f9c47c8b323ba4f255e1b4e3099ae544f269b2ee8261a415ca468c6 | 2026-10-21       | Dolby Audio (`DAX3API.exe`)                                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/74583e24-6f16-4bf9-9785-06170a186a04) |
| d9701cb1606837e156373304a8b37ca10585c37ac66937fd8bc1afe995db8dc1 | 2026-10-21       | Dolby Audio (`DAX3API.exe`), 32-bit                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/b9bd315e-87ab-4407-b8fa-6b3990426d5b) |
| 1701606feddc2803e207e538025461241d87e3a3665a2d52a2ba9266e72693ea | 2026-10-21       | HP Support Framework (`HPSF.exe`)                            | cache-provider[.]com                      | [Link](https://reports.threatray.com/06f0e51c-d477-49c9-bff8-b80ab72f0ef4) |
| b6be00343055b45d2c3c544aeb0aaf7853cd11905fe3c7de99e8723d7ed7eb17 | 2026-10-21       | Kingston SSD Manager (`KSMSvc.exe`)                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/5a237b9c-f516-4dcd-8743-56d59ce0b25d) |
| f599bf228dc1845df3b5f0652fd5f671b6ad0e4e0b2460df7f23aa75a97c4ad4 | 2026-10-21       | Kingston SSD Manager (`KSMSvc.exe`)                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/804b141d-f60c-477d-ac09-19f86ad6521d) |
| 6b42f258381938945ac9b6e855f9f2bcf8680c5e2b506d4bf94d373c9fd3e903 | 2026-10-21       | Lenovo Vantage (`LenovoVantageService.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/de1b7194-e9f6-402f-bb97-86056a1d910d) |
| 8a2bebda49fa67d0110d575feff63a8d305f93e1e486f9bd48e6526e7c3a0d79 | 2026-10-21       | Logitech Options+ (`LogiOptionsMgr.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/99204b79-6c4d-4a10-8d9a-6df313604761) |
| 6a77d216bfeb055a2cde738b179c0002ce66e0cf9c34009b5c4806491aa95f8a | 2026-10-21       | MSI Center (`MSI_Central.exe`)                               | cache-provider[.]com                      | [Link](https://reports.threatray.com/fa5dc4c5-101d-4158-82ea-6e32b6dbcdde) |
| eb36c6cf05f0323778d175b95c142a7960b2810afa8b9d694d47b26f54058341 | 2026-10-21       | SAP Business One (`b1s_agent.exe`)                           | mainsearchtools[.]com                     | [Link](https://reports.threatray.com/19680d33-0331-4fd2-8fd1-49370b0d1a02) |
| 83079cf831c17fdad9cce5f5e3be403db257bd9e7f572cbf431b62e68f76dc24 | 2026-10-21       | SAP Business One (`b1s_agent.exe`), EV-signed                | developdatum[.]com                        | [Link](https://reports.threatray.com/bd932be0-903b-4c77-9f65-7a865fdf99a2) |
| 3c37a5b0bd8221ec47d5f4c05344dad72a8aa4f4404862ba496238e893b9483d | 2026-10-21       | Seagate Dashboard (`SeagateDashboardAgent.exe`)              | cache-provider[.]com                      | [Link](https://reports.threatray.com/81c72cc1-4a6b-4b09-bfd3-789a6bc79d1a) |
| d65369f77a33a5ad39e3113aaad4e0536ec9b0e80ba147e46c50892faa5d3470 | 2026-10-21       | SteelSeries GG (`SteelSeriesGGService.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/5798907a-f57b-4b17-9789-807492b1a3ee) |
| d7d0212a245a4896fa94bc0de0a66e4215e827e241968e14be5a08b69ab49ad0 | 2026-10-22       | Altero PrintQueue Manager (`AltPrintSvc.exe`)                | cache-provider[.]com                      | [Link](https://reports.threatray.com/8462453f-b0ce-40d5-8751-a20ecdad7d51) |
| f3fb2b50ed61c92a11daf8033c2a6b951022564be3081340a1721a65e3a8110d | 2026-10-22       | Altero PrintQueue Manager (`AltPrintSvc.exe`)                | cache-provider[.]com                      | [Link](https://reports.threatray.com/c56fddb2-fa16-4da4-9909-288b2486db81) |
| 486d9f1ab4e4e56771fc3dfe1dbd6737c00f1df56e2036f0b933e6ceb9411fb6 | 2026-10-22       | Apex Telemetry Collector (`ApxTelemetry.exe`)                | cache-provider[.]com                      | [Link](https://reports.threatray.com/d1f47222-6b86-4e43-8c91-2ad61869c733) |
| aa0a64028c435b665568e162f08b8e9fffa0a2deac7082db109d87778ff453f8 | 2026-10-22       | Apex Telemetry Collector (`ApxTelemetry.exe`)                | cache-provider[.]com                      | [Link](https://reports.threatray.com/12f8f3ca-d8a1-490e-944c-1da5096bb593) |
| 7babb27fd1b2c9f0794ee6813f6e1d0c6e854bd7a44b0675d4cc701fd6791836 | 2026-10-22       | Kingston SSD Manager (`KSMSvc.exe`)                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/38b6eeea-c2d3-4a51-8713-91aae0343515) |
| 486a31a2c5222c0019a1bf32bb732b3cd4e5d9671d365eafe37fc5b714923a87 | 2026-10-22       | Korden FleetSync (`KdnFleetSvc.exe`)                         | cache-provider[.]com                      | [Link](https://reports.threatray.com/1dc0b649-6770-4b6b-85bb-0d8fd264672b) |
| 8cc584b3cb9c91f15d2b40edecd12dc377453f6674e42ce5f9dc0eda37c8d7b3 | 2026-10-22       | Korden FleetSync (`KdnFleetSvc.exe`)                         | cache-provider[.]com                      | [Link](https://reports.threatray.com/bfa4da51-b291-4992-be0d-47db8713d2d2) |
| 63ff876ea8936d73702db64496755b91165efef2a0f6c20f7a1f3f067887b121 | 2026-10-22       | Korden FleetSync (`KdnFleetSvc.exe`)                         | cache-provider[.]com                      | [Link](https://reports.threatray.com/a59e6571-070c-452c-8a19-d00efed3c94f) |
| ff9db0f01ca982129b34a4558955b83a3c611ffb8a5115e1fc56ff31a6416999 | 2026-10-22       | Lenovo Vantage (`LenovoVantageService.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/86940510-a7d1-46b1-a0f9-05d9542cb711) |
| 31f541c97638c8e071db516c88bbfd720ffa985d9db01ca2ff7eefaa10658820 | 2026-10-22       | Lenovo Vantage (`LenovoVantageService.exe`)                  | none observed                             | [Link](https://reports.threatray.com/5248152f-4acc-4ad2-b53b-1ae379acaf63) |
| afb71472ce1c07cd6fe49de3d9e91beb275337cf2bbf9c2d885aca3efc145dc8 | 2026-10-22       | Lenovo Vantage (`LenovoVantageService.exe`)                  | none observed                             | [Link](https://reports.threatray.com/1a1c4f24-0b86-494e-94ee-e8b9b3bb56c1) |
| fa649a2d75141abee18859c18ab7f5c03169530c15bb27e25db16063331d8c8e | 2026-10-22       | Lenovo Vantage (`LenovoVantageService.exe`)                  | none observed                             | [Link](https://reports.threatray.com/1f7321ac-3a8f-4678-a14a-bf841e252560) |
| 6047af8aae1f6f70f8d7a2b526ca19ba741d683a53399fb87ecb39ebd0429688 | 2026-10-22       | Lenovo Vantage (`LenovoVantageService.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/5bd63755-7707-4290-b65e-49d91f547d2d) |
| 068d84dc6a622a3840aff631ccceb9c5aec2258e4532021926bc73572bf03f8d | 2026-10-22       | MSI Center (`MSI_Central.exe`)                               | cache-provider[.]com                      | [Link](https://reports.threatray.com/0af3d424-3c44-42da-8950-156e72a46a7c) |
| ff7c360881e3c424b121c40fc566b0d6ab12ccc9d73195f9017e5bf6a4e098c4 | 2026-10-22       | Meridian Update Agent (`MrdUpdateSvc.exe`)                   | cache-provider[.]com                      | [Link](https://reports.threatray.com/3d766f99-5434-48b5-bb93-c48a4e5514f7) |
| 14ae893cf1cca80c132b7776f741bba9642e681d7fa4eb9433e19cee420c9215 | 2026-10-22       | Primavera AssetSync (`AssetSyncSvc.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/970c2e82-e8f4-473e-93f3-351565110742) |
| dd2926dd445be91fcfb232be389a411240a6721679692fa51baf165e2f2f3aed | 2026-10-22       | Primavera AssetSync (`AssetSyncSvc.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/c907ac64-5aa2-4fc3-a9e6-0591c88d8de4) |
| 03f041603b0fee6670db17f6f518a49c9f0febb96b54863054a7d20a959d2973 | 2026-10-22       | Ruxton PowerManager (`RxPowerMgr.exe`)                       | cache-provider[.]com                      | [Link](https://reports.threatray.com/b4892845-46f2-4f6e-b80e-1c3cb8c09a88) |
| 56018b4b64b378ca7ce23b27a36fbadb49ac3da03bba77a042fcfbf46e037dbb | 2026-10-22       | Ruxton PowerManager (`RxPowerMgr.exe`)                       | cache-provider[.]com                      | [Link](https://reports.threatray.com/96787982-b003-47f8-b979-1e91d058b0b2) |
| edd9715fb89beee1825c501e5f1f93cd3486d652b42c192e726c8dc96b8cc48d | 2026-10-22       | Ruxton PowerManager (`RxPowerMgr.exe`)                       | cache-provider[.]com                      | [Link](https://reports.threatray.com/591211d6-0cbc-4eb7-9748-ca0d432330ee) |
| 18ac7bad57eb80d47de9a44e8c4810ddca2753adfac67195c94af24962bc15f9 | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | mainsearchtools[.]com                     | [Link](https://reports.threatray.com/e6114f9f-2708-4734-a1fb-2d5e3d952929) |
| 1f6d60a69c9a06c91d5af5b6db8648ee23ce59531786287b5a2ba4f14fc75f4a | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | none observed                             | [Link](https://reports.threatray.com/6b3ca31c-6079-4017-a7eb-bf720ef2e83c) |
| 9e1432982eda0749342d23e5bbdb45854e1c99c33d09092a633729a3af9a9014 | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | none observed                             | [Link](https://reports.threatray.com/a86f50cc-ff33-4920-aabc-7a210362795e) |
| a93faf2210eff7caba11e97fb7c81ddde942303026f636c8a642b3deeac63fab | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | none observed                             | [Link](https://reports.threatray.com/09c4ca1a-6c59-4dff-bd65-6ad497e8eed6) |
| be36d0824e25afe540f676e5bd3da0859d85930143496ffbe9e636c0fe0e89fd | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | none observed                             | [Link](https://reports.threatray.com/741762f5-1835-4b5a-9cfd-41245ada0575) |
| efcf5fc71f61ccb25ce357bb4f6b1c01619c004657767841e7cc54fcda887462 | 2026-10-22       | SAP Business One (`SBC.exe`)                                 | none observed                             | [Link](https://reports.threatray.com/b24380e5-de48-4061-946d-e371eaf1bfa7) |
| 62b4f9297b6054c8c0f9dcbbf3072a1ca5fad17e3f36659c6452b33fc5322949 | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/3220ce18-f103-4730-bf26-908d487135e8) |
| 5dc0b93b83820e0af88960ee31d669cb5a88459b428d95d00bcf30dac9c733cd | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/9ff2fdaf-896b-42f7-bd77-e742cb24afe0) |
| 6bea856d590c31a960542826c32c8e87e803427d9f30923832bfb846abd3cc4f | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/8062025f-30ec-44f4-a760-901947d0d6fc) |
| 6d319a7663b8fe62b6e6d5f54c290216889ebe67938397c9e51048c78d2072a8 | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/0644e206-6407-4c90-951a-e2dde9f07a1c) |
| 968535d1bc1092516d6d31309d6cffcef7ab2785465611c5dbbe0601782e2ca9 | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/c625362d-d2cc-428b-a71a-fbe7cdcdab5e) |
| b793c9bb7ff8d8683bef3264ce17e98087e3abb9a09f846f008c735d805967d0 | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/0449fd66-706e-459d-a221-c04857067eff) |
| e7bbd71313b9ae6391c38ec15541ae4bfff502212af27318369a7e26a4f0e83e | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/7d88e36a-fbd2-4406-91d2-3cb08659282e) |
| ea3458aeed6e339ede3f7b3dab63aab3c83ded073212c4486b3513387464cc0e | 2026-10-22       | SAP Business One (`b1s_agent.exe`)                           | none observed                             | [Link](https://reports.threatray.com/97b32ea5-1f24-41e5-932b-05674a14ceb3) |
| 9ea12195e602fbaae9db8f608f6d20a733d4214e7884522367be9f94e02dc4a4 | 2026-10-22       | Samsung Magician (`SamsungMagician.exe`)                     | none observed                             | [Link](https://reports.threatray.com/7e8c854d-fe16-42b4-a916-7ebd93aeb137) |
| 6754205ed5c70bbae860dda20f70e6c5cea13d7a6942a58b4651022367002e99 | 2026-10-22       | Samsung Magician (`SamsungMagician.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/0efd990e-49a0-43bb-8850-8f8e61a46d8c) |
| 68d8695b70c42059ec1fddba437e29afdf1cbda28022c8a088614732e5d29344 | 2026-10-22       | Samsung Magician (`SamsungMagician.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/39413e16-30d9-4adf-b6c9-9b84deee2f17) |
| f557cb49c1255e029a7cbef9ba68ff9f817e2a8abc8b8bddf7f22fd68d4c487d | 2026-10-22       | Samsung Magician (`SamsungMagician.exe`)                     | cache-provider[.]com                      | [Link](https://reports.threatray.com/3070ed2e-2824-4b91-89ab-7cecfe2d3e63) |
| 0236db068193beef0ed7928e3716a681f7e7d7941c336784426fbcb6679b9945 | 2026-10-22       | Solvex Inventory Agent (`SlvInventory.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/1074f3f0-4d3a-46ca-bce9-d198fdefabcf) |
| a9a9b2797c355867cdd170e449f802e961e6f89e722abf46975bd9d5cdab371e | 2026-10-22       | Trellian CacheOptimizer (`TrlCacheOpt.exe`)                  | cache-provider[.]com                      | [Link](https://reports.threatray.com/58f09fbd-770d-4404-aa70-a48e44a61fbc) |
| 1c1704b98641f813b6475e50d8a595849614edf11094af604ca49161a3a5e293 | 2026-10-22       | Voltera HW Monitor (`VltHWMon.exe`)                          | cache-provider[.]com                      | [Link](https://reports.threatray.com/1c9b9c92-4c0b-42e2-bab9-f0b8fb9e0881) |
| 298f094dd9933c1ef40a13fd863827416269970ec15f7b973e84c880faa6f8e4 | 2026-11-11       | Zscaler Client Connector (`ZSATunnel_x86.exe`), unsigned copy | localhost (real C2 from env var URSPLUNK) | [Link](https://reports.threatray.com/738228aa-ae8d-4453-92ef-d33dbefe05bc) |
| bb0e4bb5a6f691438a6e60480c700b4fe7195ec4b13b1d6aaa952e3e651db570 | 2026-11-15       | Adobe ARM Service (`AdobeARMservice_x86.exe`)                | localhost (real C2 not observed)          | [Link](https://reports.threatray.com/9a93f3d6-6b49-4993-aedc-29ab0105ff28) |
| fe9829f1c102a79b4ca33c8c8bda8ef2236dc94c6d1de88249c89e82681adc8c | 2026-11-16       | Zscaler Client Connector (`ZSATunnel_x86.exe`), EV-signed    | localhost (real C2 from env var URSPLUNK) | [Link](https://reports.threatray.com/2d9e1f05-59c7-43d7-8cc3-e67ac11b1a7b) |

# C2

| Domain                | Samples contacting it | Note                                                         |
| --------------------- | --------------------- | ------------------------------------------------------------ |
| cache-provider[.]com  | 34                    | Behind Cloudflare; main C2 of the October 21-22 wave         |
| mainsearchtools[.]com | 2                     | Behind Cloudflare                                            |
| developdatum[.]com    | 1                     | Behind Cloudflare; in use since June 2026                    |
| swiftops7[.]com       | 1                     | Behind Cloudflare; also contacted by a Linux build on VT (d9e695476e82f0552a8588f87ab3f67373acf69ae394e6d9818704cb52f44e1b) |
| nexttools2022[.]com   | 1                     |                                                              |
| workstation0422[.]com | 1                     | Behind Cloudflare                                            |

# Host

| Indicator                                                    | Type                          |
| ------------------------------------------------------------ | ----------------------------- |
| `%LOCALAPPDATA%\Programs\ZSATunnel\ZSATunnel_x86.exe`        | Install path                  |
| `%LOCALAPPDATA%\Programs\AdobeARMservice\AdobeARMservice_x86.exe` | Install path                  |
| `URSPLUNK`                                                   | Environment variable          |
| `/Users/panda/Documents/__SERVER/local/_custom_socks5/`      | Build path string             |
| `github.com/custom-socks5/internal/agent`                    | Go module path                |
| `github.com/infra-utils/go-chanutil/internal/strutil`        | Go module path                |
| `github.com/cepakikot/internal/ziba`                         | Go module path                |
| `main.hashtag`, `main.outboxInbox`, `main.streakTunnel`, `main.captionEndpoint` | Go symbols                    |
| `main.runAgent`, `main.(*agentSvc).Execute`                  | Go symbols                    |
| Hangzhou Onar Technology Co., Ltd.                           | Code-signing certificate (EV) |
| MARQUEE AUDIO VISUAL LIMITED                                 | Code-signing certificate (EV) |

