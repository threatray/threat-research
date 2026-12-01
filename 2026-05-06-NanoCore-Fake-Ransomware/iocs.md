# NanoCore Fake Ransomware

Published: 2026-05-06

References:
- https://x.com/ThreatrayLabs/status/2052026376547430470

## Summary

What initially looked like a new NanoCore RAT variant turned out to be something unusual: a NanoCore-branded RAT with experimental ransomware features — distributed under different names, but sharing the same broken crypto and even the same Satoshi wallet as the “ransom” address. @Threatray’s code similarity engine helped connect the dots.

The “ransomware” component appears non-functional. The BTC wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa is Satoshi’s genesis address. The hardcoded AES IV NanoCoreIV67890 is 15 bytes (AES requires 16), so the encryption routine fails under standard execution. The contact email nanocore@onion[.]com also doesn’t resolve.

Code similarity revealed a cluster of .NET samples from the same author under namespaces like ExtremeMalware, ExtremeRansomwareBotnet, and HighlyDetectableMalware — all reusing the same flawed crypto and ransom note. Indicators include an EventLog source named RansomwareSimulation, .encrypted files containing the literal string "FAKE", and beacons to AV test domains like wicar[.]org and zeltser[.]com.

This points to a single development effort with reused components across multiple samples.

## IOCs

### Samples

| **Compile (UTC)**   | **SHA256**                                                   | **Class**                 | **C2**                              | **AES key**                                   | **AES IV**                 |
| ------------------- | ------------------------------------------------------------ | ------------------------- | ----------------------------------- | --------------------------------------------- | -------------------------- |
| 2026-04-02 11:01:43 | `9a0fae730da6f96a1fba41e223e713b5d5a7b3ffa094839faf68391e779d9eaa` | `HighlyDetectableMalware` | `xoilaczzqipxt.tv`                  | –                                             | –                          |
| 2026-04-15 10:23:38 | `0a5966d6bd2cbe4eb10834b6ea31ca69bb0994bea809d5e9bc16c88e2ea90bab` | `ExtremeMalware`          | `http://90phut.store/api/log`       | `HardcodedKey1234567890123456789012` (**34**) | `InitVector123456` (16)    |
| 2026-04-30 22:01:00 | `0de5f7fecc3d1aa67ecd4ef7a3f744689e7f2f1947393d9057dd8269326a2954` | `NanoCoreFinal`           | `minework.io:443`                   | `NanoCoreKey12345` (16)                       | `NanoCoreIV67890` (**15**) |
| 2026-04-30 22:29:29 | `0961bcaf9255e2aca7f341f0dfdde9f38c0e4fe786ea66129a9f32684e609630` | `NanoCoreUltimate`        | `minework.io:443`                   | `NanoCoreKey12345` (16)                       | `NanoCoreIV67890` (**15**) |
| 2026-04-30 22:56:34 | `c426ac3433450641441a60d9ab3c57f08ff9453a2486896a2f269452e604b08f` | `NanoCoreUltimate`        | `minework.io:443`                   | `NanoCoreKey12345` (16)                       | `NanoCoreIV67890` (**15**) |
| 2026-05-02 05:07:48 | `ae37c07530869690c91d4a4ba789a624f0576d4a2cc7b9d3c4a126347a55bff1` | `NanoCoreUltimate`        | `https://wxnlabs.com/collect`       | `HiddenTearsKey123` (**17**)                  | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-03 13:00:16 | `827980dda8be57f8291718b83606b62e317e9655fd5e5080d28d2b124f032c84` | `ExtremeRansomwareBotnet` | `http://aidas.us`                   | `HiddenTearsKey123` (**17**)                  | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-03 14:41:10 | `f239954a062320c114fccc16ab546a829c7170817bc071715a8d826d11d3c67f` | `ExtremeRansomwareBotnet` | `http://liaw3.checkscam.vn/api/log` | `HiddenTearsKey123` (**17**)                  | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-03 14:41:11 | `64e02e3e52e2687a8109ff9372386a5c6b22beec308b04e0a875a35f6e02e29b` | `ExtremeRansomwareBotnet` | `http://checkscam.vn`               | `HiddenTearsKey16` (16)                       | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-04 04:42:29 | `fe154079b988810ef3791078e02651603723b9688f4807f6cea07d0c09017784` | `NanoCoreUltimate`        | `http://chatsurvey.io`              | `HiddenTearsKey123` (**17**)                  | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-04 04:42:33 | `e50ddce7835565d87f010eab0b5eb34fcda31d2824960e425a0d358706ee1f43` | `NanoCoreUltimate`        | `http://xoilac-2.com`               | `HiddenTearsKey123` (**17**)                  | `H1ddenT3ars1v!!` (**15**) |
| 2026-05-05 00:29:52 | `b5e3a6b9aefc624e33d73b8b883c78b64e7b8f2f41fe15d9532f98f9bc70193f` | `ExtremeRansomwareBotnet` | `http://gsdec.network`              | `HiddenTearsKey16` (16)                       | `H1ddenT3ars1v!!` (**15**) |