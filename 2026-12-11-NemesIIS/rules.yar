import "pe"

rule DSHBackdoor
{
    meta:
        author = "Threatray"
        description = "Detects DSHBackdoor networking and WMI persistence code"
        reference = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
        license = "Detection Rule License (DRL) 1.1"
        date = "2026-12-11"
        hash1 = "848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259"
        hash2 = "9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f"
        hash3 = "251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd"
    strings:
        $nonblocking_connect = { 8D 45 EC C7 45 EC 01 00 00 00 50 68 7E 66 04 80 53 FF 15 ?? ?? ?? ?? FF 76 10 C6 45 FF 00 FF 76 18 53 FF 15 ?? ?? ?? ?? }
        $frame_bounds = { 83 7D C4 00 0F 84 ?? ?? ?? ?? 8B 45 FC 39 45 C4 0F 87 ?? ?? ?? ?? 8D 4D EC E8 ?? ?? ?? ?? }
        $old_wmi_creation_body = { 68 ?? ?? ?? ?? 8D 8D 18 FF FF FF E8 ?? ?? ?? ?? 8D 45 A4 BE ?? ?? ?? ?? 50 8D 45 F8 89 75 F8 50 8D 8D 30 FF FF FF E8 ?? ?? ?? ?? 51 51 8D 8D 4C FF FF FF E8 ?? ?? ?? ?? 51 51 8D 8D 68 FF FF FF E8 ?? ?? ?? ?? 8D 85 18 FF FF FF C7 45 F8 ?? ?? ?? ?? 50 8D 45 F8 50 8D 4D 84 E8 ?? ?? ?? ?? 8D 45 A0 50 8D 85 30 FF FF FF 50 8D 4D D4 E8 ?? ?? ?? ?? 51 8D 4D E8 FF 70 04 FF 30 E8 ?? ?? ?? ?? }
        $old_wmi_removal_body = { 8D 4D FC E8 ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 51 8B D0 8D 4D 9C E8 ?? ?? ?? ?? 59 50 BA ?? ?? ?? ?? 8D 4D B4 E8 ?? ?? ?? ?? 59 8B D0 8D 4D CC E8 ?? ?? ?? ?? 59 8D 4D B4 E8 ?? ?? ?? ?? 8D 4D 9C E8 ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 51 8B D0 8D 4D B4 E8 ?? ?? ?? ?? 59 50 BA ?? ?? ?? ?? 8D 4D 9C E8 ?? ?? ?? ?? 59 8B D0 8D 4D E4 E8 ?? ?? ?? ?? 59 8D 4D 9C E8 ?? ?? ?? ?? 8D 4D B4 E8 ?? ?? ?? ?? }
        $proxy_timeouts = { 8B 3D ?? ?? ?? ?? 8D 45 EC 6A 04 50 68 06 10 00 00 68 FF FF 00 00 53 C7 45 EC 40 1F 00 00 FF D7 6A 04 8D 45 EC 50 68 05 10 00 00 68 FF FF 00 00 53 FF D7 83 7E 04 02 8D 56 24 89 55 F0 0F 85 ?? ?? ?? ?? }
    condition:
        ( $nonblocking_connect and $frame_bounds and $proxy_timeouts ) or
        ( $old_wmi_creation_body and $old_wmi_removal_body )
}

rule RustAVKillerLoader
{
    meta:
        author = "Threatray"
        description = "Detects the RustAVKiller WINMM.dll loader observed in December 2026"
        reference = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
        license = "Detection Rule License (DRL) 1.1"
        date = "2026-12-11"
        hash1 = "64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb"
    strings:
        $elevation = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" ascii wide
        $com_guid = "{6EDD6D74-C007-4E75-B76A-E5740995E24C}" ascii wide
        $state_dispatch = { 81 F9 5C 34 52 CC 0F 8F ?? ?? ?? ?? 81 F9 20 17 0F CA 0F 84 ?? ?? ?? ?? 81 F9 E5 6A 76 CA 0F 85 ?? ?? ?? ?? }
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_AMD64 and
        pe.characteristics & pe.DLL and filesize < 300KB and
        $elevation and $com_guid and $state_dispatch
}

rule RustAVKillerCore
{
    meta:
        author = "Threatray"
        description = "Detects the recovered RustAVKiller core observed in December 2026"
        reference = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
        license = "Detection Rule License (DRL) 1.1"
        date = "2026-12-11"
        hash1 = "eef1ca2ae270e90fbe28f659bc1336de10d200966a40ef310d2c25935ebfb8e8"
    strings:
        $service_chain = { C7 44 24 20 04 00 00 00 41 B9 05 00 00 00 48 89 E9 48 89 DA 4C 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 C7 44 24 20 09 00 00 00 48 C7 C1 02 00 00 80 48 89 EA 49 89 D8 4C 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 4C 89 74 24 28 48 C7 44 24 30 2C 00 00 00 C7 44 24 20 03 00 00 00 41 B9 0E 00 00 00 48 89 E9 48 89 DA 4D 89 E8 E8 ?? ?? ?? ?? }
        $instance_loops = { 4C 8B 64 24 68 4C 89 E0 48 8B 7C 24 58 48 8B 9C 24 90 00 00 00 4C 8B AC 24 88 00 00 00 4D 85 ED 74 19 48 8D 70 10 48 8B 08 48 8B 50 08 49 83 C5 F0 E8 ?? ?? ?? ?? 48 89 F0 EB E2 48 89 F8 48 85 DB 74 19 48 8D 70 10 48 8B 08 48 8B 50 08 48 83 C3 F0 E8 ?? ?? ?? ?? 48 89 F0 EB E2 }
        $filter_descriptor = { 48 8B 4F 30 48 89 7C 24 70 48 8B 47 38 48 89 C2 48 C1 E2 04 48 89 4C 24 58 48 89 94 24 90 00 00 00 48 01 D1 48 89 4C 24 60 48 85 C0 0F 84 ?? ?? ?? ?? 4C 8D B4 24 10 01 00 00 48 8D 35 ?? ?? ?? ?? 48 8D BC 24 B8 01 00 00 4C 8D 3D ?? ?? ?? ?? 48 8D 9C 24 00 01 00 00 4C 8B 64 24 58 4D 89 E5 49 83 C4 10 41 B8 05 00 00 00 48 89 F9 48 89 F2 E8 ?? ?? ?? ?? F3 41 0F 6F 45 00 4C 89 BC 24 10 01 00 00 48 C7 84 24 18 01 00 00 06 00 00 00 F3 0F 7F 84 24 20 01 00 00 }
    condition:
        all of them
}

rule TDGateWindows
{
    meta:
        author = "Threatray"
        description = "Detects TDGate Windows x64 command-dispatch code and implant markers"
        reference = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
        license = "Detection Rule License (DRL) 1.1"
        date = "2026-12-11"
        hash1 = "f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41"
        hash2 = "241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f"
    strings:
        $hello = "TUNHELLO" ascii
        $enc = "td-enc-v1" ascii
        $host = "@@TDHOST@@" ascii
        $drives = "__TD_DRIVES__" ascii
        $cache = ".dsync_rs.cache" ascii
        $dispatch_cmp = { 4C 8D 05 ?? ?? ?? ?? 41 B9 ?? 00 00 00 48 89 D9 4C 89 F2 E8 ?? ?? ?? ?? 84 C0 ( 74 ?? | 0F 84 ?? ?? ?? ?? ) }
    condition:
        4 of ($hello, $enc, $host, $drives, $cache) and
        #dispatch_cmp >= 8 and
        @dispatch_cmp[#dispatch_cmp] - @dispatch_cmp[1] <= 0x600 and
        for all i in (1..#dispatch_cmp) : (
            @dispatch_cmp[i] + 24 + int32(@dispatch_cmp[i] + 20) ==
            @dispatch_cmp[1] + 24 + int32(@dispatch_cmp[1] + 20)
        )
}
