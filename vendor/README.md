vendor/ — the kernel primitive
================================

`iqvw64e.sys` (34568 bytes, SHA-256
`4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60b`)

This is Intel's Authenticode-signed `iqvw64e.sys` from the LAN Access
division, unmodified. It is committed here on purpose: it *is* the kernel
primitive the mapper uses, so there is no "download it yourself" setup step
(requirement: no manual setup steps).

    Get-AuthenticodeSignature vendor\iqvw64e.sys
      Status: Valid
      Signer: CN=Intel Corporation, OU=LAN Access Division

What Kartographer does with it:

* Registers a kernel-driver SCM service whose `ImagePath` points at this file
  and starts it. The service is created by the tool, so it is also stopped and
  deleted on every failure path.
* Opens `\\.\Nal` and uses the driver's unvalidated IOCTL `0x80862007`
  (`case 0x33`: copy `length` bytes from `source` to `destination`) as a
  read/write primitive, plus cases `0x25`/`0x19`/`0x1A`/`0x30` for physical
  translation, `MmMapIoSpace`, `MmUnmapIoSpace` and fill.

Provenance: this is the same binary distributed by
[TheCruZ/kdmapper](https://github.com/TheCruZ/kdmapper)
(`kdmapper/include/intel_driver_resource.hpp`), which itself redistributes
Intel's file. Redistribution of a signed driver for research use is the only
supported use; do not ship this in anything that runs on machines you do not
control.

If you prefer not to commit the binary, delete it and add `vendor/*.sys` to
`.gitignore`, then place a copy at `vendor/iqvw64e.sys` next to `karto.exe`
(see the README for the search order).