# Test fixture sources

One section per fixture: file, origin, licence, oracle command, expected value.

## Stream decoder fixtures (Task 3) — shared inputs

All stream fixtures below are original work made for this project (no third-party
content; same licence as the project). Two inputs are used:

- **Payload** (106,496 bytes, SHA-256
  `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`): the line
  `The quick brown fox jumps over the lazy dog. 0123456789\n` repeated and cut to
  102,400 bytes, followed by `random.Random(0).randbytes(4096)`. Rebuilt by
  `make_payload()` in `tests/test_streams.py`.
- **hello.tar** (10,240 bytes, SHA-256
  `19cb581dfd2989219451ed3ecc05296ec1174b71df922558ede3982845d2967e`): GNU tar,
  `TZ=UTC tar --format=ustar --owner=0 --group=0 --numeric-owner -cf hello.tar old.txt new.txt`
  with `old.txt` mtime `2001-02-03T04:05:06Z` and `new.txt` mtime
  `2015-06-07T08:09:10Z` (set with `touch -d`). Oracle: `tar tvf hello.tar` lists
  `2001-02-03 04:05 old.txt` and `2015-06-07 08:09 new.txt`.

## hello.lz

- Origin: payload compressed with the `lzip` PyPI package 1.2.0 (bundles lzlib),
  run as a temporary tool: `uv run --no-project --with lzip python -c
  "import lzip; open('hello.lz','wb').write(lzip.compress_to_buffer(open('hello.bin','rb').read()))"`.
  No `lzip` binary is installed; the local `7z`/`7zz` do not read lzip.
- Licence: original work (project licence).
- Oracle: `lzip.decompress_buffer(data)` from the same package (lzlib's decoder,
  independent of ours).
- Expected: SHA-256 `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`.

## hello.tar.lz

- Origin: `hello.tar` compressed as for `hello.lz`.
- Licence: original work (project licence).
- Oracle: `lzip.decompress_buffer(data)`; then `tar tvf` on the result.
- Expected: SHA-256 `19cb581dfd2989219451ed3ecc05296ec1174b71df922558ede3982845d2967e`;
  members `old.txt` 981173106, `new.txt` 1433664550.

## hello.lz4

- Origin: `lz4 -q -B4 -BD hello.bin hello.lz4` (lz4 CLI 1.9.3): 64 KiB blocks,
  linked (block-dependent) blocks, content checksum.
- Licence: original work (project licence).
- Oracle: `lz4 -dc hello.lz4 | sha256sum`.
- Expected: `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`.

## hello_bx.lz4

- Origin: `lz4 -q -BX --content-size hello.bin hello_bx.lz4` (lz4 1.9.3):
  independent 256 KiB blocks, block checksums, content size, content checksum.
- Licence: original work (project licence).
- Oracle: `lz4 -dc hello_bx.lz4 | sha256sum`.
- Expected: `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`.

## rand_stored.lz4

- Origin: `python3 -c "import random; open('rand.bin','wb').write(random.Random(1).randbytes(8192))"`
  then `lz4 -q rand.bin rand_stored.lz4` (lz4 1.9.3). The data is incompressible,
  so the CLI writes one uncompressed block (size word `0x80002000`).
- Licence: original work (project licence).
- Oracle: `lz4 -dc rand_stored.lz4 | sha256sum`.
- Expected: `6e213fcc6b57c4d26b504d141e33820fe639df4248021e78aa7a401313877254`.

## hello.tar.lz4

- Origin: `lz4 -q hello.tar hello.tar.lz4` (lz4 1.9.3).
- Licence: original work (project licence).
- Oracle: `lz4 -dc hello.tar.lz4 | sha256sum`; `tar tvf` on the result.
- Expected: `19cb581dfd2989219451ed3ecc05296ec1174b71df922558ede3982845d2967e`;
  members `old.txt` 981173106, `new.txt` 1433664550.

## hello.Z

- Origin: `compress -c hello.bin > hello.Z` ((N)compress 4.2.4.6, default 16 bits,
  block mode; flags byte `0x90`).
- Licence: original work (project licence).
- Oracle: `compress -dc < hello.Z | sha256sum`.
- Expected: `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`.

## hello_b12.Z

- Origin: `compress -c -b 12 hello.bin > hello_b12.Z` (ncompress 4.2.4.6; flags
  byte `0x8c`).
- Licence: original work (project licence).
- Oracle: `compress -dc < hello_b12.Z | sha256sum`.
- Expected: `8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976`.

## hello.tar.Z

- Origin: `compress -c hello.tar > hello.tar.Z` (ncompress 4.2.4.6).
- Licence: original work (project licence).
- Oracle: `compress -dc < hello.tar.Z | sha256sum`; `tar tvf` on the result.
- Expected: `19cb581dfd2989219451ed3ecc05296ec1174b71df922558ede3982845d2967e`;
  members `old.txt` 981173106, `new.txt` 1433664550.

## clear_b10.Z

- Origin: `random.Random(3).randbytes(48 * 1024) + b"abcdefgh" * (8 * 1024)`
  (114,688 bytes) compressed with `compress -c -b 10 clear.bin > clear_b10.Z`
  (ncompress 4.2.4.6). The table fills during the random part; the ratio drop on
  the repetitive part makes `compress` emit one clear code.
- Licence: original work (project licence).
- Oracle: `compress -dc < clear_b10.Z | sha256sum`.
- Expected: `ff6032e338981229e72ca00676b13645adef549ab3132ab69f2bbcbaefa07deb`.

## Package fixtures (Task 8)

Local-tool fixtures use members `old.txt` (mtime `2001-02-03T04:05:06Z`, 981173106)
and `new.txt` (`2015-06-07T08:09:10Z`, 1433664550), set with `touch -d` under
`TZ=UTC`. libarchive samples come from
`https://raw.githubusercontent.com/libarchive/libarchive/master/libarchive/test/<name>.uu`
(uudecoded; libarchive test suite, BSD 2-clause licence).

### pkg_hello.a

- Origin: `cd src && ar rcU ../hello.a old.txt new.txt` (GNU ar 2.38; `U` keeps mtimes).
- Licence: original work (project licence).
- Oracle: `ar tv pkg_hello.a` lists `Feb 3 04:05 2001 old.txt`, `Jun 7 08:09 2015 new.txt`.
- Expected: 1433664550.

### pkg_hello.deb

- Origin: `dpkg-deb -Zgzip --root-owner-group --build pkg hello.deb`; package with
  `usr/share/hello/{old,new}.txt` (mtimes as above, all directories and
  `DEBIAN/control` touched to the OLD time). Outer `ar` members carry the build time.
- Licence: original work (project licence).
- Oracle: `dpkg-deb -c pkg_hello.deb` lists `new.txt 2015-06-07 08:09`, others 2001-02-03.
- Expected: 1433664550 (inner `data.tar.gz`, not the newer outer build time).

### pkg_hello_newc.cpio, pkg_hello_crc.cpio, pkg_hello_odc.cpio, pkg_hello_bin.cpio

- Origin: `printf 'old.txt\nnew.txt\n' | cpio -o -H <newc|crc|odc|bin> --quiet`
  (GNU cpio; `bin` is little-endian).
- Licence: original work (project licence).
- Oracle: `cpio -tv < file` lists `Feb 3 2001 old.txt` and `Jun 7 2015 new.txt`.
- Expected: 1433664550 for each.

### pkg_cpio_bin_be.cpio, pkg_cpio_bin_le.cpio

- Origin: libarchive `test_read_format_cpio_bin_be.cpio.uu` / `..._bin_le.cpio.uu`.
- Licence: BSD 2-clause (libarchive).
- Oracle: `7z l -slt file` reports `Modified = 2009-04-25 12:56:15` (UTC);
  `cpio -tv` agrees (`Apr 25 2009`) and warns about reverse byte order for `be`.
- Expected: 1240664175 for both.

### pkg_cab_1.cab

- Origin: libarchive `test_read_format_cab_1.cab.uu`.
- Licence: BSD 2-clause (libarchive).
- Oracle: `cabextract -l pkg_cab_1.cab` lists `17.12.2010 20:42:12` for all three
  files (DOS local time).
- Expected: `datetime(2010, 12, 17, 20, 42, 12).timestamp()`.

### pkg_gzip_cpio.rpm

- Origin: libarchive `test_read_format_cpio_svr4_gzip_rpm.rpm.uu`.
- Licence: BSD 2-clause (libarchive).
- Oracle: `uv run --with rpmfile` reading `headers['buildtime']` = 1258927645 and
  `headers['filemtimes']` = (86401, 86401, 86401); `7z l -slt` shows
  `Created = 2009-11-22 16:07:25` in UTC-6, the same instant.
- Expected: 1258927645 (the file mtimes predate `MIN_VALID_TIMESTAMP`, so the
  build time is used).

### pkg_mtime.xar

- Origin: libarchive `test_read_format_xar_large_mode.xar.uu` (one file, `<mtime>`
  and `<ctime>` `2026-05-13T18:29:58Z`, TOC `<creation-time>` 2026-05-13T18:32:04).
- Licence: BSD 2-clause (libarchive).
- Oracle: `7z l -slt` reports `Modified = 2026-05-13 12:29:58` (UTC-6).
- Expected: 1778696998.

### pkg_no_time.xar

- Origin: libarchive `test_read_format_xar_empty_xattr.xar.uu` (TOC has no time fields).
- Licence: BSD 2-clause (libarchive).
- Oracle: `7z l -slt` shows an empty `Modified` for the file.
- Expected: no timestamp (`None`).

## lha_header0.lzh, lha_header1.lzh, lha_header2.lzh, lha_header3.lzh

- Origin: libarchive test suite,
  `https://raw.githubusercontent.com/libarchive/libarchive/master/libarchive/test/test_read_format_lha_header{0,1,2,3}.lzh.uu`,
  uudecoded. Made by LHa for UNIX (levels 0-2) and on Windows (level 3); see
  `test_read_format_lha.c` for the generating script.
- Licence: BSD 2-clause (libarchive, Copyright (c) 2008, 2010 Michihiro NAKAJIMA).
- Oracle: libarchive's `test_read_format_lha.c` asserts mtime 86401 for the
  directories and files and 172802 for the symlinks (levels 0-2 only; the
  level-3 archive has no symlinks). `TZ=UTC 7z l -slt` agrees for levels 1 and 2
  (`1970-01-02 00:00:01`, `1970-01-03 00:00:02`); for level 0 7-Zip shows the
  DOS field (2098-01-02 09:00:00) because it ignores the 12-byte `U` (LHa for
  UNIX) extension that holds the Unix mtime; 7-Zip cannot open level 3.
- Expected: per-entry times {86401, 172802} ({86401} for level 3); newest valid
  timestamp `None` (both are before `MIN_VALID_TIMESTAMP`).

## fruits_lvl0.lzh, fruits_lvl1.lzh, fruits_lvl2.lzh

- Origin: unblob integration tests (Git LFS),
  `https://media.githubusercontent.com/media/onekey-sec/unblob/main/tests/integration/compression/lzh/__input__/fruits.lvl{0,1,2}.lzh`.
- Licence: MIT (Copyright (c) 2022 ONEKEY GmbH).
- Oracle: `TZ=UTC 7z l -slt fruits.lvlN.lzh`.
- Expected: levels 0 and 1 (DOS local time) newest `banana.txt`
  2021-12-09 14:23:10 local, i.e. `datetime(2021, 12, 9, 14, 23, 10).timestamp()`;
  level 2 (Unix UTC) newest `banana.txt` 2021-12-09 13:23:10 UTC = 1639056190.

## hello.arj

- Origin: `TZ=UTC arj a -y hello.arj old.txt new.txt` (ARJ32 v3.10, Linux) with
  the canonical `old.txt`/`new.txt` members.
- Licence: original work (project licence).
- Oracle: `TZ=UTC arj v hello.arj` (old.txt 01-02-03 04:05:06, new.txt
  15-06-07 08:09:10). The archive's host OS is UNIX, so ARJ stores Unix seconds;
  `7z l -slt` misreads them as DOS dates and is not a valid oracle here.
- Expected: 1433664550 (`new.txt`).

## license_crypted.arj

- Origin: unarc-rs tests,
  `https://raw.githubusercontent.com/mkrueger/unarc-rs/main/crates/unarc-rs/tests/arj/license_crypted.arj`
  (MS-DOS host, garbled/encrypted member).
- Licence: Apache-2.0 (unarc-rs, Mike Krüger).
- Oracle: `TZ=UTC 7z l -slt license_crypted.arj` and `TZ=UTC arj v
  license_crypted.arj` agree: `LICENSE` 2025-12-16 16:18:58.
- Expected: `datetime(2025, 12, 16, 16, 18, 58).timestamp()` (DOS local time).

## license1.ace

- Origin: unarc-rs tests,
  `https://raw.githubusercontent.com/mkrueger/unarc-rs/main/crates/unarc-rs/tests/ace/license1.ace`.
- Licence: Apache-2.0 (unarc-rs, Mike Krüger).
- Oracle: `TZ=UTC uv run --with acefile python -c "import acefile; ..."` listing
  `m.datetime`: `LICENSE` 2024-05-16 23:08:26 (the main header's creation time,
  2025-12-09 17:28:20, is only a fallback).
- Expected: `datetime(2024, 5, 16, 23, 8, 26).timestamp()` (DOS local time).

## fruits.arc, fruits_old.arc

- Origin: unblob integration tests (Git LFS),
  `https://media.githubusercontent.com/media/onekey-sec/unblob/main/tests/integration/archive/arc/__input__/fruits.arc`
  and `.../fruits.old.arc` (method 1, 25-byte headers).
- Licence: MIT (Copyright (c) 2022 ONEKEY GmbH).
- Oracle: no ARC reader available; manual hex dump (`xxd`) decoded against the
  field list in unarc-rs `src/arc/local_file_header.rs`. fruits.arc:
  `aaaaaaaa.txt` date 0x5379 time 0x7737, `apple.txt` 0x5379/0x6cef,
  `cherry.txt` 0x5379/0x6cf3. fruits_old.arc: `apple.txt` and `cherry.txt` both
  0x5379/0x6cef. Each skip of the compressed size lands on the next `1A` marker
  and the archive ends with `1A 00`.
- Expected: fruits.arc `datetime(2021, 11, 25, 14, 57, 46).timestamp()`;
  fruits_old.arc `datetime(2021, 11, 25, 13, 39, 30).timestamp()`.

## default.zoo

- Origin: unarc-rs tests,
  `https://raw.githubusercontent.com/mkrueger/unarc-rs/main/crates/unarc-rs/tests/zoo/default.zoo`.
- Licence: Apache-2.0 (unarc-rs, Mike Krüger).
- Oracle: no ZOO reader available; manual hex dump decoded against unarc-rs
  `src/zoo/dirent.rs`: entry at 42 (`license`, date 0x58b0, time 0xb90d,
  next 5395), dummy end entry at 5395 (next 0).
- Expected: `datetime(2024, 5, 16, 23, 8, 26).timestamp()` (DOS local time).

## stuffit45_mac9.sit, stuffit45_mac9_password.sit, stuffit651_mac9.sit, stuffit7_win.sit

- Origin: ssokolow/stuffit-test-files,
  `https://raw.githubusercontent.com/ssokolow/stuffit-test-files/HEAD/build/testfile.stuffit45_dlx.mac9.sit`,
  `testfile.stuffit45_dlx.mac9.password.sit` (classic `SIT!`, StuffIt Deluxe 4.5,
  password `password`), `testfile.stuffit651_dlx.mac9.sit` (StuffIt 5 format,
  archive flags 0x10, first entry at 114) and `testfile.stuffit7.win.sit`
  (StuffIt 5 format with a folder and its 0xFFFFFFFF folder-end entry).
- Licence: CC0 1.0 (Stephan Sokolow; see the repository's LICENSE.md).
- Oracle: no StuffIt reader available; manual hex dump decoded against the
  field lists in XADMaster `XADStuffItParser.m` (classic) and
  `XADStuffIt5Parser.m` (StuffIt 5), following the sibling and child links by
  hand. Mac dates are read as UTC.
- Expected: the three Mac archives 1675464355 (`Test Text`,
  2023-02-03 22:45:55); stuffit7_win.sit 1631920737 (folder `sources`,
  2021-09-17 23:18:57).

## alz_dir_tree.alz, alz_enc_store.alz

- Origin: alkegi/unalz tests,
  `https://raw.githubusercontent.com/alkegi/unalz/HEAD/tests/data/dir_tree.alz`
  and `.../enc_store.alz` (encrypted, password `test1234`). The repository does
  not say which tool made them.
- Licence: CC0 1.0 (stated in the repository's `tests/data/README.md`).
- Oracle: no ALZ reader could be run; manual hex dump decoded against
  alkegi/unalz `src/archive.rs` (`read_local_file_header`). dir_tree.alz has a
  width-0 directory entry and four width-2 entries, all 0x5cfb0e43;
  alz_enc_store.alz has one encrypted width-2 entry, 0x5cfb1cb8.
- Expected: alz_dir_tree.alz `datetime(2026, 7, 27, 1, 50, 6).timestamp()`;
  alz_enc_store.alz `datetime(2026, 7, 27, 3, 37, 48).timestamp()` (DOS local).

## disk_iso9660.iso

- Origin: `TZ=UTC genisoimage -quiet -no-pad -o disk_iso9660.iso -V TEST src`,
  where `src/old.txt` has mtime OLD_TS, `src/sub/new.txt` has mtime NEW_TS and
  both directories 2010-01-01T00:00:00Z (genisoimage 1.1.11, cdrkit).
- Licence: generated for this project.
- Oracle: `isoinfo -l -i disk_iso9660.iso` and `TZ=UTC 7z l -slt`:
  `OLD.TXT` 2001-02-03 04:05:06, `SUB` 2010-01-01 00:00:00,
  `SUB/NEW.TXT` 2015-06-07 08:09:10.
- Expected: NEW_TS (1433664550). Directory records are at sector 23 (root)
  and 24 (`SUB`).

## disk_hybrid_udf.iso.gz

- Origin: `TZ=UTC genisoimage -quiet -no-pad -udf -o disk_hybrid_udf.iso -V TEST src`
  (same tree as above), then `gzip -9 -n` (the image is 561152 bytes, mostly
  zeros; the tests decompress it into `tmp_path`).
- Licence: generated for this project.
- Oracle: `TZ=UTC 7z l -slt -tudf disk_hybrid_udf.iso`: `old.txt` Modified
  2001-02-03 04:05:06, `sub` 2010-01-01 00:00:00, `sub/new.txt`
  2015-06-07 08:09:10. Descriptor scan: AVDP at sector 256 (VDS 32 sectors at
  32), partition 0 starts at sector 257, FSD at block 0, root FE at block 2;
  File Entries (tag 261) with short_ad directory data.
- Expected: NEW_TS through the UDF walk (also with the ISO 9660 descriptors
  blanked, which the detector then reports as UDF).

## disk_squashfs.squashfs

- Origin: `TZ=UTC mksquashfs src disk_squashfs.squashfs -noappend -b 4096
  -mkfs-time 1433664550 -all-root -quiet -comp gzip` (mksquashfs 4.5).
- Licence: generated for this project.
- Oracle: `unsquashfs -s`: "SQUASHFS 4:0 superblock", "Creation or last
  append time Sun Jun 7 08:09:10 2015", block size 4096, 287 bytes used.
- Expected: NEW_TS (superblock modification_time).

## disk_7z.wim

- Origin: `cd src && TZ=UTC 7z a -twim ../disk_7z.wim old.txt sub` (p7zip 16.02).
- Licence: generated for this project.
- Oracle: `TZ=UTC 7z l -slt disk_7z.wim`: archive Created/Modified
  2026-12-05 05:02:14 (the image time; members keep their own mtimes). XML
  resource at 854, 690 bytes, flags 0x02, UTF-16LE with BOM; image
  CREATIONTIME = LASTMODIFICATIONTIME = 0x01DD8475:0xCAE625D2.
- Expected: 1796446934.11 (within 1 s of 1796446934).

## disk_dynamic.vhd, disk_fixed.vhd.gz

- Origin: `qemu-img create -q -f vpc disk_dynamic.vhd 1M` and
  `qemu-img create -q -f vpc -o subformat=fixed disk_fixed.vhd 1M`
  (qemu-img 6.2.0), the fixed image then `gzip -9 -n` (1079808 bytes raw).
- Licence: generated for this project.
- Oracle: `qemu-img info` (format vpc) and `TZ=UTC 7z l -slt`:
  Created = 2026-12-05 05:02:21, Creator Application = qemu 5.3; footer u32be
  at 24 = 0x32A6575D (VHD epoch), read with Python `struct`: 1796446941.
  Disk type 3 (dynamic, footer copy at offset 0) and 2 (fixed).
- Expected: 1796446941 for both.

## dmg_hfsplus_zlib.dmg, dmg_fat_bzip2.dmg, dmg_fat_lzfse.dmg

- Origin: node-udif test data,
  `https://raw.githubusercontent.com/mikalv/node-udif/master/test/data/gpt.dmg`
  (-> dmg_hfsplus_zlib.dmg, sha256 8189bea9...7e6a),
  `.../test/data/compression-bz2.dmg` and `.../test/data/compression-lzfse.dmg`.
- Licence: MIT (Copyright (c) 2017 Jonas Hermsmeier; LICENSE.md in the
  repository).
- Oracle: `TZ=UTC 7z l -slt`: gpt.dmg holds one `whole disk (Apple_HFS : 0)`
  partition in zlib chunks; its HFS+ volume shows Modified
  2017-04-06 11:42:31 (modifyDate) and Created 2017-04-06 12:14:26
  (createDate, local time). The other two hold MBR + two Windows_FAT_16
  partitions in bzip2 and LZFSE (type 0x80000007) chunks, no HFS+.
  koly/mish layout confirmed by hand decode: XML at koly 216/224, mish data
  offset at 24, chunk count at 200, 40-byte chunks from 204.
- Expected: dmg_hfsplus_zlib.dmg 1491478951; the two FAT images None.
- Note: the detector reports dmg_fat_bzip2.dmg as BZIP2, since its data fork
  starts with `BZh`; the tests call the DMG handler directly.
