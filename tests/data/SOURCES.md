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
