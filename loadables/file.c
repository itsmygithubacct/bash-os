/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Option handling, filename display, name lists and database selection
   adapted from file 5.46 src/file.c and src/file_opts.h. Short inputs and
   encoding checks follow src/funcs.c and src/encoding.c. Header fields
   adapted from magic/Magdir/gnu, timezone, compress, archive, luks, ssl,
   webassembly, animation, rtf and riff.
   Interpreter and module rules from Magdir/commands, perl, python, ruby,
   tcl, javascript and lua. */
/*
 * Copyright (c) Ian F. Darwin 1986-1995.
 * Software written by Ian F. Darwin and others;
 * maintained 1995-present by Christos Zoulas and others.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) Christos Zoulas 2003.
 * All Rights Reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/*
Copyright (c) Ian F. Darwin 1986, 1987, 1989, 1990, 1991, 1992, 1994, 1995.
Software written by Ian F. Darwin and others;
maintained 1994- Christos Zoulas.

This software is not subject to any export provision of the United States
Department of Commerce, and may be exported to any country or planet.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice immediately at the beginning of the file, without modification,
   this list of conditions, and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
 */

/* Use the installed magic database for all output modes. Small systems
   without a database use the built-in signatures and bounded decoders. */
#include <config.h>

#include <wchar.h>
#include <wctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <time.h>
#include <locale.h>
#include <regex.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <zlib.h>
#include <bzlib.h>
#include <lzma.h>
#include <magic.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "utility-signal.h"
#include "run-apart.h"
#include "stdout-block.h"

#include "uuid-text.h"

extern char *file_doc[];

#define BF_PROBE_LEN 512
#define BF_BYTES_MAX (7 * 1024 * 1024)   /* libmagic's default bytes_max */
#define BF_ISO9660_MAGIC_OFFSET 32769

typedef struct {
    int    offset;          /* byte offset to check */
    int    len;             /* number of magic bytes */
    const unsigned char *magic;
    const char *desc;
} bf_sig;

#define M(s) (const unsigned char *) (s)

/* Order matters — first match wins. Earlier entries should be more
   specific (e.g. ELF64 dyn before generic ELF). */
static const bf_sig bf_table[] = {
    /* ELF — magic 0x7F 'E' 'L' 'F'. We don't decode class/type here;
       the kernel reader can. */
    { 0, 4, M ("\x7f""ELF"), "ELF executable" },
    { 0, 2, M ("MZ"),                    "MS-DOS executable" },
    /* Compressed archives */
    { 0, 2, M ("\x1f\x9d"),             "compress'd data" },
    { 0, 6, M ("\xfd""7zXZ\x00"),       "XZ compressed data" },
    { 0, 4, M ("\x28\xb5\x2f\xfd"),     "Zstandard compressed data" },
    { 0, 4, M ("\x04\x22\x4d\x18"),     "LZ4 compressed data" },
    { 0, 4, M ("\x02\x21\x4c\x18"),     "LZ4 compressed data (legacy)" },
    { 0, 5, M ("LZIP\x01"),             "lzip compressed data" },
    { 0, 9, M ("\x89""LZO\x00\x0d\x0a\x1a\x0a"), "lzop compressed data" },
    { 0, 4, M ("LRZI"),                 "LRZIP compressed data" },
    { 0, 10, M ("\xff\x06\x00\x00""sNaPpY"), "Snappy framed data" },
    { 0, 3, M ("BZh"),                  "bzip2 compressed data" },
    /* LZFSE — Apple's Lempel-Ziv + Finite State Entropy codec (libcompression).
       4-byte block magic `bvx2` at offset 0 (sibling block types bvx-/bvxn use
       the same family; bvx2 is the dominant compressed-tables block). Host
       file(1) >= 5.40 returns "lzfse compressed, ..."; file emits the
       stem. */
    { 0, 4, M ("bvx2"),                 "lzfse compressed" },
    /* ZPAQ — the PAQ-family journaling/streaming archiver. 4-byte block
       magic `7kSt` at offset 0. Host file(1) >= 5.40 returns "ZPAQ file";
       file mirrors. */
    { 0, 4, M ("7kSt"),                 "ZPAQ file" },
    /* RNC / Rob Northen Compression ("Pro-Pack") archive. 4-byte magic
       `RNC\001` at offset 0. Host file(1) reports "PRO-PACK archive data
       (compression 1)" from this tag; file emits the stable stem. */
    { 0, 4, M ("RNC\x01"),              "PRO-PACK archive data" },
    { 0, 4, M ("PK\x03\x04"),           "Zip archive (or jar/odt/xlsx)" },
    { 0, 4, M ("PK\x05\x06"),           "Zip archive data (empty)" },
    { 0, 8, M ("Rar!\x1a\x07\x01\x00"), "RAR archive (v5)" },
    { 0, 7, M ("Rar!\x1a\x07\x00"),     "RAR archive (v1.5)" },
    { 0, 8, M ("MSCF\x00\x00\x00\x00"), "Microsoft Cabinet archive data" },
    /* WIM (Windows Imaging Format) — Microsoft filesystem-image archive used
       by the Windows installer (install.wim) and WinPE. 8-byte magic
       `MSWIM\x00\x00\x00` at offset 0. file(1) >= 5.40 emits "Windows imaging
       (WIM) image" plus a version suffix decoded from the header. */
    { 0, 8, M ("MSWIM\x00\x00\x00"),    "Windows imaging (WIM) image" },
    /* ZIM — openZIM offline-wiki container (Kiwix). 4-byte magic
       `ZIM\x04` at offset 0 (little-endian uint32 0x044D495A). Used by
       Wikipedia/Wiktionary/StackExchange snapshots distributed for
       offline reading. Host file(1) coverage of this magic depends on
       magdir vintage; file reports it unconditionally. */
    { 0, 4, M ("ZIM\x04"),              "ZIM archive" },
    { 0, 4, M ("Cr24"),                 "Google Chrome extension" },
    { 0, 4, M ("xar!"),                 "xar archive" },
    { 0, 4, M ("hsqs"),                 "Squashfs filesystem" },
    { 0, 4, M ("sqsh"),                 "Squashfs filesystem" },
    /* CROMFS — compressed read-only filesystem image. 6-byte ASCII tag
       `CROMFS` at offset 0 (followed by 2 version digits). Host file(1) >= 5.40
       returns "CROMFS"; file mirrors. */
    { 0, 6, M ("CROMFS"),               "CROMFS" },
    /* Android boot image (boot.img) — the AOSP kernel+ramdisk container. 8-byte
       magic `ANDROID!` at offset 0. Host file(1) >= 5.40 returns "Android
       bootimg"; file mirrors. */
    { 0, 8, M ("ANDROID!"),             "Android bootimg" },
    /* Android sparse image — the `simg` flashing format. 4-byte magic
       0xED26FF3A little-endian (`\x3a\xff\x26\xed`) at offset 0. Host file(1)
       >= 5.40 returns "Android sparse image, version: M.m, ..."; file
       emits the stem. */
    { 0, 4, M ("\x3a\xff\x26\xed"),     "Android sparse image" },
    /* Das U-Boot legacy uImage — the bootloader's wrapped kernel/ramdisk
       container. 4-byte big-endian magic 0x27051956 (`\x27\x05\x19\x56`) at
       offset 0. Host file(1) >= 5.40 returns "u-boot legacy uImage, ...";
       file emits the stem. */
    { 0, 4, M ("\x27\x05\x19\x56"),     "u-boot legacy uImage" },
    { 8, 13, M ("debian-binary"),        "Debian binary package (format 2.0)" },
    { 0, 8, M ("!<arch>\n"),            "ar archive (deb / .a)" },
    { 0, 6, M ("070701"),               "ASCII cpio archive (SVR4 with no CRC)" },
    { 0, 6, M ("070702"),               "ASCII cpio archive (SVR4 with CRC)" },
    { 0, 6, M ("070707"),               "ASCII cpio archive (pre-SVR4 or odc)" },
    { 0, 4, M ("\xed\xab\xee\xdb"),     "RPM package" },
    { 0, 4, M ("\xca\xfe\xba\xbe"),     "Java class data" },
    { 0, 4, M ("\xac\xed\x00\x05"),     "Java serialization data" },
    /* NumPy .npy array — the on-disk array format. 6-byte magic
       `\x93NUMPY` at offset 0 followed by a version byte pair. Host file(1)
       >= 5.40 returns "NumPy data file, version M.m"; file emits the
       stem. */
    { 0, 6, M ("\x93NUMPY"),            "NumPy data file" },
    /* MATLAB v5 MAT-file — the default .mat container (also MATLAB v7, which
       is a v5 file with a zlib-compressed payload). The first 19 bytes of the
       128-byte text header are the fixed banner `MATLAB 5.0 MAT-file`. Host
       file(1) >= 5.40 returns "Matlab v5 mat-file"; file emits the
       stem. */
    { 0, 19, M ("MATLAB 5.0 MAT-file"), "Matlab v5 mat-file" },
    /* Vim swap file (.swp) — the editor's crash-recovery journal. 6-byte
       magic `b0VIM ` (trailing space) at offset 0, followed by a version
       string. Host file(1) >= 5.40 returns "Vim swap file, version X.Y";
       file emits the stem. */
    { 0, 6, M ("b0VIM "),               "Vim swap file" },
    /* AppleScript compiled (.scpt) — the byte-compiled AppleScript container.
       7-byte magic `FasdUAS` at offset 0. Host file(1) >= 5.40 returns
       "AppleScript compiled"; file mirrors. */
    { 0, 7, M ("FasdUAS"),              "AppleScript compiled" },
    { 0, 8, M ("dex\n035\x00"),          "Dalvik dex file" },
    { 0, 8, M ("dex\n036\x00"),          "Dalvik dex file" },
    { 0, 8, M ("dex\n037\x00"),          "Dalvik dex file" },
    { 0, 8, M ("dex\n038\x00"),          "Dalvik dex file" },
    { 0, 8, M ("dex\n039\x00"),          "Dalvik dex file" },
    { 0, 8, M ("dex\n040\x00"),          "Dalvik dex file" },
    { 0, 4, M ("BC\xc0\xde"),           "LLVM IR bitcode" },
    { 0, 8, M ("bplist00"),              "Apple binary property list" },
    { 0, 4, M ("\x1b""Lua"),             "Lua bytecode" },
    { 0, 8, M ("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), "OLE 2 Compound Document" },
    { 0, 4, M ("\xfe\xed\xfa\xce"),     "Mach-O executable (32-bit)" },
    { 0, 4, M ("\xce\xfa\xed\xfe"),     "Mach-O executable (32-bit)" },
    { 0, 4, M ("\xfe\xed\xfa\xcf"),     "Mach-O executable (64-bit)" },
    { 0, 4, M ("\xcf\xfa\xed\xfe"),     "Mach-O executable (64-bit)" },
    { 0, 4, M ("\xa1\xb2\xc3\xd4"),     "pcap capture file" },
    { 0, 4, M ("\xd4\xc3\xb2\xa1"),     "pcap capture file" },
    { 0, 4, M ("\xa1\xb2\x3c\x4d"),     "pcap capture file (nanosecond)" },
    { 0, 4, M ("\x4d\x3c\xb2\xa1"),     "pcap capture file (nanosecond)" },
    { 0, 4, M ("\x0a\x0d\x0d\x0a"),     "pcapng capture file" },
    { 0, 4, M ("\x95\x04\x12\xde"),     "GNU message catalog (big endian)" },
    { 0, 7, M ("BLENDER"),              "Blender3D data" },
    { 0, 4, M ("NES\x1a"),               "NES ROM image" },
    /* Game Boy / Game Boy Color cartridge — boot ROM verifies the 48-byte
       Nintendo logo at 0x104..0x133. The logo bytes are fixed; carts that
       fail this check will not boot on real hardware. */
    { 0x104, 48,
      M ("\xce\xed\x66\x66\xcc\x0d\x00\x0b\x03\x73\x00\x83\x00\x0c\x00\x0d"
         "\x00\x08\x11\x1f\x88\x89\x00\x0e\xdc\xcc\x6e\xe6\xdd\xdd\xd9\x99"
         "\xbb\xbb\x67\x63\x6e\x0e\xec\xcc\xdd\xdc\x99\x9f\xbb\xb9\x33\x3e"),
      "Game Boy ROM image" },
    { 0, 4, M ("QFI\xfb"),               "QEMU QCOW image" },
    { 0, 4, M ("KDMV"),                  "VMware4 disk image" },
    /* Microsoft VHDX — Hyper-V virtual hard disk v2. 8-byte container
       signature `vhdxfile` at offset 0. Host file(1) >= 5.40 returns
       "Microsoft Disk Image Extended, ..."; file emits the stem. */
    { 0, 8, M ("vhdxfile"),             "Microsoft Disk Image Extended" },
    /* KeePass KDBX — both v3 (sig2=0xB54BFB66) and v4 (sig2=0xB54BFB67)
       share the 4-byte primary signature 0x9AA2D903 LE. The 8-byte magic
       below covers v4 specifically (`Keepass password database, 2.x KDBX`
       per upstream file(1) >= 5.40). v3 carts would land a byte off but
       v4 is the dominant format since 2017. */
    { 0, 8, M ("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"), "Keepass password database 2.x KDBX" },
    /* Java KeyStore — the JKS proprietary keystore. 4-byte magic 0xFEEDFEED
       (`\xfe\xed\xfe\xed`) at offset 0. Distinct from Mach-O 0xFEEDFACE/FACF
       and Java class 0xCAFEBABE. Host file(1) >= 5.40 returns "Java KeyStore";
       file mirrors. */
    { 0, 4, M ("\xfe\xed\xfe\xed"),     "Java KeyStore" },
    /* Java JCEKS keystore — the JCE variant. 4-byte magic 0xCECECECE
       (`\xce\xce\xce\xce`) at offset 0. Host file(1) >= 5.40 returns the more
       specific "Java JCE KeyStore"; file mirrors that exact phrase (not
       the bare "Java KeyStore" used for JKS above). */
    { 0, 4, M ("\xce\xce\xce\xce"),     "Java JCE KeyStore" },
    /* Redis RDB persistence file (dump.rdb) — 5-byte ASCII magic `REDIS` at
       offset 0, followed by a 4-digit version. Host file(1) >= 5.40 returns
       "Redis RDB file, version N"; file emits the stem. */
    { 0, 5, M ("REDIS"),                "Redis RDB file" },
    /* ESRI Shapefile (.shp / .shx) — GIS vector geometry container. 4-byte
       big-endian file-code magic 0x0000270A at offset 0. Host file(1) >= 5.40
       returns "ESRI Shapefile"; file mirrors. */
    { 0, 4, M ("\x00\x00\x27\x0a"),     "ESRI Shapefile" },
    /* OpenEXR — magic 0x01312F76 LE (`\x76\x2F\x31\x01`). file(1) appends
       version + storage decoded from the header; file labels the
       container alone. */
    { 0, 4, M ("\x76\x2f\x31\x01"),     "OpenEXR image data" },
    /* EDID — Extended Display Identification Data (monitor descriptor block).
       8-byte fixed header `\x00\xFF\xFF\xFF\xFF\xFF\xFF\x00` at offset 0. Host
       file(1) >= 5.40 returns "EDID data, version M.m"; file emits the
       stem. The 8-byte all-or-nothing header is unambiguous. */
    { 0, 8, M ("\x00\xff\xff\xff\xff\xff\xff\x00"), "EDID data" },
    { 0, 4, M ("PAR1"),                  "Apache Parquet" },
    { 0, 4, M ("Obj\x01"),               "Apache Avro version 1" },
    { 0, 3, M ("ORC"),                  "Apache ORC" },
    /* NetCDF classic — Unidata network Common Data Form, classic (pre-HDF5)
       container. 4-byte magic `CDF\x01` (v1) / `CDF\x02` (64-bit offset) at
       offset 0. Host file(1) >= 5.40 returns "NetCDF Data Format data";
       file emits the "NetCDF data" stem. */
    { 0, 4, M ("CDF\x01"),               "NetCDF data" },
    { 0, 4, M ("CDF\x02"),               "NetCDF data" },
    /* GRIB — WMO GRIdded Binary, the standard meteorological gridded-data
       format. 4-byte ASCII magic `GRIB` at offset 0. Host file(1) >= 5.40
       returns "GRIB"; file mirrors. */
    { 0, 4, M ("GRIB"),                  "GRIB" },
    /* WARC — Web ARChive, the IIPC/IA web-crawl container. Text magic `WARC/`
       at offset 0 (followed by the version, e.g. `WARC/1.0`). Host file(1) >=
       5.40 returns "WARC Archive version M.m"; file emits the "WARC
       Archive" stem (host capitalizes "Archive"; the counterpart test matches
       case-insensitively). */
    { 0, 5, M ("WARC/"),                 "WARC Archive" },
    /* BitTorrent metainfo (.torrent) — bencoded dict that conventionally
       begins `d8:announce`. file(1)'s Magdir matches this exact 11-byte
       string; file mirrors it (a bare `d` bencode-dict opener is too
       generic — host returns "data" for it). Host returns "BitTorrent file". */
    { 0, 11, M ("d8:announce"),          "BitTorrent file" },
    /* RealMedia (.rm / .rmvb) — RealNetworks streaming container. 4-byte
       magic `.RMF` at offset 0. Host file(1) >= 5.40 returns "RealMedia
       file"; file mirrors. */
    { 0, 4, M (".RMF"),                  "RealMedia file" },
    { 4, 15, M ("Standard Jet DB"),       "Microsoft Access Database" },
    /* GDBM (GNU dbm) — the modern on-disk header (gdbm >= 1.13) opens with
       the 4-byte ASCII tag `GDBM` at offset 0, replacing the older numeric
       0x13579ace/0x13579acd magic words. Host file(1) >= 5.40 returns
       "GNU dbm 2.x database" verbatim from this tag alone (Magdir/database);
       file mirrors. The older numeric magics are deliberately NOT added:
       file(1) decodes endianness + bitness from surrounding header bytes
       (e.g. "GNU dbm 1.x or ndbm database, little endian, 32-bit"), which is
       not a single stable string, so no clean fixed-byte counterpart oracle
       exists for them. */
    { 0, 4, M ("GDBM"),                  "GNU dbm 2.x database" },
    /* Berkeley DB 1.85/1.86 hash database — historical libdb hash format.
       The fixed 4-byte magic 0x00053162 is the stable Magdir/database probe
       host file(1) labels as "Berkeley DB 1.85/1.86"; file mirrors that
       exact stem. Newer BDB formats encode richer metadata and are not added
       here without a clean fixed-byte counterpart oracle. */
    { 0, 4, M ("\x00\x05\x31\x62"),     "Berkeley DB 1.85/1.86" },
    /* FITS is NOT a flat-table entry — its "SIMPLE  =" prefix needs file(1)'s
       secondary offset-89 check (see bf_classify) to avoid false-positiving
       config/text files that merely begin with "SIMPLE  = ...". */
    /* HDF5 — Hierarchical Data Format v5. 8-byte magic
       `\x89HDF\r\n\x1a\n` at offset 0. The CR/LF/^Z/LF trailer is a
       deliberate "file-transfer corruption detector" (catches CRLF
       translation by FTP/text-mode tools). Dominant scientific data
       container for 20+ years (NetCDF-4, MATLAB v7.3, NumPy/h5py). */
    { 0, 8, M ("\x89HDF\r\n\x1a\n"),     "Hierarchical Data Format (version 5) data" },
    { 510, 2, M ("\x55\xaa"),            "DOS/MBR boot sector" },
    /* tar's ustar magic lives at offset 257 — handled outside this
       table after the first match miss. */

    /* Scripts (line 1 starts with #!) */
    { 0, 11, M ("#!/bin/bash"),         "Bash script" },
    { 0,  9, M ("#!/bin/sh"),           "POSIX shell script" },
    { 0, 18, M ("#!/usr/bin/env bash"), "Bash script (env shebang)" },
    { 0, 16, M ("#!/usr/bin/env sh"),   "POSIX shell script (env shebang)" },
    { 0, 19, M ("#!/usr/bin/env python"), "Python script (env shebang)" },
    { 0, 14, M ("#!/usr/bin/python"),   "Python script" },
    { 0, 17, M ("#!/usr/bin/env perl"), "Perl script" },
    { 0, 12, M ("#!/usr/bin/perl"),     "Perl script" },
    { 0,  2, M ("#!"),                  "script (with shebang)" },

    /* Images */
    { 0, 4, M ("\x89""PNG"),            "PNG image" },
    { 0, 3, M ("\xff\xd8\xff"),         "JPEG image" },
    { 0, 6, M ("GIF87a"),               "GIF image (87a)" },
    { 0, 6, M ("GIF89a"),               "GIF image (89a)" },
    { 0, 2, M ("BM"),                   "BMP image" },
    { 0, 4, M ("8BPS"),                 "Adobe Photoshop image" },
    { 0, 4, M ("II+\x00"),              "BigTIFF image (little-endian)" },
    { 0, 4, M ("MM\x00+"),              "BigTIFF image (big-endian)" },
    { 0, 4, M ("II*\x00"),              "TIFF image (little-endian)" },
    { 0, 4, M ("MM\x00*"),              "TIFF image (big-endian)" },
    { 0, 4, M ("\x0a\x05\x01\x08"),     "PCX image data" },
    { 0, 8, M ("gimp xcf"),             "GIMP XCF image data" },
    { 4, 8, M ("jP  \x0d\x0a\x87\x0a"), "JPEG 2000 Part 1 (JP2)" },
    { 4, 8, M ("JXL \x0d\x0a\x87\x0a"), "JPEG XL container" },
    { 0, 2, M ("\xff\x0a"),             "JPEG XL codestream" },
    { 0, 4, M ("BPG\xfb"),              "BPG (Better Portable Graphics)" },
    { 0, 4, M ("FLIF"),                 "FLIF image data" },
    { 36, 4, M ("acsp"),                "ICC color profile" },
    { 0, 4, M ("RIFF"),                 "RIFF container (WebP / WAV / AVI)" },
    { 0, 4, M ("\x00\x00\x01\x00"),     "Windows ICO" },
    { 0, 4, M ("icns"),                 "Mac OS X icon" },
    /* AppleSingle / AppleDouble — classic Mac OS resource-fork containers.
       Magic differs only in the trailing byte (\x00 = AppleSingle,
       \x07 = AppleDouble). file(1) labels per the Magdir/apple entries. */
    { 0, 4, M ("\x00\x05\x16\x00"),     "AppleSingle encoded Macintosh file" },
    { 0, 4, M ("\x00\x05\x16\x07"),     "AppleDouble encoded Macintosh file" },

    /* Audio / video */
    { 0, 4, M (".snd"),                 "Sun/NeXT audio data" },
    { 0, 3, M ("FLV"),                  "Macromedia Flash Video" },
    /* SWF (FWS/CWS/ZWS) is matched in bf_classify: a longer file must carry
       a plausible version and length, so a sentence that merely begins
       with those letters stays text. */
    { 0, 4, M ("\x00\x00\x01\xba"),     "MPEG sequence" },
    { 0, 4, M ("OggS"),                 "Ogg container" },
    { 0, 4, M ("fLaC"),                 "FLAC audio" },
    /* WavPack — open-source lossless/lossy audio codec. 4-byte ASCII
       magic `wvpk` at offset 0, followed by a 32-byte block header
       (block_size, version, track/index numbers, sample count, flags,
       CRC). Magic stable since the WavPack 4.x format (~2004); ships
       in upstream Magdir/audio. */
    { 0, 4, M ("wvpk"),                 "WavPack encoded audio" },
    { 0, 3, M ("ID3"),                  "MP3 audio (with ID3)" },
    { 0, 4, M ("MThd"),                 "Standard MIDI data" },
    { 0, 4, M ("qoif"),                 "QOI image data" },
    /* Khronos KTX texture — GPU texture container (OpenGL/Vulkan). 12-byte
       identifier `\xABKTX 11\xBB\r\n\x1A\n` at offset 0 (the embedded "11"
       is the v1.1 version and the trailing CR/LF/^Z/LF is an IFF-style
       newline guard). Host file(1) >= 5.40 returns "Khronos KTX texture
       (version 1.1)"; file emits the terse stem. The 12-byte magic is
       maximally specific — no ambiguity risk. */
    { 0, 12, M ("\xab""KTX 11\xbb\x0d\x0a\x1a\x0a"), "Khronos KTX texture" },
    /* Khronos KTX2 texture — the Basis-Universal-era successor container. Same
       12-byte identifier shape as KTX1 but with the embedded version "20"
       (`\xABKTX 20\xBB\r\n\x1A\n`). Host file(1) >= 5.40 returns "Khronos KTX2
       texture"; file mirrors. Must precede no other 12-byte ^\xAB entry
       (distinct from the KTX1 "11" magic above). */
    { 0, 12, M ("\xab""KTX 20\xbb\x0d\x0a\x1a\x0a"), "Khronos KTX2 texture" },
    /* PowerVR 3.0 texture — Imagination Technologies GPU texture container
       (PVR v3 header). 4-byte magic `PVR\x03` at offset 0. Host file(1) >= 5.40
       returns "PowerVR 3.0 texture: W x H, ..."; file emits the terse
       stem. */
    { 0, 4, M ("PVR\x03"),              "PowerVR 3.0 texture" },
    /* Sun rasterfile — classic SunOS raster image. 4-byte big-endian magic
       0x59A66A95 at offset 0 (the "rasterfile magic" RAS_MAGIC). Host file(1)
       >= 5.40 returns "Sun raster image data" plus decoded dimensions;
       file emits the terse stem. The 4-byte magic is unambiguous. */
    { 0, 4, M ("\x59\xa6\x6a\x95"),     "Sun raster image data" },
    /* DirectDraw Surface is matched in bf_classify, and only when the
       header size at offset 4 is 124. A sentence that starts with "DDS "
       stays text. */
    /* Microsoft Windows shortcut (.lnk) — Shell Link Binary File Format. The
       first 20 bytes are the fixed header size 0x0000004C followed by the
       Shell Link CLSID {00021401-0000-0000-C000-000000000046}. Matching all
       20 bytes is maximally specific. Host file(1) >= 5.40 returns
       "MS Windows shortcut"; file mirrors the stem. */
    { 0, 20, M ("\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"),
      "MS Windows shortcut" },
    /* Microsoft Windows registry hive — `regf` 4-byte magic at offset 0
       (NT/2000-and-later registry file). Host file(1) >= 5.40 returns
       "MS Windows registry file, NT/2000 or above"; file emits the stem. */
    { 0, 4, M ("regf"),                 "MS Windows registry file" },
    /* Zstandard dictionary — 4-byte magic 0xEC30A437 (`\x37\xa4\x30\xec`,
       little-endian) at offset 0. Distinct from the zstd *compressed* frame
       magic 0xFD2FB528 above. Host file(1) >= 5.40 returns "Zstandard
       dictionary (ID N)"; file emits the stem. */
    { 0, 4, M ("\x37\xa4\x30\xec"),     "Zstandard dictionary" },
    /* Microsoft Group Policy registry policy (.pol / Registry.pol) — `PReg`
       4-byte magic at offset 0 (followed by a little-endian version dword).
       Host file(1) >= 5.40 returns "Group Policy Registry Policy, Version=N";
       file emits the stem. */
    { 0, 4, M ("PReg"),                 "Group Policy Registry Policy" },
    /* PEF — classic Mac OS / PowerPC Preferred Executable Format. 8-byte
       container tag `Joy!peff` at offset 0. Host file(1) >= 5.40 returns
       "header for PowerPC PEF executable"; file emits the "PEF
       executable" stem (a substring of the host phrase). */
    { 0, 8, M ("Joy!peff"),             "PEF executable" },
    /* ALZip archive — Korean archiver format. 4-byte magic `ALZ\x01` at
       offset 0. Host file(1) >= 5.40 returns "ALZ archive data"; file
       mirrors. */
    { 0, 4, M ("ALZ\x01"),              "ALZ archive data" },
    /* KGB archive — PAQ-family high-ratio archiver. 8-byte magic `KGB_arch`
       at offset 0. Host file(1) >= 5.40 returns "KGB Archiver file ...";
       file emits the "KGB Archiver file" stem. */
    { 0, 8, M ("KGB_arch"),             "KGB Archiver file" },
    { 0, 4, M ("wOFF"),                 "Web Open Font Format" },
    { 0, 4, M ("wOF2"),                 "Web Open Font Format (Version 2)" },
    { 0, 4, M ("\x00\x01\x00\x00"),     "TrueType font data" },
    { 0, 4, M ("OTTO"),                 "OpenType font data" },
    { 0, 4, M ("ttcf"),                 "TrueType font collection data" },
    /* X11 Portable Compiled Font (PCF) — the compiled bitmap-font format used
       by the classic X server. 4-byte magic `\x01fcp` at offset 0 (the ASCII
       "fcp" reversed, with a leading 0x01). Host file(1) >= 5.40 returns "X11
       Portable Compiled Font data, ..."; file emits the terse stem. */
    { 0, 4, M ("\x01""fcp"),            "X11 Portable Compiled Font" },
    { 4, 8, M ("ftypisom"),             "ISO Media, MP4 Base Media v1 [ISO 14496-12:2003]" },
    { 4, 8, M ("ftypiso2"),             "ISO Media, MP4 Base Media v2 [ISO 14496-12:2005]" },
    { 4, 8, M ("ftypMSNV"),             "MP4 (movie)" },
    { 4, 8, M ("ftypavif"),             "AVIF image" },
    /* HEIF/HEIC ftyp brands — file(1) distinguishes the HEVC profile per
       major-brand at offset 8. heic = Main/Main-Still, heix = Main-10,
       mif1 = generic Image File. Within the existing 512-byte probe. */
    { 4, 8, M ("ftypheic"),             "HEIC image (HEVC Main profile)" },
    { 4, 8, M ("ftypheix"),             "HEIC image (HEVC Main 10 profile)" },
    { 4, 8, M ("ftypmif1"),             "HEIF image" },

    /* Documents */
    { 0, 5, M ("%PDF-"),                "PDF document" },
    { 0, 4, M ("%!PS"),                 "PostScript document" },
    { 0, 5, M ("{\\rtf"),               "Rich Text Format data" },
    { 0, 22, M ("age-encryption.org/v1\n"), "age encrypted file" },
    /* OpenSSH public keys (file(1)'s ssh magic). */
    { 0, 11, M ("ssh-ed25519"),         "OpenSSH ED25519 public key" },
    { 0, 8, M ("ssh-rsa "),             "OpenSSH RSA public key" },
    { 0, 8, M ("ssh-dss "),             "OpenSSH DSA public key" },
    { 0, 16, M ("ecdsa-sha2-nistp"),    "OpenSSH ECDSA public key" },
    { 0, 14, M ("sk-ssh-ed25519"),      "OpenSSH U2F ED25519 public key" },
    { 0, 13, M ("sk-ecdsa-sha2"),       "OpenSSH U2F ECDSA public key" },
    { 0, 36, M ("-----BEGIN OPENSSH PRIVATE "
                  "KEY-----\n"), "OpenSSH private key" },
    /* PEM certificate — RFC 7468 textual encoding of X.509 certificates.
       27-byte text prefix `-----BEGIN CERTIFICATE-----`. Ubiquitous TLS
       trust-anchor / leaf-cert artifact (ca-certificates bundles, ACME
       issuance output, openssl x509 -outform pem). Host file(1) >= 5.40
       returns "PEM certificate" verbatim; file mirrors. The match
       intentionally fires before the OpenSSH entry above stays separate
       (different BEGIN body, no ambiguity). */
    { 0, 27, M ("-----BEGIN CERTIFICATE-----"), "PEM certificate" },
    /* PEM RSA PRIVATE KEY — RFC 7468 textual encoding of a PKCS#1 RSA
 * Private-key armour prefixes are recognized by the magic table below.
       Common artifact from `openssl genrsa -out key.pem`, legacy
       Apache/nginx keys, and any tool that emits PKCS#1 rather than the
 * Private-key armour prefixes are recognized by the magic table below.
       >= 5.40 returns "PEM RSA private key" verbatim from Magdir/pgp;
       file mirrors. Distinct from the 36-byte OpenSSH PRIVATE KEY
       entry above (different BEGIN body, no ambiguity). */
    { 0, 31, M ("-----BEGIN RSA PRIVATE "
                  "KEY-----"), "PEM RSA private key" },
    /* PEM EC PRIVATE KEY — RFC 7468 textual encoding of an SEC1 elliptic-curve
 * Private-key armour prefixes are recognized by the magic table below.
       Emitted by `openssl ecparam -genkey` / `openssl ec` and any tool that
       writes the SEC1 envelope rather than the newer PKCS#8 generic
 * Private-key armour prefixes are recognized by the magic table below.
       "PEM EC private key" verbatim from Magdir/pgp; file mirrors.
       Distinct from the RSA / CERTIFICATE / OPENSSH / age entries above
       (different BEGIN body, no ambiguity). The PKCS#8 generic
 * Private-key armour prefixes are recognized by the magic table below.
       host file(1) 5.46 misclassifies it as "OpenSSH private key (no
       password)", so no clean counterpart oracle exists for it. */
    { 0, 30, M ("-----BEGIN EC PRIVATE "
                  "KEY-----"), "PEM EC private key" },
    /* PEM DSA PRIVATE KEY — RFC 7468 textual encoding of a DSA private key.
 * Private-key armour prefixes are recognized by the magic table below.
       `openssl dsaparam`/`openssl gendsa` and legacy DSA keypairs. Host
       file(1) >= 5.40 returns "PEM DSA private key" verbatim from Magdir/pgp;
       file mirrors. Distinct from the RSA / EC / CERTIFICATE / OPENSSH /
       age entries above (different BEGIN body, no ambiguity). */
    { 0, 31, M ("-----BEGIN DSA PRIVATE "
                  "KEY-----"), "PEM DSA private key" },
    /* PEM RSA PUBLIC KEY — RFC 7468 textual encoding of a PKCS#1 RSA public
       key. 30-byte text prefix `-----BEGIN RSA PUBLIC KEY-----`. Emitted by
       `openssl rsa -RSAPublicKey_out` and tooling that writes the PKCS#1
       (RSAPublicKey) form rather than the generic SPKI
       `-----BEGIN PUBLIC KEY-----` envelope. Host file(1) >= 5.40 returns
       "PEM RSA public key" verbatim from Magdir/pgp; file mirrors.
       Distinct from the RSA/EC/DSA private-key and CERTIFICATE/OPENSSH/age
       entries above (different BEGIN body, no ambiguity). The generic SPKI
       `-----BEGIN PUBLIC KEY-----` envelope is deliberately NOT added: host
       file(1) 5.46 misclassifies it as "OpenSSH public key", so no clean
       counterpart oracle exists for it (same situation as PKCS#8 private). */
    { 0, 30, M ("-----BEGIN RSA PUBLIC KEY-----"), "PEM RSA public key" },
    { 0, 26, M ("-----BEGIN CERTIFICATE REQ"), "PEM certificate request" },
    /* PGP ASCII-armor cluster — RFC 4880 §6.2 textual armor headers. Each is
       an `-----BEGIN PGP <kind>-----` text prefix at offset 0. Emitted by
       GnuPG (`gpg --armor`) and any OpenPGP tooling. Host file(1) >= 5.40
       classifies each from the BEGIN line alone (Magdir/gnu) and returns the
       lowercase phrases below verbatim; file mirrors. Lengths are exact
       full-prefix matches. Distinct from the PEM `-----BEGIN` entries above
       (the 8th byte `P` of "PGP" diverges from PEM bodies, no ambiguity). */
    { 0, 27, M ("-----BEGIN PGP MESSAGE-----"),           "PGP message" },
    { 0, 29, M ("-----BEGIN PGP SIGNATURE-----"),         "PGP signature" },
    { 0, 36, M ("-----BEGIN PGP PUBLIC KEY BLOCK-----"),  "PGP public key block" },
    { 0, 37, M ("-----BEGIN PGP PRIVATE "
                  "KEY BLOCK-----"), "PGP private key block" },
    /* OpenPGP binary public-key packet — RFC 4880 old-format packet header for
       a Public-Key packet (tag 6): byte 0 = 0x99 (0x80 | tag<<2 | len-type),
       byte 1 high of the 2-octet length. file(1)'s Magdir/gnupg matches the
       2-byte beshort 0x9901 here; file mirrors that exact (admittedly
       loose) 2-byte magic to preserve counterpart parity. Placed after the
       ASCII-armor cluster; 0x99 is a high byte so it cannot shadow any text
       or the other binary magics above. */
    { 0, 2, M ("\x99\x01"),             "OpenPGP Public Key" },
    /* OpenPGP binary secret-key packet — RFC 4880 old-format packet header for
       a Secret-Key packet (tag 5): byte 0 = 0x95, byte 1 high of the 2-octet
       length. Mirrors file(1)'s Magdir/gnupg beshort 0x9501; file uses the
       same 2-byte magic for counterpart parity. Host returns "OpenPGP Secret
       Key". 0x95 is a high byte so it cannot shadow text or other magics. */
    { 0, 2, M ("\x95\x01"),             "OpenPGP Secret Key" },
    /* Doom IWAD — the main game-data archive (id Software WAD format). 4-byte
       magic `IWAD` at offset 0. Host file(1) >= 5.40 returns "doom main IWAD
       data ..."; file emits the "IWAD" stem. */
    { 0, 4, M ("IWAD"),                 "Doom IWAD" },
    /* Doom PWAD — a patch/add-on WAD (mods, custom levels). 4-byte magic
       `PWAD` at offset 0. Host file(1) >= 5.40 returns "doom patch PWAD data
       ..."; file emits the "PWAD" stem. */
    { 0, 4, M ("PWAD"),                 "Doom PWAD" },
    /* Cineon image — Kodak digital-film scan format. 4-byte big-endian magic
       0x802A5FD7 (`\x80\x2a\x5f\xd7`) at offset 0. Host file(1) >= 5.40
       returns "Cineon image data"; file mirrors. */
    { 0, 4, M ("\x80\x2a\x5f\xd7"),     "Cineon image data" },
    /* SMPTE DPX image — Digital Picture eXchange (film/VFX frame). 4-byte
       magic `SDPX` (big-endian) or `XPDS` (little-endian) at offset 0. Host
       file(1) >= 5.40 returns "DPX image data, ..."; file emits the
       "DPX image data" stem. */
    { 0, 4, M ("SDPX"),                 "DPX image data" },
    { 0, 4, M ("XPDS"),                 "DPX image data" },
    { 0, 3, M ("\xd9\xd9\xf7"),          "CBOR data" },
    { 0, 11, M ("BEGIN:VCARD"),         "vCard visiting card" },
    { 0, 15, M ("BEGIN:VCALENDAR"),     "iCalendar calendar file" },
    { 0, 3, M ("\xef\xbb\xbf"),         "Unicode text, UTF-8 (with BOM) text" },
    { 0, 4, M ("\xff\xfe\x00\x00"),     "Unicode text, UTF-32, little-endian" },
    { 0, 4, M ("\x00\x00\xfe\xff"),     "Unicode text, UTF-32, big-endian" },
    { 0, 2, M ("\xff\xfe"),             "Unicode text, UTF-16, little-endian text" },
    { 0, 2, M ("\xfe\xff"),             "Unicode text, UTF-16, big-endian text" },
    /* SQLite Write-Ahead Log — the `-wal` sidecar of a SQLite database in WAL
       journal mode. 4-byte big-endian magic 0x377F0682 (or 0x377F0683 for the
       checksum variant; both share the first three bytes). Host file(1) >= 5.40
       returns "SQLite Write-Ahead Log, version N"; file emits the stem. */
    { 0, 4, M ("\x37\x7f\x06\x82"),     "SQLite Write-Ahead Log" },
    { 0, 4, M ("\x37\x7f\x06\x83"),     "SQLite Write-Ahead Log" },
    /* Git pack index (.idx) — the companion index to a Git packfile. 8-byte
       magic `\xfftOc` + 4-byte big-endian version (0x00000002). Distinct from
       the packfile itself (`PACK`, special-cased in bf_classify). Host file(1)
       >= 5.40 returns "Git pack index, version 2"; file emits the stem. */
    { 0, 8, M ("\xfftOc\x00\x00\x00\x02"), "Git pack index" },
    { 0, 5, M ("<?xml"),                "XML document" },
    { 128, 4, M ("DICM"),               "DICOM medical imaging data" },
};

#define BF_NSIGS (sizeof bf_table / sizeof bf_table[0])

static int
bf_is_text (const unsigned char *p, size_t n)
{
    /* "ASCII text" if every byte is printable ASCII or one of the
       common controls (\n \t \r \b \f). Stop early on any other. */
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p[i];
        if ((c >= 7 && c <= 13) || c == 27) continue;
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

/* Returns 0 = pure ASCII (no high bytes), 1 = valid UTF-8 with non-ASCII,
   -1 = high bytes that don't form valid UTF-8 sequences. The tristate lets
   the caller emit "ASCII text" vs "UTF-8 text" distinctly (file(1) parity)
   while still treating ill-formed high-byte streams as ISO-8859-ish text
   rather than collapsing to "data". */
static int
bf_utf8_classify (const unsigned char *p, size_t n)
{
    size_t i = 0;
    int has_high = 0;
    while (i < n) {
        unsigned char c = p[i];
        if (c < 0x80) { i++; continue; }
        has_high = 1;
        int needed = 0;
        if      ((c & 0xe0) == 0xc0) needed = 1;
        else if ((c & 0xf0) == 0xe0) needed = 2;
        else if ((c & 0xf8) == 0xf0) needed = 3;
        else return -1;
        if (i + needed >= n) return -1;
        for (int k = 1; k <= needed; k++)
            if ((p[i + k] & 0xc0) != 0x80) return -1;
        i += needed + 1;
    }
    return has_high ? 1 : 0;
}

static int
bf_syncsafe32 (const unsigned char *p, size_t *out)
{
    if ((p[0] | p[1] | p[2] | p[3]) & 0x80)
        return 0;
    *out = ((size_t) p[0] << 21) |
           ((size_t) p[1] << 14) |
           ((size_t) p[2] << 7) |
           (size_t) p[3];
    return 1;
}

static unsigned long
bf_be32 (const unsigned char *p)
{
    return ((unsigned long) p[0] << 24) |
           ((unsigned long) p[1] << 16) |
           ((unsigned long) p[2] << 8) |
           (unsigned long) p[3];
}

static unsigned int
bf_le16 (const unsigned char *p)
{
    return (unsigned int) p[0] | ((unsigned int) p[1] << 8);
}

static unsigned int
bf_be16 (const unsigned char *p)
{
    return ((unsigned int) p[0] << 8) | (unsigned int) p[1];
}

static unsigned long
bf_le32 (const unsigned char *p)
{
    return (unsigned long) p[0] | ((unsigned long) p[1] << 8) |
           ((unsigned long) p[2] << 16) | ((unsigned long) p[3] << 24);
}

static const char *
bf_elf_desc (const unsigned char *p, size_t n)
{
    if (n < 18 || memcmp (p, "\x7f""ELF", 4) != 0)
        return NULL;

    unsigned int type;
    if (p[5] == 1)       /* ELFDATA2LSB */
        type = bf_le16 (p + 16);
    else if (p[5] == 2)  /* ELFDATA2MSB */
        type = bf_be16 (p + 16);
    else
        return "ELF executable";

    switch (type) {
    case 1: return "ELF relocatable";
    case 2: return "ELF executable";
    case 3: return "ELF shared object";
    case 4: return "ELF core file";
    default: return "ELF executable";
    }
}

static int
bf_contains (const unsigned char *p, size_t n, const char *needle)
{
    size_t len = strlen (needle);

    if (len == 0 || len > n)
        return 0;
    for (size_t i = 0; i + len <= n; i++)
        if (memcmp (p + i, needle, len) == 0)
            return 1;
    return 0;
}

static const unsigned char *
bf_skip_ws (const unsigned char *p, size_t n, size_t *remain)
{
    size_t i = 0;

    while (i < n && (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n'))
        i++;
    *remain = n - i;
    return p + i;
}

static int
bf_starts_ci (const unsigned char *p, size_t n, const char *prefix)
{
    size_t len = strlen (prefix);

    if (len > n)
        return 0;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char) tolower (p[i]) != (unsigned char) prefix[i])
            return 0;
    return 1;
}

static const char *
bf_netpbm_desc (const unsigned char *p, size_t n)
{
    if (n < 3 || p[0] != 'P' ||
        !(p[2] == ' ' || p[2] == '\t' || p[2] == '\r' || p[2] == '\n'))
        return NULL;

    if (p[1] >= '2' && p[1] <= '6')
        return "Netpbm image data";
    if (p[1] == '7')
        return "Netpbm PAM image file";
    return NULL;
}

static const char *
bf_zlib_desc (const unsigned char *p, size_t n)
{
    if (n < 2)
        return NULL;

    unsigned int cmf = p[0];
    unsigned int flg = p[1];

    if ((cmf & 0x0f) == 8 &&          /* deflate compression method */
        (cmf >> 4) <= 7 &&            /* window size allowed by RFC 1950 */
        ((cmf << 8) + flg) % 31 == 0)
        return "zlib compressed data";
    return NULL;
}

/* Git packfile as Magdir/pack names it: "PACK", a big-endian version
   below 9, no Acorn PackDir "::" root path from offset 9, then the
   version and the object count. */
static const char *
bf_git_pack_desc (const unsigned char *p, size_t n)
{
    static char desc[64];
    if (n < 12 || memcmp (p, "PACK", 4) != 0)
        return NULL;

    unsigned long version = bf_be32 (p + 4);
    if (version >= 9)
        return NULL;
    if (bf_contains (p + 9, n - 9 < 15 ? n - 9 : 15, "::"))
        return NULL;
    snprintf (desc, sizeof desc, "Git pack, version %lu, %lu objects", version, bf_be32 (p + 8));
    return desc;
}

/* Git index (Magdir/revision): "DIRC", then a positive signed big-endian
   version and, under it, a positive entry count. */
static const char *
bf_git_index_desc (const unsigned char *p, size_t n)
{
    static char desc[64];
    if (n < 4 || memcmp (p, "DIRC", 4) != 0)
        return NULL;
    snprintf (desc, sizeof desc, "Git index");
    long version = n >= 8 ? (long) (int32_t) bf_be32 (p + 4) : 0;
    if (version > 0) {
        size_t used = strlen (desc);
        snprintf (desc + used, sizeof desc - used, ", version %ld", version);
        long entries = n >= 12 ? (long) (int32_t) bf_be32 (p + 8) : 0;
        if (entries > 0) {
            used = strlen (desc);
            snprintf (desc + used, sizeof desc - used, ", %ld entries", entries);
        }
    }
    return desc;
}

/* Two-byte signatures that libmagic only tries on binary input (string/b
   or numeric tests that lose to its text check): a file that reads as text
   and merely starts with "MZ", "BM" or a valid zlib header is text. */
static int
bf_weak_sig (const unsigned char *magic, int len)
{
    return len == 2 && (!memcmp (magic, "MZ", 2) || !memcmp (magic, "BM", 2));
}

static const char *
bf_classify (const unsigned char *probe, size_t n, int looks_text)
{
    static char tar_buf[64];
    const char *elf = bf_elf_desc (probe, n);
    if (elf)
        return elf;

    /* tar ustar magic at offset 257 (within probe). */
    if ((n >= 263 && memcmp (probe + 257, "ustar\0", 6) == 0) ||
        (n >= 264 && memcmp (probe + 257, "ustar  ", 7) == 0)) {
        snprintf (tar_buf, sizeof tar_buf, "POSIX tar archive");
        return tar_buf;
    }

    /* RIFF subtypes — "RIFF" + 4-byte little-endian length + 4-byte
       form-type tag at offset 8. Checked before the generic RIFF
       table entry so WebP/WAVE/AVI get specific labels. */
    if (n >= 12 && memcmp (probe, "RIFF", 4) == 0) {
        if (memcmp (probe + 8, "WEBP", 4) == 0) return "WebP image";
        if (memcmp (probe + 8, "WAVE", 4) == 0) return "WAVE audio";
        if (memcmp (probe + 8, "AVI ", 4) == 0) return "AVI video";
        if (memcmp (probe + 8, "sfbk", 4) == 0)
            return "RIFF (little-endian) data, SoundFont/Bank";
    }

    /* IFF FORM containers use a big-endian length and a form-type tag
       at offset 8. Keep the scoped audio subtype separate from RIFF. */
    if (n >= 12 && memcmp (probe, "FORM", 4) == 0) {
        if (memcmp (probe + 8, "AIFF", 4) == 0) return "AIFF audio";
        if (memcmp (probe + 8, "AIFC", 4) == 0) return "AIFF-C audio";
    }

    /* Erlang BEAM — IFF-like container used by the Erlang VM. The file begins
       with a FOR1/FOR2/FOR3/FOR4 tag, a 32-bit size, then the BEAM form tag at
       offset 8. This is deliberately a two-span check; matching bare FOR1
       would be weaker than host file(1)'s Magdir rule and would collide with
       generic IFF-family data. */
    if (n >= 12 &&
        (memcmp (probe, "FOR1", 4) == 0 || memcmp (probe, "FOR2", 4) == 0 ||
         memcmp (probe, "FOR3", 4) == 0 || memcmp (probe, "FOR4", 4) == 0) &&
        memcmp (probe + 8, "BEAM", 4) == 0)
        return "Erlang BEAM file";

    /* DjVu — AT&T-prefixed IFF variant. "AT&T" + "FORM" + 4-byte BE
       length + 4-byte brand at offset 12 (DJVU single page, DJVM multi
       page, DJVI shared component, THUM thumbnails). Mirrors file(1)
       which splits single-page vs multiple-page output. */
    if (n >= 16 && memcmp (probe, "AT&TFORM", 8) == 0) {
        if (memcmp (probe + 12, "DJVM", 4) == 0) return "DjVu multiple page document";
        if (memcmp (probe + 12, "DJVU", 4) == 0) return "DjVu image or single page document";
        if (memcmp (probe + 12, "DJVI", 4) == 0) return "DjVu shared document";
        if (memcmp (probe + 12, "THUM", 4) == 0) return "DjVu thumbnail document";
        return "DjVu document";
    }

    const char *netpbm = bf_netpbm_desc (probe, n);
    if (netpbm)
        return netpbm;

    const char *zlib = looks_text ? NULL : bf_zlib_desc (probe, n);
    if (zlib)
        return zlib;

    const char *git_pack = bf_git_pack_desc (probe, n);
    if (git_pack)
        return git_pack;

    const char *git_index = bf_git_index_desc (probe, n);
    if (git_index)
        return git_index;

    /* ID3v2 can be a metadata prefix before another audio bitstream.
       Parse the syncsafe tag size so small tagged FLAC fixtures are not
       mislabeled as MP3 solely because the file starts with "ID3". */
    if (n >= 10 && memcmp (probe, "ID3", 3) == 0) {
        size_t tag_size = 0;
        if (bf_syncsafe32 (probe + 6, &tag_size)) {
            size_t off = 10 + tag_size;
            if (off + 4 <= n && memcmp (probe + off, "fLaC", 4) == 0)
                return "FLAC audio (with ID3)";
        }
    }

    /* Ogg pages carry codec markers in packet data. Recognize the common
       Opus/Vorbis identification headers before the generic Ogg entry. */
    if (n >= 4 && memcmp (probe, "OggS", 4) == 0) {
        if (bf_contains (probe + 4, n - 4, "OpusHead"))
            return "Ogg Opus audio";
        if (bf_contains (probe + 4, n - 4, "\x01vorbis"))
            return "Ogg Vorbis audio";
    }

    /* EBML containers: upstream file(1) checks the EBML id and then the
       DocType field for webm/matroska. Keep the bash-os detector small by
       scanning only the existing probe window. */
    if (n >= 4 && memcmp (probe, "\x1a\x45\xdf\xa3", 4) == 0) {
        if (bf_contains (probe + 4, n - 4, "webm"))
            return "WebM video";
        if (bf_contains (probe + 4, n - 4, "matroska"))
            return "Matroska container";
        return "EBML container";
    }

    /* Mach-O universal/fat binary uses the same CAFEBABE prefix as Java
       class files. Treat only plausible nonzero fat architecture counts as
       Mach-O so ordinary Java class magic remains table-driven below. */
    if (n >= 8 && memcmp (probe, "\xca\xfe\xba\xbe", 4) == 0) {
        unsigned long nfat_arch = bf_be32 (probe + 4);
        if (nfat_arch >= 1 && nfat_arch < 20)
            return "Mach-O universal binary";
    }

    /* FITS — file(1) (Magdir/images) matches the "SIMPLE  =" prefix but then
       requires two space bytes (0x2020) at offset 89 — the left padding of
       the 2nd card's value field — before declaring "FITS image data". The
       upstream comment is explicit that this guards against text/config files
       that merely begin with "SIMPLE  = ..." (e.g. a key=value line). A real
       FITS file is built from 80-byte cards padded to a 2880-byte block, so
       offset 89 lands in that padding and the check holds. */
    if (n >= 91 && memcmp (probe, "SIMPLE  =", 9) == 0 &&
        probe[89] == 0x20 && probe[90] == 0x20)
        return "FITS image data";

    if (n >= 8 && memcmp (probe, "farbfeld", 8) == 0) {
        static char farb_buf[64];
        if (n >= 16)
            snprintf (farb_buf, sizeof farb_buf, "farbfeld image data, %lux%lu",
                      bf_be32 (probe + 8), bf_be32 (probe + 12));
        else if (n >= 12)
            snprintf (farb_buf, sizeof farb_buf, "farbfeld image data, %lu", bf_be32 (probe + 8));
        else
            snprintf (farb_buf, sizeof farb_buf, "farbfeld image data,");
        return farb_buf;
    }
    if (n >= 8 && memcmp (probe, "glTF", 4) == 0) {
        static char gltf_buf[96];
        if (n >= 12)
            snprintf (gltf_buf, sizeof gltf_buf, "glTF binary model, version %lu, length %lu bytes",
                      bf_le32 (probe + 4), bf_le32 (probe + 8));
        else
            snprintf (gltf_buf, sizeof gltf_buf, "glTF binary model, version %lu", bf_le32 (probe + 4));
        return gltf_buf;
    }
    if (n >= 8 && memcmp (probe, "EFI PART", 8) == 0) {
        static char gpt_buf[224];
        unsigned long rev = n >= 12 ? bf_le32 (probe + 8) : 0;
        unsigned long long alt = 0;
        if (n >= 40) {
            alt = bf_le32 (probe + 32);
            alt |= (unsigned long long) bf_le32 (probe + 36) << 32;
        }
        int used = snprintf (gpt_buf, sizeof gpt_buf,
                             "GPT data structure (nonstandard: at LBA 0), version %u.%u, disk size: %llu sectors (sector size unknown)",
                             (unsigned) (rev >> 16), (unsigned) (rev & 0xffff), alt + 1);
        if (n >= 72 && used > 0 && (size_t) used < sizeof gpt_buf) {
            char guid[BOS_UUID_TEXT];
            bos_guid_text (guid, probe + 56);
            snprintf (gpt_buf + used, sizeof gpt_buf - (size_t) used, ", GUID: %s", guid);
        }
        return gpt_buf;
    }
    if (n >= 4 && memcmp (probe, "PSID", 4) == 0) {
        static char psid_buf[80];
        if (n >= 6 && bf_be16 (probe + 4))
            snprintf (psid_buf, sizeof psid_buf, "PlaySID v2.2+ (AMIGA) sidtune w/ header v%u,",
                      bf_be16 (probe + 4));
        else
            snprintf (psid_buf, sizeof psid_buf, "PlaySID v2.2+ (AMIGA) sidtune");
        return psid_buf;
    }
    /* DDS: header size 124. Four bytes, or a sentence, are not a surface. */
    if (n >= 8 && memcmp (probe, "DDS ", 4) == 0 && bf_le32 (probe + 4) == 124)
        return "Microsoft DirectDraw Surface";
    /* SWF: a 3- or 4-byte file keeps the codec name. A longer file needs a
       version in 1..50 and a length that can hold the header. */
    if (n >= 3 && (memcmp (probe, "FWS", 3) == 0 || memcmp (probe, "CWS", 3) == 0 ||
                   memcmp (probe, "ZWS", 3) == 0)) {
        int flash = n == 3 || n == 4;
        if (!flash && n >= 8) {
            unsigned ver = probe[3];
            unsigned long len = bf_le32 (probe + 4);
            flash = ver >= 1 && ver <= 50 && len >= 8 && len <= 0x10000000UL;
        }
        if (flash) {
            if (probe[0] == 'C') return "Macromedia Flash data (compressed)";
            if (probe[0] == 'Z') return "Macromedia Flash data (lzma compressed)";
            return "Macromedia Flash data";
        }
    }

    for (size_t i = 0; i < BF_NSIGS; i++) {
        const bf_sig *s = &bf_table[i];
        if ((size_t) (s->offset + s->len) > n) continue;
        if (looks_text && bf_weak_sig (s->magic, s->len)) continue;
        if (memcmp (probe + s->offset, s->magic, (size_t) s->len) == 0)
            return s->desc;
    }

    /* animation: MPEG audio frame headers and AAC ADTS. The layer III v1
       rule names nothing for a free or bad bit rate. */
    if (n >= 2 && probe[0] == 0xff) {
        unsigned w = probe[1] & 0xfe;
        if (w == 0xfa ? n >= 3 && (probe[2] & 0xf0) && (probe[2] & 0xf0) != 0xf0
            : w == 0xfc || w == 0xf2 || w == 0xf4 || w == 0xf6 || w == 0xe2 || (probe[1] & 0xf6) == 0xf0)
            return "MPEG ADTS";
    }

    /* LZMA-alone (.lzma, xz --format=lzma), Magdir/compress: properties
       0x5d and a dictionary size whose low bytes are 0, then the 64-bit
       uncompressed size (all ones when streamed), and at offset 12 its top
       byte and the first byte of the range coder, which is always 0. */
    if (n >= 14 && probe[0] == 0x5d && probe[1] == 0 && probe[2] == 0) {
        unsigned int w = bf_le16 (probe + 12);
        if (w == 0xff || w == 0) {
            static char lzma_buf[80];
            unsigned long long size = 0;
            for (int i = 7; i >= 0; i--) size = size << 8 | probe[5 + i];
            if (size == ~0ULL) return "LZMA compressed data, streamed";
            snprintf (lzma_buf, sizeof lzma_buf, "LZMA compressed data, non-streamed, size %lld", (long long) size);
            return lzma_buf;
        }
    }

    size_t rem = 0;
    const unsigned char *trim = bf_skip_ws (probe, n, &rem);
    if (bf_starts_ci (trim, rem, "<!doctype html") ||
        bf_starts_ci (trim, rem, "<html"))
        return "HTML document";

    if (n == 0) return "empty";
    if (bf_is_text (probe, n)) {
        int u = bf_utf8_classify (probe, n);
        if (u == 0) return "ASCII text";
        if (u == 1) return "UTF-8 text";
        return "ISO-8859 text";  /* invalid UTF-8 high bytes — file(1)-style fallback */
    }
    return "data";
}

/* libmagic's text_chars classes: F never in text, T plain ASCII text,
   I ISO-8859 text, X non-ISO extended ASCII (0x80-0x9f, NEL is T). */
enum { BF_F, BF_T, BF_I, BF_X };

static int
bf_char_class (unsigned char c)
{
    if (c < 0x20) return (c >= 7 && c <= 13) || c == 27 ? BF_T : BF_F;
    if (c < 0x7f) return BF_T;
    if (c == 0x7f) return BF_F;
    if (c == 0x85) return BF_T;
    return c < 0xa0 ? BF_X : BF_I;
}

/* The encoding of a text buffer, as libmagic's file_encoding names it,
   with its line-terminator, long-line, escape and overstrike notes. */
typedef struct {
    const char *name;          /* "ASCII", "Unicode text, UTF-8", ... */
    const char *charset;       /* MIME charset */
    char notes[160];           /* ", with CRLF line terminators" ... */
} bf_text;

static int
bf_text_info (const unsigned char *p, size_t n, bf_text *t)
{
    size_t start = 0, unit = 1;
    int big = 0, is_utf8 = 0;
    if (n >= 4 && (!memcmp (p, "\xff\xfe\0\0", 4) || !memcmp (p, "\0\0\xfe\xff", 4))) {
        start = unit = 4;
        big = p[0] == 0;
        t->name = big ? "Unicode text, UTF-32, big-endian" : "Unicode text, UTF-32, little-endian";
        t->charset = big ? "utf-32be" : "utf-32le";
    } else if (n >= 2 && (bf_be16 (p) == 0xfeff || bf_le16 (p) == 0xfeff)) {
        start = unit = 2;
        big = p[0] == 0xfe;
        t->name = big ? "Unicode text, UTF-16, big-endian" : "Unicode text, UTF-16, little-endian";
        t->charset = big ? "utf-16be" : "utf-16le";
    }
    int ascii = 1, latin = 1, ext = 1, utf8 = 1, multibyte = 0;
    if (unit == 1) {
        for (size_t i = 0; i < n; i++) {
            int k = bf_char_class (p[i]);
            if (k != BF_T) ascii = 0;
            if (k == BF_F) latin = ext = 0;
            else if (k == BF_X) latin = 0;
        }
        /* UTF-8 as libmagic's looks_utf8: well-formed sequences (one cut off
           by the end of the buffer is accepted) and ASCII bytes that are text. */
        if (n > 3 && !memcmp (p, "\xef\xbb\xbf", 3)) start = 3;
        for (size_t i = start; utf8 && i < n; ) {
            unsigned char c = p[i];
            if (c < 0x80) {
                if (bf_char_class (c) != BF_T) utf8 = 0;
                i++;
                continue;
            }
            size_t need = (c & 0xe0) == 0xc0 ? 1 : (c & 0xf0) == 0xe0 ? 2 : (c & 0xf8) == 0xf0 ? 3 : 0;
            if (!need || c < 0xc2 || c > 0xf4) { utf8 = 0; break; }
            if (i + 1 < n) {
                unsigned char next = p[i + 1];
                if ((c == 0xe0 && next < 0xa0) || (c == 0xed && next >= 0xa0) ||
                    (c == 0xf0 && next < 0x90) || (c == 0xf4 && next >= 0x90)) {
                    utf8 = 0;
                    break;
                }
            }
            size_t k = 1;
            for (; k <= need && i + k < n; k++)
                if ((p[i + k] & 0xc0) != 0x80) { utf8 = 0; break; }
            if (!utf8 || k <= need) break;
            multibyte = 1;
            i += need + 1;
        }
        if (ascii && n > 4 && !memcmp (p, "+/v", 3) && strchr ("89+/", p[3])) {
            t->name = "Unicode text, UTF-7";
            t->charset = "utf-7";
            t->notes[0] = '\0';
            return 1;
        }
        if (ascii) { t->name = "ASCII"; t->charset = "us-ascii"; }
        else if (utf8 && start) { t->name = "Unicode text, UTF-8 (with BOM)"; t->charset = "utf-8"; is_utf8 = 1; }
        else if (utf8 && multibyte) { t->name = "Unicode text, UTF-8"; t->charset = "utf-8"; is_utf8 = 1; }
        else if (latin) { t->name = "ISO-8859"; t->charset = "iso-8859-1"; }
        else if (ext) { t->name = "Non-ISO extended-ASCII"; t->charset = "unknown-8bit"; }
        else return 0;
    }

    /* libmagic's ascmagic line scan, over characters (code points for
       Unicode text, bytes otherwise). */
    size_t n_crlf = 0, n_cr = 0, n_lf = 0, n_nel = 0, longest = 0, ci = 0;
    size_t last = (size_t) -1;
    int seen_cr = 0, escapes = 0, backspace = 0;
    for (size_t i = is_utf8 || unit > 1 ? start : 0; i + unit <= n; ci++) {
        unsigned long u = p[i];
        size_t len = unit;
        if (unit > 1) {
            u = unit == 4 ? (big ? bf_be32 (p + i) : bf_le32 (p + i))
                          : (big ? bf_be16 (p + i) : bf_le16 (p + i));
            if (u == 0xfffe || (u < 128 && bf_char_class ((unsigned char) u) != BF_T)) return 0;
            if (unit == 2) {
                if (u == 0xffff || (u >= 0xfdd0 && u <= 0xfdef) || (u >= 0xdc00 && u <= 0xdfff))
                    return 0;
                if (u >= 0xd800 && u <= 0xdbff && i + 4 <= n) {
                    unsigned low = big ? bf_be16 (p + i + 2) : bf_le16 (p + i + 2);
                    if (low < 0xdc00 || low > 0xdfff) return 0;
                    len = 4;
                }
            }
        } else if (is_utf8 && u >= 0x80) {
            if (i + ((u & 0xe0) == 0xc0 ? 2 : (u & 0xf0) == 0xe0 ? 3 : 4) > n) break;
            len = (u & 0xe0) == 0xc0 ? 2 : (u & 0xf0) == 0xe0 ? 3 : 4;
            u &= len == 2 ? 0x1f : len == 3 ? 0x0f : 0x07;
            for (size_t k = 1; k < len; k++) u = (u << 6) | (p[i + k] & 0x3f);
        }
        i += len;
        if (u == '\n') {
            if (seen_cr) n_crlf++; else n_lf++;
            last = ci;
        } else if (seen_cr)
            n_cr++;
        seen_cr = u == '\r';
        if (seen_cr) last = ci;
        if (u == 0x85) { n_nel++; last = ci; }
        if (ci > last + 300 && ci - last > longest) longest = ci - last;
        if (u == 033) escapes = 1;
        if (u == '\b') backspace = 1;
    }
    size_t cap = sizeof t->notes;
    t->notes[0] = '\0';
#define BF_NOTE(...) do { size_t used = strlen (t->notes); snprintf (t->notes + used, cap - used, __VA_ARGS__); } while (0)
    if (longest) BF_NOTE (", with very long lines (%zu)", longest);
    if ((!n_crlf && !n_cr && !n_nel && !n_lf) || n_crlf || n_cr || n_nel) {
        BF_NOTE (", with");
        if (!n_crlf && !n_cr && !n_nel && !n_lf) BF_NOTE (" no");
        else {
            if (n_crlf) BF_NOTE (" CRLF%s", n_cr || n_lf || n_nel ? "," : "");
            if (n_cr) BF_NOTE (" CR%s", n_lf || n_nel ? "," : "");
            if (n_lf) BF_NOTE (" LF%s", n_nel ? "," : "");
            if (n_nel) BF_NOTE (" NEL");
        }
        BF_NOTE (" line terminators");
    }
    if (escapes) BF_NOTE (", with escape sequences");
    if (backspace) BF_NOTE (", with overstriking");
#undef BF_NOTE
    return 1;
}

/* The result for one file: the description, MIME type and charset. */
typedef struct {
    char desc[2048];
    const char *mime;
    const char *charset;
    const char *zmime;      /* -z: the container's MIME type */
    char mode[32];          /* "setuid, setgid, sticky", those that are set */
    const char *mode_sep;   /* what file(1) puts between MODE and DESC */
} bf_result;

/* Output and decompression switches: -0, -F, -N, -z and -Z. */
static int bf_print0, bf_nopad, bf_uncompress, bf_preserve;
/* Text rendering and scan limits for the built-in rules. */
static int bf_raw, bf_no_buffer;
static size_t bf_regex = 8192, bf_encoding = 65536;
static size_t bf_bytes = BF_BYTES_MAX;
static const char *bf_sep = ":";
static int bf_excluded;

/* libmagic's JSON check (is_json.c): a full parse, lenient about a trailing
   comma; the top level must be an object or array. Values separated by
   whitespace make NDJSON. */
static const unsigned char *
bf_json_ws (const unsigned char *p, const unsigned char *e)
{
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    return p;
}

static int bf_json_value (const unsigned char **pp, const unsigned char *e, int lvl);

static int
bf_json_string (const unsigned char **pp, const unsigned char *e)
{
    const unsigned char *p = *pp;   /* just past the opening quote */
    while (p < e) {
        unsigned char c = *p++;
        if (c == '"') { *pp = p; return 1; }
        if (c == '\\') {
            if (p >= e) return 0;
            c = *p++;
            if (c == 'u') {
                for (int i = 0; i < 4; i++, p++)
                    if (p >= e || !isxdigit (*p)) return 0;
            } else if (!strchr ("\"\\/bfnrt", c)) return 0;
        }
    }
    return 0;
}

static int
bf_json_value (const unsigned char **pp, const unsigned char *e, int lvl)
{
    const unsigned char *p = bf_json_ws (*pp, e);
    if (p >= e || lvl > 500) return 0;
    if (*p == '"') {
        p++;
        if (!bf_json_string (&p, e)) return 0;
    } else if (*p == '[' || *p == '{') {
        int obj = *p++ == '{';
        for (;;) {
            p = bf_json_ws (p, e);
            if (p >= e) return 0;
            if (*p == (obj ? '}' : ']')) { p++; break; }
            if (obj) {
                if (*p++ != '"' || !bf_json_string (&p, e)) return 0;
                p = bf_json_ws (p, e);
                if (p >= e || *p++ != ':') return 0;
            }
            if (!bf_json_value (&p, e, lvl + 1)) return 0;
            if (p >= e) return 0;
            if (*p == ',') { p++; continue; }
            if (*p != (obj ? '}' : ']')) return 0;
            p++;
            break;
        }
    } else if (*p == '-' || isdigit (*p)) {
        if (*p == '-') p++;
        const unsigned char *d = p;
        while (p < e && isdigit (*p)) p++;
        if (p == d) return 0;
        if (p < e && *p == '.') {
            d = ++p;
            while (p < e && isdigit (*p)) p++;
            if (p == d) return 0;
        }
        if (p < e && (*p == 'e' || *p == 'E')) {
            p++;
            if (p < e && (*p == '+' || *p == '-')) p++;
            d = p;
            while (p < e && isdigit (*p)) p++;
            if (p == d) return 0;
        }
    } else {
        static const char *const lit[] = { "true", "false", "null" };
        size_t k;
        for (k = 0; k < 3; k++) {
            size_t l = strlen (lit[k]);
            if ((size_t) (e - p) >= l && !memcmp (p, lit[k], l)) { p += l; break; }
        }
        if (k == 3) return 0;
    }
    *pp = bf_json_ws (p, e);
    return 1;
}

/* 0 not JSON, 1 JSON, 2 newline-delimited JSON. */
static int
bf_json (const unsigned char *buf, size_t n)
{
    const unsigned char *p = bf_json_ws (buf, buf + n), *e = buf + n;
    int values = 0;
    while (p < e) {
        if (*p != '{' && *p != '[') return 0;
        if (!bf_json_value (&p, e, 0)) return 0;
        values++;
    }
    return values == 0 ? 0 : values == 1 ? 1 : 2;
}

/* libmagic's CSV check (is_csv.c): every line has the same number (at least
   two) of unquoted commas; decided at line 10, else needs two lines. */
static int
bf_csv (const unsigned char *p, size_t n)
{
    const unsigned char *e = p + n;
    size_t nf = 0, tf = 0, nl = 0;
    while (p < e) {
        unsigned char c = *p++;
        if (c == '"') {
            while (p < e) {
                if (*p++ == '"') {
                    if (p < e && *p == '"') { p++; continue; }
                    break;
                }
            }
        } else if (c == ',') nf++;
        else if (c == '\n') {
            nl++;
            if (!tf) {
                if (nf < 2) return 0;
                tf = nf;
            } else if (tf != nf) return 0;
            if (nl == 10) return 1;
            nf = 0;
        }
    }
    return tf >= 2 && nl >= 2;
}

/* Text soft magic: the rules file 5.46 (Magdir/c-lang, make, diff, troff,
   tex, sgml, gnu, mail.news, python, commands, msdos, audio, m4,
   javascript, fortran, lisp, assembler and subtitle)
   applies to text for C, C++, Objective-C, Java, makefiles, diffs, troff,
   TeX and LaTeX, SVG, gettext catalogues, mail and news, Python without
   "#!", PHP, DOS batch files, M3U playlists, m4 macro files, JavaScript,
   FORTRAN, Lisp, assembler, SubRip, WebVTT and BibTeX, tried in
   libmagic's strength order. libmagic runs them on the UTF-8 form
   of the text, before it names the encoding. */

/* search/RANGE: S starting at OFF .. OFF+RANGE. Returns the offset just
   past the match, or (size_t) -1. */
static size_t
bf_tm_search (const unsigned char *b, size_t n, size_t off, size_t range, const char *s)
{
    size_t sl = strlen (s), lim;
    if (off > n) return (size_t) -1;
    lim = range + sl;
    if (n - off < lim) lim = n - off;
    for (size_t i = 0; i + sl <= lim; i++)
        if (memcmp (b + off + i, s, sl) == 0)
            return off + i + sl;
    return (size_t) -1;
}

/* regex[/LINESl] at OFF, as libmagic's mcopy and magiccheck run it: at most
   regex_max (8192) bytes or LINES lines, the region's last byte dropped,
   REG_EXTENDED | REG_NEWLINE in the C locale. Returns 1 and sets *END to the
   offset just past the match. */
enum { BF_TM_REGIONS = 64 };
static regex_t bf_tm_rx[BF_TM_REGIONS];
static signed char bf_tm_rx_state[BF_TM_REGIONS];   /* 0 new, 1 ok, -1 bad */

/* regex/BYTES (no "l"): the region is BYTES long instead of LINES lines. */
static int
bf_tm_regex_n (const unsigned char *b, size_t n, size_t off, size_t lines, size_t bytes,
               int id, const char *pat, size_t *end)
{
    if (off > n || id < 0 || id >= BF_TM_REGIONS || !pat) return 0;
    size_t bytecnt = lines ? lines * 80 : bytes;
    if (bytecnt == 0 || bytecnt > n - off) bytecnt = n - off;
    if (bytecnt > bf_regex) bytecnt = bf_regex;
    const unsigned char *buf = b + off, *e = buf + bytecnt, *last = e, *p = buf;
    size_t left = lines;
    for (; left && p < e; left--, p++) {
        const unsigned char *c = p;
        const unsigned char *q = memchr (c, '\n', (size_t) (e - c));
        if (!q) q = memchr (c, '\r', (size_t) (e - c));
        if (!q) break;
        p = q;
        if (p < e - 1 && p[0] == '\r' && p[1] == '\n') p++;
        if (p < e - 1 && p[0] == '\n') p++;
        last = p;
    }
    if (left) last = e;
    size_t slen = (size_t) (last - buf);
    char *copy = malloc (slen ? slen : 1);
    if (!copy) return 0;
    if (slen) { memcpy (copy, buf, slen); copy[slen - 1] = '\0'; }
    else copy[0] = '\0';

    locale_t cl = newlocale (LC_CTYPE_MASK, "C", (locale_t) 0);
    locale_t old = cl ? uselocale (cl) : (locale_t) 0;
    int rc = REG_NOMATCH;
    regmatch_t pm;
    if (!bf_tm_rx_state[id])
        bf_tm_rx_state[id] = regcomp (&bf_tm_rx[id], pat, REG_EXTENDED | REG_NEWLINE) == 0 ? 1 : -1;
    if (bf_tm_rx_state[id] == 1)
        rc = regexec (&bf_tm_rx[id], copy, 1, &pm, 0);
    if (cl) { uselocale (old); freelocale (cl); }
    free (copy);
    if (rc != 0) return 0;
    if (end) *end = off + (size_t) pm.rm_eo;
    return 1;
}

static int
bf_tm_regex (const unsigned char *b, size_t n, size_t off, size_t lines,
             int id, const char *pat, size_t *end)
{
    return bf_tm_regex_n (b, n, off, lines, 0, id, pat, end);
}

/* A search/8192 for WORD, then REGEX over the start of the buffer. */
static int
bf_tm_rule (const unsigned char *b, size_t n, const char *word, int id, const char *rx, size_t *end)
{
    return bf_tm_search (b, n, 0, 8192, word) != (size_t) -1 && bf_tm_regex (b, n, 0, 0, id, rx, end);
}

/* "string x" with %s: at most 127 bytes, cut at CR or LF, printed with
   file_printable's octal escapes unless -r. Returns the string's length. */
static size_t
bf_tm_line (const unsigned char *b, size_t n, size_t off, char *out, size_t cap)
{
    size_t len = 0, o = 0;
    while (off + len < n && len < 127 && b[off + len] && b[off + len] != '\r' && b[off + len] != '\n')
        len++;
    for (size_t i = 0; i < len && o + 1 < cap; i++) {
        unsigned char c = b[off + i];
        if (bf_raw || (c >= 0x20 && c < 0x7f)) out[o++] = (char) c;
        else if (o + 4 < cap) {
            snprintf (out + o, cap - o, "\\%03o", c);
            o += 4;
        } else break;
    }
    out[o] = '\0';
    return len;
}

/* "string S" at offset 0. */
static int
bf_tm_at (const unsigned char *b, size_t n, const char *s)
{
    size_t sl = strlen (s);
    return n >= sl && memcmp (b, s, sl) == 0;
}

/* "string/c S" at offset 0: a lowercase letter in S matches either case. */
static int
bf_tm_at_ci (const unsigned char *b, size_t n, const char *s)
{
    size_t sl = strlen (s);
    if (n < sl) return 0;
    for (size_t i = 0; i < sl; i++)
        if (b[i] != (unsigned char) s[i] && !(s[i] >= 'a' && s[i] <= 'z' && b[i] == (unsigned char) (s[i] - 'a' + 'A')))
            return 0;
    return 1;
}

/* file_strncmp with a lowercase letter in S matching either case and a
   blank in S matching one or more white-space characters (/cW): S against
   P, which has AVAIL bytes. */
static int
bf_tm_cmp_cw (const unsigned char *p, size_t avail, const char *s)
{
    const unsigned char *a = (const unsigned char *) s, *e = p + avail;
#define BF_SP(c) ((c) == ' ' || ((c) >= '\t' && (c) <= '\r'))
    for (size_t len = strlen (s); len > 0; len--) {
        if (p >= e) return 0;
        if (*a >= 'a' && *a <= 'z') {
            unsigned char c = *p++;
            if ((c >= 'A' && c <= 'Z' ? c + 32 : c) != *a++) return 0;
        } else if (BF_SP (*a)) {
            a++;
            if (!BF_SP (*p)) return 0;
            p++;
            if (!BF_SP (*a))
                while (p < e && BF_SP (*p)) p++;
        } else if (*p++ != *a++) return 0;
    }
#undef BF_SP
    return 1;
}

/* "string/cW S" at OFF. libmagic compares a copy of at most 128 bytes. */
static int
bf_tm_at_cw (const unsigned char *b, size_t n, size_t off, const char *s)
{
    if (off >= n) return 0;
    return bf_tm_cmp_cw (b + off, n - off < 128 ? n - off : 128, s);
}

/* "search/RANGE/cW S" from OFF: the offset of the match, or (size_t) -1.
   A search with flags starts a match before OFF + RANGE. */
static size_t
bf_tm_search_cw (const unsigned char *b, size_t n, size_t off, size_t range, const char *s)
{
    size_t sl = strlen (s);
    for (size_t i = 0; off <= n && i < range && sl + i <= n - off; i++)
        if (bf_tm_cmp_cw (b + off + i, n - off - i, s))
            return off + i;
    return (size_t) -1;
}

/* sgml: after an XML declaration, a sitemap, PEF or OpenStreetMap root
   element, or an XHTML doctype or html element with a namespace, each
   named in turn. This rule (strength 211) comes after the SVG one (221)
   and before the generic XML one (210). */
static const char *
bf_tm_xml_doc (const unsigned char *b, size_t n, char *out, size_t cap, const char **mime)
{
    static const struct { const char *s, *desc, *mime; } roots[] = {
        { "<urlset", "XML Sitemap document text", "application/xml-sitemap" },
        { "<pef", "Portable Embosser Format", "application/x-pef+xml" },
        { "<osm", "OpenStreetMap XML data", NULL },
    };
    static const char *const xhtml[] = { "<!doctype html", "<html xmlns=" };
    size_t used = 0;
    if (!bf_tm_at (b, n, "<?xml version=")) return NULL;
    out[0] = '\0';
    *mime = NULL;
#define BF_XD(...) (used += (size_t) snprintf (out + used, used < cap ? cap - used : 0, __VA_ARGS__), \
                    used = used < cap ? used : cap)
    if (bf_tm_regex (b, n, 14, 0, 28, "['\" \t]*[0-9.]+['\" \t]*", NULL))
        for (size_t k = 0; k < sizeof roots / sizeof roots[0]; k++)
            if (bf_tm_search (b, n, 19, 4096, roots[k].s) != (size_t) -1) {
                BF_XD ("%s%s", used ? " " : "", roots[k].desc);
                if (!*mime) *mime = roots[k].mime;
            }
    for (size_t k = 0; k < sizeof xhtml / sizeof xhtml[0]; k++)
        if (bf_tm_search_cw (b, n, 19, 4096, xhtml[k]) != (size_t) -1) {
            BF_XD ("%sXHTML document text", used ? " " : "");
            if (n > 15 && b[15]) {
                char v[512];
                bf_tm_line (b, n, 15, v, sizeof v);
                BF_XD (" (version %.3s)", v);
            }
            if (!*mime) *mime = "application/xhtml+xml";
        }
#undef BF_XD
    if (!used) return NULL;
    if (!*mime) *mime = "text/plain";
    return out;
}

/* sgml's rules for an XML declaration that outrank the generic XML rule:
   a version, then an <svg element within 4096 bytes (strength 221), then
   bf_tm_xml_doc's (211). */
static const char *
bf_tm_xml_decl (const unsigned char *b, size_t n, char *out, size_t cap, const char **mime)
{
    if (bf_tm_at (b, n, "<?xml version=") &&
        bf_tm_regex (b, n, 14, 0, 28, "['\" \t]*[0-9.]+['\" \t]*", NULL) &&
        bf_tm_search (b, n, 19, 4096, "<svg") != (size_t) -1) {
        *mime = "image/svg+xml";
        return snprintf (out, cap, "SVG Scalable Vector Graphics image"), out;
    }
    return bf_tm_xml_doc (b, n, out, cap, mime);
}

/* mail.news: the string/t rules at offset 0, strongest first, with the
   strength libmagic gives each. */
static const struct { const char *s; int strength, ci; const char *desc, *mime; } bf_tm_mail[] = {
    { "Relay-Version:", 170, 0, "old news text", "message/rfc822" },
    { "delivered-to:", 160, 1, "SMTP mail text", "message/rfc822" },
    { "MIME-Version:", 160, 0, "MIME entity text", "text/plain" },
    { "return-path:", 150, 1, "SMTP mail text", "message/rfc822" },
    { "Forward to", 130, 0, "mail forwarding text", "message/rfc822" },
    { "Received:", 120, 0, "RFC 822 mail text", "message/rfc822" },
    { "N#! rnews", 120, 0, "mailed, batched news text", "message/rfc822" },
    { "Subject:", 110, 0, "news or mail text", "message/rfc822" },
    { "#! rnews", 110, 0, "batched news text", "message/rfc822" },
    { "Pipe to", 100, 0, "mail piping text", "message/rfc822" },
    { "Article", 100, 0, "saved news text", "message/news" },
    { "Path:", 80, 0, "news text", "message/news" },
    { "Xref:", 80, 0, "news text", "message/news" },
    { "From:", 80, 0, "news or mail text", "message/rfc822" },
    { "Date:", 80, 0, "news or mail text", "message/rfc822" },
    { "Cc:", 60, 0, "news or mail text", "message/rfc822" },
    { "To:", 60, 0, "news or mail text", "message/rfc822" },
};

/* The first mail.news rule of strength MIN or more that matches B, if it
   was not already tried (strength below MAX). */
static const char *
bf_tm_mail_rule (const unsigned char *b, size_t n, int min, int max, const char **mime)
{
    for (size_t k = 0; k < sizeof bf_tm_mail / sizeof bf_tm_mail[0]; k++) {
        if (bf_tm_mail[k].strength >= max || bf_tm_mail[k].strength < min) continue;
        if (bf_tm_mail[k].ci ? bf_tm_at_ci (b, n, bf_tm_mail[k].s) : bf_tm_at (b, n, bf_tm_mail[k].s)) {
            *mime = bf_tm_mail[k].mime;
            return bf_tm_mail[k].desc;
        }
    }
    return NULL;
}

/* "search/RANGE S" from 0, as a yes or no. */
#define BF_TM_HAS(b, n, range, s) (bf_tm_search ((b), (n), 0, (range), (s)) != (size_t) -1)

/* c-lang's "char *x;" style declaration rule for type T. */
#define BF_TM_CDECL(t) "^[[:space:]]*" t "( \\*|\\*)(.+)(=.*)?;[[:space:]]*$"

/* javascript: the "JavaScript source" rules (search and regex at 0, no
   range, strength raised by 20) with a strength from MIN up to MAX, in
   libmagic's order. */
static const struct { int strength, id; const char *rx, *s; } bf_tm_js_rules[] = {
    { 102, 41, "^export (function|class|default|const|var|let|async) ", NULL },
    { 74, 40, "^(const|var|let).*=.*require\\(", NULL },
    { 71, 43, "^(import|export).* from ", NULL },
    { 70, 39, "module(\\.|\\[[\"'])exports.*=", NULL },
    { 69, 44, "^(import|export) [\"']\\./", NULL },
    { 68, 42, "\\((async )?function[( ]", NULL },
    { 62, -1, NULL, "'use strict'" },
    { 62, -1, NULL, "\"use strict\"" },
    { 59, 45, "typeof.*[!=]==", NULL },
};

static const char *
bf_tm_js (const unsigned char *b, size_t n, int min, int max, char *out, size_t cap, const char **mime)
{
    for (size_t k = 0; k < sizeof bf_tm_js_rules / sizeof bf_tm_js_rules[0]; k++) {
        if (bf_tm_js_rules[k].strength < min || bf_tm_js_rules[k].strength >= max) continue;
        if (bf_tm_js_rules[k].s ? bf_tm_search (b, n, 0, n, bf_tm_js_rules[k].s) != (size_t) -1
                                : bf_tm_regex (b, n, 0, 0, bf_tm_js_rules[k].id, bf_tm_js_rules[k].rx, NULL)) {
            *mime = "application/javascript";
            return snprintf (out, cap, "JavaScript source"), out;
        }
    }
    return NULL;
}

/* HTML that the curated table found: an HTML rule of strength 90 ("<html>"
   at offset 0, any case) loses to the JavaScript "export" rule. Without
   it, the HTML rules are searches: "<script>", "<script " and "<a href="
   (strength 68) lose to the JavaScript rules down to strength 69, the
   others (67 and below) to those down to 68. A doctype at offset 0
   (strength 170) beats them all. */
static const char *
bf_tm_js_html (const unsigned char *b, size_t n, char *out, size_t cap, const char **mime)
{
    if (bf_tm_at_cw (b, n, 0, "<!doctype html")) return NULL;
    int min = bf_tm_at_ci (b, n, "<html>") ? 91
            : bf_tm_search_cw (b, n, 0, 4096, "<script>") != (size_t) -1 ||
              bf_tm_search_cw (b, n, 0, 4096, "<script ") != (size_t) -1 ||
              bf_tm_search_cw (b, n, 0, 4096, "<a href=") != (size_t) -1 ? 69 : 68;
    return bf_tm_js (b, n, min, 1000, out, cap, mime);
}

/* bibtex (tex): "search/1/c @TYPE{" at 0, by strength. */
static const struct { int strength; const char *s; } bf_tm_bib[] = {
    { 45, "@inproceedings{" }, { 44, "@incollection{" }, { 43, "@unpublished{" },
    { 42, "@techreport{" }, { 41, "@phdthesis{" }, { 40, "@preamble{" }, { 39, "@article{" },
    { 38, "@manual{" }, { 38, "@inbook{" }, { 36, "@misc{" }, { 36, "@book{" },
};

static const char *
bf_tm_bibtex (const unsigned char *b, size_t n, int strength, char *out, size_t cap, const char **mime)
{
    for (size_t k = 0; k < sizeof bf_tm_bib / sizeof bf_tm_bib[0]; k++)
        if (bf_tm_bib[k].strength == strength && bf_tm_search_cw (b, n, 0, 1, bf_tm_bib[k].s) != (size_t) -1) {
            *mime = "text/plain";
            return snprintf (out, cap, "BibTeX text file"), out;
        }
    return NULL;
}

/* lisp: "search/4096 (WORD " for WORD. */
static const char *
bf_tm_lisp (const unsigned char *b, size_t n, const char *word, char *out, size_t cap, const char **mime)
{
    if (bf_tm_search (b, n, 0, 4096, word) == (size_t) -1) return NULL;
    *mime = "text/x-lisp";
    return snprintf (out, cap, "Lisp/Scheme program text"), out;
}

/* assembler: a line starting with up to 50 blanks and DIRECTIVE. */
static const char *
bf_tm_asm (const unsigned char *b, size_t n, int id, const char *rx, char *out, size_t cap, const char **mime)
{
    if (!bf_tm_regex (b, n, 0, 0, id, rx, NULL)) return NULL;
    *mime = "text/x-asm";
    return snprintf (out, cap, "assembler source text"), out;
}

/* The description (still ending in " text" where the magic's does) and the
   MIME type for B, or NULL. */
static const char *
bf_text_magic (const unsigned char *b, size_t n, char *out, size_t cap, const char **mime)
{
    size_t e = 0, e2;
    const char *d;
    static const char py[] = "Python script text executable";
    static const struct { const char *word, *rx; } cxx[] = {
        { "using", "^using[[:space:]]+(namespace )?std(::)?[[:alpha:]]*[[:space:]]*;" },
        { "protected", "^[[:space:]]*protected:" },
        { "namespace", "^namespace[[:space:]]+[_[:alpha:]]{1,30}[[:space:]]*\\{" },
        { "template", "^[[:space:]]*template[[:space:]]*<.*>[[:space:]]*$" },
        { "virtual", "^[[:space:]]*virtual[[:space:]]+.*[};][[:space:]]*$" },
        { "private", "^[[:space:]]*private:" },
        { "public", "^[[:space:]]*public:" },
    };

    /* sgml's XML declaration rules, strengths 221 and 211: text with a
       UTF-8 BOM gets here. */
    if ((d = bf_tm_xml_decl (b, n, out, cap, mime)))
        return d;
    if ((d = bf_tm_mail_rule (b, n, 140, 1000, mime)))
        return snprintf (out, cap, "%s", d), out;
    if (bf_tm_rule (b, n, "package", 59,
                    "^package[[:space:]]+[0-9A-Za-z_:]+[[:space:]]*([[:space:]]v?[0-9][0-9.]*)?[[:space:]]*;", NULL)) {
        *mime = "text/plain";
        return snprintf (out, cap, "Perl5 module source text"), out;
    }
    /* gnu: "\nmsgid", then "\nmsgstr" within 1024 bytes of it. */
    if ((e = bf_tm_search (b, n, 0, 1024, "\nmsgid")) != (size_t) -1 &&
        bf_tm_search (b, n, e, 1024, "\nmsgstr") != (size_t) -1) {
        *mime = "text/x-po";
        return snprintf (out, cap, "GNU gettext message catalogue text"), out;
    }
    /* Unified diff: "--- ", "+++ ", then "@@ -" starting the next line. */
    if (bf_tm_search (b, n, 0, 11054, "--- ") != (size_t) -1 &&
        (e = bf_tm_search (b, n, 0, 11084, "+++ ")) != (size_t) -1 &&
        (e = bf_tm_search (b, n, e, 1024, "\n")) != (size_t) -1 &&
        bf_tm_search (b, n, e, 2, "@@ -") != (size_t) -1) {
        *mime = "text/x-diff";
        if (n >= 4 && !memcmp (b, "--- ", 4)) {
            snprintf (out, cap, "unified diff output text");
            return out;
        }
        static const char *const nth[] = { "1st", "2nd", "3rd" };
        char line[512];
        size_t used, off = 0;
        snprintf (out, cap, "unified diff output text");
        for (int k = 0; k < 3; k++) {
            size_t len = 0;
            line[0] = '\0';
            if (off < n) len = bf_tm_line (b, n, off, line, sizeof line);
            used = strlen (out);
            snprintf (out + used, cap - used, ", %s line \"%s\"", nth[k], line);
            off += len + 1;
        }
        return out;
    }
    if ((d = bf_tm_mail_rule (b, n, 102, 140, mime)))
        return snprintf (out, cap, "%s", d), out;
    if ((d = bf_tm_js (b, n, 102, 1000, out, cap, mime)))
        return d;
    if ((d = bf_tm_mail_rule (b, n, 91, 102, mime)))
        return snprintf (out, cap, "%s", d), out;
    /* subtitle: "WEBVTT", then a cue time within 255 bytes, strength 91. */
    if (bf_tm_at (b, n, "WEBVTT") &&
        bf_tm_regex_n (b, n, 6, 0, 255, 54, "[0-9]{2}:[0-9]{2}\\.[0-9]{3} -->", NULL)) {
        *mime = "text/vtt";
        return snprintf (out, cap, "WebVTT subtitles"), out;
    }
    if ((d = bf_tm_mail_rule (b, n, 61, 91, mime)))
        return snprintf (out, cap, "%s", d), out;
    if ((d = bf_tm_js (b, n, 72, 102, out, cap, mime)))
        return d;
    /* The C++ rules from "using" to "namespace" are stronger than a PHP
       start tag and an SVG root element at offset 0; "template" and below
       are weaker. commands: "search/1/c =<?php" looks at offset 0 only.
       The JavaScript rules of strength 71 to 68 sit among them. */
    for (size_t k = 0; k < sizeof cxx / sizeof cxx[0]; k++) {
        if (k == 1 && (d = bf_tm_js (b, n, 71, 72, out, cap, mime)))
            return d;
        if (k == 3 && bf_tm_at_ci (b, n, "<?php")) {
            *mime = "text/x-php";
            return snprintf (out, cap, "PHP script text"), out;
        }
        if (k == 3 && (d = bf_tm_js (b, n, 70, 71, out, cap, mime)))
            return d;
        if (k == 4 && (d = bf_tm_js (b, n, 69, 70, out, cap, mime)))
            return d;
        if (k == 6 && (d = bf_tm_js (b, n, 68, 69, out, cap, mime)))
            return d;
        if (k == 3 && bf_tm_at (b, n, "<svg")) {
            *mime = "image/svg+xml";
            return snprintf (out, cap, "SVG Scalable Vector Graphics image"), out;
        }
        if (bf_tm_rule (b, n, cxx[k].word, (int) k, cxx[k].rx, NULL)) {
            *mime = "text/x-c++";
            return snprintf (out, cap, "C++ source text"), out;
        }
    }
    if (bf_tm_rule (b, n, "#import", 7, "^#import[[:space:]]+[\"<]", NULL)) {
        *mime = "text/x-objective-c";
        return snprintf (out, cap, "Objective-C source text"), out;
    }
    if ((d = bf_tm_js (b, n, 60, 68, out, cap, mime)))
        return d;
    *mime = "text/x-tex";
    if (BF_TM_HAS (b, n, 4096, "\\documentstyle"))
        return snprintf (out, cap, "LaTeX document text"), out;
    /* tex: a BibTeX standard style, strength 61. */
    if (BF_TM_HAS (b, n, 1, "% BibTeX standard bibliography ")) {
        *mime = "text/plain";
        return snprintf (out, cap, "BibTeX standard bibliography style text file"), out;
    }
    if ((d = bf_tm_mail_rule (b, n, 0, 61, mime)))
        return snprintf (out, cap, "%s", d), out;
    /* python: '"""' at offset 0 has no MIME type of its own. */
    if (bf_tm_at (b, n, "\"\"\"")) {
        *mime = "text/plain";
        return snprintf (out, cap, "%s", py), out;
    }
    if ((d = bf_tm_js (b, n, 0, 60, out, cap, mime)))
        return d;
    *mime = "text/x-tex";
    if (BF_TM_HAS (b, n, 4096, "\\documentclass"))
        return snprintf (out, cap, "LaTeX 2e document text"), out;
    if (BF_TM_HAS (b, n, 4096, "\\contentsline"))
        return snprintf (out, cap, "LaTeX table of contents"), out;
    *mime = "text/x-script.python";
    /* def __init__ ... self; if __name__ ... '__main__'. */
    if ((e = bf_tm_search (b, n, 0, 4096, "def __init__")) != (size_t) -1 &&
        bf_tm_search (b, n, e, 64, "self") != (size_t) -1)
        return snprintf (out, cap, "%s", py), out;
    /* Only the double-quoted '"__main__"' line carries a MIME type. */
    if ((e = bf_tm_search (b, n, 0, 4096, "if __name__")) != (size_t) -1) {
        if (bf_tm_search (b, n, e, 64, "'__main__'") != (size_t) -1) {
            *mime = "text/plain";
            return snprintf (out, cap, "%s", py), out;
        }
        if (bf_tm_search (b, n, e, 64, "\"__main__\"") != (size_t) -1)
            return snprintf (out, cap, "%s", py), out;
    }
    *mime = "text/x-tex";
    if (BF_TM_HAS (b, n, 4096, "\\section") || BF_TM_HAS (b, n, 4096, "\\chapter"))
        return snprintf (out, cap, "LaTeX document text"), out;
    if (bf_tm_rule (b, n, "class", 32, "^class [_[:alpha:]]+(\\(.*\\))?( )*:([ \t]+pass)?$", NULL)) {
        *mime = "text/x-script.python";
        return snprintf (out, cap, "%s", py), out;
    }
    if (BF_TM_HAS (b, n, 4096, "\\setlength"))
        return snprintf (out, cap, "LaTeX document text"), out;
    /* m4: an AC_DEFUN([ line, strength 54. */
    if (bf_tm_rule (b, n, "AC_DEFUN", 37, "^AC_DEFUN\\(\\[", NULL)) {
        *mime = "text/x-m4";
        return snprintf (out, cap, "M4 macro processor script text"), out;
    }
    *mime = NULL;
    if (bf_tm_rule (b, n, "#include", 8, "^#include", NULL)) {
        int cxx_class = bf_tm_regex (b, n, 0, 0, 9, "^class[[:space:]]+", &e)
                        && bf_tm_regex (b, n, e, 0, 10, "\\{[.*]\\}(;)?$", NULL);
        *mime = "text/x-c";
        return snprintf (out, cap, "C%s source text", cxx_class ? "++" : ""), out;
    }
    /* python: "def name(args):" and "try:" with "except ...:" or "finally:". */
    *mime = "text/x-script.python";
    if (bf_tm_rule (b, n, "def ", 33, "^[[:space:]]{0,50}def {1,50}[_a-zA-Z]{1,100}", &e) &&
        bf_tm_regex (b, n, e, 0, 34, "\\(([[:alpha:]*_, ]){0,255}\\):$", NULL))
        return snprintf (out, cap, "%s", py), out;
    if ((e = bf_tm_search (b, n, 0, 4096, "try:")) != (size_t) -1 &&
        (bf_tm_regex (b, n, e, 0, 31, "^[[:space:]]*except.*:$", NULL) ||
         bf_tm_search (b, n, e, 4096, "finally:") != (size_t) -1))
        return snprintf (out, cap, "%s", py), out;
    *mime = NULL;
    if (bf_tm_rule (b, n, "class", 11,
                    "^[[:space:]]*class[[:space:]]+[[:digit:][:alpha:]:_]+[[:space:]]*\\{(.*[\n]*)*\\}(;)?$", NULL)) {
        *mime = "text/x-c++";
        return snprintf (out, cap, "C++ source text"), out;
    }
    /* tex: a BibTeX style with the full header, strength 54. */
    if (bf_tm_search (b, n, 73, 1, "%%%  @BibTeX-style-file{") != (size_t) -1) {
        *mime = "text/plain";
        return snprintf (out, cap, "BibTeX style text file (with full header)"), out;
    }
    if (bf_tm_search (b, n, 0, 1, "Common subdirectories: ") != (size_t) -1) {
        *mime = "text/x-diff";
        return snprintf (out, cap, "diff output text"), out;
    }
    if (bf_tm_regex (b, n, 0, 100, 12, "^(CFLAGS|VPATH|LDFLAGS|all:|\\.PRECIOUS)", NULL)) {
        *mime = "text/x-makefile";
        return snprintf (out, cap, "makefile script text"), out;
    }
    /* python: "from x import y" or "import x as y". */
    if (BF_TM_HAS (b, n, 8192, "import") &&
        (bf_tm_regex (b, n, 0, 0, 29, "^from[ \t]+([A-Za-z0-9_]|\\.)+[ \t]+import.*$", NULL) ||
         bf_tm_regex (b, n, 0, 0, 30, "^import [_[:alpha:]]+ as [[:alpha:]][[:space:]]*$", NULL))) {
        *mime = "text/x-script.python";
        return snprintf (out, cap, "%s", py), out;
    }
    /* troff and tex, strengths 52 down to 44. */
    *mime = "text/troff";
    if (BF_TM_HAS (b, n, 1, "\\\""))
        return snprintf (out, cap, "troff or preprocessor input text"), out;
    if ((d = bf_tm_lisp (b, n, "(custom-set-variables ", out, cap, mime)))
        return d;
    *mime = "text/x-tex";
    if (BF_TM_HAS (b, n, 4096, "\\relax"))
        return snprintf (out, cap, "LaTeX auxiliary file"), out;
    if (BF_TM_HAS (b, n, 4096, "\\input"))
        return snprintf (out, cap, "TeX document text"), out;
    if (BF_TM_HAS (b, n, 4096, "\\begin"))
        return snprintf (out, cap, "LaTeX document text"), out;
    *mime = "text/troff";
    if (bf_tm_regex (b, n, 0, 20, 26, "^\\.[A-Za-z][A-Za-z0-9]$", NULL) ||
        BF_TM_HAS (b, n, 1, ".\\\"") || BF_TM_HAS (b, n, 1, "'\\\"") ||
        bf_tm_regex (b, n, 0, 20, 27, "^\\.[A-Za-z][A-Za-z0-9][ \t]", NULL) ||
        BF_TM_HAS (b, n, 1, "'.\\\""))
        return snprintf (out, cap, "troff or preprocessor input text"), out;
    *mime = "text/plain";
    if (BF_TM_HAS (b, n, 1, "This is METAFONT,"))
        return snprintf (out, cap, "METAFONT transcript text"), out;
    if (BF_TM_HAS (b, n, 1, "This is Info file")) {
        *mime = "text/x-info";
        return snprintf (out, cap, "GNU Info text"), out;
    }
    if ((d = bf_tm_bibtex (b, n, 45, out, cap, mime)))
        return d;
    /* subtitle: a SubRip cue 1 within 20 bytes, strength 44. */
    if (bf_tm_regex_n (b, n, 0, 0, 20, 53, "^1[\r\n]+0[01]:[0-9]{2}:[0-9]{2},[0-9]{3} -->", NULL)) {
        *mime = "application/x-subrip";
        return snprintf (out, cap, "SubRip"), out;
    }
    if ((d = bf_tm_bibtex (b, n, 44, out, cap, mime)))
        return d;
    *mime = "text/plain";
    if (BF_TM_HAS (b, n, 4096, "\\glossaryentry"))
        return snprintf (out, cap, "LaTeX raw glossary"), out;
    if ((e = bf_tm_search (b, n, 0, 1, "*** ")) != (size_t) -1 &&
        bf_tm_search (b, n, e, 1024, "\n--- ") != (size_t) -1) {
        *mime = "text/x-diff";
        return snprintf (out, cap, "context diff output text"), out;
    }
    if ((d = bf_tm_bibtex (b, n, 43, out, cap, mime)))
        return d;
    if (BF_TM_HAS (b, n, 4096, "% -*-latex-*-")) {
        *mime = "text/x-tex";
        return snprintf (out, cap, "LaTeX document text"), out;
    }
    if (bf_tm_regex (b, n, 0, 100, 13, "^\\.(BEGIN|endif|include)", NULL)) {
        *mime = "text/x-makefile";
        return snprintf (out, cap, "BSD makefile script text"), out;
    }
    if ((d = bf_tm_bibtex (b, n, 42, out, cap, mime)))
        return d;
    *mime = "text/plain";
    if (BF_TM_HAS (b, n, 1, "This is TeX,"))
        return snprintf (out, cap, "TeX transcript text"), out;
    if ((d = bf_tm_bibtex (b, n, 41, out, cap, mime)))
        return d;
    *mime = "text/plain";
    if (BF_TM_HAS (b, n, 4096, "\\indexentry"))
        return snprintf (out, cap, "LaTeX raw index file"), out;
    *mime = "text/x-c";
    if (bf_tm_rule (b, n, "union", 14, "^union[[:space:]]+", NULL))
        return snprintf (out, cap, "C source text"), out;
    if ((e = bf_tm_search (b, n, 0, 8192, "main(")) != (size_t) -1) {
        if (bf_tm_search (b, n, e, 64, "String") != (size_t) -1) {
            *mime = "text/x-java";
            return snprintf (out, cap, "Java source text"), out;
        }
        if (bf_tm_regex (b, n, e, 0, 15, "\\)[[:space:]]*\\{", NULL))
            return snprintf (out, cap, "C source text"), out;
    }
    if (bf_tm_rule (b, n, "float", 16, BF_TM_CDECL ("float"), NULL) ||
        (bf_tm_search (b, n, 0, 8192, "endif") != (size_t) -1 &&
         bf_tm_regex (b, n, 0, 0, 17, "^#[[:space:]]*(if|ifn)def", &e2) &&
         bf_tm_regex (b, n, e2, 0, 18, "^#[[:space:]]*endif$", NULL)))
        return snprintf (out, cap, "C source text"), out;
    /* msdos: "@" then "echo off", "rem" or "set " (string/cW at 1),
       strength 41. */
    if (bf_tm_at (b, n, "@") &&
        (bf_tm_at_cw (b, n, 1, " echo off") || bf_tm_at_cw (b, n, 1, "echo off") ||
         bf_tm_at_cw (b, n, 1, "rem") || bf_tm_at_cw (b, n, 1, "set "))) {
        *mime = "text/x-msdos-batch";
        return snprintf (out, cap, "DOS batch file text"), out;
    }
    /* Strength 40: BibTeX, Lisp and the BibTeX full header at 73. */
    if ((d = bf_tm_bibtex (b, n, 40, out, cap, mime)))
        return d;
    if (BF_TM_HAS (b, n, 1, "% BibTeX `")) {
        *mime = "text/plain";
        return snprintf (out, cap, "BibTeX custom bibliography style text file"), out;
    }
    if ((d = bf_tm_lisp (b, n, "(defparam ", out, cap, mime)) ||
        (d = bf_tm_lisp (b, n, "(autoload ", out, cap, mime)))
        return d;
    if (bf_tm_search (b, n, 73, 1, "%%%  ") != (size_t) -1) {
        *mime = "text/plain";
        return snprintf (out, cap, "BibTeX-file{ BibTex text file (with full header)"), out;
    }
    if (bf_tm_search (b, n, 0, 1, "diff ") != (size_t) -1) {
        *mime = "text/x-diff";
        return snprintf (out, cap, "diff output text"), out;
    }
    /* m4: a "dnl " line, strength 40. */
    if (bf_tm_rule (b, n, "dnl", 38, "^dnl ", NULL)) {
        *mime = "text/x-m4";
        return snprintf (out, cap, "M4 macro processor script text"), out;
    }
    if ((d = bf_tm_bibtex (b, n, 39, out, cap, mime)))
        return d;
    *mime = "text/x-c";
    if (bf_tm_rule (b, n, "char", 19, BF_TM_CDECL ("char"), NULL))
        return snprintf (out, cap, "C source text"), out;
    /* commands: "<?" and a line end, strength 39. */
    if (BF_TM_HAS (b, n, 1, "<?\r") || BF_TM_HAS (b, n, 1, "<?\n")) {
        *mime = "text/x-php";
        return snprintf (out, cap, "PHP script text"), out;
    }
    if ((d = bf_tm_asm (b, n, 46, "^[ \t]{0,50}\\.asciiz", out, cap, mime)) ||
        (d = bf_tm_bibtex (b, n, 38, out, cap, mime)))
        return d;
    if (bf_tm_search (b, n, 0, 1, "Only in ") != (size_t) -1) {
        *mime = "text/x-diff";
        return snprintf (out, cap, "diff output text"), out;
    }
    if ((d = bf_tm_lisp (b, n, "(defvar ", out, cap, mime)))
        return d;
    if (BF_TM_HAS (b, n, 1, "\\ifx")) {
        *mime = "text/plain";
        return snprintf (out, cap, "TeX document text"), out;
    }
    if ((d = bf_tm_asm (b, n, 47, "^[ \t]{0,50}\\.globl", out, cap, mime)))
        return d;
    /* audio: "#EXTM3U", strength 37. */
    if (BF_TM_HAS (b, n, 1, "#EXTM3U")) {
        *mime = "audio/x-mpegurl";
        return snprintf (out, cap, "M3U playlist text"), out;
    }
    if ((d = bf_tm_lisp (b, n, "(defun ", out, cap, mime)))
        return d;
    *mime = "text/x-c";
    if (bf_tm_rule (b, n, "struct", 20, "^struct[[:space:]]+", NULL) ||
        bf_tm_rule (b, n, "pragma", 21, "^#[[:space:]]*pragma", NULL) ||
        bf_tm_rule (b, n, "extern", 22, "^[[:space:]]*extern[[:space:]]+", NULL) ||
        bf_tm_rule (b, n, "double", 23, BF_TM_CDECL ("double"), NULL) ||
        (bf_tm_search (b, n, 0, 8192, "define") != (size_t) -1 &&
         bf_tm_regex (b, n, 0, 0, 17, "^#[[:space:]]*(if|ifn)def", &e2) &&
         bf_tm_regex (b, n, e2, 0, 24, "^#[[:space:]]*define", NULL)))
        return snprintf (out, cap, "C source text"), out;
    /* Strength 36: assembler, BibTeX, an RCS/CVS diff and Lisp. */
    if ((d = bf_tm_asm (b, n, 48, "^[ \t]{0,50}\\.type", out, cap, mime)) ||
        (d = bf_tm_asm (b, n, 49, "^[ \t]{0,50}\\.text", out, cap, mime)) ||
        (d = bf_tm_asm (b, n, 50, "^[ \t]{0,50}\\.file", out, cap, mime)) ||
        (d = bf_tm_asm (b, n, 51, "^[ \t]{0,50}\\.even", out, cap, mime)) ||
        (d = bf_tm_asm (b, n, 52, "^[ \t]{0,50}\\.byte", out, cap, mime)) ||
        (d = bf_tm_bibtex (b, n, 36, out, cap, mime)))
        return d;
    if (bf_tm_search (b, n, 0, 1, "Index:") != (size_t) -1) {
        *mime = "text/x-diff";
        return snprintf (out, cap, "RCS/CVS diff output text"), out;
    }
    if ((d = bf_tm_lisp (b, n, "(setq ", out, cap, mime)))
        return d;
    if (bf_tm_regex (b, n, 0, 100, 25, "^SUBDIRS[[:space:]]+=", NULL)) {
        *mime = "text/x-makefile";
        return snprintf (out, cap, "automake makefile script text"), out;
    }
    /* fortran (strength 2): no line of the first 100 starts with anything
       but C, c or a blank, and one starts with C or c and a blank. */
    if (!bf_tm_regex (b, n, 0, 100, 55, "^[^Cc \t].*$", NULL) &&
        bf_tm_regex (b, n, 0, 100, 56, "^[Cc][ \t]", NULL)) {
        *mime = "text/x-fortran";
        return snprintf (out, cap, "FORTRAN program text"), out;
    }
    /* A class, module or def, and an end on its own line. */
    if (bf_tm_regex (b, n, 0, 0, 57, "^[ \t]*(class|module|def)[ \t]+[A-Za-z_]", NULL) &&
        bf_tm_regex (b, n, 0, 0, 58, "^[ \t]*end[ \t]*$", NULL)) {
        *mime = "text/x-ruby";
        return snprintf (out, cap, "Ruby script text"), out;
    }
    *mime = NULL;
    return NULL;
}

/* Runs the text rules FN (bf_text_magic) on the text as libmagic's
   ascmagic hands it over: without a UTF-8 BOM, ISO-8859 and extended-ASCII
   bytes as UTF-8, and nothing for text of one byte. Only the first 16 KiB
   can matter. */
typedef const char *bf_text_rules (const unsigned char *, size_t, char *, size_t, const char **);
static const char *
bf_text_soft (const unsigned char *p, size_t n, const bf_text *tx, char *out, size_t cap, const char **mime,
              bf_text_rules *fn)
{
    enum { BF_TM_MAX = 16384 };
    if (n <= 1 || !strcmp (tx->charset, "utf-7")) return NULL;
    if (n > bf_encoding) n = bf_encoding;
    if (!strcmp (tx->charset, "utf-8")) {
        if (n >= 3 && !memcmp (p, "\xef\xbb\xbf", 3)) { p += 3; n -= 3; }
        return fn (p, n < BF_TM_MAX ? n : BF_TM_MAX, out, cap, mime);
    }
    if (!strcmp (tx->charset, "us-ascii"))
        return fn (p, n < BF_TM_MAX ? n : BF_TM_MAX, out, cap, mime);
    unsigned char *u = malloc (BF_TM_MAX);
    if (!u) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < n && o + 2 <= BF_TM_MAX; i++) {
        if (p[i] < 0x80) u[o++] = p[i];
        else { u[o++] = (unsigned char) (0xc0 | (p[i] >> 6)); u[o++] = (unsigned char) (0x80 | (p[i] & 0x3f)); }
    }
    const char *d = fn (u, o, out, cap, mime);
    free (u);
    return d;
}

#define BF_ADD(r, ...) do { size_t used_ = strlen ((r)->desc); \
    snprintf ((r)->desc + used_, sizeof (r)->desc - used_, __VA_ARGS__); } while (0)

/* A name alone is insufficient: the rules distinguish /bin, /usr/bin,
   /usr/local/bin and the argument of /usr/bin/env. */
enum { BF_BIN = 1, BF_USR = 2, BF_LOCAL = 4, BF_ENV = 8 };
static const struct { const char *name, *desc, *mime; int style, dirs; } bf_interp[] = {
    { "fish", "fish shell script", "text/x-shellscript", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "nawk", "new awk script", "text/x-nawk", 0, BF_BIN | BF_USR | BF_LOCAL },
    { "tcl", "Tcl script", "text/x-tcl", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "tclsh", "Tcl script", "text/x-tcl", 0, BF_LOCAL | BF_ENV },
    { "bash", "Bourne-Again shell script", "text/x-shellscript", 0, BF_BIN | BF_USR | BF_LOCAL | BF_ENV },
    { "zsh", "Paul Falstad's zsh script", "text/x-shellscript", 0, BF_BIN | BF_USR | BF_LOCAL | BF_ENV },
    { "dash", "Dash shell script", "text/x-shellscript", 0, BF_BIN | BF_USR },
    { "ksh", "Korn shell script", "text/x-shellscript", 0, BF_BIN },
    { "tcsh", "Tenex C shell script", "text/x-shellscript", 0, BF_BIN | BF_USR | BF_LOCAL },
    { "csh", "C shell script", "text/x-shellscript", 0, BF_BIN },
    { "python", "Python script", "text/x-script.python", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "perl", "Perl script text executable", "text/x-perl", 1, BF_BIN | BF_USR | BF_LOCAL | BF_ENV },
    { "ruby", "Ruby script", "text/x-ruby", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "node", "Node.js script executable", "application/javascript", 2, BF_BIN | BF_USR | BF_ENV },
    { "lua", "Lua script", "text/x-lua", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "tclsh", "Tcl/Tk script", "text/x-tcl", 0, BF_USR },
    { "wish", "Tcl/Tk script", "text/x-tcl", 0, BF_USR | BF_LOCAL | BF_ENV },
    { "php", "PHP script", "text/x-php", 0, BF_BIN | BF_USR | BF_LOCAL | BF_ENV },
    { "awk", "awk script", "text/x-awk", 0, BF_BIN | BF_USR },
    { "gawk", "GNU awk script", "text/x-gawk", 0, BF_BIN | BF_USR | BF_LOCAL },
};

/* A "#!" script. Returns 1 with R filled in. */
static int
bf_script (const unsigned char *p, size_t n, const bf_text *tx, int text, bf_result *r)
{
    /* The BOM describes the text encoding, outside the interpreter line. */
    if (text && n >= 3 && memcmp (p, "\xef\xbb\xbf", 3) == 0) {
        p += 3;
        n -= 3;
    }
    if (n < 2 || p[0] != '#' || p[1] != '!') return 0;
    size_t i = 2, end;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    for (end = i; end < n && p[end] != '\n' && p[end] != '\r'; end++)
        continue;
    char line[256];
    size_t len = end - i < sizeof line - 1 ? end - i : sizeof line - 1;
    memcpy (line, p + i, len);
    line[len] = '\0';
    while (len && (line[len - 1] == ' ' || line[len - 1] == '\t')) line[--len] = '\0';
    char prog[256];
    const char *word = line, *generic = line;
    int dir = 0;
    size_t wl = strcspn (line, " \t");
    if (wl == 12 && !strncmp (line, "/usr/bin/env", 12)) {
        dir = BF_ENV;
        word = line + 12;
        while (*word == ' ' || *word == '\t') word++;
        generic = word;
        wl = strcspn (word, " \t");
        memcpy (prog, word, wl);
        prog[wl] = '\0';
    } else {
        /* Only the usual directories pick a named interpreter. */
        const char *base = NULL;
        for (size_t k = 0; k < wl; k++) if (line[k] == '/') base = line + k;
        size_t dl = base ? (size_t) (base - line) : 0;
        int usual = base && ((dl == 4 && !strncmp (line, "/bin", 4)) ||
                             (dl == 8 && !strncmp (line, "/usr/bin", 8)) ||
                             (dl == 14 && !strncmp (line, "/usr/local/bin", 14)));
        if (usual) {
            dir = dl == 4 ? BF_BIN : dl == 8 ? BF_USR : BF_LOCAL;
            memcpy (prog, base + 1, wl - dl - 1);
            prog[wl - dl - 1] = '\0';
        } else prog[0] = '\0';
    }
    const char *desc = NULL, *mime = "text/plain";
    int style = 0;
    if (!strcmp (line, "/bin/sh") || !strncmp (line, "/bin/sh ", 8)) {
        desc = "POSIX shell script"; mime = "text/x-shellscript";
    } else if (prog[0]) {
        for (size_t k = 0; k < sizeof bf_interp / sizeof bf_interp[0]; k++) {
            if (!(dir & bf_interp[k].dirs)) continue;
            if (i != 2 && !strcmp (bf_interp[k].name, "node")) continue;
            size_t nl = strlen (bf_interp[k].name);
            int match = !strcmp (prog, bf_interp[k].name);
            /* python3, python3.11, perl5.36 ... */
            if (!match && !strncmp (prog, bf_interp[k].name, nl) &&
                (!strcmp (bf_interp[k].name, "python") || !strcmp (bf_interp[k].name, "perl")))
                match = isdigit ((unsigned char) prog[nl]) != 0;
            if (match) { desc = bf_interp[k].desc; mime = bf_interp[k].mime; style = bf_interp[k].style; break; }
        }
    }
    if (desc) snprintf (r->desc, sizeof r->desc, "%s", desc);
    else snprintf (r->desc, sizeof r->desc, "a %s script", generic);
    r->mime = mime;
    if (!text) {
        if (style != 1) BF_ADD (r, " executable (binary data)");
        r->charset = "binary";
        return 1;
    }
    r->charset = tx->charset;
    if (style == 0) BF_ADD (r, ", %s text executable%s", tx->name, tx->notes);
    else if (style == 2) BF_ADD (r, ", %s text%s", tx->name, tx->notes);
    return 1;
}

static void
bf_utc_date (bf_result *r, time_t t)
{
    struct tm tm;
    char buf[64];
    if (gmtime_r (&t, &tm) && strftime (buf, sizeof buf, "%a %b %e %H:%M:%S %Y", &tm))
        BF_ADD (r, "%s", buf);
}

/* Formats whose libmagic description carries decoded header fields.
   TAIL is the file's last four bytes when known (gzip's size). */
/* "lestring16 S" at OFF: S's characters as UTF-16LE. */
static int
bf_at_le16 (const unsigned char *p, size_t n, size_t off, const char *s)
{
    size_t sl = strlen (s);
    if (off > n || (n - off) / 2 < sl) return 0;
    for (size_t i = 0; i < sl; i++)
        if (p[off + 2 * i] != (unsigned char) s[i] || p[off + 2 * i + 1]) return 0;
    return 1;
}

/* windows: Windows Registry and WINE registry text. These are binary rules,
   so file 5.46 adds no encoding to the description. */
static int
bf_regedit (const unsigned char *p, size_t n, bf_result *r)
{
    if (n >= 7 && !memcmp (p, "REGEDIT", 7) && bf_tm_search (p, n, 7, 3, "\n") != (size_t) -1) {
        snprintf (r->desc, sizeof r->desc, "Windows Registry text%s",
                  n >= 8 && p[7] == '4' ? " (Win95 or above)" : "");
        r->mime = "text/x-ms-regedit";
        r->charset = NULL;
        return 1;
    }
    if (n >= 40 && !memcmp (p, "Windows Registry Editor Version 5.00\r\n\r\n", 40)) {
        snprintf (r->desc, sizeof r->desc, "Windows Registry text (Win2K or above)");
        r->mime = "text/x-ms-regedit";
        r->charset = NULL;
        return 1;
    }
    if (bf_at_le16 (p, n, 2, "Windows Registry Editor ") && bf_at_le16 (p, n, 0x32, "Version 5.00\r\n\r\n")) {
        snprintf (r->desc, sizeof r->desc, "Windows Registry little-endian text (Win2K or above)");
        r->mime = "text/x-ms-regedit";
        r->charset = "utf-16le";
        return 1;
    }
    if (n >= 22 && !memcmp (p, "WINE REGISTRY Version ", 22)) {
        char v[512];
        bf_tm_line (p, n, 22, v, sizeof v);
        snprintf (r->desc, sizeof r->desc, "WINE registry text, version %.400s", v);
        r->mime = "text/x-wine-extension-reg";
        r->charset = NULL;
        return 1;
    }
    return 0;
}

static void bf_mpeg_adts (const unsigned char *p, size_t n, bf_result *r);
static void bf_flac (const unsigned char *p, size_t n, bf_result *r);

/* Text at AT as a %s of file(1) prints it: to a NUL or the end of the
   line, at most LEN bytes, with \ooo for what is not printable. */
static void
bf_add_string (bf_result *r, const unsigned char *p, size_t n, size_t at, size_t len)
{
    size_t e = 0;
    mbstate_t st;
    memset (&st, 0, sizeof st);
    while (e < len && at + e < n && p[at + e] && p[at + e] != '\n') e++;
    for (size_t i = 0, k; i < e; i += k) {
        wchar_t wc;
        k = bf_raw ? 1 : mbrtowc (&wc, (const char *) p + at + i, e - i, &st);
        if (bf_raw || (k != (size_t) -1 && k != (size_t) -2 && k && iswprint ((wint_t) wc)))
            BF_ADD (r, "%.*s", (int) k, (const char *) p + at + i);
        else {
            memset (&st, 0, sizeof st);
            BF_ADD (r, "\\%03o", p[at + i]);
            k = 1;
        }
    }
}

/* images: a TIFF header and the entries of its first directory, up to one
   that has no name here, as file 5.46 prints them. */
static void
bf_tiff (const unsigned char *p, size_t n, bf_result *r)
{
    static const struct { unsigned short tag; char kind; const char *name; } tags[] = {
        { 0xfe, 0, NULL }, { 0x100, 'u', "width" }, { 0x101, 'u', "height" }, { 0x102, 'u', "bps" },
        { 0x103, 'c', "compression" }, { 0x106, 'p', "PhotometricInterpretation" }, { 0x10a, 0, NULL },
        { 0x10d, 'S', "name" }, { 0x10e, 'S', "description" }, { 0x10f, 'S', "manufacturer" },
        { 0x110, 'S', "model" }, { 0x111, 0, NULL }, { 0x112, 'o', "orientation" },
        { 0x11a, 'l', "xresolution" }, { 0x11b, 'l', "yresolution" }, { 0x128, 'u', "resolutionunit" },
        { 0x131, 's', "software" }, { 0x132, 's', "datetime" }, { 0x13c, 's', "hostcomputer" },
        { 0x13e, 0, NULL }, { 0x13f, 0, NULL }, { 0x8298, 's', "copyright" }, { 0x8769, 0, NULL },
        { 0x8825, 0, "GPS-Data" },
    };
    static const struct { unsigned short v; const char *name; } codecs[] = {
        { 1, "none" }, { 2, "huffman" }, { 3, "bi-level group 3" }, { 4, "bi-level group 4" }, { 5, "LZW" },
        { 6, "JPEG (old)" }, { 7, "JPEG" }, { 8, "deflate" }, { 9, "JBIG, ITU-T T.85" },
        { 10, "JBIG, ITU-T T.43" }, { 0x8005, "PackBits (Macintosh RLE)" }, { 0x8029, "Thunderscan RLE" },
        { 0x80b2, "Deflate (PKZIP)" }, { 0x8798, "JPEG2000" },
    };
    static const char *const photo[] = { "WhiteIsZero", "BlackIsZero", "RGB", "RGB Palette",
                                         "Transparency Mask", "CMYK", "YCbCr", NULL, "CIELab" };
    static const char *const orient[] = { NULL, "upper-left", NULL, "lower-right", NULL, NULL,
                                          "upper-right", NULL, "lower-left", "undefined" };
    int big = n >= 4 && !memcmp (p, "MM\0*", 4);
    if (!big && (n < 4 || memcmp (p, "II*\0", 4))) return;
#define BF_T16(o) (big ? bf_be16 (p + (o)) : bf_le16 (p + (o)))
#define BF_T32(o) (big ? bf_be32 (p + (o)) : bf_le32 (p + (o)))
    BF_ADD (r, "TIFF image data, %s-endian", big ? "big" : "little");
    if (n < 8) return;
    size_t at = BF_T32 (4);
    if (at > n) return;
    BF_ADD (r, ", direntries=%u", n - at < 2 ? 0 : (unsigned) BF_T16 (at));
    if (n - at < 2) return;
    at += 2;
    for (int k = 0; k < 98 && n - at >= 12; k++, at += 12) {
        unsigned tag = BF_T16 (at), v = BF_T16 (at + 8);
        unsigned long wide = BF_T32 (at + 8);
        size_t t = 0;
        while (t < sizeof tags / sizeof tags[0] && tags[t].tag != tag) t++;
        if (t == sizeof tags / sizeof tags[0]) break;
        if (tags[t].kind == 'S' || tags[t].kind == 's') {
            /* Text that is not in the file ends the list, or is left out. */
            if (wide >= n) { if (tags[t].kind == 'S') break; continue; }
            BF_ADD (r, ", %s=", tags[t].name);
            bf_add_string (r, p, n, wide, 127);
            continue;
        }
        if ((tag == 0x100 || tag == 0x101 || tag == 0x103) && BF_T16 (at + 2) != 3 && BF_T16 (at + 2) != 4) continue;
        if (tags[t].name) BF_ADD (r, ", %s", tags[t].name);
        const char *word = NULL;
        switch (tags[t].kind) {
        case 'u': BF_ADD (r, "=%u", v); break;
        case 'l': BF_ADD (r, "=%lu", wide); break;
        case 'c':
            for (size_t c = 0; c < sizeof codecs / sizeof codecs[0]; c++)
                if (codecs[c].v == v) word = codecs[c].name;
            if (word) BF_ADD (r, "=%s", word); else BF_ADD (r, "=(unknown %#x)", v);
            break;
        case 'p':
            if (v < sizeof photo / sizeof photo[0]) word = photo[v];
            if (word) BF_ADD (r, "=%s", word); else BF_ADD (r, "=(unknown=%#x)", v);
            break;
        case 'o':
            if (v < sizeof orient / sizeof orient[0]) word = orient[v];
            if (word) BF_ADD (r, "=%s", word); else BF_ADD (r, "=[*%u*]", v);
            break;
        }
    }
#undef BF_T16
#undef BF_T32
}

/* cpio: the binary format, in either byte order, with its header fields. */
static int
bf_cpio (const unsigned char *p, size_t n, bf_result *r)
{
    if (n < 27 || (memcmp (p, "\307\161", 2) && memcmp (p, "\161\307", 2))) return 0;
    if (!p[26] && (n < 28 || !p[27])) return 0;
    int swap = p[0] == 0161;
    unsigned h[13];
    for (int i = 0; i < 13; i++) h[i] = swap ? bf_be16 (p + 2 * i) : bf_le16 (p + 2 * i);
    unsigned long size = ((unsigned long) h[11] << 16 | h[12]) & 0xffffffffUL;
    time_t when = (time_t) ((unsigned long) h[8] << 16 | h[9]);
    struct tm tm;
    char date[64] = "";
    if (localtime_r (&when, &tm)) strftime (date, sizeof date, "%a %b %e %H:%M:%S %Y", &tm);
    snprintf (r->desc, sizeof r->desc, "%scpio archive; device %u, inode %u, mode %o, uid %u, gid %u",
              swap ? "byte-swapped " : "", h[1], h[2], h[3], h[4], h[5]);
    if (h[6] > 1) BF_ADD (r, ", %u links", h[6]);
    if (h[7]) BF_ADD (r, ", device 0x%04x", h[7]);
    BF_ADD (r, ", modified %s, %lu bytes \"", date, size);
    bf_add_string (r, p, n, 26, 127);
    BF_ADD (r, "\"");
    r->mime = "application/x-cpio";
    r->charset = NULL;
    return 1;
}

/* archive, debian: ar archives and the Debian packages among them. */
static int
bf_ar (const unsigned char *p, size_t n, bf_result *r)
{
    r->charset = NULL;           /* from the text check */
    if (n >= 8 && !memcmp (p, "!<thin>\n", 8)) {
        snprintf (r->desc, sizeof r->desc, "thin archive with");
        if (n >= 72) {
            long c = (long) (int32_t) bf_be32 (p + 68);
            if (c == 0) BF_ADD (r, " no symbol entries");
            else if (c == 1) BF_ADD (r, " 1 symbol entry");
            else if (c > 1) BF_ADD (r, " %ld symbol entries", c);
        }
        r->mime = NULL;
        return 1;
    }
    if (n < 8 || memcmp (p, "!<arch>\n", 8)) { r->charset = "binary"; return 0; }
    if (n < 14 || memcmp (p + 8, "debian", 6)) {
        int index = (n >= 17 && !memcmp (p + 8, "__.SYMDEF", 9))
                    || (n >= 77 && !memcmp (p + 8, "#1/20", 5) && !memcmp (p + 68, "__.SYMDEF", 9));
        snprintf (r->desc, sizeof r->desc, "current ar archive%s", index ? " random library" : "");
        r->mime = "application/x-archive";
        return 1;
    }
    int split = n >= 20 && !memcmp (p + 14, "-split", 6);
    snprintf (r->desc, sizeof r->desc, split ? "part of multipart Debian package" : "Debian binary package");
    r->mime = "application/vnd.debian.binary-package";
    if (n <= 68 || !p[68] || !isdigit (p[68])) return 1;
    BF_ADD (r, " (format ");
    size_t e = 68;
    while (e < n && p[e] && p[e] != '\n' && p[e] != '\r') e++;
    bf_add_string (r, p, n, 68, e - 68);
    BF_ADD (r, ")");
    if (split || n <= 72 || memcmp (p + 14, "-binary", 7)) return 1;
    /* The member after debian-binary, and the packing of data.tar. */
    size_t next = 68 + (size_t) strtoul ((const char *) p + 56, NULL, 10);
    if (next & 1) next++;
    if (next != 72 || n <= next) return 1;
    BF_ADD (r, ", with ");
    bf_add_string (r, p, n, next, 15);
    for (size_t k = next; k + 10 <= n; k++)
        if (!memcmp (p + k, "data.tar.", 9) && isalpha (p[k + 9])) {
            e = k + 9;
            while (e < n && e < k + 14 && isalnum (p[e])) e++;
            BF_ADD (r, ", data compression %.*s", (int) (e - k - 9), (const char *) p + k + 9);
            break;
        }
    return 1;
}

/* compress: Zstandard and LZ4 frames with their versions, and the ID of a
   Zstandard dictionary. */
static int
bf_zstd_lz4 (const unsigned char *p, size_t n, bf_result *r)
{
    if (n < 4) return 0;
    r->mime = "application/zstd";
    r->charset = NULL;
    if (p[0] >= 0x22 && p[0] <= 0x28 && !memcmp (p + 1, "\xb5\x2f\xfd", 3)) {
        snprintf (r->desc, sizeof r->desc, "Zstandard compressed data (v0.%d%s)", p[0] - 0x20, p[0] == 0x28 ? "+" : "");
        if (p[0] < 0x27) return 1;
        /* The frame header: the low two bits give the size of the ID, which
           follows the window byte unless bit 5 says there is none. */
        unsigned kind = n > 4 ? p[4] & 3 : 0;
        size_t at = n > 4 && p[4] & 0x20 ? 5 : 6;
        unsigned char id[4] = { 0 };
        if (!kind) { BF_ADD (r, ", Dictionary ID: None"); return 1; }
        size_t want = kind == 3 ? 4 : kind;
        if (at < n) memcpy (id, p + at, n - at < want ? n - at : want);
        BF_ADD (r, ", Dictionary ID: %lu", bf_le32 (id));
        return 1;
    }
    if (!memcmp (p, "\x37\xa4\x30\xec", 4)) {
        snprintf (r->desc, sizeof r->desc, "Zstandard dictionary");
        r->mime = "application/x-std-dictionary";
        if (n >= 8) BF_ADD (r, " (ID %lu)", bf_le32 (p + 4));
        return 1;
    }
    r->mime = "application/x-lz4";
    const char *lz = !memcmp (p, "\x04\x22\x4d\x18", 4) ? "v1.4+" : !memcmp (p, "\x03\x21\x4c\x18", 4) ? "v1.0-v1.3"
                     : !memcmp (p, "\x02\x21\x4c\x18", 4) ? "v0.1-v0.9" : NULL;
    if (lz) snprintf (r->desc, sizeof r->desc, "LZ4 compressed data (%s)", lz);
    else { r->mime = NULL; r->charset = "binary"; }
    return lz != NULL;
}

/* A tar header without the ustar magic is known by its checksum alone. */
static int
bf_old_tar (const unsigned char *p, size_t n)
{
    if (n < 512) return 0;
    unsigned sum = 0, want = 0;
    const unsigned char *c = p + 148;
    while (c < p + 156 && *c == ' ') c++;
    if (c == p + 156 || *c < '0' || *c > '7') return 0;
    while (c < p + 156 && *c >= '0' && *c <= '7') want = want * 8 + (*c++ - '0');
    if (c < p + 156 && *c != ' ' && *c) return 0;
    for (int i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? ' ' : p[i];
    return sum == want;
}

/* vorbis: Ogg streams other than Vorbis. */
static void
bf_ogg (const unsigned char *p, size_t n, bf_result *r)
{
    static const char *const mapped[] = { NULL, "mono", "stereo", "linear surround", "quadraphonic",
                                          "5.0 surround", "5.1 surround", "6.1 surround", "7.1 surround" };
    const unsigned char *b = p + 28;
    size_t m = n > 28 ? n - 28 : 0;
    snprintf (r->desc, sizeof r->desc, "Ogg data");
    r->mime = NULL;
    if (m >= 8 && !memcmp (b, "OpusHead", 8)) {
        BF_ADD (r, ", Opus audio,");
        r->mime = "audio/ogg";
        unsigned ver = m > 8 ? b[8] : 0, family;
        if (ver >> 4) BF_ADD (r, " UNKNOWN VERSION %u,", ver);
        if (m > 8 && !(ver & 15)) return;
        BF_ADD (r, " version 0.%u", ver & 15);
        if (m <= 18) BF_ADD (r, ",");
        else {
            unsigned ch = b[9];
            family = b[18];
            const char *name = (family == 0 && ch < 3) || (family == 1 && ch < 9) ? mapped[ch] : NULL;
            if (name) BF_ADD (r, ", %s", name);
            else if (family < 2) BF_ADD (r, ",");
            else {
                if (family != 255) BF_ADD (r, ", unknown channel mapping family %u", family);
                BF_ADD (r, ", %u channels", ch);
            }
        }
        if (m >= 16 && bf_le32 (b + 12)) BF_ADD (r, ", %lu Hz (Input Sample Rate)", bf_le32 (b + 12));
    } else if (m >= 5 && !memcmp (b, "\177FLAC", 5)) {
        BF_ADD (r, ", FLAC audio");
        r->mime = "audio/ogg";
    } else if (m >= 7 && !memcmp (b, "\200theora", 7)) {
        BF_ADD (r, ", Theora video");
        r->mime = "video/ogg";
    } else if (m >= 8 && !memcmp (b, "Speex   ", 8)) {
        BF_ADD (r, ", Speex audio");
        r->mime = "audio/ogg";
    } else if (m >= 10 && !memcmp (b, "fishead\0", 8)) {
        BF_ADD (r, ", Skeleton v%u.0", (unsigned) bf_le16 (b + 8));
        r->mime = "video/ogg";
    } else if (m >= 9 && !memcmp (b, "\1video\0\0\0", 9)) {
        static const char *const v[][2] = { { "DIV3", "DivX 3" }, { "DIVX", "DivX 4" }, { "DX50", "DivX 5" }, { "XVID", "XviD" } };
        BF_ADD (r, ", OGM video");
        for (size_t k = 0; m >= 13 && k < 4; k++)
            if (!strncasecmp ((const char *) b + 9, v[k][0], 4)) BF_ADD (r, " (%s)", v[k][1]);
        r->mime = "video/ogg";
    }
}

/* audio: an ID3v2 tag, with the stream that follows it. */
static void
bf_id3 (const unsigned char *p, size_t n, bf_result *r)
{
    static const char *const flag[] = { "unsynchronized frames", "extended header", "experimental", "footer present" };
    snprintf (r->desc, sizeof r->desc, "Audio file with ID3 version 2");
    r->mime = NULL;
    if (n > 3) BF_ADD (r, ".%u", p[3]);
    if (n > 4) BF_ADD (r, ".%u", p[4]);
    if (n > 5)
        for (int k = 0; k < 4; k++) if (p[5] & (0x80 >> k)) BF_ADD (r, ", %s", flag[k]);
    if (n < 10) return;
    size_t at = 10 + ((size_t) (p[6] & 0x7f) << 21 | (p[7] & 0x7f) << 14 | (p[8] & 0x7f) << 7 | (p[9] & 0x7f));
    if (at >= n || n - at < 2) return;
    bf_result in;
    memset (&in, 0, sizeof in);
    if (p[at] == 0xff && (p[at + 1] & 0xe0) == 0xe0) bf_mpeg_adts (p + at, n - at, &in);
    else if (n - at >= 4 && !memcmp (p + at, "fLaC", 4)) bf_flac (p + at, n - at, &in);
    /* Only layer III, v1 is named by the rules for ID3 themselves. */
    if (in.desc[0]) BF_ADD (r, ", contains:%s%s", (p[at + 1] & 0xfe) == 0xfa && p[at] == 0xff ? " " : bf_raw ? "\n- " : "\\012- ", in.desc);
    r->mime = in.mime;
}

/* TZif's second header describes the 64-bit transitions in slim files. */
static void
bf_timezone (const unsigned char *p, size_t n, bf_result *r)
{
    static const char *const fields[] = {
        "gmt time flag", "std time flag", "leap second",
        "transition time", "local time type", "abbreviation char"
    };
    size_t off = n >= 55 && !memcmp (p + 51, "TZif", 4) ? 51 : 0;
    snprintf (r->desc, sizeof r->desc, "timezone data (%s)", off ? "slim" : "fat");
    if (n <= off + 4 || n <= 51) return;
    if (!p[off + 4]) BF_ADD (r, ", old version");
    else if (p[off + 4] < 128) {
        BF_ADD (r, ", version ");
        bf_add_string (r, p, n, off + 4, 1);
    }
    for (size_t i = 0; i < 6 && off + 24 + i * 4 <= n; i++) {
        long count = (int32_t) bf_be32 (p + off + 20 + i * 4);
        if (!count) BF_ADD (r, ", no %ss", fields[i]);
        else if (count > 0) BF_ADD (r, ", %ld %s%s", count, fields[i], count == 1 ? "" : "s");
    }
}

/* The first two translation records in a message catalog usually give
   the project version and a sample message. Offsets are file-relative. */
static void
bf_catalog (const unsigned char *p, size_t n, bf_result *r)
{
    strcpy (r->desc, "GNU message catalog (little endian),");
    if (n < 8) return;
    r->mime = "application/x-gettext-translation";
    unsigned long revision = bf_le32 (p + 4), minor = revision & 65535;
    BF_ADD (r, " revision %lu.%lu", revision / 65535, minor);
    if (n < 12) return;
    unsigned long count = bf_le32 (p + 8);
    BF_ADD (r, ", %lu message%s", count, count > 1 ? "s" : "");
    if (n < 16) return;
    unsigned long table = bf_le32 (p + 12);
    if (table != (minor ? 48U : 28U)) BF_ADD (r, ", at %#lx string table", table);
    if (minor && n >= 40) {
        count = bf_le32 (p + 36);
        BF_ADD (r, ", %lu sysdep message%s", count, count > 1 ? "s" : "");
    }
    if (n < 20) return;
    size_t pos = bf_le32 (p + 16);
    for (unsigned i = 0; i < 2 && pos <= n - 8; i++, pos += 8) {
        size_t at = bf_le32 (p + pos + 4);
        if (bf_le32 (p + pos) <= i || at >= n) continue;
        if (i)
            for (int j = 0; j < 2 && at < n && p[at] == '\n'; j++) at++;
        char line[512];
        bf_tm_line (p, n, at, line, sizeof line);
        BF_ADD (r, "%s%s%s", i ? " '" : ", ", line, i ? "'" : "");
    }
}

static int
bf_detailed (const unsigned char *p, size_t n, const unsigned char *tail, bf_result *r)
{
    static const char *const png_color[] = { "grayscale", NULL, "/color RGB", "colormap",
                                             "gray+alpha", NULL, "/color RGBA" };
    r->charset = "binary";
    if (n >= 4 && !memcmp (p, "TZif", 4)) {
        bf_timezone (p, n, r);
        r->charset = NULL;
        return 1;
    }
    if (n >= 4 && !memcmp (p, "\xde\x12\x04\x95", 4)) {
        bf_catalog (p, n, r);
        return 1;
    }
    if (n >= 4 && !memcmp (p, "\0asm", 4)) {
        strcpy (r->desc, "WebAssembly (wasm) binary module");
        if (n >= 8 && bf_le32 (p + 4) == 1) {
            BF_ADD (r, " version 0x1 (MVP)");
            r->mime = "application/wasm";
        } else if (n >= 8 && (int32_t) bf_le32 (p + 4) > 1)
            BF_ADD (r, " version %#lx", bf_le32 (p + 4));
        return 1;
    }
    if (n >= 6 && !memcmp (p, "7z\xbc\xaf\x27\x1c", 6)) {
        strcpy (r->desc, "7-zip archive data,");
        if (n >= 7) BF_ADD (r, " version %u", p[6]);
        if (n >= 8) BF_ADD (r, ".%u", p[7]);
        r->mime = "application/x-7z-compressed";
        return 1;
    }
    if (n >= 6 && !memcmp (p, "LUKS\xba\xbe", 6)) {
        strcpy (r->desc, "LUKS encrypted file,");
        if (n >= 8) BF_ADD (r, " ver %u", bf_be16 (p + 6));
        r->mime = "application/x-raw-disk-image";
        return 1;
    }
    if (n >= 29 && !memcmp (p, "\x89PNG\r\n\x1a\n", 8) && !memcmp (p + 12, "IHDR", 4)) {
        snprintf (r->desc, sizeof r->desc, "PNG image data, %lu x %lu,", bf_be32 (p + 16), bf_be32 (p + 20));
        unsigned depth = p[24], color = p[25];
        if (depth == 1 || depth == 2 || depth == 4 || depth == 8 || depth == 16) BF_ADD (r, " %u-bit", depth);
        if (color < 7 && png_color[color])
            BF_ADD (r, "%s%s,", png_color[color][0] == '/' ? "" : " ", png_color[color]);
        if (p[28] == 0) BF_ADD (r, " non-interlaced");
        else if (p[28] == 1) BF_ADD (r, " interlaced");
        r->mime = "image/png";
        return 1;
    }
    if (n >= 10 && (!memcmp (p, "GIF87a", 6) || !memcmp (p, "GIF89a", 6))) {
        snprintf (r->desc, sizeof r->desc, "GIF image data, version %.3s,", p + 3);
        if (bf_le16 (p + 6)) BF_ADD (r, " %u x %u", bf_le16 (p + 6), bf_le16 (p + 8));
        r->mime = "image/gif";
        return 1;
    }
    if (n >= 3 && p[0] == 0xff && p[1] == 0xd8 && p[2] == 0xff) {
        snprintf (r->desc, sizeof r->desc, "JPEG image data");
        if (n >= 20 && !memcmp (p + 6, "JFIF", 4)) {
            static const char *const units[] = { "aspect ratio", "resolution (DPI)", "resolution (DPCM)" };
            BF_ADD (r, ", JFIF standard %u.%02u", p[11], p[12]);
            if (p[13] < 3) BF_ADD (r, ", %s", units[p[13]]);
            BF_ADD (r, ", density %ux%u, segment length %u", bf_be16 (p + 14), bf_be16 (p + 16), bf_be16 (p + 4));
            if (p[18]) BF_ADD (r, ", thumbnail %ux%u", p[18], p[19]);
        }
        /* Exif is the first segment, or follows JFIF. */
        int exif = 0;
        if (n >= 10 && !memcmp (p + 6, "Exif", 4)) {
            BF_ADD (r, ", Exif standard: [");
            if (n > 12) bf_tiff (p + 12, n - 12, r);
            BF_ADD (r, "]");
            exif = 1;
        }
        /* The segments after the first. file(1) names the frame header
           last, and a second one before the first. */
        static const char *const sof[] = { "baseline", "extended sequential", "progressive" };
        size_t frame[2], frames = 0;
        size_t at = n >= 6 ? 4 + (size_t) bf_be16 (p + 4) : n;
        while (at + 4 <= n && p[at] == 0xff) {
            unsigned mk = p[at + 1], len = bf_be16 (p + at + 2);
            if (mk < 0xc0 || mk == 0xc3 || (mk > 0xc4 && mk < 0xdb) || mk == 0xff || len < 2) break;
            if (mk == 0xfe) {
                BF_ADD (r, ", comment: \"");
                bf_add_string (r, p, n, at + 4, len < 128 ? len - 2 : 126);
                BF_ADD (r, "\"");
            } else if (mk == 0xe1 && at + 8 <= n && !memcmp (p + at + 4, "Exif", 4)) {
                BF_ADD (r, ", Exif Standard: [%s", !exif++ ? "" : bf_raw ? "\n- " : "\\012- ");
                if (at + 10 < n) bf_tiff (p + at + 10, n - at - 10, r);
                BF_ADD (r, "]");
            } else if (mk <= 0xc2 && at + 10 <= n && frames < 2) frame[frames++] = at;
            at += 2 + len;
        }
        while (frames) {
            at = frame[--frames];
            BF_ADD (r, ", %s, precision %u, %ux%u, components %d", sof[p[at + 1] - 0xc0], p[at + 4],
                    bf_be16 (p + at + 7), bf_be16 (p + at + 5), (signed char) p[at + 9]);
        }
        r->mime = "image/jpeg";
        return 1;
    }
    if (n >= 10 && p[0] == 0x1f && p[1] == 0x8b) {
        static const char *const os[] = {
            "FAT filesystem (MS-DOS, OS/2, NT)", "Amiga", "VMS", "Unix", "VM/CMS", "Atari",
            "HPFS filesystem (OS/2, NT)", "MacOS", "Z-System", "CP/M", "TOPS-20",
            "NTFS filesystem (NT)", "QDOS", "Acorn RISCOS" };
        unsigned flg = p[3];
        snprintf (r->desc, sizeof r->desc, "gzip compressed data");
        if (p[2] < 8) BF_ADD (r, ", reserved method");
        else if (p[2] > 8) BF_ADD (r, ", unknown method");
        if (flg & 0x01) BF_ADD (r, ", ASCII");
        if (flg & 0x02) BF_ADD (r, ", has CRC");
        if (flg & 0x04) BF_ADD (r, ", extra field");
        if ((flg & 0x0c) == 0x08) {
            size_t e = 10;
            while (e < n && p[e] && e < 10 + 255) e++;
            BF_ADD (r, ", was \"%.*s\"", (int) (e - 10), (const char *) p + 10);
        }
        if (flg & 0x10) BF_ADD (r, ", has comment");
        if (flg & 0x20) BF_ADD (r, ", encrypted");
        unsigned long mt = bf_le32 (p + 4);
        if (mt) { BF_ADD (r, ", last modified: "); bf_utc_date (r, (time_t) mt); }
        if (p[8] == 2) BF_ADD (r, ", max compression");
        else if (p[8] == 4) BF_ADD (r, ", max speed");
        if (p[9] < sizeof os / sizeof os[0]) BF_ADD (r, ", from %s", os[p[9]]);
        if (tail) BF_ADD (r, ", original size modulo 2^32 %lu", bf_le32 (tail));
        r->mime = "application/gzip";
        return 1;
    }
    if (n >= 4 && !memcmp (p, "BZh", 3) && p[3] >= '1' && p[3] <= '9') {
        snprintf (r->desc, sizeof r->desc, "bzip2 compressed data, block size = %c00k", p[3]);
        r->mime = "application/x-bzip2";
        r->charset = NULL;
        return 1;
    }
    if (n >= 8 && !memcmp (p, "\xfd" "7zXZ\0", 6)) {
        const char *ck = p[7] == 0 ? "NONE" : p[7] == 1 ? "CRC32" : p[7] == 4 ? "CRC64" : p[7] == 10 ? "SHA-256" : NULL;
        snprintf (r->desc, sizeof r->desc, "XZ compressed data");
        if (ck) BF_ADD (r, ", checksum %s", ck);
        r->mime = "application/x-xz";
        return 1;
    }
    if (n >= 8 && !memcmp (p, "%PDF-", 5)) {
        size_t e = 5;
        while (e < n && e < 16 && (isdigit (p[e]) || p[e] == '.')) e++;
        snprintf (r->desc, sizeof r->desc, "PDF document, version %.*s", (int) (e - 5), (const char *) p + 5);
        r->mime = "application/pdf";
        r->charset = NULL;       /* from the text check */
        return 1;
    }
    if (n >= 4 && !memcmp (p, "%!PS", 4)) {
        snprintf (r->desc, sizeof r->desc, "PostScript document text");
        if (n >= 15 && !memcmp (p + 4, "-Adobe-", 7)) {
            size_t e = 11;
            while (e < n && e < 24 && (isdigit (p[e]) || p[e] == '.')) e++;
            if (e > 11) BF_ADD (r, " conforming DSC level %.*s", (int) (e - 11), (const char *) p + 11);
        }
        r->mime = "application/postscript";
        r->charset = NULL;
        return 1;
    }
    if (!(bf_excluded & MAGIC_NO_CHECK_TAR) && n >= 265 && !memcmp (p + 257, "ustar  \0", 8)) {
        snprintf (r->desc, sizeof r->desc, "POSIX tar archive (GNU)");
        r->mime = "application/x-tar";
        return 1;
    }
    if (!(bf_excluded & MAGIC_NO_CHECK_TAR) && (n < 263 || memcmp (p + 257, "ustar\0", 6)) && bf_old_tar (p, n)) {
        snprintf (r->desc, sizeof r->desc, "tar archive");
        r->mime = "application/x-tar";
        return 1;
    }
    if (bf_cpio (p, n, r) || bf_ar (p, n, r) || bf_zstd_lz4 (p, n, r)) return 1;
    return bf_regedit (p, n, r);
}

/* MIME types for the table's descriptions, by prefix. */
static const struct { const char *prefix, *mime; } bf_mimes[] = {
    { "ELF relocatable", "application/x-object" }, { "ELF shared object", "application/x-sharedlib" },
    { "ELF core", "application/x-coredump" }, { "ELF", "application/x-executable" },
    { "zlib compressed", "application/zlib" },
    { "MS-DOS executable", "application/x-dosexec" }, { "gzip", "application/gzip" },
    { "XZ", "application/x-xz" }, { "LZMA", "application/x-lzma" }, { "Zstandard", "application/zstd" },
    { "bzip2", "application/x-bzip2" }, { "lzip", "application/x-lzip" },
    { "LZ4", "application/x-lz4" }, { "lzop", "application/x-lzop" },
    { "compress'd", "application/x-compress" }, { "Zip archive", "application/zip" },
    { "Apache ORC", "text/plain" }, { "farbfeld", "text/plain" },
    { "PlaySID", "text/plain" }, { "GPT", "text/plain" },
    { "RIFF (little-endian) data, SoundFont", "audio/x-sfbk" },
    { "RAR archive", "application/x-rar" },
    { "POSIX tar", "application/x-tar" }, { "Debian binary package", "application/vnd.debian.binary-package" },
    { "ar archive", "application/x-archive" }, { "ASCII cpio", "application/x-cpio" },
    { "RPM", "application/x-rpm" }, { "Java class", "application/x-java-applet" },
    { "PNG", "image/png" }, { "JPEG image", "image/jpeg" }, { "GIF", "image/gif" },
    { "BMP", "image/bmp" }, { "TIFF", "image/tiff" },
    { "Windows ICO", "image/vnd.microsoft.icon" }, { "PDF", "application/pdf" },
    { "PostScript", "application/postscript" }, { "WAVE", "audio/x-wav" },
    { "FLAC", "audio/flac" }, { "Ogg", "audio/ogg" }, { "MP3", "audio/mpeg" },
    { "ISO Media, MP4", "video/mp4" },
    { "Matroska", "video/x-matroska" }, { "WebM", "video/webm" }, { "MP4", "video/mp4" },
    { "ISO 9660", "application/x-iso9660-image" }, { "SQLite 3", "application/vnd.sqlite3" },
    { "JSON", "application/json" }, { "HTML", "text/html" }, { "XML", "text/xml" },
    { "OpenSSH private key", "application/x-pem-file" },
    { "OpenSSH", "text/x-ssh-public-key" },     { "PEM", "application/x-pem-file" }, { "PGP message", "application/pgp-encrypted" },
    { "PGP signature", "application/pgp-signature" }, { "PGP public key", "application/pgp-keys" },
    { "vCard", "text/vcard" }, { "iCalendar", "text/calendar" }, { "Rich Text", "text/rtf" },
    { "Squashfs", "application/octet-stream" },
};

static void
bf_set_mime (bf_result *r)
{
    if (r->mime) return;
    r->mime = "application/octet-stream";
    for (size_t k = 0; k < sizeof bf_mimes / sizeof bf_mimes[0]; k++)
        if (!strncmp (r->desc, bf_mimes[k].prefix, strlen (bf_mimes[k].prefix))) {
            r->mime = bf_mimes[k].mime;
            break;
        }
}

/* ELF objects as file(1)'s elf magic and readelf.c describe them: class,
   byte order, type, machine, version and OS ABI, then (unless -e elf)
   linkage, interpreter, build ID, ABI note, debug info and symbols. */
typedef struct {
    int fd, msb, is64;
    const unsigned char *buf;
    size_t n;
} bf_elf_src;

static int
bf_elf_read (const bf_elf_src *s, unsigned long long off, size_t len, unsigned char *dst)
{
    if (off + len <= s->n && off + len >= off) {
        memcpy (dst, s->buf + off, len);
        return 0;
    }
    if (s->fd >= 0 && off < (unsigned long long) INT64_MAX
        && pread (s->fd, dst, len, (off_t) off) == (ssize_t) len)
        return 0;
    return -1;
}

static unsigned long long
bf_elf_num (const bf_elf_src *s, const unsigned char *p, int size)
{
    unsigned long long v = 0;
    for (int i = 0; i < size; i++)
        v |= (unsigned long long) p[s->msb ? i : size - 1 - i] << (8 * (size - 1 - i));
    return v;
}

static const char *
bf_elf_machine (unsigned int m, char *tmp, size_t tn)
{
    static const struct { unsigned int id; const char *name; } names[] = {
        { 0, "no machine" }, { 2, "SPARC" }, { 3, "Intel 80386" }, { 4, "Motorola m68k" },
        { 8, "MIPS" }, { 20, "PowerPC" }, { 21, "64-bit PowerPC or cisco 7500" },
        { 22, "IBM S/390" }, { 40, "ARM" }, { 42, "Renesas SH" }, { 43, "SPARC V9" },
        { 50, "IA-64" }, { 62, "x86-64" }, { 183, "ARM aarch64" }, { 243, "UCB RISC-V" },
        { 247, "eBPF" }, { 258, "LoongArch" },
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (names[i].id == m) return names[i].name;
    snprintf (tmp, tn, "*unknown arch 0x%x*", m);
    return tmp;
}

/* The GNU notes in LEN bytes at OFF: build ID and ABI tag. */
static void
bf_elf_notes (const bf_elf_src *s, unsigned long long off, unsigned long long len, bf_result *r, int *seen)
{
    unsigned char hdr[12], data[64];
    unsigned long long end = off + len;
    while (off + 12 <= end) {
        if (bf_elf_read (s, off, 12, hdr) < 0) return;
        unsigned long long nsz = bf_elf_num (s, hdr, 4), dsz = bf_elf_num (s, hdr + 4, 4);
        unsigned long type = (unsigned long) bf_elf_num (s, hdr + 8, 4);
        unsigned long long noff = off + 12, doff = noff + ((nsz + 3) & ~3ULL);
        off = doff + ((dsz + 3) & ~3ULL);
        if (nsz != 4 || off > end || dsz > sizeof data) continue;
        char name[4];
        if (bf_elf_read (s, noff, 4, (unsigned char *) name) < 0 || memcmp (name, "GNU", 4)) continue;
        if (bf_elf_read (s, doff, (size_t) dsz, data) < 0) return;
        if (type == 3 && !(*seen & 1) && (dsz == 20 || dsz == 16 || dsz == 8)) {
            *seen |= 1;
            BF_ADD (r, ", BuildID[%s]=", dsz == 20 ? "sha1" : dsz == 16 ? "md5/uuid" : "xxHash");
            for (unsigned long long i = 0; i < dsz; i++) BF_ADD (r, "%02x", data[i]);
        } else if (type == 1 && !(*seen & 2) && dsz >= 16) {
            static const char *const os[] = { "GNU/Linux", "GNU/Hurd", "Solaris", "kFreeBSD", "kNetBSD" };
            unsigned long o = (unsigned long) bf_elf_num (s, data, 4);
            *seen |= 2;
            BF_ADD (r, ", for %s %llu.%llu.%llu", o < 5 ? os[o] : "<unknown>",
                    bf_elf_num (s, data + 4, 4), bf_elf_num (s, data + 8, 4), bf_elf_num (s, data + 12, 4));
        }
    }
}

static int
bf_elf_full (const unsigned char *buf, size_t n, int fd, bf_result *r)
{
    if (n < 18 || memcmp (buf, "\x7f""ELF", 4) != 0 || (buf[4] != 1 && buf[4] != 2)
        || (buf[5] != 1 && buf[5] != 2))
        return 0;
    bf_elf_src s = { fd, buf[5] == 2, buf[4] == 2, buf, n };
    unsigned int type = (unsigned int) bf_elf_num (&s, buf + 16, 2);
    unsigned int mach = n >= 20 ? (unsigned int) bf_elf_num (&s, buf + 18, 2) : 0;
    unsigned char eh[64];
    size_t ehsz = s.is64 ? 64 : 52;
    int have_eh = bf_elf_read (&s, 0, ehsz, eh) == 0;
    unsigned long long phoff = 0, shoff = 0, flags1 = 0;
    unsigned int phentsize = 0, phnum = 0, shentsize = 0, shnum = 0, shstrndx = 0;
    if (have_eh) {
        int a = s.is64 ? 8 : 4;
        phoff = bf_elf_num (&s, eh + (s.is64 ? 32 : 28), a);
        shoff = bf_elf_num (&s, eh + (s.is64 ? 40 : 32), a);
        const unsigned char *q = eh + (s.is64 ? 54 : 42);
        phentsize = (unsigned int) bf_elf_num (&s, q, 2);
        phnum = (unsigned int) bf_elf_num (&s, q + 2, 2);
        shentsize = (unsigned int) bf_elf_num (&s, q + 4, 2);
        shnum = (unsigned int) bf_elf_num (&s, q + 6, 2);
        shstrndx = (unsigned int) bf_elf_num (&s, q + 8, 2);
    }

    /* Program headers: interpreter, dynamic section, notes. */
    char interp[256] = "";
    int dynamic = 0, have_ph = 0;
    unsigned long long note_off[16], note_len[16];
    int nnotes = 0;
    int detail = !(bf_excluded & MAGIC_NO_CHECK_ELF) && have_eh;
    if (detail && phnum && phentsize >= (s.is64 ? 56u : 32u) && phnum < 4096) {
        for (unsigned int i = 0; i < phnum; i++) {
            unsigned char ph[56];
            if (bf_elf_read (&s, phoff + (unsigned long long) i * phentsize, s.is64 ? 56 : 32, ph) < 0) break;
            have_ph = 1;
            unsigned long pt = (unsigned long) bf_elf_num (&s, ph, 4);
            unsigned long long off = bf_elf_num (&s, ph + (s.is64 ? 8 : 4), s.is64 ? 8 : 4);
            unsigned long long fsz = bf_elf_num (&s, ph + (s.is64 ? 32 : 16), s.is64 ? 8 : 4);
            if (pt == 3 && fsz > 0) {          /* PT_INTERP */
                size_t l = fsz < sizeof interp ? (size_t) fsz : sizeof interp - 1;
                if (bf_elf_read (&s, off, l, (unsigned char *) interp) == 0) interp[l] = '\0';
                else interp[0] = '\0';
            } else if (pt == 2) {               /* PT_DYNAMIC: DT_FLAGS_1 */
                dynamic = 1;
                size_t esz = s.is64 ? 16 : 8;
                for (unsigned long long k = 0; k + esz <= fsz && k < 65536 * esz; k += esz) {
                    unsigned char d[16];
                    if (bf_elf_read (&s, off + k, esz, d) < 0) break;
                    unsigned long long tag = bf_elf_num (&s, d, esz / 2);
                    if (tag == 0) break;
                    if (tag == 0x6ffffffbULL) flags1 = bf_elf_num (&s, d + esz / 2, esz / 2);
                }
            } else if (pt == 4 && nnotes < 16) { /* PT_NOTE */
                note_off[nnotes] = off;
                note_len[nnotes++] = fsz;
            }
        }
    }
    int pie = type == 3 && (flags1 & 0x08000000ULL);
    snprintf (r->desc, sizeof r->desc, "ELF %s-bit %s %s", s.is64 ? "64" : "32", s.msb ? "MSB" : "LSB",
              type == 0 ? "no file type" : type == 1 ? "relocatable" : type == 2 ? "executable"
              : pie ? "pie executable" : type == 3 ? "shared object" : type == 4 ? "core file"
              : "processor-specific");
    char tmp[32];
    if (n >= 20) BF_ADD (r, ", %s", bf_elf_machine (mach, tmp, sizeof tmp));
    BF_ADD (r, ",");
    if (n >= 24) {
        unsigned long long version = bf_elf_num (&s, buf + 20, 4);
        if (version) BF_ADD (r, " version %llu", version);
        else BF_ADD (r, " invalid version");
    }
    static const char *const abi[] = { "SYSV", "HP-UX", "NetBSD", "GNU/Linux", "GNU/Hurd", "86Open",
                                       "Solaris", "Monterey", "IRIX", "FreeBSD", "Tru64", "Novell Modesto",
                                       "OpenBSD" };
    BF_ADD (r, " (%s)", buf[7] < 13 ? abi[buf[7]] : buf[7] == 97 ? "ARM" : buf[7] == 255 ? "embedded" : "unknown");
    r->mime = type == 0 ? "application/octet-stream"
              : type == 1 ? "application/x-object" : type == 4 ? "application/x-coredump"
              : pie ? "application/x-pie-executable" : type == 3 ? "application/x-sharedlib"
              : "application/x-executable";
    if (!detail || n < ehsz || type == 0 || type == 4)
        return 1;

    if (have_ph && (type == 2 || type == 3)) {
        BF_ADD (r, ", %s linked", dynamic ? (pie && !interp[0] ? "static-pie" : "dynamically") : "statically");
        if (interp[0]) BF_ADD (r, ", interpreter %s", interp);
    }
    int seen = 0;
    for (int i = 0; i < nnotes; i++)
        bf_elf_notes (&s, note_off[i], note_len[i], r, &seen);

    /* Section headers: notes of an object file, debug info, symbols. */
    if (shnum && shentsize >= (s.is64 ? 64u : 40u) && shnum < 65536) {
        unsigned char sh[64];
        unsigned long long stroff = 0, strsz = 0;
        if (shstrndx < shnum && bf_elf_read (&s, shoff + (unsigned long long) shstrndx * shentsize, s.is64 ? 64 : 40, sh) == 0) {
            stroff = bf_elf_num (&s, sh + (s.is64 ? 24 : 16), s.is64 ? 8 : 4);
            strsz = bf_elf_num (&s, sh + (s.is64 ? 32 : 20), s.is64 ? 8 : 4);
        }
        int symtab = 0, debug = 0, ok = 1;
        for (unsigned int i = 0; i < shnum; i++) {
            if (bf_elf_read (&s, shoff + (unsigned long long) i * shentsize, s.is64 ? 64 : 40, sh) < 0) { ok = 0; break; }
            unsigned long nm = (unsigned long) bf_elf_num (&s, sh, 4);
            unsigned long st = (unsigned long) bf_elf_num (&s, sh + 4, 4);
            unsigned long long off = bf_elf_num (&s, sh + (s.is64 ? 24 : 16), s.is64 ? 8 : 4);
            unsigned long long sz = bf_elf_num (&s, sh + (s.is64 ? 32 : 20), s.is64 ? 8 : 4);
            if (st == 2) symtab = 1;
            if (st == 7 && type == 1) bf_elf_notes (&s, off, sz, r, &seen);
            char sname[12];
            if (nm + sizeof sname <= strsz && bf_elf_read (&s, stroff + nm, sizeof sname, (unsigned char *) sname) == 0
                && !memcmp (sname, ".debug_info", 12))
                debug = 1;
        }
        if (ok) {
            if (debug) BF_ADD (r, ", with debug_info");
            BF_ADD (r, ", %s", symtab ? "not stripped" : "stripped");
        }
    } else if (!shnum && have_eh)
        BF_ADD (r, ", no section header");
    return 1;
}

/* Office Open XML (msooxml): the member names file 5.46 takes for a Word,
   PowerPoint, Excel, Visio or Silverlight package. */
static const struct { const char *name, *desc, *mime; } bf_ooxml[] = {
    { "word/", "Microsoft Word 2007+",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document" },
    { "ppt/", "Microsoft PowerPoint 2007+",
      "application/vnd.openxmlformats-officedocument.presentationml.presentation" },
    { "xl/", "Microsoft Excel 2007+",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" },
    { "visio/", "Microsoft Visio 2013+", "application/vnd.ms-visio.drawing.main+xml" },
    { "AppManifest.xaml", "Microsoft Silverlight Application", "application/x-silverlight-app" },
};

/* msooxml's "use msooxml": the member name at OFF. */
static int
bf_ooxml_name (const unsigned char *b, size_t n, size_t off, bf_result *r)
{
    for (size_t k = 0; k < sizeof bf_ooxml / sizeof bf_ooxml[0]; k++) {
        size_t l = strlen (bf_ooxml[k].name);
        if (off <= n && n - off >= l && !memcmp (b + off, bf_ooxml[k].name, l)) {
            snprintf (r->desc, sizeof r->desc, "%s", bf_ooxml[k].desc);
            r->mime = bf_ooxml[k].mime;
            return 1;
        }
    }
    return 0;
}

/* msooxml's walk over the next local headers: "search/6000 PK\3\4" from
   FIRST, the member name 26 bytes past the match's end, and the next
   search 26 bytes further on (a "default" line at &26 is in between).
   The first FIXED searches name nothing when they fail, and there are
   STEPS of them. Unknown names all the way, or a later failed search, give
   "Microsoft OOXML". */
static int
bf_ooxml_walk (const unsigned char *b, size_t n, size_t first, int fixed, int steps, bf_result *r)
{
    size_t at = first;
    for (int k = 0; k < steps; k++) {
        size_t e = bf_tm_search (b, n, at, 6000, "PK\x03\x04");
        if (e == (size_t) -1) {
            if (k < fixed) return 0;
            break;
        }
        if (bf_ooxml_name (b, n, e + 26, r)) return 1;
        at = e + 52;
    }
    snprintf (r->desc, sizeof r->desc, "Microsoft OOXML");
    r->mime = "application/octet-stream";
    return 1;
}

/* archive: a stored first member named "mimetype" holding application/...,
   by the type that follows "application/". TERM, when set, must not be
   the byte after the type (past the end of the file reads as 0). */
static const struct { const char *type, *desc; char term; const char *mime; } bf_zip_mimetype[] = {
#define BF_ODF(t, d) { "vnd.oasis.opendocument." t, "OpenDocument " d, 0, "application/vnd.oasis.opendocument." t }
#define BF_ODF1(t, d) { "vnd.oasis.opendocument." t, "OpenDocument " d, '-', "application/vnd.oasis.opendocument." t }
    { "vnd.kde.karbon", "KOffice (>=1.2) Karbon document", 0, NULL },
    { "vnd.kde.kchart", "KOffice (>=1.2) KChart document", 0, NULL },
    { "vnd.kde.kformula", "KOffice (>=1.2) KFormula document", 0, NULL },
    { "vnd.kde.kivio", "KOffice (>=1.2) Kivio document", 0, NULL },
    { "vnd.kde.kontour", "KOffice (>=1.2) Kontour document", 0, NULL },
    { "vnd.kde.kpresenter", "KOffice (>=1.2) KPresenter document", 0, NULL },
    { "vnd.kde.kspread", "KOffice (>=1.2) KSpread document", 0, NULL },
    { "vnd.kde.kword", "KOffice (>=1.2) KWord document", 0, NULL },
    { "vnd.kde.", "KOffice (>=1.2)", 0, NULL },
    { "vnd.sun.xml.writer.template", "OpenOffice.org 1.x Writer template", 0, "application/vnd.sun.xml.writer.template" },
    { "vnd.sun.xml.writer.web", "OpenOffice.org 1.x Writer Web template", 0, "application/vnd.sun.xml.writer.web" },
    { "vnd.sun.xml.writer.global", "OpenOffice.org 1.x Writer global document", 0, "application/vnd.sun.xml.writer.global" },
    { "vnd.sun.xml.writer", "OpenOffice.org 1.x Writer document", '.', "application/vnd.sun.xml.writer" },
    { "vnd.sun.xml.writer", "OpenOffice.org 1.x Writer", 0, NULL },
    { "vnd.sun.xml.calc.template", "OpenOffice.org 1.x Calc template", 0, "application/vnd.sun.xml.calc.template" },
    { "vnd.sun.xml.calc", "OpenOffice.org 1.x Calc spreadsheet", '.', "application/vnd.sun.xml.calc" },
    { "vnd.sun.xml.calc", "OpenOffice.org 1.x Calc", 0, NULL },
    { "vnd.sun.xml.draw.template", "OpenOffice.org 1.x Draw template", 0, "application/vnd.sun.xml.draw.template" },
    { "vnd.sun.xml.draw", "OpenOffice.org 1.x Draw document", '.', "application/vnd.sun.xml.draw" },
    { "vnd.sun.xml.draw", "OpenOffice.org 1.x Draw", 0, NULL },
    { "vnd.sun.xml.impress.template", "OpenOffice.org 1.x Impress template", 0, "application/vnd.sun.xml.impress.template" },
    { "vnd.sun.xml.impress", "OpenOffice.org 1.x Impress presentation", '.', "application/vnd.sun.xml.impress" },
    { "vnd.sun.xml.impress", "OpenOffice.org 1.x Impress", 0, NULL },
    { "vnd.sun.xml.math", "OpenOffice.org 1.x Math document", 0, "application/vnd.sun.xml.math" },
    { "vnd.sun.xml.base", "OpenOffice.org 1.x Database file", 0, "application/vnd.sun.xml.base" },
    { "vnd.sun.xml.", "OpenOffice.org 1.x", 0, NULL },
    { "vnd.openofficeorg.extension", "OpenOffice/LibreOffice Extension", 0, "application/vnd.openofficeorg.extension" },
    { "vnd.openofficeorg.", "OpenOffice", 0, NULL },
    BF_ODF1 ("text", "Text"), BF_ODF ("text-template", "Text Template"),
    BF_ODF ("text-web", "HTML Document Template"),
    BF_ODF1 ("text-master", "Master Document"), BF_ODF ("text-master-template", "Master Template"),
    BF_ODF1 ("graphics", "Drawing"), BF_ODF ("graphics-template", "Drawing Template"),
    BF_ODF1 ("presentation", "Presentation"), BF_ODF ("presentation-template", "Presentation Template"),
    BF_ODF1 ("spreadsheet", "Spreadsheet"), BF_ODF ("spreadsheet-template", "Spreadsheet Template"),
    BF_ODF1 ("chart", "Chart"), BF_ODF ("chart-template", "Chart Template"),
    BF_ODF1 ("formula", "Formula"), BF_ODF ("formula-template", "Formula Template"),
    BF_ODF ("database", "Database"), BF_ODF ("base", "Database"),
    BF_ODF1 ("image", "Image"), BF_ODF ("image-template", "Image Template"),
    { "vnd.oasis.opendocument.", "OpenDocument", 0, NULL },
#undef BF_ODF
#undef BF_ODF1
    { "epub+zip", "EPUB document", 0, "application/epub+zip" },
    { "hwp+zip", "Hancom HWP (Hangul Word Processor) file, HWPX", 0, "application/x-hwp+zip" },
#define BF_COREL(t, d) { "x-vnd.corel." t, "Corel " d, 0, "application/x-vnd.corel." t }
    BF_COREL ("draw.document+zip", "Draw drawing, version 14-16"),
    BF_COREL ("draw.template+zip", "Draw template, version 14-16"),
    BF_COREL ("zcf.draw.document+zip", "Draw drawing, version 17-22"),
    BF_COREL ("zcf.draw.template+zip", "Draw template, version 17-22"),
    BF_COREL ("zcf.pattern+zip", "Draw pattern, version 22"),
    BF_COREL ("designer.document+zip", "DESIGNER graphics, version 14-16"),
    BF_COREL ("zcf.designer.document+zip", "DESIGNER graphics, version 17-21"),
    BF_COREL ("symbol.library+zip", "Symbol Library, version 6-16.3"),
    BF_COREL ("zcf.symbol.library+zip", "Symbol Library, version 17-22"),
#undef BF_COREL
    { "x-vnd.corel.", "Corel", 0, NULL },
};

/* Office Open XML packages and documents whose first member is "mimetype"
   (OpenDocument, EPUB, ...), as file 5.46's msooxml and archive rules
   name them: msooxml is the stronger rule. */
static int
bf_zip_document (const unsigned char *b, size_t n, bf_result *r)
{
    size_t e;
    /* msooxml: the first member's name, or after a package part as the
       first member, the names in the next local headers. */
    if (bf_ooxml_name (b, n, 0x1e, r)) return 1;
    if (bf_tm_regex (b, n, 0x1e, 0, 35, "\\[Content_Types\\]\\.xml|_rels/\\.rels|docProps|customXml", NULL)) {
        /* 5.46 adds 49 to the compressed size unsigned, so a size near
           2^32 points past the file rather than wrapping to its start. */
        uint64_t first = n >= 22 ? (uint64_t) bf_le32 (b + 18) + 49 : UINT64_MAX;
        if (first <= n && bf_ooxml_walk (b, n, (size_t) first, 2, 5, r)) return 1;
    } else if (bf_tm_regex (b, n, 0x1e, 0, 36, "\\[trash\\]", &e)) {
        size_t s = bf_tm_search (b, n, e + 26, 6000, "PK\x03\x04");
        if (s != (size_t) -1 && bf_ooxml_walk (b, n, s + 26, 1, 2, r)) return 1;
    }
    /* archive: "mimetype" stored first, with no extra field. */
    if (n < 38 || memcmp (b + 26, "\x08\0\0\0mimetype", 12)) return 0;
    if (n >= 50 && !memcmp (b + 38, "application/", 12)) {
        for (size_t k = 0; k < sizeof bf_zip_mimetype / sizeof bf_zip_mimetype[0]; k++) {
            size_t l = strlen (bf_zip_mimetype[k].type);
            char t = bf_zip_mimetype[k].term;
            if (n - 50 >= l && !memcmp (b + 50, bf_zip_mimetype[k].type, l) &&
                (!t || n - 50 == l || b[50 + l] != (unsigned char) t)) {
                snprintf (r->desc, sizeof r->desc, "%s", bf_zip_mimetype[k].desc);
                r->mime = bf_zip_mimetype[k].mime ? bf_zip_mimetype[k].mime : "application/octet-stream";
                return 1;
            }
        }
        snprintf (r->desc, sizeof r->desc, "Zip data");
    } else r->desc[0] = '\0';
    /* regex [!-OQ-~]+ from 38: the type, up to an unprintable byte or the
       "P" of the next header. The regex does not see the last byte. */
    size_t s = 38, lim = n < 38 + 8192 ? n - 1 : 38 + 8191;
    while (s < lim && b[s] && !(b[s] >= '!' && b[s] <= '~' && b[s] != 'P')) s++;
    size_t t = s;
    while (t < lim && b[t] >= '!' && b[t] <= '~' && b[t] != 'P') t++;
    if (t > s)
        BF_ADD (r, "%s(MIME type \"%.*s\"?)", r->desc[0] ? " " : "Zip data ", (int) (t - s > 200 ? 200 : t - s),
                (const char *) b + s);
    if (!r->desc[0]) return 0;
    r->mime = "application/zip";
    return 1;
}

/* LEN bytes at SIZE - BACK, the end of a file of SIZE bytes whose first N
   are in B. */
static int
bf_tail_read (const unsigned char *b, size_t n, int fd, unsigned long long size, size_t back,
              unsigned char *dst, size_t len)
{
    if (back > size || len > back) return 0;
    unsigned long long off = size - back;
    if (off + len <= n) return memcpy (dst, b + off, len), 1;
    return fd >= 0 && pread (fd, dst, len, (off_t) off) == (ssize_t) len;
}

/* archive: the PK\3\4 rule's Android package and JAR children. The first
   member's name length and name pick the kind; a first member
   META-INF/MANIFEST.MF needs resources.arsc, classes.dex, lib/armeabi or
   res/drawable in the last 512 bytes of a file of 512 bytes or more, else
   it is a JAR. ", with APK Signing Block" follows when the end of central
   directory record ends the file and the 16 bytes before the central
   directory are the block's magic. */
static int
bf_zip_apk (const unsigned char *b, size_t n, int fd, unsigned long long size, bf_result *r)
{
    static const char *const tails[][2] = {
        { "resources.arsc", "MANIFEST.MF and resources.arsc" },
        { "classes.dex", "MANIFEST.MF and classes.dex" },
        { "lib/armeabi", "MANIFEST.MF and armeabi lib" },
        { "res/drawable", "MANIFEST.MF and drawables" },
    };
    const char *with = NULL;
    unsigned int nl = n >= 28 ? bf_le16 (b + 26) : 0;
#define BF_NAME(s) (n >= 30 + sizeof (s) - 1 && !memcmp (b + 30, s, sizeof (s) - 1))
    if (nl == 19 && BF_NAME ("AndroidManifest.xml")) with = "AndroidManifest.xml";
    else if (nl == 57 && BF_NAME ("META-INF/com/android/build/gradle/app-metadata.properties"))
        with = "gradle app-metadata.properties";
    else if (nl == 11 && BF_NAME ("classes.dex")) with = "classes.dex";
    else if (nl == 20 && BF_NAME ("META-INF/MANIFEST.MF")) {
        unsigned char t[512];
        if (!bf_tail_read (b, n, fd, size, 512, t, sizeof t)) return 0;
        for (size_t k = 0; !with && k < sizeof tails / sizeof tails[0]; k++)
            if (bf_tm_search (t, sizeof t, 0, sizeof t, tails[k][0]) != (size_t) -1) with = tails[k][1];
        if (!with) {
            snprintf (r->desc, sizeof r->desc, "Java archive data (JAR)");
            r->mime = "application/java-archive";
            return 1;
        }
    } else if (n >= 28 && !memcmp (b + 4, "\0\0\0\0\0\0\x21\x08\x21\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 24))
        with = "zipflinger virtual entry";
#undef BF_NAME
    if (!with) return 0;
    snprintf (r->desc, sizeof r->desc, "Android package (APK), with %s", with);
    r->mime = "application/vnd.android.package-archive";
    unsigned char e[22];
    if (bf_tail_read (b, n, fd, size, 22, e, sizeof e) && !memcmp (e, "PK\x05\x06", 4)) {
        unsigned long cd = bf_le32 (e + 16);
        if (cd >= 16 && cd <= n && !memcmp (b + cd - 16, "APK Sig Block 42", 16))
            BF_ADD (r, ", with APK Signing Block");
    }
    return 1;
}

/* Zip archives and SQLite 3 databases with the details file(1) 5.46 gives. */
static int
bf_archive_db (const unsigned char *buf, size_t n, int fd, bf_result *r)
{
    if (n >= 100 && !memcmp (buf, "SQLite format 3", 16) && bf_be16 (buf + 16) != 0) {
#define SQ(o) ((long) (int) bf_be32 (buf + (o)))
        snprintf (r->desc, sizeof r->desc, "SQLite 3.x database");
        if (bf_be32 (buf + 60) == 0x5f4d544eUL) BF_ADD (r, " (Monotone source repository)");
        if (SQ (60)) BF_ADD (r, ", user version %ld (0x%lx)", SQ (60), (unsigned long) bf_be32 (buf + 60));
        if (SQ (68)) BF_ADD (r, ", application id %lu", (unsigned long) bf_be32 (buf + 68));
        BF_ADD (r, ", last written using SQLite version %ld", SQ (96));
        if (buf[18] != 1) BF_ADD (r, ", writer version %u", buf[18]);
        if (buf[19] != 1) BF_ADD (r, ", read version %u", buf[19]);
        if (buf[21] != 64) BF_ADD (r, ", maximum payload %u", buf[21]);
        if (buf[22] != 32) BF_ADD (r, ", minimum payload %u", buf[22]);
        if (buf[23] != 32) BF_ADD (r, ", leaf payload %u", buf[23]);
        BF_ADD (r, ", file counter %ld, database pages %ld", SQ (24), SQ (28));
        if (SQ (32)) BF_ADD (r, ", 1st free page %ld", SQ (32));
        if (SQ (36)) BF_ADD (r, ", free pages %ld", SQ (36));
        BF_ADD (r, ", cookie %#lx, schema %ld", (unsigned long) bf_be32 (buf + 40), SQ (44));
        if (SQ (48)) BF_ADD (r, ", cache page size %ld", SQ (48));
        if (SQ (52)) BF_ADD (r, ", largest root page %ld", SQ (52));
        switch (SQ (56)) {
        case 1: BF_ADD (r, ", UTF-8"); break;
        case 2: BF_ADD (r, ", UTF-16 little endian"); break;
        case 3: BF_ADD (r, ", UTF-16 big endian"); break;
        default: BF_ADD (r, ", unknown %ld encoding", SQ (56)); break;
        }
        if (SQ (64)) BF_ADD (r, ", vacuum mode %ld", SQ (64));
        BF_ADD (r, ", version-valid-for %ld", SQ (92));
#undef SQ
        r->mime = "application/vnd.sqlite3";
        return 1;
    }
    if (n < 4 || memcmp (buf, "PK\x03\x04", 4))
        return 0;
    if (bf_zip_document (buf, n, r))
        return 1;
    struct stat st;
    unsigned long long size = fd >= 0 && fstat (fd, &st) == 0 && S_ISREG (st.st_mode) ? (unsigned long long) st.st_size : n;
    if (bf_zip_apk (buf, n, fd, size, r))
        return 1;
    /* The end-of-central-directory record: last in the file, or before a
       comment of up to 64 KiB. */
    size_t span = size < 65557 ? (size_t) size : 65557;
    unsigned char *t = malloc (span ? span : 1);
    if (!t) return 0;
    int got = size == n ? (memcpy (t, buf + n - span, span), 1)
              : pread (fd, t, span, (off_t) (size - span)) == (ssize_t) span;
    long eocd = -1;
    for (long i = (long) span - 22; got && i >= 0; i--)
        if (!memcmp (t + i, "PK\x05\x06", 4)) { eocd = i; break; }
    static const char *const methods[] = { "store", "shrink", "reduce-1", "reduce-2", "reduce-3",
                                           "reduce-4", "implode", "tokenize", "deflate", "deflate64",
                                           "PKWARE DCL implode", NULL, "bzip2", NULL, "lzma" };
    unsigned char ce[46];
    unsigned long long cdoff = eocd >= 0 ? bf_le32 (t + eocd + 16) : 0;
    int detailed = n >= 50 && eocd >= 0 && eocd == (long) span - 22
                   && (cdoff + 46 <= n ? (memcpy (ce, buf + cdoff, 46), 1)
                       : fd >= 0 && pread (fd, ce, 46, (off_t) cdoff) == 46)
                   && !memcmp (ce, "PK\x01\x02", 4);
    free (t);
    /* Without the details, the summary reads the local header's version
       (offset 4) and method (offset 8), and file 5.46 gives it only from
       50 bytes on: a shorter read, as with -P bytes=4, is "data". */
    if (n < 50) {
        snprintf (r->desc, sizeof r->desc, "data");
        r->mime = "application/octet-stream";
        return 1;
    }
    char mbuf[16];
    unsigned int m = detailed ? bf_le16 (ce + 10) : bf_le16 (buf + 8);
    const char *method = m < sizeof methods / sizeof methods[0] && methods[m] ? methods[m]
                         : m == 93 ? "zstd" : m == 95 ? "xz" : m == 98 ? "ppmd" : NULL;
    if (!method) { snprintf (mbuf, sizeof mbuf, "%u", m); method = mbuf; }
    if (!detailed) {
        unsigned int v = bf_le16 (buf + 4) & 0xff;
        snprintf (r->desc, sizeof r->desc, "Zip archive data, at least v%u.%u to extract, compression method=%s",
                  v / 10, v % 10, method);
    } else {
        static const char *const os[] = { "", " Amiga", " OpenVMS", " UNIX", " VM/CMS", " Atari ST",
                                          " OS/2 H.P.F.S.", " Macintosh", " Z-System", " CP/M",
                                          " Windows NTFS", " MVS", " VSE", " Acorn Risc", " VFAT",
                                          " alternate MVS", " BeOS", " Tandem", " OS/400", " OS X" };
        unsigned int made = ce[4], sys = ce[5], need = ce[6];
        unsigned int tm = bf_le16 (ce + 12), dt = bf_le16 (ce + 14);
        static const char *const mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        unsigned int mo = (dt >> 5) & 15;
        snprintf (r->desc, sizeof r->desc,
                  "Zip archive data, made by v%u.%u%s, extract using at least v%u.%u, "
                  "last modified %s %02u %u %02u:%02u:%02u, uncompressed size %lu, method=%s",
                  made / 10, made % 10, sys < 20 ? os[sys] : "", need / 10, need % 10,
                  mo >= 1 && mo <= 12 ? mon[mo - 1] : "???", dt & 31, (dt >> 9) + 1980,
                  tm >> 11, (tm >> 5) & 63, (tm & 31) * 2, (unsigned long) bf_le32 (ce + 24), method);
    }
    r->mime = "application/zip";
    return 1;
}

/* CPython and PyPy byte-compiled modules (.pyc), worded as file(1) 5.46
   words them. The first two bytes are a little-endian magic number that
   changes with each bytecode format, followed by "\r\n". */
static int
bf_pyc (const unsigned char *buf, size_t n, bf_result *r)
{
    /* Interpreters before PEP 552 (3.7): a fixed list of known magic
       numbers, each followed by "\r\n". */
    static const struct { const char *name; unsigned short magic[16]; } old[] = {
        { "python 1.3", { 11913 } },
        { "python 1.4", { 5892 } },
        { "python 1.5", { 20121 } },
        { "python 1.6", { 50428, 50429 } },
        { "python 2.0", { 50823, 50824 } },
        { "python 2.1", { 60202, 60203 } },
        { "python 2.2", { 60717, 60718 } },
        { "python 2.3", { 62011, 62012, 62021 } },
        { "python 2.4", { 62041, 62051, 62061, 62062 } },
        { "python 2.5", { 62071, 62081, 62091, 62092, 62101, 62111, 62121, 62131, 62132 } },
        { "python 2.6", { 62151, 62161, 62162 } },
        { "python 2.7", { 62171, 62181, 62191, 62201, 62211, 62212 } },
        { "PyPy2.7", { 62218 } },
        { "python 3.0", { 3000, 3010, 3020, 3030, 3040, 3050, 3060, 3061, 3071, 3081, 3091,
                          3101, 3103, 3111, 3131 } },
        { "python 3.1", { 3141, 3151 } },
        { "python 3.2", { 3160, 3170, 3180 } },
        { "python 3.3", { 3190, 3200, 3210, 3220, 3230 } },
        { "python 3.4", { 3250, 3260, 3270, 3280, 3290, 3300, 3310 } },
        { "python 3.5.1-", { 3320, 3330, 3340, 3350 } },
        { "python 3.5.2+", { 3351 } },
        { "python 3.6", { 3360, 3361, 3370, 3371, 3372, 3373, 3375, 3376, 3377, 3378, 3379 } },
        { "python 3.7", { 3390, 3391 } },
    };
    const char *name = NULL;
    if (n < 4)
        return 0;
    if (!memcmp (buf, "\x02\x09\x99\x00", 4)) name = "python 1.0";
    else if (!memcmp (buf, "\x03\x09\x99\x00", 4)) name = "python 1.1/1.2";
    else if (buf[2] == '\r' && buf[3] == '\n') {
        unsigned int m = bf_le16 (buf);
        for (size_t i = 0; !name && i < sizeof old / sizeof old[0]; i++)
            for (size_t j = 0; !name && j < 16 && old[i].magic[j]; j++)
                if (old[i].magic[j] == m) name = old[i].name;
    }
    if (name) {
        snprintf (r->desc, sizeof r->desc, "%s byte-compiled", name);
        r->mime = "application/x-bytecode.python";
        return 1;
    }

    /* PEP 552 layout: magic, "\r\n", a 32-bit flags word of which only two
       bits are used, then either the source mtime and size or a hash. */
    if (n < 8 || buf[2] != '\r' || buf[3] != '\n' || bf_le32 (buf + 4) >= 4)
        return 0;
    unsigned int m = bf_le16 (buf);
    const char *ver;
    if (buf[1] == 0x0d)
        ver = m < 3400 ? "CPython 3.7" : m < 3420 ? "CPython 3.8" : m < 3430 ? "CPython 3.9"
            : m < 3450 ? "CPython 3.10" : m < 3500 ? "CPython 3.11" : m < 3550 ? "CPython 3.12"
            : "CPython 3.13";
    /* file 5.46 requires the high magic byte to be 0x0d, so it calls the
       3.14 format (magic 3600 and up) "data". The guest's own Python is
       3.14; name its modules with the label 5.46 reserves for them. */
    else if (m >= 3600 && m < 4000) ver = "CPython 3.14 or newer";
    else if (m == 240) ver = "PyPy3.7";
    else if (m == 256) ver = "PyPy3.8";
    else if (m == 336) ver = "PyPy3.9";
    else return 0;
    snprintf (r->desc, sizeof r->desc, "Byte-compiled Python module for %s (magic: %04u),", ver, m);
    unsigned long flags = bf_le32 (buf + 4);
    if (!(flags & 1)) {
        BF_ADD (r, " timestamp-based,");
        if (n >= 12) {
            BF_ADD (r, " .py timestamp: ");
            bf_utc_date (r, (time_t) bf_le32 (buf + 8));
            BF_ADD (r, " UTC,");
        }
        if (n >= 16) BF_ADD (r, " .py size: %ld bytes", (long) (int) bf_le32 (buf + 12));
    } else {
        /* A short hash reads as zero-filled, as libmagic reads it. */
        unsigned long long h = 0;
        for (size_t i = 0; i < 8 && 8 + i < n; i++)
            h |= (unsigned long long) buf[8 + i] << (8 * i);
        BF_ADD (r, " hash-based, check-source flag %s, hash: 0x%llx", flags & 2 ? "set" : "unset", h);
    }
    r->mime = "application/x-bytecode.python";
    return 1;
}

/* riff: WAVE format tags file 5.46 names. */
static const struct { unsigned short tag; const char *name; } bf_wave_fmt[] = {
    { 0x01, "Microsoft PCM" }, { 0x02, "Microsoft ADPCM" }, { 0x03, "IEEE Float" },
    { 0x04, "Compaq VSELP" }, { 0x05, "IBM CVSD" }, { 0x06, "ITU G.711 A-law" },
    { 0x07, "ITU G.711 mu-law" }, { 0x08, "Microsoft DTS" }, { 0x10, "OKI ADPCM" },
    { 0x11, "IMA ADPCM" }, { 0x12, "MediaSpace ADPCM" }, { 0x13, "Sierra ADPCM" },
    { 0x14, "ITU G.723 ADPCM (Yamaha)" }, { 0x15, "DSP Solutions DIGISTD" },
    { 0x16, "DSP Solutions DIGIFIX" }, { 0x17, "Dialogic OKI ADPCM" },
    { 0x18, "MediaVision ADPCM" }, { 0x19, "HP CU" }, { 0x20, "Yamaha ADPCM" },
    { 0x21, "Speech Compression SONARC" }, { 0x22, "DSP Group True Speech" },
    { 0x23, "Echo Speech EchoSC1" }, { 0x24, "AudioFile AF36" }, { 0x25, "APTX" },
    { 0x26, "AudioFile AF10" }, { 0x27, "Prosody 1612" }, { 0x28, "LRC" },
    { 0x30, "Dolby AC2" }, { 0x31, "GSM 6.10" }, { 0x32, "MSN Audio" },
    { 0x33, "Antex ADPCME" }, { 0x34, "Control Res VQLPC" }, { 0x35, "Digireal" },
    { 0x36, "DigiADPCM" }, { 0x37, "Control Res CR10" }, { 0x38, "NMS VBXADPCM" },
    { 0x39, "Roland RDAC" }, { 0x3A, "Echo Speech EchoSC3" }, { 0x3B, "Rockwell ADPCM" },
    { 0x3C, "Rockwell Digitalk" }, { 0x3D, "Xebec" }, { 0x40, "ITU G.721 ADPCM" },
    { 0x41, "ITU G.728 CELP" }, { 0x42, "MSG723" }, { 0x50, "MPEG" }, { 0x52, "RT24" },
    { 0x53, "PAC" }, { 0x55, "MPEG Layer 3" }, { 0x59, "Lucent G.723" }, { 0x60, "Cirrus" },
    { 0x61, "ESPCM" }, { 0x62, "Voxware" }, { 0x63, "Canopus Atrac" },
    { 0x64, "ITU G.726 ADPCM" }, { 0x65, "ITU G.722 ADPCM" }, { 0x66, "DSAT" },
    { 0x67, "DSAT Display" }, { 0x69, "Voxware Byte Aligned" }, { 0x70, "Voxware AC8" },
    { 0x71, "Voxware AC10" }, { 0x72, "Voxware AC16" }, { 0x73, "Voxware AC20" },
    { 0x74, "Voxware MetaVoice" }, { 0x75, "Voxware MetaSound" }, { 0x76, "Voxware RT29HW" },
    { 0x77, "Voxware VR12" }, { 0x78, "Voxware VR18" }, { 0x79, "Voxware TQ40" },
    { 0x80, "Softsound" }, { 0x81, "Voxware TQ60" }, { 0x82, "MSRT24" },
    { 0x83, "ITU G.729A" }, { 0x84, "MVI MV12" }, { 0x85, "DF G.726" }, { 0x86, "DF GSM610" },
    { 0x88, "ISIAudio" }, { 0x89, "Onlive" }, { 0x91, "SBC24" }, { 0x92, "Dolby AC3 S/PDIF" },
    { 0x97, "ZyXEL ADPCM" }, { 0x98, "Philips LPCBB" }, { 0x99, "Packed" },
    { 0x100, "Rhetorex ADPCM" }, { 0x101, "BeCubed Software IRAT" }, { 0x111, "Vivo G.723" },
    { 0x112, "Vivo Siren" }, { 0x123, "Digital G.723" }, { 0x200, "Creative ADPCM" },
    { 0x202, "Creative FastSpeech8" }, { 0x203, "Creative FastSpeech10" },
    { 0x220, "Quarterdeck" }, { 0x300, "FM Towns Snd" }, { 0x400, "BTV Digital" },
    { 0x680, "VME VMPCM" }, { 0x1000, "OLIGSM" }, { 0x1001, "OLIADPCM" }, { 0x1002, "OLICELP" },
    { 0x1003, "OLISBC" }, { 0x1004, "OLIOPR" }, { 0x1100, "LH Codec" }, { 0x1400, "Norris" },
    { 0x1401, "ISIAudio" }, { 0x1500, "Soundspace Music Compression" }, { 0x2000, "AC3 DVM" },
    { 0x2001, "DTS" },
};

/* Whether the first N bytes include LEN bytes at OFF. */
static int
bf_has (size_t n, size_t off, size_t len)
{
    return off <= n && n - off >= len;
}

/* riff-wave: the WAVE "fmt " chunk's fields from W. */
static void
bf_riff_wave (const unsigned char *p, size_t n, size_t w, bf_result *r)
{
    if (bf_has (n, w, 2)) {
        unsigned tag = bf_le16 (p + w);
        for (size_t k = 0; k < sizeof bf_wave_fmt / sizeof bf_wave_fmt[0]; k++)
            if (bf_wave_fmt[k].tag == tag) { BF_ADD (r, ", %s", bf_wave_fmt[k].name); break; }
        if (tag == 1 && bf_has (n, w + 14, 2)) {
            int bits = (short) bf_le16 (p + w + 14);
            if (bits > 0 && bits < 1024) BF_ADD (r, ", %d bit", bits);
        }
    }
    if (bf_has (n, w + 2, 2)) {
        int ch = (short) bf_le16 (p + w + 2);
        if (ch == 1) BF_ADD (r, ", mono");
        else if (ch == 2) BF_ADD (r, ", stereo");
        else if (ch > 2 && ch < 128) BF_ADD (r, ", %d channels", ch);
    }
    if (bf_has (n, w + 4, 4)) {
        long hz = (long) (int32_t) bf_le32 (p + w + 4);
        if (hz > 0 && hz < 1000000) BF_ADD (r, " %ld Hz", hz);
    }
}

/* BMP (images "bitmap-bmp"): ", hotspot XxY", if any, at 6. */
static void
bf_bmp_hotspot (const unsigned char *p, size_t n, bf_result *r)
{
    if (bf_has (n, 6, 2) && bf_le16 (p + 6) > 0) {
        BF_ADD (r, ", hotspot %ux", bf_le16 (p + 6));
        if (bf_has (n, 8, 2)) BF_ADD (r, "%u", bf_le16 (p + 8));
    }
}

/* BMP (images "bitmap-bmp"): the format named by DIB header size HS. */
static const char *
bf_bmp_format (unsigned long hs)
{
    return hs == 12 ? "OS/2 1.x format" : hs == 48 ? "OS/2 2.x format (DIB header size=48)"
        : hs == 24 ? "OS/2 2.x format (DIB header size=24)" : hs == 16 ? "OS/2 2.x format (DIB header size=16)"
        : hs == 64 ? "OS/2 2.x format" : hs == 52 ? "Adobe Photoshop"
        : hs == 56 ? "Adobe Photoshop with alpha channel mask" : hs == 40 ? "Windows 3.x format"
        : hs == 124 ? "Windows 98/2000 and newer format" : hs == 108 ? "Windows 95/NT4 and newer format" : NULL;
}

/* Whether file 5.46 names nothing for a file the curated table named DESC:
   "BM" with a DIB header size it does not know (a VDC bitmap aside), or
   0xCAFEBABE that is neither a Mach-O universal binary nor a Java class of
   version 31 or later. Both then fall through to "data". */
static int
bf_media_unnamed (const unsigned char *p, size_t n, const char *desc)
{
    if (!strcmp (desc, "BMP image") && bf_has (n, 14, 4)) {
        unsigned cb = bf_be16 (p + 2);
        if ((cb == 0xcb02 && (!bf_has (n, 6, 2) || bf_le16 (p + 6))) ||
            (cb == 0xcb03 && !bf_le16 (p + 14)))
            return 0;
        return !bf_bmp_format (bf_le32 (p + 14));
    }
    return !strcmp (desc, "Java class data") && n >= 8 && bf_be32 (p + 4) <= 30;
}

/* animation: an MPEG audio frame header or AAC ADTS header, as file 5.46's
   rules print it, each field only when the file has its bytes. */
static void
bf_mpeg_adts (const unsigned char *p, size_t n, bf_result *r)
{
    static const struct { unsigned char b1; const char *name; unsigned short kbps[14]; const char *khz[3]; int pad; } v[] = {
        { 0xfa, "layer III, v1", { 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320 },
          { "44.1", "48", "32" }, 0 },
        { 0xfc, "layer II, v1", { 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384 },
          { "44.1", "48", "32" }, 1 },
        { 0xf2, "layer III, v2", { 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160 },
          { "22.05", "24", "16" }, 1 },
        { 0xf4, "layer II, v2", { 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160 },
          { "22.05", "24", "16" }, 1 },
        { 0xf6, "layer I, v2", { 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256 },
          { "22.05", "24", "16" }, 1 },
        { 0xe2, "layer III,  v2.5", { 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160 },
          { "11.025", "12", "8" }, 1 },
    };
    static const char *const mode[] = { "Stereo", "JntStereo", "2x Monaural", "Monaural" };
    if ((p[1] & 0xf6) == 0xf0) {
        static const char *const aac_khz[] = { "96", "88.2", "64", "48", "44.1", "32", "24", "22.05",
                                               "16", "12", "11.025", "8" };
        static const char *const prof[] = { "Main", "LC", "SSR", NULL };
        static const char *const ch[] = { NULL, "monaural", "stereo", "stereo + center",
                                          "stereo+center+LFE", "surround", "surround + LFE", "surround + side" };
        snprintf (r->desc, sizeof r->desc, "MPEG ADTS, AAC, %s", p[1] & 0x08 ? "v2" : "v4");
        r->mime = "audio/x-hx-aac-adts";
        if (n < 3) return;
        if (!(p[1] & 0x08) && (p[2] & 0xc0) == 0xc0) BF_ADD (r, " LTP");
        if (prof[p[2] >> 6]) BF_ADD (r, " %s", prof[p[2] >> 6]);
        if (((p[2] & 0x3c) >> 2) < 12) BF_ADD (r, ", %s kHz", aac_khz[(p[2] & 0x3c) >> 2]);
        if (n >= 4 && ch[(bf_be16 (p + 2) & 0x1c0) >> 6]) BF_ADD (r, ", %s", ch[(bf_be16 (p + 2) & 0x1c0) >> 6]);
        return;
    }
    for (size_t k = 0; k < sizeof v / sizeof v[0]; k++) {
        if ((p[1] & 0xfe) != v[k].b1) continue;
        snprintf (r->desc, sizeof r->desc, "MPEG ADTS, %s", v[k].name);
        r->mime = "audio/mpeg";
        if (n < 3) return;
        unsigned rate = p[2] >> 4, hz = (p[2] & 0x0c) >> 2;
        if (rate >= 1 && rate <= 14) BF_ADD (r, v[k].pad ? ", %3u kbps" : ", %u kbps", v[k].kbps[rate - 1]);
        if (hz < 3) BF_ADD (r, ", %s kHz", v[k].khz[hz]);
        if (n >= 4) BF_ADD (r, ", %s", mode[p[3] >> 6]);
        return;
    }
}

/* audio: a FLAC stream's STREAMINFO fields. */
static void
bf_flac (const unsigned char *p, size_t n, bf_result *r)
{
    static const struct { unsigned long v; const char *khz; } rates[] = {
        { 0x02b110, "11.025" }, { 0x03e800, "16" }, { 0x056220, "22.05" }, { 0x05dc00, "24" },
        { 0x07d000, "32" }, { 0x0ac440, "44.1" }, { 0x0bb800, "48" }, { 0x0fa000, "64" },
        { 0x158880, "88.2" }, { 0x177000, "96" }, { 0x1f4000, "128" }, { 0x2b1100, "176.4" },
        { 0x2ee000, "192" }, { 0x3e8000, "256" }, { 0x562200, "352.8" }, { 0x5dc000, "384" },
    };
    static const char *const chans[] = { "mono", "stereo", "3 channels", "4 channels", "5 channels",
                                         "6 channels", "7 channels", "8 channels" };
    snprintf (r->desc, sizeof r->desc, "FLAC audio bitstream data");
    r->mime = "audio/flac";
    if (n < 5) return;
    if (p[4] & 0x7f) { BF_ADD (r, ", unknown version"); return; }
    if (n >= 22) {
        unsigned bits = bf_be16 (p + 20) & 0x1f0;
        if (bits == 0x030 || bits == 0x050 || bits == 0x070 || bits == 0x0b0 || bits == 0x0f0 || bits == 0x170)
            BF_ADD (r, ", %u bit", (bits >> 4) + 1);
    }
    if (n >= 21) BF_ADD (r, ", %s", chans[(p[20] & 0xe) >> 1]);
    if (n >= 21) {
        unsigned long v = bf_be32 (p + 17) & 0xfffff0;
        for (size_t k = 0; k < sizeof rates / sizeof rates[0]; k++)
            if (rates[k].v == v) { BF_ADD (r, ", %s kHz", rates[k].khz); break; }
    }
    if (n >= 22) {
        if (p[21] & 0xf) BF_ADD (r, ", >4G samples");
        else if (n >= 26) {
            unsigned long s = bf_be32 (p + 22);
            if (s) BF_ADD (r, ", %lu samples", s);
            else BF_ADD (r, ", length unknown");
        }
    }
}

/* "string/c S" at OFF. */
static int
bf_at_ci (const unsigned char *p, size_t n, size_t off, const char *s)
{
    return off <= n && bf_tm_at_ci (p + off, n - off, s);
}

/* "string S" (S of 8 characters) compared at OFF: -2 when the file ends
   first, else <0, 0 or >0 as memcmp. */
static int
bf_cmp8 (const unsigned char *p, size_t n, size_t off, const char *s)
{
    if (off > n || n - off < 8) return -2;
    int c = memcmp (p + off, s, 8);
    return c < 0 ? -1 : c > 0;
}

/* vorbis: an Ogg page whose first packet is a Vorbis identification
   header, with the channels, rate and bit rates, then the encoder named in
   the comment header on the next page. */
static void
bf_ogg_vorbis (const unsigned char *p, size_t n, bf_result *r)
{
    static const char ff12[] = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";
    static const struct { const char *d, *v; } xo[] = {
        { "20020717", "1.0" }, { "20030909", "1.0.1" }, { "20040629", "1.1.0 RC1" }, { "20050304", "1.1.2" },
        { "20070622", "1.2.0" }, { "20090624", "1.2.2" }, { "20090709", "1.2.3" }, { "20100325", "1.3.1" },
        { "20101101", "1.3.2" }, { "20120203", "1.3.3" }, { "20140122", "1.3.4" }, { "20150105", "1.3.5" },
    };
    static const struct { const char *d, *v; } xp[] = {
        { "20010615", "1.0 RC1" }, { "20010813", "1.0 RC2" }, { "20010816", "RC2 - Garf tuned v1" },
        { "20011014", "RC2 - Garf tuned v2" }, { "20011217", "1.0 RC3" }, { "20011231", "1.0 RC3" },
    };
#define BF_L32(o) ((long) (int32_t) bf_le32 (p + (o)))
    snprintf (r->desc, sizeof r->desc, "Ogg data, Vorbis audio,");
    r->mime = "audio/ogg";
    /* A "!" test past the end of the file passes on the zero-padded
       value, as libmagic's match() lets it through. */
    unsigned char ver[4] = { 0 };
    memcpy (ver, p + 35, n - 35 < 4 ? n - 35 : 4);
    if (n < 39 || bf_le32 (ver)) BF_ADD (r, " UNKNOWN VERSION %lu,", bf_le32 (ver));
    else {
        if (n >= 40 && p[39] == 1) BF_ADD (r, " mono,");
        else if (n >= 40 && p[39] == 2) BF_ADD (r, " stereo,");
        else if (n >= 40 && p[39] > 2) BF_ADD (r, " %u channels,", p[39]);
        if (n >= 44) BF_ADD (r, " %lu Hz", bf_le32 (p + 40));
        if (n >= 60 && memcmp (p + 48, ff12, 12) < 0) {
            BF_ADD (r, ",");
            if (BF_L32 (52) != -1 && BF_L32 (52) != 0 && BF_L32 (52) != -1000) BF_ADD (r, " <%lu", bf_le32 (p + 52));
            if (BF_L32 (48) != -1) BF_ADD (r, " ~%lu", bf_le32 (p + 48));
            if (BF_L32 (44) != -1 && BF_L32 (44) != -1000 && BF_L32 (44) != 0) BF_ADD (r, " >%lu", bf_le32 (p + 44));
            BF_ADD (r, " bps");
        }
    }
#undef BF_L32
    if (n < 85) return;
    size_t c = (size_t) p[84] + 85;
    if (c > n || n - c < 7 || memcmp (p + c, "\x03vorbis", 7)) return;
    if (bf_at_ci (p, n, c + 11, "Xiphophorus libVorbis I")) {
        BF_ADD (r, ", created by: Xiphophorus libVorbis I");
        size_t d = c + 35;
        if (bf_cmp8 (p, n, d, "00000000") == 1) {
            int k;
            if (bf_cmp8 (p, n, d, "20000508") == -1) BF_ADD (r, " (<beta1, prepublic)");
            if ((k = bf_cmp8 (p, n, d, "20000508")) == 0) BF_ADD (r, " (1.0 beta 1 or beta 2)");
            if (k == 1 && bf_cmp8 (p, n, d, "20001031") == -1) BF_ADD (r, " (beta2-3)");
            if ((k = bf_cmp8 (p, n, d, "20001031")) == 0) BF_ADD (r, " (1.0 beta 3)");
            if (k == 1 && bf_cmp8 (p, n, d, "20010225") == -1) BF_ADD (r, " (beta3-4)");
            if ((k = bf_cmp8 (p, n, d, "20010225")) == 0) BF_ADD (r, " (1.0 beta 4)");
            if (k == 1 && bf_cmp8 (p, n, d, "20010615") == -1) BF_ADD (r, " (beta4-RC1)");
            for (size_t i = 0; i < sizeof xp / sizeof xp[0]; i++)
                if (!bf_cmp8 (p, n, d, xp[i].d)) BF_ADD (r, " (%s)", xp[i].v);
            if (bf_cmp8 (p, n, d, "20011231") == 1) BF_ADD (r, " (pre-1.0 CVS)");
        }
    }
    if (bf_at_ci (p, n, c + 11, "Xiph.Org libVorbis I")) {
        BF_ADD (r, ", created by: Xiph.Org libVorbis I");
        size_t d = c + 32;
        if (bf_cmp8 (p, n, d, "00000000") == 1) {
            if (bf_cmp8 (p, n, d, "20020717") == -1) BF_ADD (r, " (pre-1.0 CVS)");
            for (size_t i = 0; i < sizeof xo / sizeof xo[0]; i++)
                if (!bf_cmp8 (p, n, d, xo[i].d)) BF_ADD (r, " (%s)", xo[i].v);
        }
    }
}

/* Header fields file 5.46 decodes for BMP, WAVE, Java class and MIDI
   files that the curated table named DESC. */
static int
bf_media_details (const unsigned char *p, size_t n, const char *desc, bf_result *r)
{
#define BF_U16(o) (bf_has (n, (o), 2) ? (long) bf_le16 (p + (o)) : -1L)
#define BF_S32(o) ((long) (int32_t) bf_le32 (p + (o)))
    if (!strcmp (desc, "BMP image") && bf_has (n, 14, 4)) {
        /* "BM" then 0xCB02 or 0xCB03 can be a VDC bitmap instead. */
        unsigned cb = bf_be16 (p + 2);
        if ((cb == 0xcb02 && (!bf_has (n, 6, 2) || bf_le16 (p + 6))) ||
            (cb == 0xcb03 && bf_has (n, 14, 2) && !bf_le16 (p + 14)))
            return 0;
        unsigned long hs = bf_le32 (p + 14);
        const char *name = bf_bmp_format (hs);
        if (!name) return 0;
        snprintf (r->desc, sizeof r->desc, "PC bitmap, %s", name);
        r->mime = "image/bmp";
        if (hs == 48 || hs == 24) {
            r->mime = "application/octet-stream";   /* no !:mime there */
            return 1;
        }
        if (hs == 12) {
            if (BF_U16 (18) >= 0) BF_ADD (r, ", %ld x", BF_U16 (18));
            if (BF_U16 (20) >= 0) BF_ADD (r, " %ld", BF_U16 (20));
            if (BF_U16 (24) >= 0) BF_ADD (r, " x %ld", BF_U16 (24));
            bf_bmp_hotspot (p, n, r);
        } else if (hs == 16 || hs == 64) {
            if (bf_has (n, 18, 4)) BF_ADD (r, ", %lu x", bf_le32 (p + 18));
            if (bf_has (n, 22, 4)) BF_ADD (r, " %lu", bf_le32 (p + 22));
            if (BF_U16 (28) > 1) BF_ADD (r, " x %ld", BF_U16 (28));
            bf_bmp_hotspot (p, n, r);
            if (hs == 64 && BF_U16 (26) > 1) BF_ADD (r, ", %ld color planes", BF_U16 (26));
        } else {
            if (bf_has (n, 18, 4)) BF_ADD (r, ", %ld x", BF_S32 (18));
            if (bf_has (n, 22, 4)) BF_ADD (r, " %ld", BF_S32 (22));
            /* Windows 3.x: one "x" from the !:ext branches: a quad at 18
               (read zero-padded, libmagic checks no bounds for quads)
               of 320 x 400, else a "default" at 30, inside the file. */
            unsigned char q[8] = { 0 };
            memcpy (q, p + 18, n - 18 < 8 ? n - 18 : 8);
            if (hs != 40 || (bf_le32 (q) == 320 && bf_le32 (q + 4) == 400) || n >= 30)
                BF_ADD (r, " x");
            if (BF_U16 (28) >= 0) BF_ADD (r, " %ld", BF_U16 (28));
            if (hs == 40) {
                if (bf_has (n, 30, 4) && bf_le32 (p + 30)) BF_ADD (r, ", %lu compression", bf_le32 (p + 30));
                if (bf_has (n, 34, 4) && bf_le32 (p + 34)) BF_ADD (r, ", image size %lu", bf_le32 (p + 34));
                if (bf_has (n, 38, 4) && bf_le32 (p + 38)) {
                    BF_ADD (r, ", resolution %ld x", BF_S32 (38));
                    if (bf_has (n, 42, 4)) BF_ADD (r, " %ld px/m", BF_S32 (42));
                }
                if (bf_has (n, 50, 4) && bf_le32 (p + 50)) BF_ADD (r, ", %lu important colors", bf_le32 (p + 50));
            } else bf_bmp_hotspot (p, n, r);
        }
        BF_ADD (r, ", cbSize %lu", bf_le32 (p + 2));
        BF_ADD (r, ", bits offset %lu", bf_le32 (p + 10));
        return 1;
    }
    if (!strcmp (desc, "WebP image")) {
        strcpy (r->desc, "RIFF (little-endian) data, Web/P image");
        r->mime = "image/webp";
        if (n >= 21 && !memcmp (p + 12, "VP8L", 4) && p[20] == 0x2f) {
            BF_ADD (r, ", lossless");
            if (n >= 24 && (p[23] & 1)) BF_ADD (r, ", with alpha");
        } else if (n >= 21 && !memcmp (p + 12, "VP8X", 4) && bf_le32 (p + 16) == 10) {
            static const char *const features[] = {
                "animated", "XMP metadata", "EXIF metadata", "with alpha", "ICC profile"
            };
            for (unsigned i = 0; i < 5; i++)
                if (p[20] & (2U << i)) BF_ADD (r, ", %s", features[i]);
            if (n >= 28) BF_ADD (r, ", %lu+1", bf_le32 (p + 24) & 0xffffffUL);
            if (n >= 31) BF_ADD (r, "x%lu+1", bf_le32 (p + 27) & 0xffffffUL);
        }
        return 1;
    }
    if (!strcmp (desc, "Rich Text Format data") && n >= 6 && p[5] >= '0' && p[5] <= '9') {
        snprintf (r->desc, sizeof r->desc, "%s, version %c", desc, p[5]);
        r->mime = "text/rtf";
        if (bf_tm_search (p, n, 6, 502, "\\ansi") != (size_t) -1) BF_ADD (r, ", ANSI");
        return 1;
    }
    if (!strcmp (desc, "WAVE audio")) {
        snprintf (r->desc, sizeof r->desc, "RIFF (little-endian) data, WAVE audio");
        r->mime = "audio/x-wav";
        /* riff-walk from 12: "fmt " with a size over 15, or a LIST, DISP,
           bext or Fake chunk to step over. */
        size_t at = 12;
        for (int k = 0; k < 50 && n > 12 && p[12] && bf_has (n, at, 4); k++) {
            if (!memcmp (p + at, "fmt ", 4)) {
                if (bf_has (n, at + 4, 4) && BF_S32 (at + 4) > 15) bf_riff_wave (p, n, at + 8, r);
                break;
            }
            if ((memcmp (p + at, "LIST", 4) && memcmp (p + at, "DISP", 4) &&
                 memcmp (p + at, "bext", 4) && memcmp (p + at, "Fake", 4)) || !bf_has (n, at + 4, 4))
                break;
            long next = (long) at + 8 + BF_S32 (at + 4);
            if (next <= (long) at || (size_t) next >= n) break;
            at = (size_t) next;
        }
        return 1;
    }
    if (!strcmp (desc, "Java class data") && n >= 8 && bf_be32 (p + 4) > 30) {
        unsigned long v = bf_be32 (p + 4);
        snprintf (r->desc, sizeof r->desc, "compiled Java class data, version %u.%u",
                  bf_be16 (p + 6), bf_be16 (p + 4));
        if (v >= 0x2e && v <= 0x33) BF_ADD (r, " (Java 1.%lu)", v - 0x2c);
        else if (v == 0x34) BF_ADD (r, " (Java 1.8)");
        else if (v >= 0x35 && v <= 0x46) BF_ADD (r, " (Java SE %lu)", v - 0x2c);
        r->mime = "application/x-java-applet";
        return 1;
    }
    if (!strcmp (desc, "FLAC audio")) {
        bf_flac (p, n, r);
        return 1;
    }
    if (!strcmp (desc, "Ogg Vorbis audio") && n >= 5 && p[4]) {
        snprintf (r->desc, sizeof r->desc, "Ogg data UNKNOWN REVISION %u", p[4]);
        r->mime = "application/octet-stream";
        return 1;
    }
    if (!strcmp (desc, "Ogg Vorbis audio") && n >= 35 && !memcmp (p + 28, "\x01vorbis", 7)) {
        bf_ogg_vorbis (p, n, r);
        return 1;
    }
    if (!strncmp (desc, "TIFF image (", 12)) {
        bf_tiff (p, n, r);
        r->mime = "image/tiff";
        return 1;
    }
    if (!strncmp (desc, "Ogg ", 4)) {
        bf_ogg (p, n, r);
        return 1;
    }
    if (n >= 3 && !memcmp (p, "ID3", 3)) {
        bf_id3 (p, n, r);
        return 1;
    }
    if (!strcmp (desc, "MPEG ADTS")) {
        bf_mpeg_adts (p, n, r);
        return 1;
    }
    if (!strcmp (desc, "Standard MIDI data")) {
        snprintf (r->desc, sizeof r->desc, "Standard MIDI data");
        if (bf_has (n, 8, 2)) BF_ADD (r, " (format %d)", (short) bf_be16 (p + 8));
        if (bf_has (n, 10, 2)) {
            int t = (short) bf_be16 (p + 10);
            BF_ADD (r, " using %d track%s", t, t > 1 ? "s" : "");
        }
        if (bf_has (n, 12, 2)) BF_ADD (r, " at 1/%u", bf_be16 (p + 12) & 0x7fff);
        r->mime = "audio/midi";
        return 1;
    }
#undef BF_U16
#undef BF_S32
    return 0;
}

/* A text soft-magic description SOFT with the encoding, as ascmagic joins
   them: a trailing " text" becomes ", ", a trailing " text executable" too
   with " executable" after the encoding's "text", else ", " is added. */
static void
bf_soft_desc (bf_result *r, const char *soft, const bf_text *tx)
{
    size_t sl = strlen (soft);
    int x = 0;
    if (sl >= 5 && !strcmp (soft + sl - 5, " text")) sl -= 5;
    else if (sl >= 16 && !strcmp (soft + sl - 16, " text executable")) sl -= 16, x = 1;
    snprintf (r->desc, sizeof r->desc, "%.*s, %s text%s%s", (int) sl, soft, tx->name,
              x ? " executable" : "", tx->notes);
}

/* Describe the first N bytes of a regular file or stream. */
static void
bf_describe (const unsigned char *buf, size_t n, const unsigned char *tail, int fd, bf_result *r)
{
    bf_text tx;
    int text = n > 1 && bf_text_info (buf, n < bf_encoding ? n : bf_encoding, &tx);
    r->mime = NULL;
    r->charset = NULL;
    r->zmime = NULL;
    r->mode_sep = " ";
    r->desc[0] = '\0';
    if (n == 0) {
        snprintf (r->desc, sizeof r->desc, "empty");
        r->mode_sep = ", ";
        r->mime = "inode/x-empty";
        r->charset = "binary";
        return;
    }
    if (n == 1) {
        strcpy (r->desc, "very short file (no magic)");
        r->mime = "application/octet-stream";
        r->charset = "binary";
        return;
    }
    if (n >= 4 && n < 18 && !memcmp (buf, "\177ELF", 4)) {
        strcpy (r->desc, "ELF");
        if (n >= 5 && (buf[4] == 1 || buf[4] == 2)) BF_ADD (r, " %d-bit", 32 * buf[4]);
        if (n >= 6 && (buf[5] == 1 || buf[5] == 2)) BF_ADD (r, " %s", buf[5] == 1 ? "LSB" : "MSB");
        if (n >= 8 && !buf[7]) BF_ADD (r, " (SYSV)");
        r->mime = n == 4 ? "text/plain" : "application/octet-stream";
        r->charset = n == 4 ? "ebcdic" : "binary";
        return;
    }
    if (bf_elf_full (buf, n, fd, r) || bf_archive_db (buf, n, fd, r) || bf_pyc (buf, n, r)) {
        r->charset = "binary";
        return;
    }
    if (bf_detailed (buf, n, tail, r)) {
        if (!r->mime) r->mime = text ? "text/plain" : "application/octet-stream";
        if (!r->charset) r->charset = text ? tx.charset : "binary";
        return;
    }
    /* mail.news names "#! rnews" batched news, not a script. */
    if (text && !(bf_excluded & (MAGIC_NO_CHECK_TEXT | MAGIC_NO_CHECK_SOFT)) && bf_tm_at (buf, n, "#! rnews")) {
        snprintf (r->desc, sizeof r->desc, "batched news, %s text%s", tx.name, tx.notes);
        r->mime = "message/rfc822";
        r->charset = tx.charset;
        return;
    }
    if (n >= 5 && memcmp (buf, "#!AMR", 5) == 0) {
        int wb = n >= 8 && memcmp (buf, "#!AMR-WB", 8) == 0;
        snprintf (r->desc, sizeof r->desc, "Adaptive Multi-Rate Codec (%s)",
                  wb ? "Wideband" : "GSM telephony");
        r->mime = "audio/AMR";
        r->charset = text ? tx.charset : "binary";
        return;
    }
    if (!(bf_excluded & MAGIC_NO_CHECK_TEXT) && bf_script (buf, n, &tx, text, r)) return;
    size_t probe = n < BF_PROBE_LEN ? n : BF_PROBE_LEN;
    const char *desc = bf_classify (buf, probe, text);
    if (bf_media_unnamed (buf, n, desc)) desc = "data";
    if (!strcmp (desc, "data") && n >= BF_ISO9660_MAGIC_OFFSET + 5
        && !memcmp (buf + BF_ISO9660_MAGIC_OFFSET, "CD001", 5))
        desc = "ISO 9660 CD-ROM filesystem data";
    r->charset = text ? tx.charset : "binary";
    if (text && (!strcmp (desc, "HTML document") || !strcmp (desc, "XML document"))) {
        /* sgml: an XML declaration whose version is followed by an <svg
           element within 4096 bytes, then a sitemap, XHTML and the like,
           outrank the generic XML rules. Some JavaScript rules outrank
           an HTML rule that does not see a doctype at offset 0. */
        if (!(bf_excluded & (MAGIC_NO_CHECK_SOFT | MAGIC_NO_CHECK_TEXT))) {
            const char *mime = NULL;
            char sd[sizeof r->desc];
            if (bf_text_soft (buf, n, &tx, sd, sizeof sd, &mime, desc[0] == 'X' ? bf_tm_xml_decl : bf_tm_js_html)) {
                bf_soft_desc (r, sd, &tx);
                r->mime = mime;
                return;
            }
        }
        if (desc[0] == 'X' && n > 15 && !memcmp (buf, "<?xml version=\"", 15)) {
            size_t e = 15;
            while (e < n && e < 24 && buf[e] != '"') e++;
            snprintf (r->desc, sizeof r->desc, "XML %.*s document", (int) (e - 15), (const char *) buf + 15);
        } else snprintf (r->desc, sizeof r->desc, "%s", desc);
        BF_ADD (r, ", %s text%s", tx.name, tx.notes);
        r->mime = desc[0] == 'H' ? "text/html" : "text/xml";
        return;
    }
    if (!strncmp (desc, "Unicode text, UTF-16", 20) || !strncmp (desc, "Unicode text, UTF-32", 20)) {
        if (text && !(bf_excluded & MAGIC_NO_CHECK_TEXT)) {
            if (!strncmp (tx.charset, "utf-32", 6)) strcpy (r->desc, tx.name);
            else snprintf (r->desc, sizeof r->desc, "%s text%s", tx.name, tx.notes);
            r->mode_sep = " , ";
            r->mime = "text/plain";
        } else {
            strcpy (r->desc, "data");
            r->mime = "application/octet-stream";
        }
        return;
    }
    if (!strcmp (desc, "data") && n >= 1084 && memcmp (buf + 1080, "M.K.", 4) == 0) {
        snprintf (r->desc, sizeof r->desc, "4-channel Protracker module sound data");
        r->mime = "audio/x-mod";
        r->charset = "binary";
        return;
    }
    if (!strcmp (desc, "ASCII text") || !strcmp (desc, "UTF-8 text") || !strcmp (desc, "ISO-8859 text") ||
        !strcmp (desc, "data") || !strcmp (desc, "Unicode text, UTF-8 (with BOM) text")) {
        int j = text && !(bf_excluded & MAGIC_NO_CHECK_JSON) ? bf_json (buf, n) : 0;
        if (j) {
            snprintf (r->desc, sizeof r->desc, "%s", j == 2 ? "New Line Delimited JSON text data" : "JSON text data");
            r->mime = j == 2 ? "application/x-ndjson" : "application/json";
            return;
        }
        if (text && !(bf_excluded & MAGIC_NO_CHECK_CSV) && bf_csv (buf, n)) {
            snprintf (r->desc, sizeof r->desc, "CSV %s text", tx.name);
            r->mime = "text/csv";
            return;
        }
        /* mail.news: "From " at offset 0 is a binary rule, so the text
           encoding is not added. */
        if (!(bf_excluded & MAGIC_NO_CHECK_SOFT) && bf_tm_at (buf, n, "From ")) {
            char line[512];
            bf_tm_line (buf, n, 0, line, sizeof line);
            snprintf (r->desc, sizeof r->desc, "Mailbox text, 1st line \"%s\"", line);
            r->mime = "application/mbox";
            return;
        }
        if (text && !(bf_excluded & MAGIC_NO_CHECK_TEXT)) {
            const char *mime = NULL, *soft = NULL;
            char sd[sizeof r->desc];
            if (!(bf_excluded & MAGIC_NO_CHECK_SOFT))
                soft = bf_text_soft (buf, n, &tx, sd, sizeof sd, &mime, bf_text_magic);
            if (soft) {
                bf_soft_desc (r, soft, &tx);
                r->mime = mime;
                return;
            }
            if (!strcmp (tx.charset, "utf-7")) strcpy (r->desc, tx.name);
            else snprintf (r->desc, sizeof r->desc, "%s text%s", tx.name, tx.notes);
            /* libmagic's text test adds ", " after anything already printed. */
            r->mode_sep = " , ";
            r->mime = "text/plain";
        } else {
            snprintf (r->desc, sizeof r->desc, "data");
            r->mime = "application/octet-stream";
        }
        return;
    }
    if (!strcmp (desc, "Netpbm image data")) {
        static const char *const types[] = { "image/x-portable-bitmap", "image/x-portable-graymap",
                                             "image/x-portable-pixmap" };
        r->mime = types[(buf[1] - '1') % 3];
    }
    if (bf_media_details (buf, n, desc, r)) {
        if (!r->mime) r->mime = text ? "text/plain" : "application/octet-stream";
        return;
    }
    snprintf (r->desc, sizeof r->desc, "%s", desc);
    bf_set_mime (r);
}

/* Measure and emit with the same multibyte decoder. Invalid bytes
   occupy four columns even in raw mode, as in file_mbswidth. */
static size_t
bf_name (const char *s, int emit)
{
    mbstate_t state = {0};
    size_t width = 0, left = strlen (s);
    while (left) {
        wchar_t wc;
        size_t n = mbrtowc (&wc, s, left, &state);
        int invalid = n == (size_t) -1 || n == (size_t) -2 || n == 0;
        if (invalid) {
            memset (&state, 0, sizeof state);
            n = 1;
            wc = (unsigned char) *s;
        }
        int escape = invalid || (!bf_raw && !iswprint (wc));
        int columns = escape ? 4 : wcwidth (wc);
        width += columns > 0 ? (size_t) columns : 1;
        if (emit) {
            if (!bf_raw && escape) printf ("\\%03o", (unsigned char) wc);
            else fwrite (s, 1, n, stdout);
        }
        left -= n;
        s += n;
    }
    return width;
}

static void
bf_prefix (const char *path, int brief, size_t width)
{
    if (brief || !width) return;
    int stream = !strcmp (path, "-");
    size_t used = bf_name (stream ? "/dev/stdin" : path, 1);
    if (stream) used = 1;
    if (bf_print0) putchar ('\0');
    if (bf_print0 > 1) return;
    fputs (bf_sep, stdout);
    if (!bf_nopad)
        while (used++ < width) putchar (' ');
    putchar (' ');
}

static void
bf_error (const char *path, int error_mode,
          const char *operation, int error_number)
{
    printf ("%s%s `%s' (%s)%c", error_mode ? "ERROR: " : "",
            operation, path, strerror (error_number), bf_print0 > 1 ? '\0' : '\n');
}

/* Read up to BF_BYTES_MAX bytes, as libmagic does. */
static ssize_t
bf_read (int fd, unsigned char *buf, size_t cap)
{
    size_t n = 0;
    while (n < cap) {
        ssize_t r = read (fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (r < 0) return n ? (ssize_t) n : -1;
        if (r == 0) break;
        n += (size_t) r;
    }
    return (ssize_t) n;
}

enum { BF_OUT_DESC, BF_OUT_MIME, BF_OUT_TYPE, BF_OUT_ENC, BF_OUT_EXT, BF_OUT_APPLE };

/* Extension annotations for the built-in signatures. Custom databases
   supply their own !:ext annotations through libmagic. */
static const char *
bf_extension (const bf_result *r)
{
    const char *mime = r->mime;
    if (!strcmp (mime, "application/zip"))
        return !strcmp (r->desc, "Zip archive data (empty)") ? "zip/cbz" : "???";
    static const struct { const char *mime, *ext; } types[] = {
        { "image/x-portable-bitmap", "pbm" }, { "image/x-portable-graymap", "pgm" },
        { "image/x-portable-pixmap", "ppm/pnm" },
        { "image/gif", "gif" }, { "image/png", "png" },
        { "image/jpeg", "jpeg/jpg/jpe/jfif" }, { "image/tiff", "tif/tiff" },
        { "image/webp", "webp" }, { "image/bmp", "bmp" },
        { "image/vnd.microsoft.icon", "ico" }, { "application/pdf", "pdf" },
        { "application/wasm", "wasm" },
        { "application/x-7z-compressed", "7z/cb7" }, { "application/x-xz", "xz" },
        { "application/x-lzma", "lzma" },
        { "application/x-bzip2", "bz2" }, { "application/zstd", "zst" },
        { "application/gzip", "gz/tgz/tpz/ipk/vbox-extpack/svgz/blend/dia/gnucash/rdata/xoj" },
        { "application/x-compress", "Z" },
        { "text/rtf", "rtf" }, { "application/x-gettext-translation", "gmo/mo" },
        { "application/x-java-applet", "class" }, { "audio/x-wav", "wav/wave" },
        { "application/x-archive", "a/lib/ar" }, { "application/x-cpio", "cpio" },
        { "application/x-iso9660-image", "iso/iso9660" }, { "application/x-tar", "tar/ustar" },
        { "application/x-raw-disk-image", "/luks/img/luksVolumeHeaderBackUp" },
        { "application/x-dosexec", "exe/com/vlm/drv" }, { "video/mp4", "mp4" },
        { "application/pgp-encrypted", "asc" }, { "image/svg+xml", "svg" },
        { "application/vnd.android.package-archive", "apk" },
        { "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx" },
        { "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx" },
        { "application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx" },
        { "application/vnd.sqlite3", "/sqlite/sqlite3/db/db3/dbe/sdb/help/ide/localstorage/sqlar/xowa/mbtiles" }
    };
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
        if (!strcmp (mime, types[i].mime)) return types[i].ext;
    return "???";
}

static void
bf_emit (int out, const bf_result *r)
{
    if (out == BF_OUT_DESC) {
        if (r->mode[0]) printf ("%s%s", r->mode, r->mode_sep);
        fputs (r->desc, stdout);
    } else if (out == BF_OUT_EXT) fputs (bf_extension (r), stdout);
    else if (out == BF_OUT_APPLE) {
        const char *code = !strcmp (r->mime, "image/gif") ? "8BIMGIFf"
                         : !strcmp (r->mime, "image/jpeg") ? "8BIMJPEG"
                         : !strcmp (r->mime, "text/rtf") ? "????RTF"
                         : !strcmp (r->mime, "application/postscript") ? "ASPSTEXT" : "UNKNUNKN";
        fputs (code, stdout);
    }
    else if (out == BF_OUT_TYPE) fputs (r->mime, stdout);
    else if (out == BF_OUT_ENC) fputs (r->charset ? r->charset : "ERROR: (null)", stdout);
    else if (!r->charset) fputs (r->mime, stdout);
    else if (r->zmime) printf ("%s; charset=%s compressed-encoding=%s; charset=binary",
                               r->mime, r->charset, r->zmime);
    else printf ("%s; charset=%s", r->mime, r->charset);
    putchar (bf_print0 > 1 ? '\0' : '\n');
}

static void
bf_inode (bf_result *r, const char *desc, const char *mime)
{
    snprintf (r->desc, sizeof r->desc, "%s", desc);
    r->mode_sep = ", ";
    r->mime = mime;
    r->charset = "binary";
}

static void
bf_set_mode (bf_result *r, mode_t mode)
{
    static const struct { mode_t bit; const char *name; } bits[] = {
        { S_ISUID, "setuid" }, { S_ISGID, "setgid" }, { S_ISVTX, "sticky" }
    };
    r->mode[0] = '\0';
    for (size_t i = 0; i < sizeof bits / sizeof bits[0]; i++)
        if (mode & bits[i].bit) {
            size_t used = strlen (r->mode);
            snprintf (r->mode + used, sizeof r->mode - used, "%s%s", used ? ", " : "", bits[i].name);
        }
}

/* A file that stat finds but open refuses: file(1) says what it can, in
   every output mode, and does not count it as an error. */
static void
bf_unreadable (const char *path, int out, mode_t mode, const bf_result *r)
{
    if (out == BF_OUT_DESC && r->mode[0]) printf ("%s ", r->mode);
    if (access (path, W_OK) == 0) fputs ("writable, ", stdout);
    if (access (path, X_OK) == 0) fputs ("executable, ", stdout);
    if (S_ISREG (mode)) fputs ("regular file, ", stdout);
    fputs ("no read permission", stdout);
    putchar (bf_print0 > 1 ? '\0' : '\n');
}

/* Inspect the first ZIP member without spawning a helper or extracting
   files. Only accept complete, unencrypted stored or deflated records
   with sizes in the local header and a matching CRC. */
static ssize_t
bf_zip_member (const unsigned char *p, size_t n, unsigned char *dst)
{
    if (n < 30 || memcmp (p, "PK\003\004", 4) || (bf_le16 (p + 6) & 9)) return -1;
    size_t at = 30U + bf_le16 (p + 26) + bf_le16 (p + 28);
    size_t packed = bf_le32 (p + 18), len = bf_le32 (p + 22);
    if (at > n || packed > n - at || len > bf_bytes) return -1;
    unsigned method = bf_le16 (p + 8);
    if (method == 0 && packed == len)
        memcpy (dst, p + at, len);
    else if (method == 8) {
        z_stream z = {0};
        if (inflateInit2 (&z, -MAX_WBITS) != Z_OK) return -1;
        z.next_in = (unsigned char *) p + at;
        z.avail_in = (uInt) packed;
        z.next_out = dst;
        z.avail_out = (uInt) bf_bytes;
        int rc = inflate (&z, Z_FINISH);
        inflateEnd (&z);
        if (rc != Z_STREAM_END || z.total_out != len || z.total_in != packed) return -1;
    } else return -1;
    return crc32 (0, dst, (uInt) len) == bf_le32 (p + 14) ? (ssize_t) len : -1;
}

/* Decode at most the prefix the classifier can inspect. A large compressed
   file may supply only the first BF_BYTES_MAX bytes of its input. */
static ssize_t
bf_decode_prefix (const unsigned char *buf, size_t n, unsigned char *inner,
                  const char *mime)
{
    if (n >= 4 && !memcmp (buf, "PK\003\004", 4)) return bf_zip_member (buf, n, inner);
    if (!strcmp (mime, "application/x-xz") || !strcmp (mime, "application/x-lzma")) {
        lzma_stream xz = LZMA_STREAM_INIT;
        lzma_ret init = !strcmp (mime, "application/x-xz") ? lzma_stream_decoder (&xz, 128ULL << 20, 0)
                                                           : lzma_alone_decoder (&xz, 128ULL << 20);
        if (init != LZMA_OK) return -1;
        xz.next_in = buf;
        xz.avail_in = n;
        xz.next_out = inner;
        xz.avail_out = bf_bytes;
        lzma_ret rc = lzma_code (&xz, LZMA_RUN);
        size_t got = bf_bytes - xz.avail_out;
        lzma_end (&xz);
        return rc == LZMA_STREAM_END || (rc == LZMA_OK && got) ? (ssize_t) got : -1;
    }
    if (!strcmp (mime, "application/x-bzip2")) {
        bz_stream bz = {0};
        if (BZ2_bzDecompressInit (&bz, 0, 0) != BZ_OK) return -1;
        bz.next_in = (char *) buf;
        bz.avail_in = (unsigned int) n;
        bz.next_out = (char *) inner;
        bz.avail_out = bf_bytes;
        int rc = BZ2_bzDecompress (&bz);
        size_t got = bf_bytes - bz.avail_out;
        BZ2_bzDecompressEnd (&bz);
        return rc == BZ_STREAM_END || (rc == BZ_OK && got) ? (ssize_t) got : -1;
    }
    z_stream z = {0};
    if (inflateInit2 (&z, MAX_WBITS + 32) != Z_OK) return -1;
    z.next_in = (unsigned char *) buf;
    z.avail_in = (uInt) n;
    z.next_out = inner;
    z.avail_out = bf_bytes;
    int rc = inflate (&z, Z_FINISH);
    size_t got = bf_bytes - z.avail_out;
    inflateEnd (&z);
    return rc == Z_STREAM_END || rc == Z_BUF_ERROR || rc == Z_OK ? (ssize_t) got : -1;
}

/* -z keeps the outer description. -Z reports only the contents. */
static void
bf_describe_compressed (const unsigned char *buf, size_t n, bf_result *r)
{
    if (!bf_uncompress || (bf_excluded & MAGIC_NO_CHECK_COMPRESS)) return;
    if (!(n >= 4 && !memcmp (buf, "PK\003\004", 4)) && strcmp (r->mime, "application/zlib") &&
        strcmp (r->mime, "application/x-xz") &&
        strcmp (r->mime, "application/x-lzma") &&
        strcmp (r->mime, "application/x-bzip2") &&
        (n < 18 || strcmp (r->mime, "application/gzip"))) return;
    unsigned char *inner = malloc (bf_bytes);
    if (!inner) return;
    ssize_t got = bf_decode_prefix (buf, n, inner, r->mime);
    if (got < 0) { free (inner); return; }
    bf_result in;
    bf_describe (inner, got, NULL, -1, &in);
    free (inner);
    char outer[sizeof r->desc];
    snprintf (outer, sizeof outer, "%s", r->desc);
    char *note = strstr (outer, ", original size modulo");
    if (note) *note = '\0';
    if (bf_uncompress == 2) snprintf (r->desc, sizeof r->desc, "%s", in.desc);
    else {
        snprintf (r->desc, sizeof r->desc, "%s", in.desc);
        size_t space = sizeof r->desc - strlen (r->desc);
        if (space > 3) BF_ADD (r, " (%.*s)", (int) space - 4, outer);
    }
    if (got) r->mode_sep = in.mode_sep;
    r->zmime = bf_uncompress == 1 ? r->mime : NULL;
    r->mime = in.mime;
    r->charset = in.charset;
}

static int
bf_file (const char *path, unsigned char *buf, int out, int error_mode, int deref, int special)
{
    bf_result res = {0};
    /* "-" reads standard input; file(1) labels it "/dev/stdin". */
    if (strcmp (path, "-") == 0) {
        ssize_t n = bf_read (STDIN_FILENO, buf, bf_bytes);
        if (n < 0) n = 0;
        /* Only a file has an end that can be looked at. */
        struct stat input;
        unsigned char tail[4];
        int ended = !fstat (STDIN_FILENO, &input) && S_ISREG (input.st_mode) && input.st_size >= 4
                    && pread (STDIN_FILENO, tail, 4, input.st_size - 4) == 4;
        bf_describe (buf, (size_t) n, ended ? tail : NULL, -1, &res);
        bf_describe_compressed (buf, (size_t) n, &res);
        if (bf_excluded & MAGIC_NO_CHECK_ENCODING) res.charset = "binary";
        bf_emit (out, &res);
        return 0;
    }

    struct stat st;
    if ((deref ? stat (path, &st) : lstat (path, &st)) < 0) {
        bf_error (path, error_mode,
                  error_mode ? "cannot stat" : "cannot open", errno);
        return error_mode;
    }
    if (S_ISLNK (st.st_mode)) {
        char target[4096];
        ssize_t tl = readlink (path, target, sizeof target - 1);
        target[tl < 0 ? 0 : tl] = '\0';
        struct stat ts;
        int broken = stat (path, &ts) < 0;
        snprintf (res.desc, sizeof res.desc, "%ssymbolic link to %.*s", broken ? "broken " : "",
                  (int) sizeof res.desc - 26, target);
        res.mime = "inode/symlink";
        /* file 5.46 gives a broken link no charset ("ERROR: (null)"
           for --mime-encoding); mirror it. */
        res.charset = broken ? NULL : "binary";
        bf_emit (out, &res);
        return 0;
    }
    bf_set_mode (&res, st.st_mode);
    char kind[64];
    if (S_ISDIR (st.st_mode)) bf_inode (&res, "directory", "inode/directory");
    else if (S_ISFIFO (st.st_mode)) bf_inode (&res, "fifo (named pipe)", "inode/fifo");
    else if (S_ISSOCK (st.st_mode)) bf_inode (&res, "socket", "inode/socket");
    else if ((S_ISBLK (st.st_mode) || S_ISCHR (st.st_mode)) && !special) {
        snprintf (kind, sizeof kind, "%s special (%u/%u)",
                  S_ISBLK (st.st_mode) ? "block" : "character",
                  major (st.st_rdev), minor (st.st_rdev));
        bf_inode (&res, kind, S_ISBLK (st.st_mode) ? "inode/blockdevice" : "inode/chardevice");
    } else if (!S_ISREG (st.st_mode) && !S_ISBLK (st.st_mode) && !S_ISCHR (st.st_mode))
        bf_inode (&res, "special file", "application/octet-stream");
    else {
        int flags = O_RDONLY | O_CLOEXEC;
        int fd = open (path, flags | (bf_preserve ? O_NOATIME : 0));
        if (fd < 0 && bf_preserve && errno == EPERM)
            fd = open (path, flags);  /* Non-owners may still read the file. */
        if (fd < 0) {
            /* An empty file is known from stat alone. */
            if (S_ISREG (st.st_mode) && st.st_size == 0) {
                bf_describe (buf, 0, NULL, -1, &res);
                bf_emit (out, &res);
            } else
                bf_unreadable (path, out, st.st_mode, &res);
            return 0;
        }
        ssize_t n = bf_read (fd, buf, bf_bytes);
        if (n < 0) {
            int saved_errno = errno;
            close (fd);
            bf_error (path, error_mode, "read error", saved_errno);
            return error_mode;
        }
        unsigned char tail[4];
        const unsigned char *tp = NULL;
        if (st.st_size >= 4 && (off_t) n == st.st_size) tp = buf + n - 4;
        else if (st.st_size >= 4 && pread (fd, tail, 4, st.st_size - 4) == 4) tp = tail;
        bf_describe (buf, (size_t) n, tp, fd, &res);
        bf_describe_compressed (buf, (size_t) n, &res);
        if (bf_excluded & MAGIC_NO_CHECK_ENCODING) res.charset = "binary";
        close (fd);
    }
    bf_emit (out, &res);
    return 0;
}

/* The shell's include path shadows the system getopt.h, as for ls. */
struct option { const char *name; int has_arg; int *flag; int val; };
extern int getopt_long (int, char *const *, const char *, const struct option *, int *);

enum { BF_HELP = 256, BF_QUIET, BF_APPLE, BF_EXT, BF_TYPE, BF_ENCODING };
static const struct option bf_options[] = {
    { "help", 0, NULL, BF_HELP }, { "version", 0, NULL, 'v' },
    { "magic-file", 1, NULL, 'm' }, { "uncompress", 0, NULL, 'z' },
    { "uncompress-noreport", 0, NULL, 'Z' }, { "brief", 0, NULL, 'b' },
    { "checking-printout", 0, NULL, 'c' }, { "exclude", 1, NULL, 'e' },
    { "exclude-quiet", 1, NULL, BF_QUIET }, { "files-from", 1, NULL, 'f' },
    { "separator", 1, NULL, 'F' }, { "mime", 0, NULL, 'i' },
    { "apple", 0, NULL, BF_APPLE }, { "extension", 0, NULL, BF_EXT },
    { "mime-type", 0, NULL, BF_TYPE }, { "mime-encoding", 0, NULL, BF_ENCODING },
    { "keep-going", 0, NULL, 'k' }, { "list", 0, NULL, 'l' },
    { "dereference", 0, NULL, 'L' }, { "no-dereference", 0, NULL, 'h' },
    { "no-buffer", 0, NULL, 'n' }, { "no-pad", 0, NULL, 'N' },
    { "print0", 0, NULL, '0' }, { "preserve-date", 0, NULL, 'p' },
    { "parameter", 1, NULL, 'P' }, { "raw", 0, NULL, 'r' },
    { "special-files", 0, NULL, 's' }, { "no-sandbox", 0, NULL, 'S' },
    { "compile", 0, NULL, 'C' }, { "debug", 0, NULL, 'd' },
    { NULL, 0, NULL, 0 }
};

static int
bf_usage (void)
{
    const char *prog = bos_shim_prog_name ("file");
    fprintf (stderr,
        "Usage: %s [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n"
        "            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n"
        "            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n"
        "            <file> ...\n"
        "       %s -C [-m <magicfiles>]\n"
        "       %s [--help]\n", prog, prog, prog);
    return 1;
}

static int
bf_exclude (const char *name)
{
    static const struct { const char *name; int flag; } tests[] = {
        { "apptype", MAGIC_NO_CHECK_APPTYPE }, { "ascii", MAGIC_NO_CHECK_TEXT },
        { "cdf", MAGIC_NO_CHECK_CDF }, { "compress", MAGIC_NO_CHECK_COMPRESS },
        { "csv", MAGIC_NO_CHECK_CSV }, { "elf", MAGIC_NO_CHECK_ELF },
        { "encoding", MAGIC_NO_CHECK_ENCODING }, { "json", MAGIC_NO_CHECK_JSON },
        { "simh", MAGIC_NO_CHECK_SIMH }, { "soft", MAGIC_NO_CHECK_SOFT },
        { "tar", MAGIC_NO_CHECK_TAR }, { "text", MAGIC_NO_CHECK_TEXT },
        { "tokens", MAGIC_NO_CHECK_TOKENS }
    };
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++)
        if (!strcmp (name, tests[i].name)) return tests[i].flag;
    return -1;
}

/* The order matters for abbreviated parameter names. Keep the prefix and
   recursion limits bounded even on overflow or a negative argument. */
static const struct { const char *name; int id; size_t limit; } bf_params[] = {
    { "bytes", MAGIC_PARAM_BYTES_MAX, BF_BYTES_MAX },
    { "elf_notes", MAGIC_PARAM_ELF_NOTES_MAX, UINT16_MAX },
    { "elf_phnum", MAGIC_PARAM_ELF_PHNUM_MAX, UINT16_MAX },
    { "elf_shnum", MAGIC_PARAM_ELF_SHNUM_MAX, UINT16_MAX },
    { "elf_shsize", MAGIC_PARAM_ELF_SHSIZE_MAX, 128U << 20 },
    { "encoding", MAGIC_PARAM_ENCODING_MAX, BF_BYTES_MAX },
    { "indir", MAGIC_PARAM_INDIR_MAX, 100 },
    { "name", MAGIC_PARAM_NAME_MAX, 256 },
    { "regex", MAGIC_PARAM_REGEX_MAX, UINT16_MAX },
    { "magwarn", MAGIC_PARAM_MAGWARN_MAX, UINT16_MAX }
};
#define BF_NPARAMS (sizeof bf_params / sizeof bf_params[0])

typedef struct {
    magic_t magic;
    unsigned char *buf;          /* Only allocated without a database. */
    int flags, brief, out, custom;
    size_t values[BF_NPARAMS];
    int set[BF_NPARAMS];
} bf_engine;

static int
bf_param (bf_engine *e, const char *spec)
{
    const char *eq = strchr (spec, '=');
    for (size_t i = 0; eq && i < BF_NPARAMS; i++)
        if (!strncmp (spec, bf_params[i].name, (size_t) (eq - spec))) {
            unsigned long long v = strtoull (eq + 1, NULL, 10);
            e->values[i] = v > bf_params[i].limit ? bf_params[i].limit : (size_t) v;
            e->set[i] = 1;
            return 0;
        }
    fprintf (stderr, "%s: Unknown param %s\n", bos_shim_prog_name ("file"), spec);
    return 1;
}

static const char *
bf_database (void)
{
    static const char *const paths[] = {
        "/etc/magic:/usr/lib/file/magic.mgc", "/etc/magic:/usr/share/misc/magic.mgc"
    };
    struct stat st;
    int local = !stat ("/etc/magic", &st) && S_ISREG (st.st_mode) && !access ("/etc/magic", R_OK);
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        const char *db = strchr (paths[i], ':') + 1;
        if (!stat (db, &st) && S_ISREG (st.st_mode) && st.st_size >= 8 && !access (db, R_OK))
            return local ? paths[i] : db;
    }
    return NULL;
}

static int
bf_magic_error (magic_t m, int err)
{
    const char *msg = m ? magic_error (m) : "Can't create magic";
    fprintf (stderr, "%s: %s", bos_shim_prog_name ("file"), msg ? msg : "could not find any valid magic files!");
    if (err) fprintf (stderr, " (%s)", strerror (err));
    putc ('\n', stderr);
    return 1;
}

/* The first -f fixes the database and its flags. Later -P changes still
   apply, as do output options such as -b and -F. */
static int
bf_prepare (bf_engine *e, const char *path, int flags)
{
    if (!e->magic && !e->buf) {
        if (!path) path = getenv ("MAGIC");
        e->custom = path != NULL;
        if (!path) path = bf_database ();
        e->flags = flags;
        bf_raw = flags & MAGIC_RAW;
        if (path || (flags & MAGIC_NO_CHECK_SOFT)) {
            e->magic = magic_open (flags);
            if (!e->magic) return bf_magic_error (NULL, errno);
            if (magic_load (e->magic, path ? path : "/dev/null") < 0) {
                if (e->custom) return bf_magic_error (e->magic, errno);
                magic_close (e->magic);
                e->magic = NULL;
            }
        }
        if (!e->magic) {
            e->buf = malloc (BF_BYTES_MAX);
            if (!e->buf) {
                fputs ("file: out of memory\n", stderr);
                return 1;
            }
            bf_excluded = flags;
            bf_preserve = flags & MAGIC_PRESERVE_ATIME;
            bf_uncompress = flags & MAGIC_COMPRESS_TRANSP ? 2 : !!(flags & MAGIC_COMPRESS);
            e->out = flags & MAGIC_EXTENSION ? BF_OUT_EXT : flags & MAGIC_APPLE ? BF_OUT_APPLE
                   : (flags & MAGIC_MIME) == MAGIC_MIME ? BF_OUT_MIME
                   : flags & MAGIC_MIME_TYPE ? BF_OUT_TYPE
                   : flags & MAGIC_MIME_ENCODING ? BF_OUT_ENC : BF_OUT_DESC;
        }
    }
    for (size_t i = 0; i < BF_NPARAMS; i++) {
        if (!e->set[i]) continue;
        int id = bf_params[i].id;
        if (id == MAGIC_PARAM_BYTES_MAX) bf_bytes = e->values[i];
        if (id == MAGIC_PARAM_ENCODING_MAX) bf_encoding = e->values[i];
        if (id == MAGIC_PARAM_REGEX_MAX) bf_regex = e->values[i];
        if (e->magic && magic_setparam (e->magic, id, &e->values[i]) < 0) {
            fprintf (stderr, "file: Can't set %s (%s)\n", bf_params[i].name, strerror (errno));
            return 1;
        }
    }
    return 0;
}

/* libmagic delegates ZIP to an external gzip. For a seekable ZIP we
   can give the same database the member and the container as buffers.
   A buffer has no central directory lookup, just as in file_zmagic. */
static int
bf_zip_contents (bf_engine *e, const char *path)
{
    int stream = !strcmp (path, "-");
    struct stat st;
    if (stream ? fstat (0, &st) : e->flags & MAGIC_SYMLINK ? stat (path, &st) : lstat (path, &st))
        return 0;
    if (!S_ISREG (st.st_mode) || (st.st_mode & (S_ISUID | S_ISGID | S_ISVTX)) || bf_bytes < 30)
        return 0;
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (!(e->flags & MAGIC_SYMLINK)) flags |= O_NOFOLLOW;
    if (e->flags & MAGIC_PRESERVE_ATIME) flags |= O_NOATIME;
    int fd = stream ? STDIN_FILENO : open (path, flags);
    if (fd < 0) return 0;
    off_t pos = stream ? lseek (fd, 0, SEEK_CUR) : 0;
    unsigned char sig[4];
    unsigned char *buf = NULL, *inner = NULL;
    int done = 0;
    if (pos < 0 || pread (fd, sig, 4, pos) != 4 || memcmp (sig, "PK\003\004", 4))
        goto out;
    buf = malloc (bf_bytes);
    inner = malloc (bf_bytes);
    if (!buf || !inner) goto out;
    ssize_t n = pread (fd, buf, bf_bytes, pos);
    if (n < 0) goto out;
    ssize_t len = bf_zip_member (buf, (size_t) n, inner);
    if (len < 0) goto out;
    magic_setflags (e->magic, e->flags & ~(MAGIC_COMPRESS | MAGIC_COMPRESS_TRANSP));
    const char *s = magic_buffer (e->magic, inner, (size_t) len);
    if (s) {
        int mime = e->flags & MAGIC_MIME;
        fputs (s, stdout);
        if (!(e->flags & MAGIC_COMPRESS_TRANSP) && (!mime || mime == MAGIC_MIME)) {
            const char *outer = magic_buffer (e->magic, buf, (size_t) n);
            if (outer) printf (mime ? " compressed-encoding=%s" : " (%s)", outer);
        }
        done = 1;
    }
    magic_setflags (e->magic, e->flags);
out:
    if (!stream) close (fd);
    free (buf);
    free (inner);
    return done;
}

/* Upstream's DOS date formatter supplies a weekday without computing
   one. Debian omits it. Restrict the fix to the standard ZIP rule. */
static void
bf_print_magic (const char *s)
{
    const char *zip = strstr (s, "Zip archive data, made by v");
    const char *date = zip ? strstr (zip, ", last modified ") : NULL;
    if (date) {
        date += sizeof ", last modified " - 1;
        if (!strncmp (date, "Sun, ", 5)) {
            fwrite (s, 1, (size_t) (date - s), stdout);
            s = date + 5;
        }
    }
    fputs (s, stdout);
}

static int
bf_process (bf_engine *e, const char *path, size_t width)
{
    int failed = 0;
    bf_prefix (path, e->brief, width);
    if (e->magic) {
        int zip = (e->flags & MAGIC_COMPRESS) && !(e->flags & MAGIC_NO_CHECK_COMPRESS)
                  && bf_zip_contents (e, path);
        const char *s = zip ? "" : magic_file (e->magic, !strcmp (path, "-") ? NULL : path);
        if (s && e->custom) fputs (s, stdout);
        else if (s) bf_print_magic (s);
        else {
            const char *error = magic_error (e->magic);
            printf ("ERROR: %s", error ? error : "(null)");
            failed = 1;
        }
        putchar (bf_print0 > 1 ? '\0' : '\n');
    } else
        failed = bf_file (path, e->buf, e->out, !!(e->flags & MAGIC_ERROR),
                          e->flags & MAGIC_SYMLINK, e->flags & MAGIC_DEVICES);
    if (bf_no_buffer && fflush (stdout)) failed = 1;
    return failed || ferror (stdout);
}

/* Store names together for alignment. With -n, emit each complete line
   before waiting for another and reuse the same storage. */
static int
bf_namefile (bf_engine *e, const char *path)
{
    FILE *f = !strcmp (path, "-") ? stdin : fopen (path, "r");
    if (!f) {
        fprintf (stderr, "%s: Cannot open `%s' (%s)\n", bos_shim_prog_name ("file"), path, strerror (errno));
        return 1;
    }
    char *names = NULL;
    size_t len = 0, start = 0, cap = 0, width = 0;
    int failed = 0;
    for (;;) {
        int c = getc_unlocked (f);
        if (c == EOF && start == len) break;
        if (len == cap) {
            size_t next = cap ? cap * 2 : 4096;
            char *p = next <= (16U << 20) ? realloc (names, next) : NULL;
            if (!p) {
                fputs ("file: Cannot allocate memory for file list\n", stderr);
                failed = 1;
                break;
            }
            cap = next;
            names = p;
        }
        if (c != '\n' && c != EOF) {
            names[len++] = (char) c;
            continue;
        }
        names[len] = '\0';
        char *name = names + start;
        size_t w = bf_name (name, 0);
        if (bf_no_buffer) {
            failed |= bf_process (e, name, w);
            len = 0;
            if (ferror (stdout)) break;
        } else {
            if (w > width) width = w;
            start = len = start + strlen (name) + 1;
        }
        if (c == EOF) break;
    }
    if (ferror (f)) {
        fprintf (stderr, "%s: Cannot read `%s' (%s)\n", bos_shim_prog_name ("file"), path, strerror (errno));
        failed = 1;
    }
    if (f != stdin) fclose (f);
    for (size_t off = 0; off < start && !ferror (stdout); off += strlen (names + off) + 1)
        failed |= bf_process (e, names + off, width);
    free (names);
    return failed;
}

static int
bf_action (int action, const char *path, int flags)
{
    if (!path) path = getenv ("MAGIC");
    if (path || action == 'C') flags |= MAGIC_CHECK;
    if (!path && action != 'C') path = bf_database ();
    magic_t m = magic_open (flags);
    if (!m) return bf_magic_error (NULL, errno);
    int rc = action == 'C' ? magic_compile (m, path)
           : action == 'c' ? magic_check (m, path) : magic_list (m, path);
    if (rc < 0) bf_magic_error (m, 0);
    magic_close (m);
    return rc < 0;
}

static int
bf_run (int argc, char **argv, bf_engine *e)
{
    int flags = MAGIC_NO_COMPRESS_FORK, action = 0, listed = 0, failed = 0, bad = 0;
    const char *path = NULL;
    if (getenv ("POSIXLY_CORRECT")) flags |= MAGIC_SYMLINK;
    optind = 0;
    opterr = 1;
    int c;
    while ((c = getopt_long (argc, argv, "bcCde:Ef:F:hiklLm:nNpP:rsSvzZ0", bf_options, NULL)) != -1) {
        switch (c) {
        case BF_HELP:
            for (size_t i = 0; file_doc[i]; i++) puts (file_doc[i]);
            return 0;
        case 'v': puts ("file 1.0 (bash-loadable)"); return 0;
        case BF_APPLE: flags |= MAGIC_APPLE; break;
        case BF_EXT: flags |= MAGIC_EXTENSION; break;
        case BF_TYPE: flags |= MAGIC_MIME_TYPE; break;
        case BF_ENCODING: flags |= MAGIC_MIME_ENCODING; break;
        case 'i': flags |= MAGIC_MIME; break;
        case '0': bf_print0++; break;
        case 'b': e->brief++; break;
        case 'c': case 'C': case 'l': action = c; break;
        case 'd': flags |= MAGIC_DEBUG | MAGIC_CHECK; break;
        case 'E': flags |= MAGIC_ERROR; break;
        case 'e': case BF_QUIET: {
            int bit = bf_exclude (optarg);
            if (bit >= 0) flags |= bit;
            else if (c == 'e') bad = 1;
            break;
        }
        case 'f':
            if (action) return bf_usage ();
            if (bf_prepare (e, path, flags)) return 1;
            failed |= bf_namefile (e, optarg);
            listed = 1;
            break;
        case 'F': bf_sep = optarg; break;
        case 'h': flags &= ~MAGIC_SYMLINK; break;
        case 'L': flags |= MAGIC_SYMLINK; break;
        case 'k': flags |= MAGIC_CONTINUE; break;
        case 'm': path = optarg; break;
        case 'n': bf_no_buffer = 1; break;
        case 'N': bf_nopad = 1; break;
        case 'p': flags |= MAGIC_PRESERVE_ATIME; break;
        case 'P': if (bf_param (e, optarg)) return 1; break;
        case 'r': flags |= MAGIC_RAW; break;
        case 's': flags |= MAGIC_DEVICES; break;
        case 'S': break;
        case 'z': flags |= MAGIC_COMPRESS; break;
        case 'Z': flags |= MAGIC_COMPRESS | MAGIC_COMPRESS_TRANSP; break;
        default: bad = 1; break;
        }
    }
    if (bad) return bf_usage ();
    if (failed) return 1;
    if (action) return bf_action (action, path, flags);
    if (bf_prepare (e, path, flags)) return 1;
    if (optind == argc) return listed ? 0 : bf_usage ();

    size_t width = 0;
    for (int i = optind; i < argc; i++) {
        size_t w = bf_name (argv[i], 0);
        if (w > width) width = w;
    }
    if (e->brief == 2) e->brief = argc - optind == 1;
    for (int i = optind; i < argc && !ferror (stdout); i++)
        failed |= bf_process (e, argv[i], width);
    return failed;
}

/* libmagic has process-wide state, can change signal dispositions and
   may wait on input. Keep it and libc's getopt state out of the shell. */
static void
bf_main (int argc, char **argv)
{
    bf_engine e = {0};
    bos_pipe_as_given ();
    bos_stdout_block ("file");
    argv[0] = (char *) bos_shim_prog_name ("file");
    int failed = bf_run (argc, argv, &e);
    if (e.magic) magic_close (e.magic);
    free (e.buf);
    if (fflush (stdout) || ferror (stdout)) failed = 1;
    _exit (failed);
}

int
file_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, bf_main);
}

char *file_doc[] = {
    "Identify file types via magic-byte signatures.",
    "",
    "    file [-0bEhiLNsZz] [-F SEP] [-f NAMEFILE] [--mime-type] [--mime-encoding] [--help|--version] [FILE...]",
    "",
    "    -b, --brief    do not prepend `FILE: ' (print the type only)",
    "    -m, --magic-file PATH  use the supplied magic database",
    "    -c, --checking-printout  check and display the parsed magic rules",
    "    -d, --debug    show magic debugging output",
    "    -C, --compile  compile -m, or the default database, to a .mgc file",
    "    MAGIC          environment variable naming the database when -m is omitted",
    "    --extension    show known extensions separated by slashes",
    "    -p, --preserve-date  preserve the access time when permitted",
    "    -E             report filesystem errors with failure status",
    "    -i, --mime     print the MIME type and charset (text/plain; charset=us-ascii)",
    "    --mime-type    print only the MIME type (installed magic database when present)",
    "    --mime-encoding  print only the charset",
    "    -e, --exclude TEST   skip a named classification test",
    "        apptype, ascii, cdf, compress, csv, elf, encoding, json, simh,",
    "        soft, tar, text or tokens",
    "    --exclude-quiet TEST  skip a test and ignore unknown test names",
    "    -L, --dereference  follow symbolic links",
    "    -h, --no-dereference  describe the link itself",
    "    -f NAMEFILE, --files-from=NAMEFILE  also describe each name listed,",
    "                   one per line, in NAMEFILE (`-' = standard input)",
    "    -s, --special-files  read block and character devices as files",
    "    -z, --uncompress  look inside compressed files",
    "    -Z, --uncompress-noreport  describe only the contents",
    "    -0, --print0   terminate names with NUL; repeat for descriptions too",
    "    -F SEP, --separator=SEP  put SEP after each name instead of `:'",
    "    -N, --no-pad   do not align the descriptions",
    "    -k, --keep-going  report every match (needs the magic database)",
    "    -r, --raw      print unprintable characters in names unescaped",
    "    -n, --no-buffer  flush after each file and stream name lists",
    "    -S, --no-sandbox  accepted; there is no sandbox to turn off",
    "    -P, --parameter NAME=VALUE  set bytes, encoding, indir, name, regex,",
    "        magwarn, elf_notes, elf_phnum, elf_shnum or elf_shsize",
    "    --apple        print Apple creator/type codes",
    "    -l, --list     list the strength of each magic pattern",
    "    --help         show this help",
    "    -v, --version  show version",
    "",
    "A FILE of `-' reads standard input (reported as /dev/stdin).",
    "",
    "Use the installed magic database when available. Without one, a",
    "smaller set of signatures and text rules is built into the shell.",
    "Read at most 7 MiB per input. External decompressors are disabled.",
    "",
    "Output: `FILE: TYPE-DESCRIPTION` (aligned across operands).",
    "Filesystem errors are printed on stdout; by default they do not fail.",
    (char *)NULL
};

struct builtin file_struct = {
    "file",
    file_builtin,
    BUILTIN_ENABLED,
    file_doc,
    "file [-0bEhiLNsZz] [-F SEP] [-f NAMEFILE] [--mime-type] [--mime-encoding] [--help|--version] [FILE...]",
    0
};
