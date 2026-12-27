/* SPDX-License-Identifier: MIT */
/* ELF identifiers by machine and numeric value, checked with Debian
   readelf 2.44 on probe objects. Holes in the tables are unnamed.
   Values shared by multiple machines are grouped in the dispatchers. */
#ifndef BASHOS_READELF_NAMES_H
#define BASHOS_READELF_NAMES_H
enum { RE_GENERIC=65536, RE_SOLARIS };

static const char *const re_machines[] = {
    "None", "WE32100", "Sparc", "Intel 80386", "MC68000", "MC88000", "Intel MCU", "Intel 80860",
    "MIPS R3000", "IBM System/370", "MIPS R4000 big-endian", "Sparc v9 (old)", [15]="HPPA",
    [17]="Fujitsu VPP500", "Sparc v8+", "Intel 80960", "PowerPC", "PowerPC64", "IBM S/390", "SPU",
    [36]="Renesas V850 (using RH850 ABI)", "Fujitsu FR20", "TRW RH32", "MCORE", "ARM",
    "Digital Alpha (old)", "Renesas / SuperH SH", "Sparc v9", "Siemens Tricore", "ARC",
    "Renesas H8/300", "Renesas H8/300H", "Renesas H8S", "Renesas H8/500", "Intel IA-64",
    "Stanford MIPS-X", "Motorola Coldfire", "Motorola MC68HC12 Microcontroller",
    "Fujitsu Multimedia Accelerator", "Siemens PCP", "Sony nCPU embedded RISC processor",
    "Denso NDR1 microprocessor", "Motorola Star*Core processor", "Toyota ME16 processor",
    "STMicroelectronics ST100 processor", "Advanced Logic Corp. TinyJ embedded processor",
    "Advanced Micro Devices X86-64", "Sony DSP processor", "Digital Equipment Corp. PDP-10",
    "Digital Equipment Corp. PDP-11", "Siemens FX66 microcontroller",
    "STMicroelectronics ST9+ 8/16 bit microcontroller", "STMicroelectronics ST7 8-bit microcontroller",
    "Motorola MC68HC16 Microcontroller", "Motorola MC68HC11 Microcontroller",
    "Motorola MC68HC08 Microcontroller", "Motorola MC68HC05 Microcontroller", "Silicon Graphics SVx",
    "STMicroelectronics ST19 8-bit microcontroller", "Digital VAX",
    "Axis Communications 32-bit embedded processor", "Infineon Technologies 32-bit embedded cpu",
    "Element 14 64-bit DSP processor", "LSI Logic's 16-bit DSP processor",
    "Donald Knuth's educational 64-bit processor",
    "Harvard Universitys's machine-independent object format", "Vitesse Prism",
    "Atmel AVR 8-bit microcontroller", "Fujitsu FR30", "d10v", "d30v", "Renesas V850",
    "Renesas M32R (formerly Mitsubishi M32r)", "mn10300", "mn10200", "picoJava", "OpenRISC 1000",
    "ARCompact", "Tensilica Xtensa Processor", "Alphamosaic VideoCore processor",
    "Thompson Multimedia General Purpose Processor", "National Semiconductor 32000 series",
    "Tenor Network TPC processor", "Trebia SNP 1000 processor",
    "STMicroelectronics ST200 microcontroller", "Ubicom IP2xxx 8-bit microcontrollers",
    "MAX Processor", "National Semiconductor CompactRISC", "Fujitsu F2MC16",
    "Texas Instruments msp430 microcontroller", "Analog Devices Blackfin",
    "S1C33 Family of Seiko Epson processors", "Sharp embedded microprocessor",
    "Arca RISC microprocessor", "Unicore", "eXcess 16/32/64-bit configurable embedded CPU",
    "Icera Semiconductor Inc. Deep Execution Processor", "Altera Nios II",
    "National Semiconductor CRX microprocessor", "Motorola XGATE embedded processor",
    "Infineon Technologies xc16x", "Renesas M16C series microprocessors",
    "Microchip Technology dsPIC30F Digital Signal Controller",
    "Freescale Communication Engine RISC core", "Renesas M32c", [131]="Altium TSK3000 core",
    "Freescale RS08 embedded processor", [134]="Cyan Technology eCOG2 microprocessor",
    "SUNPLUS S+Core", "New Japan Radio (NJR) 24-bit DSP Processor", "Broadcom VideoCore III processor",
    "Lattice Mico32", "Seiko Epson C17 family", "Texas Instruments TMS320C6000 DSP family",
    "Texas Instruments TMS320C2000 DSP family", "Texas Instruments TMS320C55x DSP family",
    [144]="TI PRU I/O processor", [160]="STMicroelectronics 64bit VLIW Data Signal Processor",
    "Cypress M8C microprocessor", "Renesas R32C series microprocessors",
    "NXP Semiconductors TriMedia architecture family", "QUALCOMM DSP6 Processor",
    "Intel 8051 and variants", "STMicroelectronics STxP7x family",
    "Andes Technology compact code size embedded RISC processor family",
    "Cyan Technology eCOG1X family", "Dallas Semiconductor MAXQ30 Core microcontrollers",
    "New Japan Radio (NJR) 16-bit DSP Processor", "M2000 Reconfigurable RISC Microprocessor",
    "Cray Inc. NV2 vector architecture", "Renesas RX",
    "Imagination Technologies Meta processor architecture",
    "MCST Elbrus general purpose hardware architecture", "Cyan Technology eCOG16 family",
    "Xilinx MicroBlaze", "Freescale Extended Time Processing Unit", "Infineon Technologies SLE9X core",
    "Intel L1OM", "Intel K1OM", "Intel (reserved)", "AArch64", "ARM (reserved)",
    "Atmel Corporation 32-bit microprocessor", "STMicroeletronics STM8 8-bit microcontroller",
    "Tilera TILE64 multicore architecture family", "Tilera TILEPro multicore architecture family",
    "Xilinx MicroBlaze", "NVIDIA CUDA architecture", "Tilera TILE-Gx multicore architecture family",
    "CloudShield architecture family", "KIPO-KAIST Core-A 1st generation processor family",
    "KIPO-KAIST Core-A 2nd generation processor family", "ARCv2",
    "Open8 8-bit RISC soft processor core", "Renesas RL78", "Broadcom VideoCore V processor",
    "Renesas 78K0R", "Freescale 56800EX Digital Signal Controller (DSC)",
    "Beyond BA1 CPU architecture", "Beyond BA2 CPU architecture", "XMOS xCORE processor family",
    "Microchip 8-bit PIC(r) family", "Intel Graphics Technology", [210]="KM211 KM32 32-bit processor",
    "KM211 KMX32 32-bit processor", "KM211 KMX16 16-bit processor", "KM211 KMX8 8-bit processor",
    "KM211 KVARC processor", "Paneve CDP architecture family", "Cognitive Smart Memory Processor",
    "Bluechip Systems CoolEngine", "Nanoradio Optimized RISC", "CSR Kalimba architecture family",
    "Zilog Z80", "CDS VISIUMcore processor", "FTDI Chip FT32", "Moxie", "AMD GPU", [243]="RISC-V",
    "Lanai 32-bit processor", "CEVA Processor Architecture Family", "CEVA X2 Processor Family",
    "Linux BPF", "Graphcore Intelligent Processing Unit", "Imagination Technologies",
    "Netronome Flow Processor", "NEC Vector Engine", "C-SKY", "Synopsys ARCv3 64-bit processor",
    "MOS Technology MCS 6502 processor", "Synopsys ARCv3 32-bit processor",
    "Kalray VLIW core of the MPPA processor family", "WDC 65816/65C816", "LoongArch",
};

static const char *const re_abis[] = {
    "UNIX - System V", "UNIX - HP-UX", "UNIX - NetBSD", "UNIX - GNU", [6]="UNIX - Solaris",
    "UNIX - AIX", "UNIX - IRIX", "UNIX - FreeBSD", "UNIX - TRU64", "Novell - Modesto",
    "UNIX - OpenBSD", "VMS - OpenVMS", "HP - Non-Stop Kernel", "AROS", "FenixOS", "Nuxi CloudABI",
    "Stratus Technologies OpenVOS", [51]="CUDA",
};

static const char *const re_section_type_generic_60000001[] = {
    "ANDROID_REL", "ANDROID_RELA",
};

static const char *const re_section_type_generic_6fff4c00[] = {
    "LLVM_ODRTAB", "LLVM_LINKER_OPTIONS", [3]="LLVM_ADDRSIG", "LLVM_DEPENDENT_LIBRARIES",
    "LLVM_SYMPART", "LLVM_PART_EHDR", "LLVM_PART_PHDR", "LLVM_BB_ADDR_MAP_V0",
    "LLVM_CALL_GRAPH_PROFILE", "LLVM_BB_ADDR_MAP", "LLVM_OFFLOADING", "LLVM_LTO",
};

static const char *const re_section_type_generic_6ffffff0[] = {
    "VERSYM", [5]="GNU_ATTRIBUTES", "GNU_HASH", "GNU_LIBLIST", "CHECKSUM", "GNU_OBJECT_ONLY",
    "SUNW_MOVE", "SUNW_COMDAT", "SUNW_SYMINFO", "VERDEF", "VERNEED", "VERSYM",
};

static const char *const re_section_type_generic_7ffffffd[] = {
    "AUXILIARY", [2]="FILTER",
};

static const char *const re_section_type_solaris_6fffffee[] = {
    "SUNW_ancillary", "SUNW_capchain", "SUNW_capinfo", "SUNW_symsort", "SUNW_tlssort", "SUNW_LDYNSYM",
    "SUNW_dof", "SUNW_cap", "SUNW_SIGNATURE", "SUNW_ANNOTATE", "SUNW_DEBUGSTR", "SUNW_DEBUG",
    "SUNW_move", [14]="SUNW_syminfo", "SUNW_verdef", "SUNW_verneed", "SUNW_versym",
};

static const char *const re_section_type_8_70000000[] = {
    "MIPS_LIBLIST", "MIPS_MSYM", "MIPS_CONFLICT", "MIPS_GPTAB", "MIPS_UCODE", "MIPS_DEBUG",
    "MIPS_REGINFO", "MIPS_PACKAGE", "MIPS_PACKSYM", "MIPS_RELD", [11]="MIPS_IFACE", "MIPS_CONTENT",
    "MIPS_OPTIONS", [16]="MIPS_SHDR", "MIPS_FDESC", "MIPS_EXTSYM", "MIPS_DENSE", "MIPS_PDESC",
    "MIPS_LOCSYM", "MIPS_AUXSYM", "MIPS_OPTSYM", "MIPS_LOCSTR", "MIPS_LINE", "MIPS_RFDESC",
    "MIPS_DELTASYM", "MIPS_DELTAINST", "MIPS_DELTACLASS", "MIPS_DWARF", "MIPS_DELTADECL",
    "MIPS_SYMBOL_LIB", "MIPS_EVENTS", "MIPS_TRANSLATE", "MIPS_PIXIE", "MIPS_XLATE", "MIPS_XLATE_DEBUG",
    "MIPS_WHIRL", "MIPS_EH_REGION", "MIPS_XLATE_OLD", "MIPS_PDR_EXCEPTION", "MIPS_ABIFLAGS",
    "MIPS_XHASH",
};

static const char *const re_section_type_15_70000000[] = {
    "PARISC_EXT", "PARISC_UNWIND", "PARISC_DOC", "PARISC_ANNOT", "PARISC_DLKM", [8]="PARISC_SYMEXTN",
    "PARISC_STUBS",
};

static const char *const re_section_type_36_70000000[] = {
    "V850 Small Common", "V850 Tiny Common", "V850 Zero Common",
};

static const char *const re_section_type_40_70000001[] = {
    "ARM_EXIDX", "ARM_PREEMPTMAP", "ARM_ATTRIBUTES", "ARM_DEBUGOVERLAY", "ARM_OVERLAYSECTION",
};

static const char *const re_section_type_50_60000000[] = {
    "VMS_TRACE", "VMS_TIE_SIGNATURES", "VMS_DEBUG", "VMS_DEBUG_STR", "VMS_LINKAGES",
    "VMS_SYMBOL_VECTOR", "VMS_FIXUP",
};

static const char *const re_section_type_50_70000000[] = {
    "IA_64_EXT", "IA_64_UNWIND",
};

static const char *const re_section_type_140_70000001[] = {
    "C6000_UNWIND", "C6000_PREEMPTMAP", "C6000_ATTRIBUTES",
};

static const char *const re_section_type_183_70000003[] = {
    "AARCH64_ATTRIBUTES", "AARCH64_AUTH_RELR", [4]="AARCH64_MEMTAG_GLOBALS_STATIC",
    "AARCH64_MEMTAG_GLOBALS_DYNAMIC",
};

static const char *const re_section_type_250_70000001[] = {
    "NFP_MECONFIG", "NFP_INITREG",
};

static const char *const re_section_type_36902_70000001[] = {
    "DEBUG", "REGINFO",
};

static const char *re_section_type(unsigned machine, unsigned value)
{
    switch (machine) {
    case RE_GENERIC:
        if (value-0x60000001u<2) return re_section_type_generic_60000001[value-0x60000001u];
        if (value-0x6fff4c00u<13) return re_section_type_generic_6fff4c00[value-0x6fff4c00u];
        if (value-0x6ffffff0u<16) return re_section_type_generic_6ffffff0[value-0x6ffffff0u];
        if (value-0x7ffffffdu<3) return re_section_type_generic_7ffffffd[value-0x7ffffffdu];
        break;
    case RE_SOLARIS:
        if (value-0x6fffffeeu<18) return re_section_type_solaris_6fffffee[value-0x6fffffeeu];
        break;
    case 8: case 10:
        if (value-0x70000000u<44) return re_section_type_8_70000000[value-0x70000000u];
        break;
    case 15:
        if (value-0x70000000u<10) return re_section_type_15_70000000[value-0x70000000u];
        break;
    case 20: case 21:
        if (value==0x7fffffff) return "ORDERED";
        break;
    case 36: case 87:
        if (value-0x70000000u<3) return re_section_type_36_70000000[value-0x70000000u];
        if (value==0x80000000) return "RENESAS IOP";
        break;
    case 40:
        if (value-0x70000001u<5) return re_section_type_40_70000001[value-0x70000001u];
        break;
    case 45: case 93: case 195: case 253: case 255:
        if (value==0x70000001) return "ARC_ATTRIBUTES";
        break;
    case 50:
        if (value-0x60000000u<7) return re_section_type_50_60000000[value-0x60000000u];
        if (value-0x70000000u<2) return re_section_type_50_70000000[value-0x70000000u];
        break;
    case 62: case 180: case 181:
        if (value==0x70000001) return "X86_64_UNWIND";
        break;
    case 105:
        if (value==0x70000003) return "MSP430_ATTRIBUTES";
        break;
    case 140:
        if (value-0x70000001u<3) return re_section_type_140_70000001[value-0x70000001u];
        break;
    case 183:
        if (value-0x70000003u<6) return re_section_type_183_70000003[value-0x70000003u];
        break;
    case 243:
        if (value==0x70000003) return "RISCV_ATTRIBUTES";
        break;
    case 250:
        if (value-0x70000001u<2) return re_section_type_250_70000001[value-0x70000001u];
        break;
    case 252:
        if (value==0x70000001) return "CSKY_ATTRIBUTES";
        break;
    case 36902:
        if (value-0x70000001u<2) return re_section_type_36902_70000001[value-0x70000001u];
        break;
    }
    return NULL;
}

static const char *const re_segment_type_generic_6474e550[] = {
    "GNU_EH_FRAME", "GNU_STACK", "GNU_RELRO", "GNU_PROPERTY", "GNU_SFRAME",
};

static const char *const re_segment_type_generic_65a3dbe5[] = {
    "OPENBSD_MUTABLE", "OPENBSD_RANDOMIZE", "OPENBSD_WXNEEDED", "OPENBSD_NOBTCF", "OPENBSD_SYSCALLS",
};

static const char *const re_segment_type_solaris_6ffffffa[] = {
    "SUNW_BSS", "SUNW_STACK", "SUNW_DTRACE", "SUNW_CAP",
};

static const char *const re_segment_type_8_70000000[] = {
    "REGINFO", "RTPROC", "OPTIONS", "ABIFLAGS",
};

static const char *const re_segment_type_15_70000000[] = {
    "PARISC_ARCHEXT", "PARISC_UNWIND", "PARISC_WEAKORD",
};

static const char *const re_segment_type_40_70000000[] = {
    "ARM_ARCHEXT", "ARM_EXIDX",
};

static const char *const re_segment_type_50_70000000[] = {
    "IA_64_ARCHEXT", "IA_64_UNWIND",
};

static const char *const re_segment_type_183_70000000[] = {
    "AARCH64_ARCHEXT", [2]="AARCH64_MEMTAG",
};

static const char *re_segment_type(unsigned machine, unsigned value)
{
    switch (machine) {
    case RE_GENERIC:
        if (value==0x8) return "NUM";
        if (value-0x6474e550u<5) return re_segment_type_generic_6474e550[value-0x6474e550u];
        if (value-0x65a3dbe5u<5) return re_segment_type_generic_65a3dbe5[value-0x65a3dbe5u];
        break;
    case RE_SOLARIS:
        if (value==0x6474e550) return "SUNW_EH_FRAME";
        if (value-0x6ffffffau<4) return re_segment_type_solaris_6ffffffa[value-0x6ffffffau];
        break;
    case 8: case 10:
        if (value-0x70000000u<4) return re_segment_type_8_70000000[value-0x70000000u];
        break;
    case 15:
        if (value-0x70000000u<3) return re_segment_type_15_70000000[value-0x70000000u];
        break;
    case 22:
        if (value==0x70000000) return "S390_PGSTE";
        break;
    case 40:
        if (value-0x70000000u<2) return re_segment_type_40_70000000[value-0x70000000u];
        break;
    case 50:
        if (value-0x70000000u<2) return re_segment_type_50_70000000[value-0x70000000u];
        break;
    case 140:
        if (value==0x70000000) return "C6000_PHATTR";
        break;
    case 183:
        if (value-0x70000000u<3) return re_segment_type_183_70000000[value-0x70000000u];
        break;
    case 243:
        if (value==0x70000003) return "RISCV_ATTRIBUTES";
        break;
    }
    return NULL;
}

static const char *const re_dynamic_tag_generic_6ffffdf4[] = {
    "GNU_FLAGS_1", "GNU_PRELINKED", "GNU_CONFLICTSZ", "GNU_LIBLISTSZ", "CHECKSUM", "PLTPADSZ",
    "MOVEENT", "MOVESZ", "FEATURE", "POSFLAG_1", "SYMINSZ", "SYMINENT",
};

static const char *const re_dynamic_tag_generic_6ffffef5[] = {
    "GNU_HASH", "TLSDESC_PLT", "TLSDESC_GOT", "GNU_CONFLICT", "GNU_LIBLIST", "CONFIG", "DEPAUDIT",
    "AUDIT", "PLTPAD", "MOVETAB", "SYMINFO",
};

static const char *const re_dynamic_tag_generic_6ffffff0[] = {
    "VERSYM", [9]="RELACOUNT", "RELCOUNT", "FLAGS_1", "VERDEF", "VERDEFNUM", "VERNEED", "VERNEEDNUM",
};

static const char *const re_dynamic_tag_generic_7ffffffd[] = {
    "AUXILIARY", "USED", "FILTER",
};

static const char *const re_dynamic_tag_solaris_6000000d[] = {
    "SUNW_AUXILIARY", "SUNW_RTLDINF", "SUNW_FILTER", "SUNW_CAP", "SUNW_SYMTAB", "SUNW_SYMSZ",
    "SUNW_SORTENT", "SUNW_SYMSORT", "SUNW_SYMSORTSZ", "SUNW_TLSSORT", "SUNW_TLSSORTSZ", "SUNW_CAPINFO",
    "SUNW_STRPAD", "SUNW_CAPCHAIN", "SUNW_LDMACH", [16]="SUNW_CAPCHAINENT", [18]="SUNW_CAPCHAINSZ",
    [20]="SUNW_PARENT",
};

static const char *const re_dynamic_tag_8_70000001[] = {
    "MIPS_RLD_VERSION", "MIPS_TIME_STAMP", "MIPS_ICHECKSUM", "MIPS_IVERSION", "MIPS_FLAGS",
    "MIPS_BASE_ADDRESS", "MIPS_MSYM", "MIPS_CONFLICT", "MIPS_LIBLIST", "MIPS_LOCAL_GOTNO",
    "MIPS_CONFLICTNO", [15]="MIPS_LIBLISTNO", "MIPS_SYMTABNO", "MIPS_UNREFEXTNO", "MIPS_GOTSYM",
    "MIPS_HIPAGENO", [21]="MIPS_RLD_MAP", "MIPS_DELTA_CLASS", "MIPS_DELTA_CLASS_NO",
    "MIPS_DELTA_INSTANCE", "MIPS_DELTA_INSTANCE_NO", "MIPS_DELTA_RELOC", "MIPS_DELTA_RELOC_NO",
    "MIPS_DELTA_SYM", "MIPS_DELTA_SYM_NO", [31]="MIPS_DELTA_CLASSSYM", "MIPS_DELTA_CLASSSYM_NO",
    "MIPS_CXX_FLAGS", "MIPS_PIXIE_INIT", "MIPS_SYMBOL_LIB", "MIPS_LOCALPAGE_GOTIDX",
    "MIPS_LOCAL_GOTIDX", "MIPS_HIDDEN_GOTIDX", "MIPS_PROTECTED_GOTIDX", "MIPS_OPTIONS",
    "MIPS_INTERFACE", "MIPS_DYNSTR_ALIGN", "MIPS_INTERFACE_SIZE", "MIPS_RLD_TEXT_RESOLVE_ADDR",
    "MIPS_PERF_SUFFIX", "MIPS_COMPACT_SIZE", "MIPS_GP_VALUE", "MIPS_AUX_DYNAMIC", "MIPS_PLTGOT",
    [51]="MIPS_RWPLT", "MIPS_RLD_MAP_REL", "MIPS_XHASH",
};

static const char *const re_dynamic_tag_15_6000000d[] = {
    "HP_GST_EPLTREL", "HP_GST_EPLTRELSZ", "HP_FILTERED", "HP_FILTER_TLS", "HP_COMPAT_FILTERED",
    "HP_LAZYLOAD", "HP_BIND_NOW_COUNT", "PLT", "PLT_SIZE", "DLT", "DLT_SIZE",
};

static const char *const re_dynamic_tag_20_70000000[] = {
    "PPC_GOT", "PPC_OPT",
};

static const char *const re_dynamic_tag_21_70000000[] = {
    "PPC64_GLINK", "PPC64_OPD", "PPC64_OPDSZ", "PPC64_OPT",
};

static const char *const re_dynamic_tag_50_6000000d[] = {
    "VMS_SUBTYPE", [2]="VMS_IMGIOCNT", [8]="VMS_LNKFLAGS", [10]="VMS_VIR_MEM_BLK_SIZ",
    [12]="VMS_IDENT", [16]="VMS_NEEDED_IDENT", [18]="VMS_IMG_RELA_CNT", [20]="VMS_SEG_RELA_CNT",
};

static const char *const re_dynamic_tag_62_70000000[] = {
    "DT_X86_64_PLT", "DT_X86_64_PLTSZ", [3]="DT_X86_64_PLTENT",
};

static const char *const re_dynamic_tag_135_70000001[] = {
    "SCORE_BASE_ADDRESS", "SCORE_LOCAL_GOTNO", "SCORE_SYMTABNO", "SCORE_GOTSYM", "SCORE_UNREFEXTNO",
    "SCORE_HIPAGENO",
};

static const char *const re_dynamic_tag_140_70000000[] = {
    "C6000_DSBT_BASE", "C6000_DSBT_SIZE", "C6000_PREEMPTMAP", "C6000_DSBT_INDEX",
};

static const char *const re_dynamic_tag_183_70000001[] = {
    "AARCH64_BTI_PLT", [2]="AARCH64_PAC_PLT", [4]="AARCH64_VARIANT_PCS",
};

static const char *re_dynamic_tag(unsigned machine, unsigned value)
{
    switch (machine) {
    case RE_GENERIC:
        if (value-0x6ffffdf4u<12) return re_dynamic_tag_generic_6ffffdf4[value-0x6ffffdf4u];
        if (value-0x6ffffef5u<11) return re_dynamic_tag_generic_6ffffef5[value-0x6ffffef5u];
        if (value-0x6ffffff0u<16) return re_dynamic_tag_generic_6ffffff0[value-0x6ffffff0u];
        if (value-0x7ffffffdu<3) return re_dynamic_tag_generic_7ffffffd[value-0x7ffffffdu];
        break;
    case RE_SOLARIS:
        if (value-0x6000000du<21) return re_dynamic_tag_solaris_6000000d[value-0x6000000du];
        break;
    case 8: case 10:
        if (value-0x70000001u<54) return re_dynamic_tag_8_70000001[value-0x70000001u];
        break;
    case 15:
        if (value==0x60000000) return "HP_LOAD_MAP";
        if (value-0x6000000du<11) return re_dynamic_tag_15_6000000d[value-0x6000000du];
        break;
    case 20:
        if (value-0x70000000u<2) return re_dynamic_tag_20_70000000[value-0x70000000u];
        break;
    case 21:
        if (value-0x70000000u<4) return re_dynamic_tag_21_70000000[value-0x70000000u];
        break;
    case 43:
        if (value==0x70000001) return "SPARC_REGISTER";
        break;
    case 50:
        if (value-0x6000000du<21) return re_dynamic_tag_50_6000000d[value-0x6000000du];
        if (value==0x70000000) return "IA_64_PLT_RESERVE";
        break;
    case 62:
        if (value-0x70000000u<4) return re_dynamic_tag_62_70000000[value-0x70000000u];
        break;
    case 113:
        if (value==0x70000002) return "NIOS2_GP";
        break;
    case 135:
        if (value-0x70000001u<6) return re_dynamic_tag_135_70000001[value-0x70000001u];
        break;
    case 140:
        if (value-0x70000000u<4) return re_dynamic_tag_140_70000000[value-0x70000000u];
        break;
    case 183:
        if (value-0x70000001u<5) return re_dynamic_tag_183_70000001[value-0x70000001u];
        break;
    case 243:
        if (value==0x70000001) return "RISCV_VARIANT_CC";
        break;
    case 36902:
        if (value==0x70000000) return "ALPHA_PLTRO";
        break;
    }
    return NULL;
}

static const char *const re_relocation_2_0[] = {
    "R_SPARC_NONE", "R_SPARC_8", "R_SPARC_16", "R_SPARC_32", "R_SPARC_DISP8", "R_SPARC_DISP16",
    "R_SPARC_DISP32", "R_SPARC_WDISP30", "R_SPARC_WDISP22", "R_SPARC_HI22", "R_SPARC_22", "R_SPARC_13",
    "R_SPARC_LO10", "R_SPARC_GOT10", "R_SPARC_GOT13", "R_SPARC_GOT22", "R_SPARC_PC10", "R_SPARC_PC22",
    "R_SPARC_WPLT30", "R_SPARC_COPY", "R_SPARC_GLOB_DAT", "R_SPARC_JMP_SLOT", "R_SPARC_RELATIVE",
    "R_SPARC_UA32", "R_SPARC_PLT32", "R_SPARC_HIPLT22", "R_SPARC_LOPLT10", "R_SPARC_PCPLT32",
    "R_SPARC_PCPLT22", "R_SPARC_PCPLT10", "R_SPARC_10", "R_SPARC_11", "R_SPARC_64", "R_SPARC_OLO10",
    "R_SPARC_HH22", "R_SPARC_HM10", "R_SPARC_LM22", "R_SPARC_PC_HH22", "R_SPARC_PC_HM10",
    "R_SPARC_PC_LM22", "R_SPARC_WDISP16", "R_SPARC_WDISP19", "R_SPARC_UNUSED_42", "R_SPARC_7",
    "R_SPARC_5", "R_SPARC_6", "R_SPARC_DISP64", "R_SPARC_PLT64", "R_SPARC_HIX22", "R_SPARC_LOX10",
    "R_SPARC_H44", "R_SPARC_M44", "R_SPARC_L44", "R_SPARC_REGISTER", "R_SPARC_UA64", "R_SPARC_UA16",
    "R_SPARC_TLS_GD_HI22", "R_SPARC_TLS_GD_LO10", "R_SPARC_TLS_GD_ADD", "R_SPARC_TLS_GD_CALL",
    "R_SPARC_TLS_LDM_HI22", "R_SPARC_TLS_LDM_LO10", "R_SPARC_TLS_LDM_ADD", "R_SPARC_TLS_LDM_CALL",
    "R_SPARC_TLS_LDO_HIX22", "R_SPARC_TLS_LDO_LOX10", "R_SPARC_TLS_LDO_ADD", "R_SPARC_TLS_IE_HI22",
    "R_SPARC_TLS_IE_LO10", "R_SPARC_TLS_IE_LD", "R_SPARC_TLS_IE_LDX", "R_SPARC_TLS_IE_ADD",
    "R_SPARC_TLS_LE_HIX22", "R_SPARC_TLS_LE_LOX10", "R_SPARC_TLS_DTPMOD32", "R_SPARC_TLS_DTPMOD64",
    "R_SPARC_TLS_DTPOFF32", "R_SPARC_TLS_DTPOFF64", "R_SPARC_TLS_TPOFF32", "R_SPARC_TLS_TPOFF64",
    "R_SPARC_GOTDATA_HIX22", "R_SPARC_GOTDATA_LOX10", "R_SPARC_GOTDATA_OP_HIX22",
    "R_SPARC_GOTDATA_OP_LOX10", "R_SPARC_GOTDATA_OP", "R_SPARC_H34", "R_SPARC_SIZE32",
    "R_SPARC_SIZE64", "R_SPARC_WDISP10",
};

static const char *const re_relocation_2_f8[] = {
    "R_SPARC_JMP_IREL", "R_SPARC_IRELATIVE", "R_SPARC_GNU_VTINHERIT", "R_SPARC_GNU_VTENTRY",
    "R_SPARC_REV32",
};

static const char *const re_relocation_3_0[] = {
    "R_386_NONE", "R_386_32", "R_386_PC32", "R_386_GOT32", "R_386_PLT32", "R_386_COPY",
    "R_386_GLOB_DAT", "R_386_JUMP_SLOT", "R_386_RELATIVE", "R_386_GOTOFF", "R_386_GOTPC",
    "R_386_32PLT", [14]="R_386_TLS_TPOFF", "R_386_TLS_IE", "R_386_TLS_GOTIE", "R_386_TLS_LE",
    "R_386_TLS_GD", "R_386_TLS_LDM", "R_386_16", "R_386_PC16", "R_386_8", "R_386_PC8",
    "R_386_TLS_GD_32", "R_386_TLS_GD_PUSH", "R_386_TLS_GD_CALL", "R_386_TLS_GD_POP",
    "R_386_TLS_LDM_32", "R_386_TLS_LDM_PUSH", "R_386_TLS_LDM_CALL", "R_386_TLS_LDM_POP",
    "R_386_TLS_LDO_32", "R_386_TLS_IE_32", "R_386_TLS_LE_32", "R_386_TLS_DTPMOD32",
    "R_386_TLS_DTPOFF32", "R_386_TLS_TPOFF32", "R_386_SIZE32", "R_386_TLS_GOTDESC",
    "R_386_TLS_DESC_CALL", "R_386_TLS_DESC", "R_386_IRELATIVE", "R_386_GOT32X",
};

static const char *const re_relocation_3_fa[] = {
    "R_386_GNU_VTINHERIT", "R_386_GNU_VTENTRY",
};

static const char *const re_relocation_4_0[] = {
    "R_68K_NONE", "R_68K_32", "R_68K_16", "R_68K_8", "R_68K_PC32", "R_68K_PC16", "R_68K_PC8",
    "R_68K_GOT32", "R_68K_GOT16", "R_68K_GOT8", "R_68K_GOT32O", "R_68K_GOT16O", "R_68K_GOT8O",
    "R_68K_PLT32", "R_68K_PLT16", "R_68K_PLT8", "R_68K_PLT32O", "R_68K_PLT16O", "R_68K_PLT8O",
    "R_68K_COPY", "R_68K_GLOB_DAT", "R_68K_JMP_SLOT", "R_68K_RELATIVE", "R_68K_GNU_VTINHERIT",
    "R_68K_GNU_VTENTRY", "R_68K_TLS_GD32", "R_68K_TLS_GD16", "R_68K_TLS_GD8", "R_68K_TLS_LDM32",
    "R_68K_TLS_LDM16", "R_68K_TLS_LDM8", "R_68K_TLS_LDO32", "R_68K_TLS_LDO16", "R_68K_TLS_LDO8",
    "R_68K_TLS_IE32", "R_68K_TLS_IE16", "R_68K_TLS_IE8", "R_68K_TLS_LE32", "R_68K_TLS_LE16",
    "R_68K_TLS_LE8", "R_68K_TLS_DTPMOD32", "R_68K_TLS_DTPREL32", "R_68K_TLS_TPREL32",
};

static const char *const re_relocation_7_0[] = {
    "R_860_NONE", "R_860_32", "R_860_COPY", "R_860_GLOB_DAT", "R_860_JUMP_SLOT", "R_860_RELATIVE",
};

static const char *const re_relocation_7_30[] = {
    "R_860_PC26", "R_860_PLT26", "R_860_PC16",
};

static const char *const re_relocation_7_40[] = {
    "R_860_LOW0", [2]="R_860_SPLIT0", [4]="R_860_LOW1", [6]="R_860_SPLIT1", [8]="R_860_LOW2",
    [10]="R_860_SPLIT2", [12]="R_860_LOW3", [16]="R_860_LOGOT0", [18]="R_860_SPGOT0",
    [20]="R_860_LOGOT1", [22]="R_860_SPGOT1", [32]="R_860_LOGOTOFF0", [34]="R_860_SPGOTOFF0",
    [36]="R_860_LOGOTOFF1", [38]="R_860_SPGOTOFF1", [40]="R_860_LOGOTOFF2", [44]="R_860_LOGOTOFF3",
    [48]="R_860_LOPC",
};

static const char *const re_relocation_8_0[] = {
    "R_MIPS_NONE", "R_MIPS_16", "R_MIPS_32", "R_MIPS_REL32", "R_MIPS_26", "R_MIPS_HI16", "R_MIPS_LO16",
    "R_MIPS_GPREL16", "R_MIPS_LITERAL", "R_MIPS_GOT16", "R_MIPS_PC16", "R_MIPS_CALL16",
    "R_MIPS_GPREL32", "R_MIPS_UNUSED1", "R_MIPS_UNUSED2", "R_MIPS_UNUSED3", "R_MIPS_SHIFT5",
    "R_MIPS_SHIFT6", "R_MIPS_64", "R_MIPS_GOT_DISP", "R_MIPS_GOT_PAGE", "R_MIPS_GOT_OFST",
    "R_MIPS_GOT_HI16", "R_MIPS_GOT_LO16", "R_MIPS_SUB", "R_MIPS_INSERT_A", "R_MIPS_INSERT_B",
    "R_MIPS_DELETE", "R_MIPS_HIGHER", "R_MIPS_HIGHEST", "R_MIPS_CALL_HI16", "R_MIPS_CALL_LO16",
    "R_MIPS_SCN_DISP", "R_MIPS_REL16", "R_MIPS_ADD_IMMEDIATE", "R_MIPS_PJUMP", "R_MIPS_RELGOT",
    "R_MIPS_JALR", "R_MIPS_TLS_DTPMOD32", "R_MIPS_TLS_DTPREL32", "R_MIPS_TLS_DTPMOD64",
    "R_MIPS_TLS_DTPREL64", "R_MIPS_TLS_GD", "R_MIPS_TLS_LDM", "R_MIPS_TLS_DTPREL_HI16",
    "R_MIPS_TLS_DTPREL_LO16", "R_MIPS_TLS_GOTTPREL", "R_MIPS_TLS_TPREL32", "R_MIPS_TLS_TPREL64",
    "R_MIPS_TLS_TPREL_HI16", "R_MIPS_TLS_TPREL_LO16", "R_MIPS_GLOB_DAT", [60]="R_MIPS_PC21_S2",
    "R_MIPS_PC26_S2", "R_MIPS_PC18_S3", "R_MIPS_PC19_S2", "R_MIPS_PCHI16", "R_MIPS_PCLO16",
};

static const char *const re_relocation_8_64[] = {
    "R_MIPS16_26", "R_MIPS16_GPREL", "R_MIPS16_GOT16", "R_MIPS16_CALL16", "R_MIPS16_HI16",
    "R_MIPS16_LO16", "R_MIPS16_TLS_GD", "R_MIPS16_TLS_LDM", "R_MIPS16_TLS_DTPREL_HI16",
    "R_MIPS16_TLS_DTPREL_LO16", "R_MIPS16_TLS_GOTTPREL", "R_MIPS16_TLS_TPREL_HI16",
    "R_MIPS16_TLS_TPREL_LO16", "R_MIPS16_PC16_S1",
};

static const char *const re_relocation_8_7e[] = {
    "R_MIPS_COPY", "R_MIPS_JUMP_SLOT", [7]="R_MICROMIPS_26_S1", "R_MICROMIPS_HI16", "R_MICROMIPS_LO16",
    "R_MICROMIPS_GPREL16", "R_MICROMIPS_LITERAL", "R_MICROMIPS_GOT16", "R_MICROMIPS_PC7_S1",
    "R_MICROMIPS_PC10_S1", "R_MICROMIPS_PC16_S1", "R_MICROMIPS_CALL16", [19]="R_MICROMIPS_GOT_DISP",
    "R_MICROMIPS_GOT_PAGE", "R_MICROMIPS_GOT_OFST", "R_MICROMIPS_GOT_HI16", "R_MICROMIPS_GOT_LO16",
    "R_MICROMIPS_SUB", "R_MICROMIPS_HIGHER", "R_MICROMIPS_HIGHEST", "R_MICROMIPS_CALL_HI16",
    "R_MICROMIPS_CALL_LO16", "R_MICROMIPS_SCN_DISP", "R_MICROMIPS_JALR", "R_MICROMIPS_HI0_LO16",
    [36]="R_MICROMIPS_TLS_GD", "R_MICROMIPS_TLS_LDM", "R_MICROMIPS_TLS_DTPREL_HI16",
    "R_MICROMIPS_TLS_DTPREL_LO16", "R_MICROMIPS_TLS_GOTTPREL", [43]="R_MICROMIPS_TLS_TPREL_HI16",
    "R_MICROMIPS_TLS_TPREL_LO16", [46]="R_MICROMIPS_GPREL7_S2", "R_MICROMIPS_PC23_S2",
};

static const char *const re_relocation_8_f8[] = {
    "R_MIPS_PC32", "R_MIPS_EH", "R_MIPS_GNU_REL16_S2", [5]="R_MIPS_GNU_VTINHERIT",
    "R_MIPS_GNU_VTENTRY",
};

static const char *const re_relocation_9_0[] = {
    "R_I370_NONE", "R_I370_ADDR31", "R_I370_ADDR32", "R_I370_ADDR16", "R_I370_REL31", "R_I370_REL32",
    "R_I370_ADDR12", "R_I370_REL12", "R_I370_ADDR8", "R_I370_REL8", "R_I370_COPY", "R_I370_RELATIVE",
};

static const char *const re_relocation_15_0[] = {
    "R_PARISC_NONE", "R_PARISC_DIR32", "R_PARISC_DIR21L", "R_PARISC_DIR17R", "R_PARISC_DIR17F",
    [6]="R_PARISC_DIR14R", "R_PARISC_DIR14F", "R_PARISC_PCREL12F", "R_PARISC_PCREL32",
    "R_PARISC_PCREL21L", "R_PARISC_PCREL17R", "R_PARISC_PCREL17F", "R_PARISC_PCREL17C",
    "R_PARISC_PCREL14R", "R_PARISC_PCREL14F", [18]="R_PARISC_DPREL21L", "R_PARISC_DPREL14WR",
    "R_PARISC_DPREL14DR", [22]="R_PARISC_DPREL14R", "R_PARISC_DPREL14F", [26]="R_PARISC_DLTREL21L",
    [30]="R_PARISC_DLTREL14R", "R_PARISC_DLTREL14F", [34]="R_PARISC_DLTIND21L",
    [38]="R_PARISC_DLTIND14R", "R_PARISC_DLTIND14F", "R_PARISC_SETBASE", "R_PARISC_SECREL32",
    "R_PARISC_BASEREL21L", "R_PARISC_BASEREL17R", "R_PARISC_BASEREL17F", [46]="R_PARISC_BASEREL14R",
    "R_PARISC_BASEREL14F", "R_PARISC_SEGBASE", "R_PARISC_SEGREL32", "R_PARISC_PLTOFF21L",
    [54]="R_PARISC_PLTOFF14R", "R_PARISC_PLTOFF14F", [57]="R_PARISC_LTOFF_FPTR32",
    "R_PARISC_LTOFF_FPTR21L", [62]="R_PARISC_LTOFF_FPTR14R", [64]="R_PARISC_FPTR64",
    "R_PARISC_PLABEL32", "R_PARISC_PLABEL21L", [70]="R_PARISC_PLABEL14R", [72]="R_PARISC_PCREL64",
    "R_PARISC_PCREL22C", "R_PARISC_PCREL22F", "R_PARISC_PCREL14WR", "R_PARISC_PCREL14DR",
    "R_PARISC_PCREL16F", "R_PARISC_PCREL16WF", "R_PARISC_PCREL16DF", "R_PARISC_DIR64",
    [83]="R_PARISC_DIR14WR", "R_PARISC_DIR14DR", "R_PARISC_DIR16F", "R_PARISC_DIR16WF",
    "R_PARISC_DIR16DF", "R_PARISC_GPREL64", [91]="R_PARISC_DLTREL14WR", "R_PARISC_DLTREL14DR",
    "R_PARISC_GPREL16F", "R_PARISC_GPREL16WF", "R_PARISC_GPREL16DF", "R_PARISC_LTOFF64",
    [99]="R_PARISC_DLTIND14WR", "R_PARISC_DLTIND14DR", "R_PARISC_LTOFF16F", "R_PARISC_LTOFF16WF",
    "R_PARISC_LTOFF16DF", "R_PARISC_SECREL64", [107]="R_PARISC_BASEREL14WR", "R_PARISC_BASEREL14DR",
    [112]="R_PARISC_SEGREL64", [115]="R_PARISC_PLTOFF14WR", "R_PARISC_PLTOFF14DR",
    "R_PARISC_PLTOFF16F", "R_PARISC_PLTOFF16WF", "R_PARISC_PLTOFF16DF", "R_PARISC_LTOFF_FPTR64",
    [123]="R_PARISC_LTOFF_FPTR14WR", "R_PARISC_LTOFF_FPTR14DR", "R_PARISC_LTOFF_FPTR16F",
    "R_PARISC_LTOFF_FPTR16WF", "R_PARISC_LTOFF_FPTR16DF", "R_PARISC_COPY", "R_PARISC_IPLT",
    "R_PARISC_EPLT",
};

static const char *const re_relocation_15_99[] = {
    "R_PARISC_TPREL32", "R_PARISC_TPREL21L", [5]="R_PARISC_TPREL14R", [9]="R_PARISC_LTOFF_TP21L",
    [13]="R_PARISC_LTOFF_TP14R", "R_PARISC_LTOFF_TP14F",
};

static const char *const re_relocation_15_d8[] = {
    "R_PARISC_TPREL64", [3]="R_PARISC_TPREL14WR", "R_PARISC_TPREL14DR", "R_PARISC_TPREL16F",
    "R_PARISC_TPREL16WF", "R_PARISC_TPREL16DF", "R_PARISC_LTOFF_TP64", [11]="R_PARISC_LTOFF_TP14WR",
    "R_PARISC_LTOFF_TP14DR", "R_PARISC_LTOFF_TP16F", "R_PARISC_LTOFF_TP16WF", "R_PARISC_LTOFF_TP16DF",
    "R_PARISC_GNU_VTENTRY", "R_PARISC_GNU_VTINHERIT", "R_PARISC_TLS_GD21L", "R_PARISC_TLS_GD14R",
    "R_PARISC_TLS_GDCALL", "R_PARISC_TLS_LDM21L", "R_PARISC_TLS_LDM14R", "R_PARISC_TLS_LDMCALL",
    "R_PARISC_TLS_LDO21L", "R_PARISC_TLS_LDO14R", "R_PARISC_TLS_DTPMOD32", "R_PARISC_TLS_DTPMOD64",
    "R_PARISC_TLS_DTPOFF32", "R_PARISC_TLS_DTPOFF64",
};

static const char *const re_relocation_19_0[] = {
    "R_960_NONE", "R_960_12", "R_960_32", "R_960_IP24", "R_960_SUB", "R_960_OPTCALL", "R_960_OPTCALLX",
    "R_960_OPTCALLXA",
};

static const char *const re_relocation_20_0[] = {
    "R_PPC_NONE", "R_PPC_ADDR32", "R_PPC_ADDR24", "R_PPC_ADDR16", "R_PPC_ADDR16_LO", "R_PPC_ADDR16_HI",
    "R_PPC_ADDR16_HA", "R_PPC_ADDR14", "R_PPC_ADDR14_BRTAKEN", "R_PPC_ADDR14_BRNTAKEN", "R_PPC_REL24",
    "R_PPC_REL14", "R_PPC_REL14_BRTAKEN", "R_PPC_REL14_BRNTAKEN", "R_PPC_GOT16", "R_PPC_GOT16_LO",
    "R_PPC_GOT16_HI", "R_PPC_GOT16_HA", "R_PPC_PLTREL24", "R_PPC_COPY", "R_PPC_GLOB_DAT",
    "R_PPC_JMP_SLOT", "R_PPC_RELATIVE", "R_PPC_LOCAL24PC", "R_PPC_UADDR32", "R_PPC_UADDR16",
    "R_PPC_REL32", "R_PPC_PLT32", "R_PPC_PLTREL32", "R_PPC_PLT16_LO", "R_PPC_PLT16_HI",
    "R_PPC_PLT16_HA", "R_PPC_SDAREL16", "R_PPC_SECTOFF", "R_PPC_SECTOFF_LO", "R_PPC_SECTOFF_HI",
    "R_PPC_SECTOFF_HA", "R_PPC_ADDR30",
};

static const char *const re_relocation_20_43[] = {
    "R_PPC_TLS", "R_PPC_DTPMOD32", "R_PPC_TPREL16", "R_PPC_TPREL16_LO", "R_PPC_TPREL16_HI",
    "R_PPC_TPREL16_HA", "R_PPC_TPREL32", "R_PPC_DTPREL16", "R_PPC_DTPREL16_LO", "R_PPC_DTPREL16_HI",
    "R_PPC_DTPREL16_HA", "R_PPC_DTPREL32", "R_PPC_GOT_TLSGD16", "R_PPC_GOT_TLSGD16_LO",
    "R_PPC_GOT_TLSGD16_HI", "R_PPC_GOT_TLSGD16_HA", "R_PPC_GOT_TLSLD16", "R_PPC_GOT_TLSLD16_LO",
    "R_PPC_GOT_TLSLD16_HI", "R_PPC_GOT_TLSLD16_HA", "R_PPC_GOT_TPREL16", "R_PPC_GOT_TPREL16_LO",
    "R_PPC_GOT_TPREL16_HI", "R_PPC_GOT_TPREL16_HA", "R_PPC_GOT_DTPREL16", "R_PPC_GOT_DTPREL16_LO",
    "R_PPC_GOT_DTPREL16_HI", "R_PPC_GOT_DTPREL16_HA", "R_PPC_TLSGD", "R_PPC_TLSLD",
    [34]="R_PPC_EMB_NADDR32", "R_PPC_EMB_NADDR16", "R_PPC_EMB_NADDR16_LO", "R_PPC_EMB_NADDR16_HI",
    "R_PPC_EMB_NADDR16_HA", "R_PPC_EMB_SDAI16", "R_PPC_EMB_SDA2I16", "R_PPC_EMB_SDA2REL",
    "R_PPC_EMB_SDA21", "R_PPC_EMB_MRKREF", "R_PPC_EMB_RELSEC16", "R_PPC_EMB_RELST_LO",
    "R_PPC_EMB_RELST_HI", "R_PPC_EMB_RELST_HA", "R_PPC_EMB_BIT_FLD", "R_PPC_EMB_RELSDA",
    [52]="R_PPC_PLTSEQ", "R_PPC_PLTCALL",
};

static const char *const re_relocation_20_d8[] = {
    "R_PPC_VLE_REL8", "R_PPC_VLE_REL15", "R_PPC_VLE_REL24", "R_PPC_VLE_LO16A", "R_PPC_VLE_LO16D",
    "R_PPC_VLE_HI16A", "R_PPC_VLE_HI16D", "R_PPC_VLE_HA16A", "R_PPC_VLE_HA16D", "R_PPC_VLE_SDA21",
    "R_PPC_VLE_SDA21_LO", "R_PPC_VLE_SDAREL_LO16A", "R_PPC_VLE_SDAREL_LO16D", "R_PPC_VLE_SDAREL_HI16A",
    "R_PPC_VLE_SDAREL_HI16D", "R_PPC_VLE_SDAREL_HA16A", "R_PPC_VLE_SDAREL_HA16D", "R_PPC_VLE_ADDR20",
};

static const char *const re_relocation_20_f6[] = {
    "R_PPC_REL16DX_HA", [2]="R_PPC_IRELATIVE", "R_PPC_REL16", "R_PPC_REL16_LO", "R_PPC_REL16_HI",
    "R_PPC_REL16_HA", "R_PPC_GNU_VTINHERIT", "R_PPC_GNU_VTENTRY", "R_PPC_TOC16",
};

static const char *const re_relocation_21_0[] = {
    "R_PPC64_NONE", "R_PPC64_ADDR32", "R_PPC64_ADDR24", "R_PPC64_ADDR16", "R_PPC64_ADDR16_LO",
    "R_PPC64_ADDR16_HI", "R_PPC64_ADDR16_HA", "R_PPC64_ADDR14", "R_PPC64_ADDR14_BRTAKEN",
    "R_PPC64_ADDR14_BRNTAKEN", "R_PPC64_REL24", "R_PPC64_REL14", "R_PPC64_REL14_BRTAKEN",
    "R_PPC64_REL14_BRNTAKEN", "R_PPC64_GOT16", "R_PPC64_GOT16_LO", "R_PPC64_GOT16_HI",
    "R_PPC64_GOT16_HA", [19]="R_PPC64_COPY", "R_PPC64_GLOB_DAT", "R_PPC64_JMP_SLOT",
    "R_PPC64_RELATIVE", [24]="R_PPC64_UADDR32", "R_PPC64_UADDR16", "R_PPC64_REL32", "R_PPC64_PLT32",
    "R_PPC64_PLTREL32", "R_PPC64_PLT16_LO", "R_PPC64_PLT16_HI", "R_PPC64_PLT16_HA",
    [33]="R_PPC64_SECTOFF", "R_PPC64_SECTOFF_LO", "R_PPC64_SECTOFF_HI", "R_PPC64_SECTOFF_HA",
    "R_PPC64_REL30", "R_PPC64_ADDR64", "R_PPC64_ADDR16_HIGHER", "R_PPC64_ADDR16_HIGHERA",
    "R_PPC64_ADDR16_HIGHEST", "R_PPC64_ADDR16_HIGHESTA", "R_PPC64_UADDR64", "R_PPC64_REL64",
    "R_PPC64_PLT64", "R_PPC64_PLTREL64", "R_PPC64_TOC16", "R_PPC64_TOC16_LO", "R_PPC64_TOC16_HI",
    "R_PPC64_TOC16_HA", "R_PPC64_TOC", "R_PPC64_PLTGOT16", "R_PPC64_PLTGOT16_LO",
    "R_PPC64_PLTGOT16_HI", "R_PPC64_PLTGOT16_HA", "R_PPC64_ADDR16_DS", "R_PPC64_ADDR16_LO_DS",
    "R_PPC64_GOT16_DS", "R_PPC64_GOT16_LO_DS", "R_PPC64_PLT16_LO_DS", "R_PPC64_SECTOFF_DS",
    "R_PPC64_SECTOFF_LO_DS", "R_PPC64_TOC16_DS", "R_PPC64_TOC16_LO_DS", "R_PPC64_PLTGOT16_DS",
    "R_PPC64_PLTGOT16_LO_DS", "R_PPC64_TLS", "R_PPC64_DTPMOD64", "R_PPC64_TPREL16",
    "R_PPC64_TPREL16_LO", "R_PPC64_TPREL16_HI", "R_PPC64_TPREL16_HA", "R_PPC64_TPREL64",
    "R_PPC64_DTPREL16", "R_PPC64_DTPREL16_LO", "R_PPC64_DTPREL16_HI", "R_PPC64_DTPREL16_HA",
    "R_PPC64_DTPREL64", "R_PPC64_GOT_TLSGD16", "R_PPC64_GOT_TLSGD16_LO", "R_PPC64_GOT_TLSGD16_HI",
    "R_PPC64_GOT_TLSGD16_HA", "R_PPC64_GOT_TLSLD16", "R_PPC64_GOT_TLSLD16_LO",
    "R_PPC64_GOT_TLSLD16_HI", "R_PPC64_GOT_TLSLD16_HA", "R_PPC64_GOT_TPREL16_DS",
    "R_PPC64_GOT_TPREL16_LO_DS", "R_PPC64_GOT_TPREL16_HI", "R_PPC64_GOT_TPREL16_HA",
    "R_PPC64_GOT_DTPREL16_DS", "R_PPC64_GOT_DTPREL16_LO_DS", "R_PPC64_GOT_DTPREL16_HI",
    "R_PPC64_GOT_DTPREL16_HA", "R_PPC64_TPREL16_DS", "R_PPC64_TPREL16_LO_DS", "R_PPC64_TPREL16_HIGHER",
    "R_PPC64_TPREL16_HIGHERA", "R_PPC64_TPREL16_HIGHEST", "R_PPC64_TPREL16_HIGHESTA",
    "R_PPC64_DTPREL16_DS", "R_PPC64_DTPREL16_LO_DS", "R_PPC64_DTPREL16_HIGHER",
    "R_PPC64_DTPREL16_HIGHERA", "R_PPC64_DTPREL16_HIGHEST", "R_PPC64_DTPREL16_HIGHESTA",
    "R_PPC64_TLSGD", "R_PPC64_TLSLD", "R_PPC64_TOCSAVE", "R_PPC64_ADDR16_HIGH", "R_PPC64_ADDR16_HIGHA",
    "R_PPC64_TPREL16_HIGH", "R_PPC64_TPREL16_HIGHA", "R_PPC64_DTPREL16_HIGH", "R_PPC64_DTPREL16_HIGHA",
    "R_PPC64_REL24_NOTOC", "R_PPC64_ADDR64_LOCAL", "R_PPC64_ENTRY", "R_PPC64_PLTSEQ",
    "R_PPC64_PLTCALL", "R_PPC64_PLTSEQ_NOTOC", "R_PPC64_PLTCALL_NOTOC", "R_PPC64_PCREL_OPT",
    "R_PPC64_REL24_P9NOTOC", [128]="R_PPC64_D34", "R_PPC64_D34_LO", "R_PPC64_D34_HI30",
    "R_PPC64_D34_HA30", "R_PPC64_PCREL34", "R_PPC64_GOT_PCREL34", "R_PPC64_PLT_PCREL34",
    "R_PPC64_PLT_PCREL34_NOTOC", "R_PPC64_ADDR16_HIGHER34", "R_PPC64_ADDR16_HIGHERA34",
    "R_PPC64_ADDR16_HIGHEST34", "R_PPC64_ADDR16_HIGHESTA34", "R_PPC64_REL16_HIGHER34",
    "R_PPC64_REL16_HIGHERA34", "R_PPC64_REL16_HIGHEST34", "R_PPC64_REL16_HIGHESTA34", "R_PPC64_D28",
    "R_PPC64_PCREL28", "R_PPC64_TPREL34", "R_PPC64_DTPREL34", "R_PPC64_GOT_TLSGD_PCREL34",
    "R_PPC64_GOT_TLSLD_PCREL34", "R_PPC64_GOT_TPREL_PCREL34", "R_PPC64_GOT_DTPREL_PCREL34",
};

static const char *const re_relocation_21_f0[] = {
    "R_PPC64_REL16_HIGH", "R_PPC64_REL16_HIGHA", "R_PPC64_REL16_HIGHER", "R_PPC64_REL16_HIGHERA",
    "R_PPC64_REL16_HIGHEST", "R_PPC64_REL16_HIGHESTA", "R_PPC64_REL16DX_HA", "R_PPC64_JMP_IREL",
    "R_PPC64_IRELATIVE", "R_PPC64_REL16", "R_PPC64_REL16_LO", "R_PPC64_REL16_HI", "R_PPC64_REL16_HA",
    "R_PPC64_GNU_VTINHERIT", "R_PPC64_GNU_VTENTRY",
};

static const char *const re_relocation_22_0[] = {
    "R_390_NONE", "R_390_8", "R_390_12", "R_390_16", "R_390_32", "R_390_PC32", "R_390_GOT12",
    "R_390_GOT32", "R_390_PLT32", "R_390_COPY", "R_390_GLOB_DAT", "R_390_JMP_SLOT", "R_390_RELATIVE",
    "R_390_GOTOFF32", "R_390_GOTPC", "R_390_GOT16", "R_390_PC16", "R_390_PC16DBL", "R_390_PLT16DBL",
    "R_390_PC32DBL", "R_390_PLT32DBL", "R_390_GOTPCDBL", "R_390_64", "R_390_PC64", "R_390_GOT64",
    "R_390_PLT64", "R_390_GOTENT", "R_390_GOTOFF16", "R_390_GOTOFF64", "R_390_GOTPLT12",
    "R_390_GOTPLT16", "R_390_GOTPLT32", "R_390_GOTPLT64", "R_390_GOTPLTENT", "R_390_PLTOFF16",
    "R_390_PLTOFF32", "R_390_PLTOFF64", "R_390_TLS_LOAD", "R_390_TLS_GDCALL", "R_390_TLS_LDCALL",
    "R_390_TLS_GD32", "R_390_TLS_GD64", "R_390_TLS_GOTIE12", "R_390_TLS_GOTIE32", "R_390_TLS_GOTIE64",
    "R_390_TLS_LDM32", "R_390_TLS_LDM64", "R_390_TLS_IE32", "R_390_TLS_IE64", "R_390_TLS_IEENT",
    "R_390_TLS_LE32", "R_390_TLS_LE64", "R_390_TLS_LDO32", "R_390_TLS_LDO64", "R_390_TLS_DTPMOD",
    "R_390_TLS_DTPOFF", "R_390_TLS_TPOFF", "R_390_20", "R_390_GOT20", "R_390_GOTPLT20",
    "R_390_TLS_GOTIE20", "R_390_IRELATIVE", "R_390_PC12DBL", "R_390_PLT12DBL", "R_390_PC24DBL",
    "R_390_PLT24DBL",
};

static const char *const re_relocation_22_fa[] = {
    "R_390_GNU_VTINHERIT", "R_390_GNU_VTENTRY",
};

static const char *const re_relocation_23_0[] = {
    "R_SPU_NONE", "R_SPU_ADDR10", "R_SPU_ADDR16", "R_SPU_ADDR16_HI", "R_SPU_ADDR16_LO", "R_SPU_ADDR18",
    "R_SPU_ADDR32", "R_SPU_REL16", "R_SPU_ADDR7", "R_SPU_REL9", "R_SPU_REL9I", "R_SPU_ADDR10I",
    "R_SPU_ADDR16I", "R_SPU_REL32", "R_SPU_ADDR16X", "R_SPU_PPU32", "R_SPU_PPU64", "R_SPU_ADD_PIC",
};

static const char *const re_relocation_36_30[] = {
    "R_V810_NONE", "R_V810_BYTE", "R_V810_HWORD", "R_V810_WORD", "R_V810_WLO", "R_V810_WHI",
    "R_V810_WHI1", "R_V810_GPBYTE", "R_V810_GPHWORD", "R_V810_GPWORD", "R_V810_GPWLO", "R_V810_GPWHI",
    "R_V810_GPWHI1", "R_V850_HWLO", [15]="R_V850_EP7BIT", "R_V850_EPHBYTE", "R_V850_EPWBYTE",
    "R_V850_REGHWLO", [20]="R_V850_GPHWLO", [22]="R_V850_PCR22", "R_V850_BLO", "R_V850_EP4BIT",
    "R_V850_EP5BIT", "R_V850_REGBLO", "R_V850_GPBLO", "R_V810_WLO_1", "R_V810_GPWLO_1", "R_V850_BLO_1",
    "R_V850_HWLO_1", [33]="R_V850_GPBLO_1", "R_V850_GPHWLO_1", [36]="R_V850_EPBLO", "R_V850_EPHWLO",
    [39]="R_V850_EPWLO_N", "R_V850_PC32", "R_V850_W23BIT", "R_V850_GPW23BIT", "R_V850_EPW23BIT",
    "R_V850_B23BIT", "R_V850_GPB23BIT", "R_V850_EPB23BIT", "R_V850_PC16U", "R_V850_PC17", "R_V850_DW8",
    "R_V850_GPDW8", "R_V850_EPDW8", "R_V850_PC9", "R_V810_REGBYTE", "R_V810_REGHWORD",
    "R_V810_REGWORD", "R_V810_REGWLO", "R_V810_REGWHI", "R_V810_REGWHI1", "R_V850_REGW23BIT",
    "R_V850_REGB23BIT", "R_V850_REGDW8", "R_V810_EPBYTE", "R_V810_EPHWORD", "R_V810_EPWORD",
    "R_V850_WLO23", "R_V850_WORD_E", "R_V850_REGWORD_E", "R_V850_WORD", "R_V850_GPWORD",
    "R_V850_REGWORD", "R_V850_EPWORD", "R_V810_TPBYTE", "R_V810_TPHWORD", "R_V810_TPWORD",
    "R_V810_TPWLO", "R_V810_TPWHI", "R_V810_TPWHI1", "R_V850_TPHWLO", "R_V850_TPBLO", "R_V810_TPWLO_1",
    "R_V850_TPBLO_1", "R_V850_TPHWLO_1", "R_V850_TP23BIT", "R_V850_TPW23BIT", "R_V850_TPDW8",
};

static const char *const re_relocation_36_e0[] = {
    "R_V850_SYM", "R_V850_OPadd", "R_V850_OPsub", "R_V850_OPsctsize", "R_V850_OPscttop",
};

static const char *const re_relocation_39_0[] = {
    "R_MCORE_NONE", "R_MCORE_ADDR32", "R_MCORE_PCRELIMM8BY4", "R_MCORE_PCRELIMM11BY2",
    "R_MCORE_PCRELIMM4BY2", "R_MCORE_PCREL32", "R_MCORE_PCRELJSR_IMM11BY2", "R_MCORE_GNU_VTINHERIT",
    "R_MCORE_GNU_VTENTRY", "R_MCORE_RELATIVE", "R_MCORE_COPY", "R_MCORE_GLOB_DAT", "R_MCORE_JUMP_SLOT",
};

static const char *const re_relocation_40_0[] = {
    "R_ARM_NONE", "R_ARM_PC24", "R_ARM_ABS32", "R_ARM_REL32", "R_ARM_LDR_PC_G0", "R_ARM_ABS16",
    "R_ARM_ABS12", "R_ARM_THM_ABS5", "R_ARM_ABS8", "R_ARM_SBREL32", "R_ARM_THM_CALL", "R_ARM_THM_PC8",
    "R_ARM_BREL_ADJ", "R_ARM_TLS_DESC", "R_ARM_THM_SWI8", "R_ARM_XPC25", "R_ARM_THM_XPC22",
    "R_ARM_TLS_DTPMOD32", "R_ARM_TLS_DTPOFF32", "R_ARM_TLS_TPOFF32", "R_ARM_COPY", "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT", "R_ARM_RELATIVE", "R_ARM_GOTOFF32", "R_ARM_BASE_PREL", "R_ARM_GOT_BREL",
    "R_ARM_PLT32", "R_ARM_CALL", "R_ARM_JUMP24", "R_ARM_THM_JUMP24", "R_ARM_BASE_ABS",
    "R_ARM_ALU_PCREL7_0", "R_ARM_ALU_PCREL15_8", "R_ARM_ALU_PCREL23_15", "R_ARM_LDR_SBREL_11_0",
    "R_ARM_ALU_SBREL_19_12", "R_ARM_ALU_SBREL_27_20", "R_ARM_TARGET1", "R_ARM_SBREL31", "R_ARM_V4BX",
    "R_ARM_TARGET2", "R_ARM_PREL31", "R_ARM_MOVW_ABS_NC", "R_ARM_MOVT_ABS", "R_ARM_MOVW_PREL_NC",
    "R_ARM_MOVT_PREL", "R_ARM_THM_MOVW_ABS_NC", "R_ARM_THM_MOVT_ABS", "R_ARM_THM_MOVW_PREL_NC",
    "R_ARM_THM_MOVT_PREL", "R_ARM_THM_JUMP19", "R_ARM_THM_JUMP6", "R_ARM_THM_ALU_PREL_11_0",
    "R_ARM_THM_PC12", "R_ARM_ABS32_NOI", "R_ARM_REL32_NOI", "R_ARM_ALU_PC_G0_NC", "R_ARM_ALU_PC_G0",
    "R_ARM_ALU_PC_G1_NC", "R_ARM_ALU_PC_G1", "R_ARM_ALU_PC_G2", "R_ARM_LDR_PC_G1", "R_ARM_LDR_PC_G2",
    "R_ARM_LDRS_PC_G0", "R_ARM_LDRS_PC_G1", "R_ARM_LDRS_PC_G2", "R_ARM_LDC_PC_G0", "R_ARM_LDC_PC_G1",
    "R_ARM_LDC_PC_G2", "R_ARM_ALU_SB_G0_NC", "R_ARM_ALU_SB_G0", "R_ARM_ALU_SB_G1_NC",
    "R_ARM_ALU_SB_G1", "R_ARM_ALU_SB_G2", "R_ARM_LDR_SB_G0", "R_ARM_LDR_SB_G1", "R_ARM_LDR_SB_G2",
    "R_ARM_LDRS_SB_G0", "R_ARM_LDRS_SB_G1", "R_ARM_LDRS_SB_G2", "R_ARM_LDC_SB_G0", "R_ARM_LDC_SB_G1",
    "R_ARM_LDC_SB_G2", "R_ARM_MOVW_BREL_NC", "R_ARM_MOVT_BREL", "R_ARM_MOVW_BREL",
    "R_ARM_THM_MOVW_BREL_NC", "R_ARM_THM_MOVT_BREL", "R_ARM_THM_MOVW_BREL", "R_ARM_TLS_GOTDESC",
    "R_ARM_TLS_CALL", "R_ARM_TLS_DESCSEQ", "R_ARM_THM_TLS_CALL", "R_ARM_PLT32_ABS", "R_ARM_GOT_ABS",
    "R_ARM_GOT_PREL", "R_ARM_GOT_BREL12", "R_ARM_GOTOFF12", "R_ARM_GOTRELAX", "R_ARM_GNU_VTENTRY",
    "R_ARM_GNU_VTINHERIT", "R_ARM_THM_JUMP11", "R_ARM_THM_JUMP8", "R_ARM_TLS_GD32", "R_ARM_TLS_LDM32",
    "R_ARM_TLS_LDO32", "R_ARM_TLS_IE32", "R_ARM_TLS_LE32", "R_ARM_TLS_LDO12", "R_ARM_TLS_LE12",
    "R_ARM_TLS_IE12GP",
};

static const char *const re_relocation_40_80[] = {
    "R_ARM_ME_TOO", "R_ARM_THM_TLS_DESCSEQ", [4]="R_ARM_THM_ALU_ABS_G0_NC", "R_ARM_THM_ALU_ABS_G1_NC",
    "R_ARM_THM_ALU_ABS_G2_NC", "R_ARM_THM_ALU_ABS_G3_NC", "R_ARM_THM_BF16", "R_ARM_THM_BF12",
    "R_ARM_THM_BF18",
};

static const char *const re_relocation_40_a0[] = {
    "R_ARM_IRELATIVE", "R_ARM_GOTFUNCDESC", "R_ARM_GOTOFFFUNCDESC", "R_ARM_FUNCDESC",
    "R_ARM_FUNCDESC_VALUE", "R_ARM_TLS_GD32_FDPIC", "R_ARM_TLS_LDM32_FDPIC", "R_ARM_TLS_IE32_FDPIC",
};

static const char *const re_relocation_40_f9[] = {
    "R_ARM_RXPC25", "R_ARM_RSBREL32", "R_ARM_THM_RPC22", "R_ARM_RREL32", "R_ARM_RABS32", "R_ARM_RPC24",
    "R_ARM_RBASE",
};

static const char *const re_relocation_42_0[] = {
    "R_SH_NONE", "R_SH_DIR32", "R_SH_REL32", "R_SH_DIR8WPN", "R_SH_IND12W", "R_SH_DIR8WPL",
    "R_SH_DIR8WPZ", "R_SH_DIR8BP", "R_SH_DIR8W", "R_SH_DIR8L", "R_SH_LOOP_START", "R_SH_LOOP_END",
    [22]="R_SH_GNU_VTINHERIT", "R_SH_GNU_VTENTRY", "R_SH_SWITCH8", "R_SH_SWITCH16", "R_SH_SWITCH32",
    "R_SH_USES", "R_SH_COUNT", "R_SH_ALIGN", "R_SH_CODE", "R_SH_DATA", "R_SH_LABEL", "R_SH_DIR16",
    "R_SH_DIR8", "R_SH_DIR8UL", "R_SH_DIR8UW", "R_SH_DIR8U", "R_SH_DIR8SW", "R_SH_DIR8S",
    "R_SH_DIR4UL", "R_SH_DIR4UW", "R_SH_DIR4U", "R_SH_PSHA", "R_SH_PSHL", "R_SH_DIR5U", "R_SH_DIR6U",
    "R_SH_DIR6S", "R_SH_DIR10S", "R_SH_DIR10SW", "R_SH_DIR10SL", "R_SH_DIR10SQ", [53]="R_SH_DIR16S",
};

static const char *const re_relocation_42_90[] = {
    "R_SH_TLS_GD_32", "R_SH_TLS_LD_32", "R_SH_TLS_LDO_32", "R_SH_TLS_IE_32", "R_SH_TLS_LE_32",
    "R_SH_TLS_DTPMOD32", "R_SH_TLS_DTPOFF32", "R_SH_TLS_TPOFF32", [16]="R_SH_GOT32", "R_SH_PLT32",
    "R_SH_COPY", "R_SH_GLOB_DAT", "R_SH_JMP_SLOT", "R_SH_RELATIVE", "R_SH_GOTOFF", "R_SH_GOTPC",
    "R_SH_GOTPLT32", "R_SH_GOT_LOW16", "R_SH_GOT_MEDLOW16", "R_SH_GOT_MEDHI16", "R_SH_GOT_HI16",
    "R_SH_GOTPLT_LOW16", "R_SH_GOTPLT_MEDLOW16", "R_SH_GOTPLT_MEDHI16", "R_SH_GOTPLT_HI16",
    "R_SH_PLT_LOW16", "R_SH_PLT_MEDLOW16", "R_SH_PLT_MEDHI16", "R_SH_PLT_HI16", "R_SH_GOTOFF_LOW16",
    "R_SH_GOTOFF_MEDLOW16", "R_SH_GOTOFF_MEDHI16", "R_SH_GOTOFF_HI16", "R_SH_GOTPC_LOW16",
    "R_SH_GOTPC_MEDLOW16", "R_SH_GOTPC_MEDHI16", "R_SH_GOTPC_HI16", "R_SH_GOT10BY4",
    "R_SH_GOTPLT10BY4", "R_SH_GOT10BY8", "R_SH_GOTPLT10BY8", "R_SH_COPY64", "R_SH_GLOB_DAT64",
    "R_SH_JMP_SLOT64", "R_SH_RELATIVE64", [57]="R_SH_GOT20", "R_SH_GOTOFF20", "R_SH_GOTFUNCDESC",
    "R_SH_GOTFUNCDESC20", "R_SH_GOTOFFFUNCDESC", "R_SH_GOTOFFFUNCDESC20", "R_SH_FUNCDESC",
    "R_SH_FUNCDESC_VALUE",
};

static const char *const re_relocation_42_f2[] = {
    "R_SH_SHMEDIA_CODE", "R_SH_PT_16", "R_SH_IMMS16", "R_SH_IMMU16", "R_SH_IMM_LOW16",
    "R_SH_IMM_LOW16_PCREL", "R_SH_IMM_MEDLOW16", "R_SH_IMM_MEDLOW16_PCREL", "R_SH_IMM_MEDHI16",
    "R_SH_IMM_MEDHI16_PCREL", "R_SH_IMM_HI16", "R_SH_IMM_HI16_PCREL", "R_SH_64", "R_SH_64_PCREL",
};

static const char *const re_relocation_45_0[] = {
    "R_ARC_NONE", "R_ARC_8", "R_ARC_16", "R_ARC_24", "R_ARC_32", [8]="R_ARC_N8", "R_ARC_N16",
    "R_ARC_N24", "R_ARC_N32", "R_ARC_SDA", "R_ARC_SECTOFF", "R_ARC_S21H_PCREL", "R_ARC_S21W_PCREL",
    "R_ARC_S25H_PCREL", "R_ARC_S25W_PCREL", "R_ARC_SDA32", "R_ARC_SDA_LDST", "R_ARC_SDA_LDST1",
    "R_ARC_SDA_LDST2", "R_ARC_SDA16_LD", "R_ARC_SDA16_LD1", "R_ARC_SDA16_LD2", "R_ARC_S13_PCREL",
    "R_ARC_W", "R_ARC_32_ME", "R_ARC_N32_ME", "R_ARC_SECTOFF_ME", "R_ARC_SDA32_ME", "R_ARC_W_ME",
    [35]="R_AC_SECTOFF_U8", "R_AC_SECTOFF_U8_1", "R_AC_SECTOFF_U8_2", "R_AC_SECTOFF_S9",
    "R_AC_SECTOFF_S9_1", "R_AC_SECTOFF_S9_2", "R_ARC_SECTOFF_ME_1", "R_ARC_SECTOFF_ME_2",
    "R_ARC_SECTOFF_1", "R_ARC_SECTOFF_2", "R_ARC_SDA_12", [48]="R_ARC_SDA16_ST2", "R_ARC_32_PCREL",
    "R_ARC_PC32", "R_ARC_GOTPC32", "R_ARC_PLT32", "R_ARC_COPY", "R_ARC_GLOB_DAT", "R_ARC_JMP_SLOT",
    "R_ARC_RELATIVE", "R_ARC_GOTOFF", "R_ARC_GOTPC", "R_ARC_GOT32", "R_ARC_S21W_PCREL_PLT",
    "R_ARC_S25H_PCREL_PLT", [63]="R_ARC_JLI_SECTOFF", [66]="R_ARC_TLS_DTPMOD", "R_ARC_TLS_DTPOFF",
    "R_ARC_TLS_TPOFF", "R_ARC_TLS_GD_GOT", "R_ARC_TLS_GD_LD", "R_ARC_TLS_GD_CALL", "R_ARC_TLS_IE_GOT",
    "R_ARC_TLS_DTPOFF_S9", "R_ARC_TLS_LE_S9", "R_ARC_TLS_LE_32", "R_ARC_S25W_PCREL_PLT",
    "R_ARC_S21H_PCREL_PLT", "R_ARC_NPS_CMEM16",
};

static const char *const re_relocation_46_0[] = {
    "R_H8_NONE", "R_H8_DIR32", "R_H8_DIR32_28", "R_H8_DIR32_24", "R_H8_DIR32_16", [6]="R_H8_DIR32U",
    "R_H8_DIR32U_28", "R_H8_DIR32U_24", "R_H8_DIR32U_20", "R_H8_DIR32U_16", "R_H8_DIR24",
    "R_H8_DIR24_20", "R_H8_DIR24_16", "R_H8_DIR24U", "R_H8_DIR24U_20", "R_H8_DIR24U_16", "R_H8_DIR16",
    "R_H8_DIR16U", "R_H8_DIR16S_32", "R_H8_DIR16S_28", "R_H8_DIR16S_24", "R_H8_DIR16S_20",
    "R_H8_DIR16S", "R_H8_DIR8", "R_H8_DIR8U", "R_H8_DIR8Z_32", "R_H8_DIR8Z_28", "R_H8_DIR8Z_24",
    "R_H8_DIR8Z_20", "R_H8_DIR8Z_16", "R_H8_PCREL16", "R_H8_PCREL8", "R_H8_BPOS",
};

static const char *const re_relocation_46_3b[] = {
    "R_H8_DIR16A8", "R_H8_DIR16R8", "R_H8_DIR24A8", "R_H8_DIR24R8", "R_H8_DIR32A16", "R_H8_DISP32A16",
    "R_H8_ABS32",
};

static const char *const re_relocation_46_7f[] = {
    "R_H8_ABS32A16", "R_H8_SYM", "R_H8_OPneg", "R_H8_OPadd", "R_H8_OPsub", "R_H8_OPmul", "R_H8_OPdiv",
    "R_H8_OPshla", "R_H8_OPshra", "R_H8_OPsctsize", "R_H8_OPhword", "R_H8_OPlword", "R_H8_OPhigh",
    "R_H8_OPlow", "R_H8_OPscttop",
};

static const char *const re_relocation_50_21[] = {
    "R_IA64_IMM14", "R_IA64_IMM22", "R_IA64_IMM64", "R_IA64_DIR32MSB", "R_IA64_DIR32LSB",
    "R_IA64_DIR64MSB", "R_IA64_DIR64LSB", [9]="R_IA64_GPREL22", "R_IA64_GPREL64I", "R_IA64_GPREL32MSB",
    "R_IA64_GPREL32LSB", "R_IA64_GPREL64MSB", "R_IA64_GPREL64LSB", [17]="R_IA64_LTOFF22",
    "R_IA64_LTOFF64I", [25]="R_IA64_PLTOFF22", "R_IA64_PLTOFF64I", [29]="R_IA64_PLTOFF64MSB",
    "R_IA64_PLTOFF64LSB", [34]="R_IA64_FPTR64I", "R_IA64_FPTR32MSB", "R_IA64_FPTR32LSB",
    "R_IA64_FPTR64MSB", "R_IA64_FPTR64LSB", "R_IA64_PCREL60B", "R_IA64_PCREL21B", "R_IA64_PCREL21M",
    "R_IA64_PCREL21F", "R_IA64_PCREL32MSB", "R_IA64_PCREL32LSB", "R_IA64_PCREL64MSB",
    "R_IA64_PCREL64LSB", [49]="R_IA64_LTOFF_FPTR22", "R_IA64_LTOFF_FPTR64I", "R_IA64_LTOFF_FPTR32MSB",
    "R_IA64_LTOFF_FPTR32LSB", "R_IA64_LTOFF_FPTR64MSB", "R_IA64_LTOFF_FPTR64LSB",
    [59]="R_IA64_SEGREL32MSB", "R_IA64_SEGREL32LSB", "R_IA64_SEGREL64MSB", "R_IA64_SEGREL64LSB",
    [67]="R_IA64_SECREL32MSB", "R_IA64_SECREL32LSB", "R_IA64_SECREL64MSB", "R_IA64_SECREL64LSB",
    [75]="R_IA64_REL32MSB", "R_IA64_REL32LSB", "R_IA64_REL64MSB", "R_IA64_REL64LSB",
    [83]="R_IA64_LTV32MSB", "R_IA64_LTV32LSB", "R_IA64_LTV64MSB", "R_IA64_LTV64LSB",
    [88]="R_IA64_PCREL21BI", "R_IA64_PCREL22", "R_IA64_PCREL64I", [95]="R_IA64_IPLTMSB",
    "R_IA64_IPLTLSB", [99]="R_IA64_COPY", [101]="R_IA64_LTOFF22X", "R_IA64_LDXMOV",
    [112]="R_IA64_TPREL14", "R_IA64_TPREL22", "R_IA64_TPREL64I", [117]="R_IA64_TPREL64MSB",
    "R_IA64_TPREL64LSB", [121]="R_IA64_LTOFF_TPREL22", [133]="R_IA64_DTPMOD64MSB",
    "R_IA64_DTPMOD64LSB", [137]="R_IA64_LTOFF_DTPMOD22", [144]="R_IA64_DTPREL14", "R_IA64_DTPREL22",
    "R_IA64_DTPREL64I", "R_IA64_DTPREL32MSB", "R_IA64_DTPREL32LSB", "R_IA64_DTPREL64MSB",
    "R_IA64_DTPREL64LSB", [153]="R_IA64_LTOFF_DTPREL22",
};

static const char *const re_relocation_53_0[] = {
    "R_M68HC11_NONE", "R_M68HC11_8", "R_M68HC11_HI8", "R_M68HC11_LO8", "R_M68HC11_PCREL_8",
    "R_M68HC11_16", "R_M68HC11_32", "R_M68HC11_3B", "R_M68HC11_PCREL_16", "R_M68HC11_GNU_VTINHERIT",
    "R_M68HC11_GNU_VTENTRY", "R_M68HC11_24", "R_M68HC11_LO16", "R_M68HC11_PAGE", [15]="R_M68HC12_16B",
    "R_M68HC12_PCREL_9", "R_M68HC12_PCREL_10", "R_M68HC12_HI8XG", "R_M68HC12_LO8XG",
    "R_M68HC11_RL_JUMP", "R_M68HC11_RL_GROUP",
};

static const char *const re_relocation_62_0[] = {
    "R_X86_64_NONE", "R_X86_64_64", "R_X86_64_PC32", "R_X86_64_GOT32", "R_X86_64_PLT32",
    "R_X86_64_COPY", "R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT", "R_X86_64_RELATIVE",
    "R_X86_64_GOTPCREL", "R_X86_64_32", "R_X86_64_32S", "R_X86_64_16", "R_X86_64_PC16", "R_X86_64_8",
    "R_X86_64_PC8", "R_X86_64_DTPMOD64", "R_X86_64_DTPOFF64", "R_X86_64_TPOFF64", "R_X86_64_TLSGD",
    "R_X86_64_TLSLD", "R_X86_64_DTPOFF32", "R_X86_64_GOTTPOFF", "R_X86_64_TPOFF32", "R_X86_64_PC64",
    "R_X86_64_GOTOFF64", "R_X86_64_GOTPC32", "R_X86_64_GOT64", "R_X86_64_GOTPCREL64",
    "R_X86_64_GOTPC64", "R_X86_64_GOTPLT64", "R_X86_64_PLTOFF64", "R_X86_64_SIZE32", "R_X86_64_SIZE64",
    "R_X86_64_GOTPC32_TLSDESC", "R_X86_64_TLSDESC_CALL", "R_X86_64_TLSDESC", "R_X86_64_IRELATIVE",
    "R_X86_64_RELATIVE64", "R_X86_64_PC32_BND", "R_X86_64_PLT32_BND", "R_X86_64_GOTPCRELX",
    "R_X86_64_REX_GOTPCRELX", "R_X86_64_CODE_4_GOTPCRELX", "R_X86_64_CODE_4_GOTTPOFF",
    "R_X86_64_CODE_4_GOTPC32_TLSDESC", "R_X86_64_CODE_5_GOTPCRELX", "R_X86_64_CODE_5_GOTTPOFF",
    "R_X86_64_CODE_5_GOTPC32_TLSDESC", "R_X86_64_CODE_6_GOTPCRELX", "R_X86_64_CODE_6_GOTTPOFF",
    "R_X86_64_CODE_6_GOTPC32_TLSDESC",
};

static const char *const re_relocation_62_fa[] = {
    "R_X86_64_GNU_VTINHERIT", "R_X86_64_GNU_VTENTRY",
};

static const char *const re_relocation_75_0[] = {
    "R_VAX_NONE", "R_VAX_32", "R_VAX_16", "R_VAX_8", "R_VAX_PC32", "R_VAX_PC16", "R_VAX_PC8",
    "R_VAX_GOT32", [13]="R_VAX_PLT32", [19]="R_VAX_COPY", "R_VAX_GLOB_DAT", "R_VAX_JMP_SLOT",
    "R_VAX_RELATIVE", "R_VAX_GNU_VTINHERIT", "R_VAX_GNU_VTENTRY",
};

static const char *const re_relocation_76_0[] = {
    "R_CRIS_NONE", "R_CRIS_8", "R_CRIS_16", "R_CRIS_32", "R_CRIS_8_PCREL", "R_CRIS_16_PCREL",
    "R_CRIS_32_PCREL", "R_CRIS_GNU_VTINHERIT", "R_CRIS_GNU_VTENTRY", "R_CRIS_COPY", "R_CRIS_GLOB_DAT",
    "R_CRIS_JUMP_SLOT", "R_CRIS_RELATIVE", "R_CRIS_16_GOT", "R_CRIS_32_GOT", "R_CRIS_16_GOTPLT",
    "R_CRIS_32_GOTPLT", "R_CRIS_32_GOTREL", "R_CRIS_32_PLT_GOTREL", "R_CRIS_32_PLT_PCREL",
    "R_CRIS_32_GOT_GD", "R_CRIS_16_GOT_GD", "R_CRIS_32_GD", "R_CRIS_DTP", "R_CRIS_32_DTPREL",
    "R_CRIS_16_DTPREL", "R_CRIS_32_GOT_TPREL", "R_CRIS_16_GOT_TPREL", "R_CRIS_32_TPREL",
    "R_CRIS_16_TPREL", "R_CRIS_DTPMOD", "R_CRIS_32_IE",
};

static const char *const re_relocation_80_0[] = {
    "R_MMIX_NONE", "R_MMIX_8", "R_MMIX_16", "R_MMIX_24", "R_MMIX_32", "R_MMIX_64", "R_MMIX_PC_8",
    "R_MMIX_PC_16", "R_MMIX_PC_24", "R_MMIX_PC_32", "R_MMIX_PC_64", "R_MMIX_GNU_VTINHERIT",
    "R_MMIX_GNU_VTENTRY", "R_MMIX_GETA", "R_MMIX_GETA_1", "R_MMIX_GETA_2", "R_MMIX_GETA_3",
    "R_MMIX_CBRANCH", "R_MMIX_CBRANCH_J", "R_MMIX_CBRANCH_1", "R_MMIX_CBRANCH_2", "R_MMIX_CBRANCH_3",
    "R_MMIX_PUSHJ", "R_MMIX_PUSHJ_1", "R_MMIX_PUSHJ_2", "R_MMIX_PUSHJ_3", "R_MMIX_JMP", "R_MMIX_JMP_1",
    "R_MMIX_JMP_2", "R_MMIX_JMP_3", "R_MMIX_ADDR19", "R_MMIX_ADDR27", "R_MMIX_REG_OR_BYTE",
    "R_MMIX_REG", "R_MMIX_BASE_PLUS_OFFSET", "R_MMIX_LOCAL", "R_MMIX_PUSHJ_STUBBABLE",
};

static const char *const re_relocation_83_0[] = {
    "R_AVR_NONE", "R_AVR_32", "R_AVR_7_PCREL", "R_AVR_13_PCREL", "R_AVR_16", "R_AVR_16_PM",
    "R_AVR_LO8_LDI", "R_AVR_HI8_LDI", "R_AVR_HH8_LDI", "R_AVR_LO8_LDI_NEG", "R_AVR_HI8_LDI_NEG",
    "R_AVR_HH8_LDI_NEG", "R_AVR_LO8_LDI_PM", "R_AVR_HI8_LDI_PM", "R_AVR_HH8_LDI_PM",
    "R_AVR_LO8_LDI_PM_NEG", "R_AVR_HI8_LDI_PM_NEG", "R_AVR_HH8_LDI_PM_NEG", "R_AVR_CALL", "R_AVR_LDI",
    "R_AVR_6", "R_AVR_6_ADIW", "R_AVR_MS8_LDI", "R_AVR_MS8_LDI_NEG", "R_AVR_LO8_LDI_GS",
    "R_AVR_HI8_LDI_GS", "R_AVR_8", "R_AVR_8_LO8", "R_AVR_8_HI8", "R_AVR_8_HLO8", "R_AVR_DIFF8",
    "R_AVR_DIFF16", "R_AVR_DIFF32", "R_AVR_LDS_STS_16", "R_AVR_PORT6", "R_AVR_PORT5", "R_AVR_32_PCREL",
};

static const char *const re_relocation_84_0[] = {
    "R_FR30_NONE", "R_FR30_8", "R_FR30_20", "R_FR30_32", "R_FR30_48", "R_FR30_6_IN_4", "R_FR30_8_IN_8",
    "R_FR30_9_IN_8", "R_FR30_10_IN_8", "R_FR30_9_PCREL", "R_FR30_12_PCREL", "R_FR30_GNU_VTINHERIT",
    "R_FR30_GNU_VTENTRY",
};

static const char *const re_relocation_85_0[] = {
    "R_D10V_NONE", "R_D10V_10_PCREL_R", "R_D10V_10_PCREL_L", "R_D10V_16", "R_D10V_18",
    "R_D10V_18_PCREL", "R_D10V_32", "R_D10V_GNU_VTINHERIT", "R_D10V_GNU_VTENTRY",
};

static const char *const re_relocation_86_0[] = {
    "R_D30V_NONE", "R_D30V_6", "R_D30V_9_PCREL", "R_D30V_9_PCREL_R", "R_D30V_15", "R_D30V_15_PCREL",
    "R_D30V_15_PCREL_R", "R_D30V_21", "R_D30V_21_PCREL", "R_D30V_21_PCREL_R", "R_D30V_32",
    "R_D30V_32_PCREL", "R_D30V_32_NORMAL",
};

static const char *const re_relocation_87_0[] = {
    "R_V850_NONE", "R_V850_9_PCREL", "R_V850_22_PCREL", "R_V850_HI16_S", "R_V850_HI16", "R_V850_LO16",
    "R_V850_ABS32", "R_V850_16", "R_V850_8", "R_V850_SDA_16_16_OFFSET", "R_V850_SDA_15_16_OFFSET",
    "R_V850_ZDA_16_16_OFFSET", "R_V850_ZDA_15_16_OFFSET", "R_V850_TDA_6_8_OFFSET",
    "R_V850_TDA_7_8_OFFSET", "R_V850_TDA_7_7_OFFSET", "R_V850_TDA_16_16_OFFSET",
    "R_V850_TDA_4_5_OFFSET", "R_V850_TDA_4_4_OFFSET", "R_V850_SDA_16_16_SPLIT_OFFSET",
    "R_V850_ZDA_16_16_SPLIT_OFFSET", "R_V850_CALLT_6_7_OFFSET", "R_V850_CALLT_16_16_OFFSET",
    "R_V850_GNU_VTINHERIT", "R_V850_GNU_VTENTRY", "R_V850_LONGCALL", "R_V850_LONGJUMP", "R_V850_ALIGN",
    "R_V850_REL32", "R_V850_LO16_SPLIT_OFFSET", "R_V850_16_PCREL", "R_V850_17_PCREL", "R_V850_23",
    "R_V850_32_PCREL", "R_V850_32_ABS", "R_V850_16_SPLIT_OFFSET", "R_V850_16_S1", "R_V850_LO16_S1",
    "R_V850_CALLT_15_16_OFFSET", "R_V850_32_GOTPCREL", "R_V850_16_GOT", "R_V850_32_GOT",
    "R_V850_22_PLT", "R_V850_32_PLT", "R_V850_COPY", "R_V850_GLOB_DAT", "R_V850_JMP_SLOT",
    "R_V850_RELATIVE", "R_V850_16_GOTOFF", "R_V850_32_GOTOFF", "R_V850_CODE", "R_V850_DATA",
};

static const char *const re_relocation_88_0[] = {
    "R_M32R_NONE", "R_M32R_16", "R_M32R_32", "R_M32R_24", "R_M32R_10_PCREL", "R_M32R_18_PCREL",
    "R_M32R_26_PCREL", "R_M32R_HI16_ULO", "R_M32R_HI16_SLO", "R_M32R_LO16", "R_M32R_SDA16",
    "R_M32R_GNU_VTINHERIT", "R_M32R_GNU_VTENTRY",
};

static const char *const re_relocation_88_21[] = {
    "R_M32R_16_RELA", "R_M32R_32_RELA", "R_M32R_24_RELA", "R_M32R_10_PCREL_RELA",
    "R_M32R_18_PCREL_RELA", "R_M32R_26_PCREL_RELA", "R_M32R_HI16_ULO_RELA", "R_M32R_HI16_SLO_RELA",
    "R_M32R_LO16_RELA", "R_M32R_SDA16_RELA", "R_M32R_RELA_GNU_VTINHERIT", "R_M32R_RELA_GNU_VTENTRY",
    "R_M32R_REL32", [15]="R_M32R_GOT24", "R_M32R_26_PLTREL", "R_M32R_COPY", "R_M32R_GLOB_DAT",
    "R_M32R_JMP_SLOT", "R_M32R_RELATIVE", "R_M32R_GOTOFF", "R_M32R_GOTPC24", "R_M32R_GOT16_HI_ULO",
    "R_M32R_GOT16_HI_SLO", "R_M32R_GOT16_LO", "R_M32R_GOTPC_HI_ULO", "R_M32R_GOTPC_HI_SLO",
    "R_M32R_GOTPC_LO", "R_M32R_GOTOFF_HI_ULO", "R_M32R_GOTOFF_HI_SLO", "R_M32R_GOTOFF_LO",
};

static const char *const re_relocation_89_0[] = {
    "R_MN10300_NONE", "R_MN10300_32", "R_MN10300_16", "R_MN10300_8", "R_MN10300_PCREL32",
    "R_MN10300_PCREL16", "R_MN10300_PCREL8", "R_MN10300_GNU_VTINHERIT", "R_MN10300_GNU_VTENTRY",
    "R_MN10300_24", "R_MN10300_GOTPC32", "R_MN10300_GOTPC16", "R_MN10300_GOTOFF32",
    "R_MN10300_GOTOFF24", "R_MN10300_GOTOFF16", "R_MN10300_PLT32", "R_MN10300_PLT16",
    "R_MN10300_GOT32", "R_MN10300_GOT24", "R_MN10300_GOT16", "R_MN10300_COPY", "R_MN10300_GLOB_DAT",
    "R_MN10300_JMP_SLOT", "R_MN10300_RELATIVE", "R_MN10300_TLS_GD", "R_MN10300_TLS_LD",
    "R_MN10300_TLS_LDO", "R_MN10300_TLS_GOTIE", "R_MN10300_TLS_IE", "R_MN10300_TLS_LE",
    "R_MN10300_TLS_DTPMOD", "R_MN10300_TLS_DTPOFF", "R_MN10300_TLS_TPOFF", "R_MN10300_SYM_DIFF",
    "R_MN10300_ALIGN",
};

static const char *const re_relocation_90_0[] = {
    "R_MN10200_NONE", "R_MN10200_32", "R_MN10200_16", "R_MN10200_8", "R_MN10200_24",
    "R_MN10200_PCREL8", "R_MN10200_PCREL16", "R_MN10200_PCREL24",
};

static const char *const re_relocation_91_0[] = {
    "R_PJ_NONE", "R_PJ_DATA_DIR32", "R_PJ_CODE_REL32", "R_PJ_CODE_REL16", [6]="R_PJ_CODE_DIR32",
    "R_PJ_CODE_DIR16", [13]="R_PJ_CODE_LO16", "R_PJ_CODE_HI16", "R_PJ_GNU_VTINHERIT",
    "R_PJ_GNU_VTENTRY",
};

static const char *const re_relocation_92_0[] = {
    "R_OR1K_NONE", "R_OR1K_32", "R_OR1K_16", "R_OR1K_8", "R_OR1K_LO_16_IN_INSN",
    "R_OR1K_HI_16_IN_INSN", "R_OR1K_INSN_REL_26", "R_OR1K_GNU_VTENTRY", "R_OR1K_GNU_VTINHERIT",
    "R_OR1K_32_PCREL", "R_OR1K_16_PCREL", "R_OR1K_8_PCREL", "R_OR1K_GOTPC_HI16", "R_OR1K_GOTPC_LO16",
    "R_OR1K_GOT16", "R_OR1K_PLT26", "R_OR1K_GOTOFF_HI16", "R_OR1K_GOTOFF_LO16", "R_OR1K_COPY",
    "R_OR1K_GLOB_DAT", "R_OR1K_JMP_SLOT", "R_OR1K_RELATIVE", "R_OR1K_TLS_GD_HI16",
    "R_OR1K_TLS_GD_LO16", "R_OR1K_TLS_LDM_HI16", "R_OR1K_TLS_LDM_LO16", "R_OR1K_TLS_LDO_HI16",
    "R_OR1K_TLS_LDO_LO16", "R_OR1K_TLS_IE_HI16", "R_OR1K_TLS_IE_LO16", "R_OR1K_TLS_LE_HI16",
    "R_OR1K_TLS_LE_LO16", "R_OR1K_TLS_TPOFF", "R_OR1K_TLS_DTPOFF", "R_OR1K_TLS_DTPMOD", "R_OR1K_AHI16",
    "R_OR1K_GOTOFF_AHI16", "R_OR1K_TLS_IE_AHI16", "R_OR1K_TLS_LE_AHI16", "R_OR1K_SLO16",
    "R_OR1K_GOTOFF_SLO16", "R_OR1K_TLS_LE_SLO16", "R_OR1K_PCREL_PG21", "R_OR1K_GOT_PG21",
    "R_OR1K_TLS_GD_PG21", "R_OR1K_TLS_LDM_PG21", "R_OR1K_TLS_IE_PG21", "R_OR1K_LO13",
    "R_OR1K_GOT_LO13", "R_OR1K_TLS_GD_LO13", "R_OR1K_TLS_LDM_LO13", "R_OR1K_TLS_IE_LO13",
    "R_OR1K_SLO13", "R_OR1K_PLTA26", "R_OR1K_GOT_AHI16",
};

static const char *const re_relocation_94_0[] = {
    "R_XTENSA_NONE", "R_XTENSA_32", "R_XTENSA_RTLD", "R_XTENSA_GLOB_DAT", "R_XTENSA_JMP_SLOT",
    "R_XTENSA_RELATIVE", "R_XTENSA_PLT", [8]="R_XTENSA_OP0", "R_XTENSA_OP1", "R_XTENSA_OP2",
    "R_XTENSA_ASM_EXPAND", "R_XTENSA_ASM_SIMPLIFY", [14]="R_XTENSA_32_PCREL", "R_XTENSA_GNU_VTINHERIT",
    "R_XTENSA_GNU_VTENTRY", "R_XTENSA_DIFF8", "R_XTENSA_DIFF16", "R_XTENSA_DIFF32",
    "R_XTENSA_SLOT0_OP", "R_XTENSA_SLOT1_OP", "R_XTENSA_SLOT2_OP", "R_XTENSA_SLOT3_OP",
    "R_XTENSA_SLOT4_OP", "R_XTENSA_SLOT5_OP", "R_XTENSA_SLOT6_OP", "R_XTENSA_SLOT7_OP",
    "R_XTENSA_SLOT8_OP", "R_XTENSA_SLOT9_OP", "R_XTENSA_SLOT10_OP", "R_XTENSA_SLOT11_OP",
    "R_XTENSA_SLOT12_OP", "R_XTENSA_SLOT13_OP", "R_XTENSA_SLOT14_OP", "R_XTENSA_SLOT0_ALT",
    "R_XTENSA_SLOT1_ALT", "R_XTENSA_SLOT2_ALT", "R_XTENSA_SLOT3_ALT", "R_XTENSA_SLOT4_ALT",
    "R_XTENSA_SLOT5_ALT", "R_XTENSA_SLOT6_ALT", "R_XTENSA_SLOT7_ALT", "R_XTENSA_SLOT8_ALT",
    "R_XTENSA_SLOT9_ALT", "R_XTENSA_SLOT10_ALT", "R_XTENSA_SLOT11_ALT", "R_XTENSA_SLOT12_ALT",
    "R_XTENSA_SLOT13_ALT", "R_XTENSA_SLOT14_ALT", "R_XTENSA_TLSDESC_FN", "R_XTENSA_TLSDESC_ARG",
    "R_XTENSA_TLS_DTPOFF", "R_XTENSA_TLS_TPOFF", "R_XTENSA_TLS_FUNC", "R_XTENSA_TLS_ARG",
    "R_XTENSA_TLS_CALL", "R_XTENSA_PDIFF8", "R_XTENSA_PDIFF16", "R_XTENSA_PDIFF32", "R_XTENSA_NDIFF8",
    "R_XTENSA_NDIFF16", "R_XTENSA_NDIFF32",
};

static const char *const re_relocation_101_0[] = {
    "R_IP2K_NONE", "R_IP2K_16", "R_IP2K_32", "R_IP2K_FR9", "R_IP2K_BANK", "R_IP2K_ADDR16CJP",
    "R_IP2K_PAGE3", "R_IP2K_LO8DATA", "R_IP2K_HI8DATA", "R_IP2K_LO8INSN", "R_IP2K_HI8INSN",
    "R_IP2K_PC_SKIP", "R_IP2K_TEXT", "R_IP2K_FR_OFFSET", "R_IP2K_EX8DATA",
};

static const char *const re_relocation_105_1[] = {
    "R_MSP430_ABS32", "R_MSP430_ABS16", "R_MSP430_ABS8", "R_MSP430_PCR16", "R_MSP430X_PCR20_EXT_SRC",
    "R_MSP430X_PCR20_EXT_DST", "R_MSP430X_PCR20_EXT_ODST", "R_MSP430X_ABS20_EXT_SRC",
    "R_MSP430X_ABS20_EXT_DST", "R_MSP430X_ABS20_EXT_ODST", "R_MSP430X_ABS20_ADR_SRC",
    "R_MSP430X_ABS20_ADR_DST", "R_MSP430X_PCR16", "R_MSP430X_PCR20_CALL", "R_MSP430X_ABS16",
    "R_MSP430_ABS_HI16", "R_MSP430_PREL31", "R_MSP430_EHTYPE", "R_MSP430X_10_PCREL",
    "R_MSP430X_2X_PCREL", "R_MSP430X_SYM_DIFF", "R_MSP430X_GNU_SET_ULEB128",
    "R_MSP430X_GNU_SUB_ULEB128",
};

static const char *const re_relocation_106_0[] = {
    "R_BFIN_UNUSED0", "R_BFIN_PCREL5M2", "R_BFIN_UNUSED1", "R_BFIN_PCREL10", "R_BFIN_PCREL12_JUMP",
    "R_BFIN_RIMM16", "R_BFIN_LUIMM16", "R_BFIN_HUIMM16", "R_BFIN_PCREL12_JUMP_S",
    "R_BFIN_PCREL24_JUMP_X", "R_BFIN_PCREL24", "R_BFIN_UNUSEDB", "R_BFIN_UNUSEDC",
    "R_BFIN_PCREL24_JUMP_L", "R_BFIN_PCREL24_CALL_X", "R_BFIN_VAR_EQ_SYMB", "R_BFIN_BYTE_DATA",
    "R_BFIN_BYTE2_DATA", "R_BFIN_BYTE4_DATA", "R_BFIN_PCREL11", "R_BFIN_GOT17M4", "R_BFIN_GOTHI",
    "R_BFIN_GOTLO", "R_BFIN_FUNCDESC", "R_BFIN_FUNCDESC_GOT17M4", "R_BFIN_FUNCDESC_GOTHI",
    "R_BFIN_FUNCDESC_GOTLO", "R_BFIN_FUNCDESC_VALUE", "R_BFIN_FUNCDESC_GOTOFF17M4",
    "R_BFIN_FUNCDESC_GOTOFFHI", "R_BFIN_FUNCDESC_GOTOFFLO", "R_BFIN_GOTOFF17M4", "R_BFIN_GOTOFFHI",
    "R_BFIN_GOTOFFLO",
};

static const char *const re_relocation_106_40[] = {
    "R_BFIN_PLTPC", "R_BFIN_GOT", "R_BFIN_GNU_VTINHERIT", "R_BFIN_GNU_VTENTRY",
};

static const char *const re_relocation_106_e0[] = {
    "R_BFIN_PUSH", "R_BFIN_CONST", "R_BFIN_ADD", "R_BFIN_SUB", "R_BFIN_MULT", "R_BFIN_DIV",
    "R_BFIN_MOD", "R_BFIN_LSHIFT", "R_BFIN_RSHIFT", "R_BFIN_AND", "R_BFIN_OR", "R_BFIN_XOR",
    "R_BFIN_LAND", "R_BFIN_LOR", "R_BFIN_LEN", "R_BFIN_NEG", "R_BFIN_COMP", "R_BFIN_PAGE",
    "R_BFIN_HWPAGE", "R_BFIN_ADDR",
};

static const char *const re_relocation_113_0[] = {
    "R_NIOS2_NONE", "R_NIOS2_S16", "R_NIOS2_U16", "R_NIOS2_PCREL16", "R_NIOS2_CALL26", "R_NIOS2_IMM5",
    "R_NIOS2_CACHE_OPX", "R_NIOS2_IMM6", "R_NIOS2_IMM8", "R_NIOS2_HI16", "R_NIOS2_LO16",
    "R_NIOS2_HIADJ16", "R_NIOS2_BFD_RELOC_32", "R_NIOS2_BFD_RELOC_16", "R_NIOS2_BFD_RELOC_8",
    "R_NIOS2_GPREL", "R_NIOS2_GNU_VTINHERIT", "R_NIOS2_GNU_VTENTRY", "R_NIOS2_UJMP", "R_NIOS2_CJMP",
    "R_NIOS2_CALLR", "R_NIOS2_ALIGN", "R_NIOS2_GOT16", "R_NIOS2_CALL16", "R_NIOS2_GOTOFF_LO",
    "R_NIOS2_GOTOFF_HA", "R_NIOS2_PCREL_LO", "R_NIOS2_PCREL_HA", "R_NIOS2_TLS_GD16",
    "R_NIOS2_TLS_LDM16", "R_NIOS2_TLS_LDO16", "R_NIOS2_TLS_IE16", "R_NIOS2_TLS_LE16",
    "R_NIOS2_TLS_DTPMOD", "R_NIOS2_TLS_DTPREL", "R_NIOS2_TLS_TPREL", "R_NIOS2_COPY",
    "R_NIOS2_GLOB_DAT", "R_NIOS2_JUMP_SLOT", "R_NIOS2_RELATIVE", "R_NIOS2_GOTOFF",
    "R_NIOS2_CALL26_NOAT", "R_NIOS2_GOT_LO", "R_NIOS2_GOT_HA", "R_NIOS2_CALL_LO", "R_NIOS2_CALL_HA",
};

static const char *const re_relocation_113_40[] = {
    "R_NIOS2_R2_S12", "R_NIOS2_R2_I10_1_PCREL", "R_NIOS2_R2_T1I7_1_PCREL", "R_NIOS2_R2_T1I7_2",
    "R_NIOS2_R2_T2I4", "R_NIOS2_R2_T2I4_1", "R_NIOS2_R2_T2I4_2", "R_NIOS2_R2_X1I7_2",
    "R_NIOS2_R2_X2L5", "R_NIOS2_R2_F1I5_2", "R_NIOS2_R2_L5I4X1", "R_NIOS2_R2_T1X1I6",
    "R_NIOS2_R2_T1X1I6_2", "R_NIOS2_ILLEGAL",
};

static const char *const re_relocation_114_0[] = {
    "R_CRX_NONE", "R_CRX_REL4", "R_CRX_REL8", "R_CRX_REL8_CMP", "R_CRX_REL16", "R_CRX_REL24",
    "R_CRX_REL32", "R_CRX_REGREL12", "R_CRX_REGREL22", "R_CRX_REGREL28", "R_CRX_REGREL32",
    "R_CRX_ABS16", "R_CRX_ABS32", "R_CRX_NUM8", "R_CRX_NUM16", "R_CRX_NUM32", "R_CRX_IMM16",
    "R_CRX_IMM32", "R_CRX_SWITCH8", "R_CRX_SWITCH16", "R_CRX_SWITCH32",
};

static const char *const re_relocation_115_0[] = {
    "R_XGATE_NONE", "R_XGATE_8", "R_XGATE_PCREL_8", "R_XGATE_16", "R_XGATE_32", "R_XGATE_PCREL_16",
    "R_XGATE_GNU_VTINHERIT", "R_XGATE_GNU_VTENTRY", "R_XGATE_24", "R_XGATE_LO16", "R_XGATE_GPAGE",
    "R_XGATE_PCREL_9", "R_XGATE_PCREL_10", "R_XGATE_IMM8_LO", "R_XGATE_IMM8_HI", "R_XGATE_IMM3",
    "R_XGATE_IMM4", "R_XGATE_IMM5", "R_XGATE_RL_JUMP", "R_XGATE_RL_GROUP",
};

static const char *const re_relocation_120_0[] = {
    "R_M32C_NONE", "R_M32C_16", "R_M32C_24", "R_M32C_32", "R_M32C_8_PCREL", "R_M32C_16_PCREL",
    "R_M32C_8", "R_M32C_LO16", "R_M32C_HI8", "R_M32C_HI16", "R_M32C_RL_JUMP", "R_M32C_RL_1ADDR",
    "R_M32C_RL_2ADDR",
};

static const char *const re_relocation_135_0[] = {
    "R_SCORE_NONE", "R_SCORE_HI16", "R_SCORE_LO16", "R_SCORE_BCMP", "R_SCORE_24", "R_SCORE_PC19",
    "R_SCORE16_11", "R_SCORE16_PC8", "R_SCORE_ABS32", "R_SCORE_ABS16", "R_SCORE_DUMMY2",
    "R_SCORE_GP15", "R_SCORE_GNU_VTINHERIT", "R_SCORE_GNU_VTENTRY", "R_SCORE_GOT15",
    "R_SCORE_GOT_LO16", "R_SCORE_CALL15", "R_SCORE_GPREL32", "R_SCORE_REL32", "R_SCORE_DUMMY_HI16",
    "R_SCORE_IMM30", "R_SCORE_IMM32",
};

static const char *const re_relocation_138_0[] = {
    "R_LM32_NONE", "R_LM32_8", "R_LM32_16", "R_LM32_32", "R_LM32_HI16", "R_LM32_LO16",
    "R_LM32_GPREL16", "R_LM32_CALL", "R_LM32_BRANCH", "R_LM32_GNU_VTINHERIT", "R_LM32_GNU_VTENTRY",
    "R_LM32_16_GOT", "R_LM32_GOTOFF_HI16", "R_LM32_GOTOFF_LO16", "R_LM32_COPY", "R_LM32_GLOB_DAT",
    "R_LM32_JMP_SLOT", "R_LM32_RELATIVE",
};

static const char *const re_relocation_140_0[] = {
    "R_C6000_NONE", "R_C6000_ABS32", "R_C6000_ABS16", "R_C6000_ABS8", "R_C6000_PCR_S21",
    "R_C6000_PCR_S12", "R_C6000_PCR_S10", "R_C6000_PCR_S7", "R_C6000_ABS_S16", "R_C6000_ABS_L16",
    "R_C6000_ABS_H16", "R_C6000_SBR_U15_B", "R_C6000_SBR_U15_H", "R_C6000_SBR_U15_W",
    "R_C6000_SBR_S16", "R_C6000_SBR_L16_B", "R_C6000_SBR_L16_H", "R_C6000_SBR_L16_W",
    "R_C6000_SBR_H16_B", "R_C6000_SBR_H16_H", "R_C6000_SBR_H16_W", "R_C6000_SBR_GOT_U15_W",
    "R_C6000_SBR_GOT_L16_W", "R_C6000_SBR_GOT_H16_W", "R_C6000_DSBT_INDEX", "R_C6000_PREL31",
    "R_C6000_COPY", "R_C6000_JUMP_SLOT", "R_C6000_EHTYPE", "R_C6000_PCR_H16", "R_C6000_PCR_L16",
};

static const char *const re_relocation_140_fd[] = {
    "R_C6000_ALIGN", "R_C6000_FPHEAD", "R_C6000_NOCMP",
};

static const char *const re_relocation_144_0[] = {
    "R_PRU_NONE", [5]="R_PRU_16_PMEM", "R_PRU_U16_PMEMIMM", [8]="R_PRU_BFD_RELOC_16", "R_PRU_U16",
    "R_PRU_32_PMEM", "R_PRU_BFD_RELOC_32", [14]="R_PRU_S10_PCREL", "R_PRU_U8_PCREL",
    [18]="R_PRU_LDI32",
};

static const char *const re_relocation_144_40[] = {
    "R_PRU_GNU_BFD_RELOC_8", "R_PRU_GNU_DIFF8", "R_PRU_GNU_DIFF16", "R_PRU_GNU_DIFF32",
    "R_PRU_GNU_DIFF16_PMEM", "R_PRU_GNU_DIFF32_PMEM", "R_PRU_ILLEGAL",
};

static const char *const re_relocation_167_0[] = {
    "R_NDS32_NONE", "R_NDS32_16", "R_NDS32_32", "R_NDS32_20", "R_NDS32_9_PCREL", "R_NDS32_15_PCREL",
    "R_NDS32_17_PCREL", "R_NDS32_25_PCREL", "R_NDS32_HI20", "R_NDS32_LO12S3", "R_NDS32_LO12S2",
    "R_NDS32_LO12S1", "R_NDS32_LO12S0", "R_NDS32_SDA15S3", "R_NDS32_SDA15S2", "R_NDS32_SDA15S1",
    "R_NDS32_SDA15S0", "R_NDS32_GNU_VTINHERIT", "R_NDS32_GNU_VTENTRY", "R_NDS32_16_RELA",
    "R_NDS32_32_RELA", "R_NDS32_20_RELA", "R_NDS32_9_PCREL_RELA", "R_NDS32_15_PCREL_RELA",
    "R_NDS32_17_PCREL_RELA", "R_NDS32_25_PCREL_RELA", "R_NDS32_HI20_RELA", "R_NDS32_LO12S3_RELA",
    "R_NDS32_LO12S2_RELA", "R_NDS32_LO12S1_RELA", "R_NDS32_LO12S0_RELA", "R_NDS32_SDA15S3_RELA",
    "R_NDS32_SDA15S2_RELA", "R_NDS32_SDA15S1_RELA", "R_NDS32_SDA15S0_RELA",
    "R_NDS32_RELA_GNU_VTINHERIT", "R_NDS32_RELA_GNU_VTENTRY", "R_NDS32_GOT20", "R_NDS32_25_PLTREL",
    "R_NDS32_COPY", "R_NDS32_GLOB_DAT", "R_NDS32_JMP_SLOT", "R_NDS32_RELATIVE", "R_NDS32_GOTOFF",
    "R_NDS32_GOTPC20", "R_NDS32_GOT_HI20", "R_NDS32_GOT_LO12", "R_NDS32_GOTPC_HI20",
    "R_NDS32_GOTPC_LO12", "R_NDS32_GOTOFF_HI20", "R_NDS32_GOTOFF_LO12", "R_NDS32_INSN16",
    "R_NDS32_LABEL", "R_NDS32_LONGCALL1", "R_NDS32_LONGCALL2", "R_NDS32_LONGCALL3",
    "R_NDS32_LONGJUMP1", "R_NDS32_LONGJUMP2", "R_NDS32_LONGJUMP3", "R_NDS32_LOADSTORE",
    "R_NDS32_9_FIXED_RELA", "R_NDS32_15_FIXED_RELA", "R_NDS32_17_FIXED_RELA", "R_NDS32_25_FIXED_RELA",
    "R_NDS32_PLTREL_HI20", "R_NDS32_PLTREL_LO12", "R_NDS32_PLT_GOTREL_HI20", "R_NDS32_PLT_GOTREL_LO12",
    "R_NDS32_SDA12S2_DP_RELA", "R_NDS32_SDA12S2_SP_RELA", "R_NDS32_LO12S2_DP_RELA",
    "R_NDS32_LO12S2_SP_RELA", "R_NDS32_LO12S0_ORI_RELA", "R_NDS32_SDA16S3_RELA",
    "R_NDS32_SDA17S2_RELA", "R_NDS32_SDA18S1_RELA", "R_NDS32_SDA19S0_RELA", "R_NDS32_DWARF2_OP1_RELA",
    "R_NDS32_DWARF2_OP2_RELA", "R_NDS32_DWARF2_LEB_RELA", "R_NDS32_UPDATE_TA_RELA", "R_NDS32_9_PLTREL",
    "R_NDS32_PLT_GOTREL_LO20", "R_NDS32_PLT_GOTREL_LO15", "R_NDS32_PLT_GOTREL_LO19",
    "R_NDS32_GOT_LO15", "R_NDS32_GOT_LO19", "R_NDS32_GOTOFF_LO15", "R_NDS32_GOTOFF_LO19",
    "R_NDS32_GOT15S2_RELA", "R_NDS32_GOT17S2_RELA", "R_NDS32_5_RELA", "R_NDS32_10_UPCREL_RELA",
    "R_NDS32_SDA_FP7U2_RELA", "R_NDS32_WORD_9_PCREL_RELA", "R_NDS32_25_ABS_RELA",
    "R_NDS32_17IFC_PCREL_RELA", "R_NDS32_10IFCU_PCREL_RELA", "R_NDS32_TLS_LE_HI20",
    "R_NDS32_TLS_LE_LO12", "R_NDS32_TLS_IE_HI20", "R_NDS32_TLS_IE_LO12S2", "R_NDS32_TLS_TPOFF",
    "R_NDS32_TLS_LE_20", "R_NDS32_TLS_LE_15S0", "R_NDS32_TLS_LE_15S1", "R_NDS32_TLS_LE_15S2",
    "R_NDS32_LONGCALL4", "R_NDS32_LONGCALL5", "R_NDS32_LONGCALL6", "R_NDS32_LONGJUMP4",
    "R_NDS32_LONGJUMP5", "R_NDS32_LONGJUMP6", "R_NDS32_LONGJUMP7", [115]="R_NDS32_TLS_IE_LO12",
    "R_NDS32_TLS_IEGP_HI20", "R_NDS32_TLS_IEGP_LO12", "R_NDS32_TLS_IEGP_LO12S2", "R_NDS32_TLS_DESC",
    "R_NDS32_TLS_DESC_HI20", "R_NDS32_TLS_DESC_LO12", "R_NDS32_TLS_DESC_20",
    "R_NDS32_TLS_DESC_SDA17S2",
};

static const char *const re_relocation_167_c0[] = {
    "R_NDS32_RELAX_ENTRY", "R_NDS32_GOT_SUFF", "R_NDS32_GOTOFF_SUFF", "R_NDS32_PLT_GOT_SUFF",
    "R_NDS32_MULCALL_SUFF", "R_NDS32_PTR", "R_NDS32_PTR_COUNT", "R_NDS32_PTR_RESOLVED",
    "R_NDS32_PLTBLOCK", "R_NDS32_RELAX_REGION_BEGIN", "R_NDS32_RELAX_REGION_END", "R_NDS32_MINUEND",
    "R_NDS32_SUBTRAHEND", "R_NDS32_DIFF8", "R_NDS32_DIFF16", "R_NDS32_DIFF32", "R_NDS32_DIFF_ULEB128",
    "R_NDS32_DATA", "R_NDS32_TRAN", "R_NDS32_TLS_LE_ADD", "R_NDS32_TLS_LE_LS", "R_NDS32_EMPTY",
    "R_NDS32_TLS_DESC_ADD", "R_NDS32_TLS_DESC_FUNC", "R_NDS32_TLS_DESC_CALL", "R_NDS32_TLS_DESC_MEM",
    "R_NDS32_RELAX_REMOVE", "R_NDS32_RELAX_GROUP", "R_NDS32_TLS_IEGP_LW", "R_NDS32_LSI",
};

static const char *const re_relocation_173_0[] = {
    "R_RX_NONE", "R_RX_DIR32", "R_RX_DIR24S", "R_RX_DIR16", "R_RX_DIR16U", "R_RX_DIR16S", "R_RX_DIR8",
    "R_RX_DIR8U", "R_RX_DIR8S", "R_RX_DIR24S_PCREL", "R_RX_DIR16S_PCREL", "R_RX_DIR8S_PCREL",
    "R_RX_DIR16UL", "R_RX_DIR16UW", "R_RX_DIR8UL", "R_RX_DIR8UW", "R_RX_DIR32_REV", "R_RX_DIR16_REV",
    "R_RX_DIR3U_PCREL",
};

static const char *const re_relocation_173_20[] = {
    "R_RX_RH_3_PCREL", "R_RX_RH_16_OP", "R_RX_RH_24_OP", "R_RX_RH_32_OP", "R_RX_RH_24_UNS",
    "R_RX_RH_8_NEG", "R_RX_RH_16_NEG", "R_RX_RH_24_NEG", "R_RX_RH_32_NEG", "R_RX_RH_DIFF",
    "R_RX_RH_GPRELB", "R_RX_RH_GPRELW", "R_RX_RH_GPRELL", "R_RX_RH_RELAX",
};

static const char *const re_relocation_173_41[] = {
    "R_RX_ABS32", "R_RX_ABS24S", "R_RX_ABS16", "R_RX_ABS16U", "R_RX_ABS16S", "R_RX_ABS8", "R_RX_ABS8U",
    "R_RX_ABS8S", "R_RX_ABS24S_PCREL", "R_RX_ABS16S_PCREL", "R_RX_ABS8S_PCREL", "R_RX_ABS16UL",
    "R_RX_ABS16UW", "R_RX_ABS8UL", "R_RX_ABS8UW", "R_RX_ABS32_REV", "R_RX_ABS16_REV",
};

static const char *const re_relocation_173_80[] = {
    "R_RX_SYM", "R_RX_OPneg", "R_RX_OPadd", "R_RX_OPsub", "R_RX_OPmul", "R_RX_OPdiv", "R_RX_OPshla",
    "R_RX_OPshra", "R_RX_OPsctsize", [13]="R_RX_OPscttop", [16]="R_RX_OPand", "R_RX_OPor",
    "R_RX_OPxor", "R_RX_OPnot", "R_RX_OPmod", "R_RX_OPromtop", "R_RX_OPramtop",
};

static const char *const re_relocation_174_0[] = {
    "R_METAG_HIADDR16", "R_METAG_LOADDR16", "R_METAG_ADDR32", "R_METAG_NONE", "R_METAG_RELBRANCH",
    "R_METAG_GETSETOFF", "R_METAG_REG32OP1", "R_METAG_REG32OP2", "R_METAG_REG32OP3",
    "R_METAG_REG16OP1", "R_METAG_REG16OP2", "R_METAG_REG16OP3", "R_METAG_REG32OP4", "R_METAG_HIOG",
    "R_METAG_LOOG", "R_METAG_REL8", "R_METAG_REL16",
};

static const char *const re_relocation_174_1e[] = {
    "R_METAG_GNU_VTINHERIT", "R_METAG_GNU_VTENTRY", "R_METAG_HI16_GOTOFF", "R_METAG_LO16_GOTOFF",
    "R_METAG_GETSET_GOTOFF", "R_METAG_GETSET_GOT", "R_METAG_HI16_GOTPC", "R_METAG_LO16_GOTPC",
    "R_METAG_HI16_PLT", "R_METAG_LO16_PLT", "R_METAG_RELBRANCH_PLT", "R_METAG_GOTOFF", "R_METAG_PLT",
    "R_METAG_COPY", "R_METAG_JMP_SLOT", "R_METAG_RELATIVE", "R_METAG_GLOB_DAT", "R_METAG_TLS_GD",
    "R_METAG_TLS_LDM", "R_METAG_TLS_LDO_HI16", "R_METAG_TLS_LDO_LO16", "R_METAG_TLS_LDO",
    "R_METAG_TLS_IE", "R_METAG_TLS_IENONPIC", "R_METAG_TLS_IENONPIC_HI16", "R_METAG_TLS_IENONPIC_LO16",
    "R_METAG_TLS_TPOFF", "R_METAG_TLS_DTPMOD", "R_METAG_TLS_DTPOFF", "R_METAG_TLS_LE",
    "R_METAG_TLS_LE_HI16", "R_METAG_TLS_LE_LO16",
};

static const char *const re_relocation_177_0[] = {
    "R_CR16_NONE", "R_CR16_NUM8", "R_CR16_NUM16", "R_CR16_NUM32", "R_CR16_NUM32a", "R_CR16_REGREL4",
    "R_CR16_REGREL4a", "R_CR16_REGREL14", "R_CR16_REGREL14a", "R_CR16_REGREL16", "R_CR16_REGREL20",
    "R_CR16_REGREL20a", "R_CR16_ABS20", "R_CR16_ABS24", "R_CR16_IMM4", "R_CR16_IMM8", "R_CR16_IMM16",
    "R_CR16_IMM20", "R_CR16_IMM24", "R_CR16_IMM32", "R_CR16_IMM32a", "R_CR16_DISP4", "R_CR16_DISP8",
    "R_CR16_DISP16", "R_CR16_DISP24", "R_CR16_DISP24a", "R_CR16_SWITCH8", "R_CR16_SWITCH16",
    "R_CR16_SWITCH32", "R_CR16_GOT_REGREL20", "R_CR16_GOTC_REGREL20", "R_CR16_GLOB_DAT",
};

static const char *const re_relocation_183_0[] = {
    "R_AARCH64_NONE", "R_AARCH64_P32_ABS32", "R_AARCH64_P32_ABS16", "R_AARCH64_P32_PREL32",
    "R_AARCH64_P32_PREL16", "R_AARCH64_P32_MOVW_UABS_G0", "R_AARCH64_P32_MOVW_UABS_G0_NC",
    "R_AARCH64_P32_MOVW_UABS_G1", "R_AARCH64_P32_MOVW_SABS_G0", "R_AARCH64_P32_LD_PREL_LO19",
    "R_AARCH64_P32_ADR_PREL_LO21", "R_AARCH64_P32_ADR_PREL_PG_HI21", "R_AARCH64_P32_ADD_ABS_LO12_NC",
    "R_AARCH64_P32_LDST8_ABS_LO12_NC", "R_AARCH64_P32_LDST16_ABS_LO12_NC",
    "R_AARCH64_P32_LDST32_ABS_LO12_NC", "R_AARCH64_P32_LDST64_ABS_LO12_NC",
    "R_AARCH64_P32_LDST128_ABS_LO12_NC", "R_AARCH64_P32_TSTBR14", "R_AARCH64_P32_CONDBR19",
    "R_AARCH64_P32_JUMP26", "R_AARCH64_P32_CALL26", "R_AARCH64_P32_MOVW_PREL_G0",
    "R_AARCH64_P32_MOVW_PREL_G0_NC", "R_AARCH64_P32_MOVW_PREL_G1", "R_AARCH64_P32_GOT_LD_PREL19",
    "R_AARCH64_P32_ADR_GOT_PAGE", "R_AARCH64_P32_LD32_GOT_LO12_NC", "R_AARCH64_P32_LD32_GOTPAGE_LO14",
};

static const char *const re_relocation_183_50[] = {
    "R_AARCH64_P32_TLSGD_ADR_PREL21", "R_AARCH64_P32_TLSGD_ADR_PAGE21",
    "R_AARCH64_P32_TLSGD_ADD_LO12_NC", "R_AARCH64_P32_TLSLD_ADR_PREL21",
    "R_AARCH64_P32_TLSLD_ADR_PAGE21", "R_AARCH64_P32_TLSLD_ADD_LO12_NC",
    [7]="R_AARCH64_P32_TLSLD_MOVW_DTPREL_G1", "R_AARCH64_P32_TLSLD_MOVW_DTPREL_G0",
    "R_AARCH64_P32_TLSLD_MOVW_DTPREL_G0_NC", "R_AARCH64_P32_TLSLD_ADD_DTPREL_HI12",
    "R_AARCH64_P32_TLSLD_ADD_DTPREL_LO12", "R_AARCH64_P32_TLSLD_ADD_DTPREL_LO12_NC",
    [23]="R_AARCH64_P32_TLSIE_ADR_GOTTPREL_PAGE21", "R_AARCH64_P32_TLSIE_LD32_GOTTPREL_LO12_NC",
    "R_AARCH64_P32_TLSIE_LD_GOTTPREL_PREL19", "R_AARCH64_P32_TLSLE_MOVW_TPREL_G1",
    "R_AARCH64_P32_TLSLE_MOVW_TPREL_G0", "R_AARCH64_P32_TLSLE_MOVW_TPREL_G0_NC",
    "R_AARCH64_P32_TLSLE_ADD_TPREL_HI12", "R_AARCH64_P32_TLSLE_ADD_TPREL_LO12",
    "R_AARCH64_P32_TLSLE_ADD_TPREL_LO12_NC", "R_AARCH64_P32_TLSLE_LDST8_TPREL_LO12",
    "R_AARCH64_P32_TLSLE_LDST8_TPREL_LO12_NC", "R_AARCH64_P32_TLSLE_LDST16_TPREL_LO12",
    "R_AARCH64_P32_TLSLE_LDST16_TPREL_LO12_NC", "R_AARCH64_P32_TLSLE_LDST32_TPREL_LO12",
    "R_AARCH64_P32_TLSLE_LDST32_TPREL_LO12_NC", "R_AARCH64_P32_TLSLE_LDST64_TPREL_LO12",
    "R_AARCH64_P32_TLSLE_LDST64_TPREL_LO12_NC", [42]="R_AARCH64_P32_TLSDESC_LD_PREL19",
    "R_AARCH64_P32_TLSDESC_ADR_PREL21", "R_AARCH64_P32_TLSDESC_ADR_PAGE21",
    "R_AARCH64_P32_TLSDESC_LD32_LO12_NC", "R_AARCH64_P32_TLSDESC_ADD_LO12_NC",
    "R_AARCH64_P32_TLSDESC_CALL",
};

static const char *const re_relocation_183_b4[] = {
    "R_AARCH64_P32_COPY", "R_AARCH64_P32_GLOB_DAT", "R_AARCH64_P32_JUMP_SLOT",
    "R_AARCH64_P32_RELATIVE", "R_AARCH64_P32_TLS_DTPMOD", "R_AARCH64_P32_TLS_DTPREL",
    "R_AARCH64_P32_TLS_TPREL", "R_AARCH64_P32_TLSDESC", "R_AARCH64_P32_IRELATIVE",
};

static const char *const re_relocation_183_100[] = {
    "R_AARCH64_NULL", "R_AARCH64_ABS64", "R_AARCH64_ABS32", "R_AARCH64_ABS16", "R_AARCH64_PREL64",
    "R_AARCH64_PREL32", "R_AARCH64_PREL16", "R_AARCH64_MOVW_UABS_G0", "R_AARCH64_MOVW_UABS_G0_NC",
    "R_AARCH64_MOVW_UABS_G1", "R_AARCH64_MOVW_UABS_G1_NC", "R_AARCH64_MOVW_UABS_G2",
    "R_AARCH64_MOVW_UABS_G2_NC", "R_AARCH64_MOVW_UABS_G3", "R_AARCH64_MOVW_SABS_G0",
    "R_AARCH64_MOVW_SABS_G1", "R_AARCH64_MOVW_SABS_G2", "R_AARCH64_LD_PREL_LO19",
    "R_AARCH64_ADR_PREL_LO21", "R_AARCH64_ADR_PREL_PG_HI21", "R_AARCH64_ADR_PREL_PG_HI21_NC",
    "R_AARCH64_ADD_ABS_LO12_NC", "R_AARCH64_LDST8_ABS_LO12_NC", "R_AARCH64_TSTBR14",
    "R_AARCH64_CONDBR19", [26]="R_AARCH64_JUMP26", "R_AARCH64_CALL26", "R_AARCH64_LDST16_ABS_LO12_NC",
    "R_AARCH64_LDST32_ABS_LO12_NC", "R_AARCH64_LDST64_ABS_LO12_NC", "R_AARCH64_MOVW_PREL_G0",
    "R_AARCH64_MOVW_PREL_G0_NC", "R_AARCH64_MOVW_PREL_G1", "R_AARCH64_MOVW_PREL_G1_NC",
    "R_AARCH64_MOVW_PREL_G2", "R_AARCH64_MOVW_PREL_G2_NC", "R_AARCH64_MOVW_PREL_G3",
    [43]="R_AARCH64_LDST128_ABS_LO12_NC", "R_AARCH64_MOVW_GOTOFF_G0", "R_AARCH64_MOVW_GOTOFF_G0_NC",
    "R_AARCH64_MOVW_GOTOFF_G1", "R_AARCH64_MOVW_GOTOFF_G1_NC", "R_AARCH64_MOVW_GOTOFF_G2",
    "R_AARCH64_MOVW_GOTOFF_G2_NC", "R_AARCH64_MOVW_GOTOFF_G3", "R_AARCH64_GOTREL64",
    "R_AARCH64_GOTREL32", "R_AARCH64_GOT_LD_PREL19", "R_AARCH64_LD64_GOTOFF_LO15",
    "R_AARCH64_ADR_GOT_PAGE", "R_AARCH64_LD64_GOT_LO12_NC", "R_AARCH64_LD64_GOTPAGE_LO15",
};

static const char *const re_relocation_183_200[] = {
    "R_AARCH64_TLSGD_ADR_PREL21", "R_AARCH64_TLSGD_ADR_PAGE21", "R_AARCH64_TLSGD_ADD_LO12_NC",
    "R_AARCH64_TLSGD_MOVW_G1", "R_AARCH64_TLSGD_MOVW_G0_NC", "R_AARCH64_TLSLD_ADR_PREL21",
    "R_AARCH64_TLSLD_ADR_PAGE21", "R_AARCH64_TLSLD_ADD_LO12_NC", "R_AARCH64_TLSLD_MOVW_G1",
    "R_AARCH64_TLSLD_MOVW_G0_NC", "R_AARCH64_TLSLD_LD_PREL19", "R_AARCH64_TLSLD_MOVW_DTPREL_G2",
    "R_AARCH64_TLSLD_MOVW_DTPREL_G1", "R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC",
    "R_AARCH64_TLSLD_MOVW_DTPREL_G0", "R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC",
    "R_AARCH64_TLSLD_ADD_DTPREL_HI12", "R_AARCH64_TLSLD_ADD_DTPREL_LO12",
    "R_AARCH64_TLSLD_ADD_DTPREL_LO12_NC", "R_AARCH64_TLSLD_LDST8_DTPREL_LO12",
    "R_AARCH64_TLSLD_LDST8_DTPREL_LO12_NC", "R_AARCH64_TLSLD_LDST16_DTPREL_LO12",
    "R_AARCH64_TLSLD_LDST16_DTPREL_LO12_NC", "R_AARCH64_TLSLD_LDST32_DTPREL_LO12",
    "R_AARCH64_TLSLD_LDST32_DTPREL_LO12_NC", "R_AARCH64_TLSLD_LDST64_DTPREL_LO12",
    "R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC", "R_AARCH64_TLSIE_MOVW_GOTTPREL_G1",
    "R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC", "R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21",
    "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC", "R_AARCH64_TLSIE_LD_GOTTPREL_PREL19",
    "R_AARCH64_TLSLE_MOVW_TPREL_G2", "R_AARCH64_TLSLE_MOVW_TPREL_G1",
    "R_AARCH64_TLSLE_MOVW_TPREL_G1_NC", "R_AARCH64_TLSLE_MOVW_TPREL_G0",
    "R_AARCH64_TLSLE_MOVW_TPREL_G0_NC", "R_AARCH64_TLSLE_ADD_TPREL_HI12",
    "R_AARCH64_TLSLE_ADD_TPREL_LO12", "R_AARCH64_TLSLE_ADD_TPREL_LO12_NC",
    "R_AARCH64_TLSLE_LDST8_TPREL_LO12", "R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC",
    "R_AARCH64_TLSLE_LDST16_TPREL_LO12", "R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC",
    "R_AARCH64_TLSLE_LDST32_TPREL_LO12", "R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC",
    "R_AARCH64_TLSLE_LDST64_TPREL_LO12", "R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC",
    "R_AARCH64_TLSDESC_LD_PREL19", "R_AARCH64_TLSDESC_ADR_PREL21", "R_AARCH64_TLSDESC_ADR_PAGE21",
    "R_AARCH64_TLSDESC_LD64_LO12", "R_AARCH64_TLSDESC_ADD_LO12", "R_AARCH64_TLSDESC_OFF_G1",
    "R_AARCH64_TLSDESC_OFF_G0_NC", "R_AARCH64_TLSDESC_LDR", "R_AARCH64_TLSDESC_ADD",
    "R_AARCH64_TLSDESC_CALL", "R_AARCH64_TLSLE_LDST128_TPREL_LO12",
    "R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC", "R_AARCH64_TLSLD_LDST128_DTPREL_LO12",
    "R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC",
};

static const char *const re_relocation_183_400[] = {
    "R_AARCH64_COPY", "R_AARCH64_GLOB_DAT", "R_AARCH64_JUMP_SLOT", "R_AARCH64_RELATIVE",
    "R_AARCH64_TLS_DTPMOD64", "R_AARCH64_TLS_DTPREL64", "R_AARCH64_TLS_TPREL64", "R_AARCH64_TLSDESC",
    "R_AARCH64_IRELATIVE",
};

static const char *const re_relocation_188_0[] = {
    "R_TILEPRO_NONE", "R_TILEPRO_32", "R_TILEPRO_16", "R_TILEPRO_8", "R_TILEPRO_32_PCREL",
    "R_TILEPRO_16_PCREL", "R_TILEPRO_8_PCREL", "R_TILEPRO_LO16", "R_TILEPRO_HI16", "R_TILEPRO_HA16",
    "R_TILEPRO_COPY", "R_TILEPRO_GLOB_DAT", "R_TILEPRO_JMP_SLOT", "R_TILEPRO_RELATIVE",
    "R_TILEPRO_BROFF_X1", "R_TILEPRO_JOFFLONG_X1", "R_TILEPRO_JOFFLONG_X1_PLT", "R_TILEPRO_IMM8_X0",
    "R_TILEPRO_IMM8_Y0", "R_TILEPRO_IMM8_X1", "R_TILEPRO_IMM8_Y1", "R_TILEPRO_MT_IMM15_X1",
    "R_TILEPRO_MF_IMM15_X1", "R_TILEPRO_IMM16_X0", "R_TILEPRO_IMM16_X1", "R_TILEPRO_IMM16_X0_LO",
    "R_TILEPRO_IMM16_X1_LO", "R_TILEPRO_IMM16_X0_HI", "R_TILEPRO_IMM16_X1_HI", "R_TILEPRO_IMM16_X0_HA",
    "R_TILEPRO_IMM16_X1_HA", "R_TILEPRO_IMM16_X0_PCREL", "R_TILEPRO_IMM16_X1_PCREL",
    "R_TILEPRO_IMM16_X0_LO_PCREL", "R_TILEPRO_IMM16_X1_LO_PCREL", "R_TILEPRO_IMM16_X0_HI_PCREL",
    "R_TILEPRO_IMM16_X1_HI_PCREL", "R_TILEPRO_IMM16_X0_HA_PCREL", "R_TILEPRO_IMM16_X1_HA_PCREL",
    "R_TILEPRO_IMM16_X0_GOT", "R_TILEPRO_IMM16_X1_GOT", "R_TILEPRO_IMM16_X0_GOT_LO",
    "R_TILEPRO_IMM16_X1_GOT_LO", "R_TILEPRO_IMM16_X0_GOT_HI", "R_TILEPRO_IMM16_X1_GOT_HI",
    "R_TILEPRO_IMM16_X0_GOT_HA", "R_TILEPRO_IMM16_X1_GOT_HA", "R_TILEPRO_MMSTART_X0",
    "R_TILEPRO_MMEND_X0", "R_TILEPRO_MMSTART_X1", "R_TILEPRO_MMEND_X1", "R_TILEPRO_SHAMT_X0",
    "R_TILEPRO_SHAMT_X1", "R_TILEPRO_SHAMT_Y0", "R_TILEPRO_SHAMT_Y1", "R_TILEPRO_DEST_IMM8_X1",
    [60]="R_TILEPRO_TLS_GD_CALL", "R_TILEPRO_IMM8_X0_TLS_GD_ADD", "R_TILEPRO_IMM8_X1_TLS_GD_ADD",
    "R_TILEPRO_IMM8_Y0_TLS_GD_ADD", "R_TILEPRO_IMM8_Y1_TLS_GD_ADD", "R_TILEPRO_TLS_IE_LOAD",
    "R_TILEPRO_IMM16_X0_TLS_GD", "R_TILEPRO_IMM16_X1_TLS_GD", "R_TILEPRO_IMM16_X0_TLS_GD_LO",
    "R_TILEPRO_IMM16_X1_TLS_GD_LO", "R_TILEPRO_IMM16_X0_TLS_GD_HI", "R_TILEPRO_IMM16_X1_TLS_GD_HI",
    "R_TILEPRO_IMM16_X0_TLS_GD_HA", "R_TILEPRO_IMM16_X1_TLS_GD_HA", "R_TILEPRO_IMM16_X0_TLS_IE",
    "R_TILEPRO_IMM16_X1_TLS_IE", "R_TILEPRO_IMM16_X0_TLS_IE_LO", "R_TILEPRO_IMM16_X1_TLS_IE_LO",
    "R_TILEPRO_IMM16_X0_TLS_IE_HI", "R_TILEPRO_IMM16_X1_TLS_IE_HI", "R_TILEPRO_IMM16_X0_TLS_IE_HA",
    "R_TILEPRO_IMM16_X1_TLS_IE_HA", "R_TILEPRO_TLS_DTPMOD32", "R_TILEPRO_TLS_DTPOFF32",
    "R_TILEPRO_TLS_TPOFF32", "R_TILEPRO_IMM16_X0_TLS_LE", "R_TILEPRO_IMM16_X1_TLS_LE",
    "R_TILEPRO_IMM16_X0_TLS_LE_LO", "R_TILEPRO_IMM16_X1_TLS_LE_LO", "R_TILEPRO_IMM16_X0_TLS_LE_HI",
    "R_TILEPRO_IMM16_X1_TLS_LE_HI", "R_TILEPRO_IMM16_X0_TLS_LE_HA", "R_TILEPRO_IMM16_X1_TLS_LE_HA",
};

static const char *const re_relocation_188_80[] = {
    "R_TILEPRO_GNU_VTINHERIT", "R_TILEPRO_GNU_VTENTRY",
};

static const char *const re_relocation_189_0[] = {
    "R_MICROBLAZE_NONE", "R_MICROBLAZE_32", "R_MICROBLAZE_32_PCREL", "R_MICROBLAZE_64_PCREL",
    "R_MICROBLAZE_32_PCREL_LO", "R_MICROBLAZE_64", "R_MICROBLAZE_32_LO", "R_MICROBLAZE_SRO32",
    "R_MICROBLAZE_SRW32", "R_MICROBLAZE_64_NONE", "R_MICROBLAZE_32_SYM_OP_SYM",
    "R_MICROBLAZE_GNU_VTINHERIT", "R_MICROBLAZE_GNU_VTENTRY", "R_MICROBLAZE_GOTPC_64",
    "R_MICROBLAZE_GOT_64", "R_MICROBLAZE_PLT_64", "R_MICROBLAZE_REL", "R_MICROBLAZE_JUMP_SLOT",
    "R_MICROBLAZE_GLOB_DAT", "R_MICROBLAZE_GOTOFF_64", "R_MICROBLAZE_GOTOFF_32", "R_MICROBLAZE_COPY",
    "R_MICROBLAZE_TLS", "R_MICROBLAZE_TLSGD", "R_MICROBLAZE_TLSLD", "R_MICROBLAZE_TLSDTPMOD32",
    "R_MICROBLAZE_TLSDTPREL32", "R_MICROBLAZE_TLSDTPREL64", "R_MICROBLAZE_TLSGOTTPREL32",
    "R_MICROBLAZE_TLSTPREL32", "R_MICROBLAZE_TEXTPCREL_64", "R_MICROBLAZE_TEXTREL_64",
    "R_MICROBLAZE_TEXTREL_32_LO", "R_MICROBLAZE_32_NONE",
};

static const char *const re_relocation_191_0[] = {
    "R_TILEGX_NONE", "R_TILEGX_64", "R_TILEGX_32", "R_TILEGX_16", "R_TILEGX_8", "R_TILEGX_64_PCREL",
    "R_TILEGX_32_PCREL", "R_TILEGX_16_PCREL", "R_TILEGX_8_PCREL", "R_TILEGX_HW0", "R_TILEGX_HW1",
    "R_TILEGX_HW2", "R_TILEGX_HW3", "R_TILEGX_HW0_LAST", "R_TILEGX_HW1_LAST", "R_TILEGX_HW2_LAST",
    "R_TILEGX_COPY", "R_TILEGX_GLOB_DAT", "R_TILEGX_JMP_SLOT", "R_TILEGX_RELATIVE",
    "R_TILEGX_BROFF_X1", "R_TILEGX_JUMPOFF_X1", "R_TILEGX_JUMPOFF_X1_PLT", "R_TILEGX_IMM8_X0",
    "R_TILEGX_IMM8_Y0", "R_TILEGX_IMM8_X1", "R_TILEGX_IMM8_Y1", "R_TILEGX_DEST_IMM8_X1",
    "R_TILEGX_MT_IMM14_X1", "R_TILEGX_MF_IMM14_X1", "R_TILEGX_MMSTART_X0", "R_TILEGX_MMEND_X0",
    "R_TILEGX_SHAMT_X0", "R_TILEGX_SHAMT_X1", "R_TILEGX_SHAMT_Y0", "R_TILEGX_SHAMT_Y1",
    "R_TILEGX_IMM16_X0_HW0", "R_TILEGX_IMM16_X1_HW0", "R_TILEGX_IMM16_X0_HW1", "R_TILEGX_IMM16_X1_HW1",
    "R_TILEGX_IMM16_X0_HW2", "R_TILEGX_IMM16_X1_HW2", "R_TILEGX_IMM16_X0_HW3", "R_TILEGX_IMM16_X1_HW3",
    "R_TILEGX_IMM16_X0_HW0_LAST", "R_TILEGX_IMM16_X1_HW0_LAST", "R_TILEGX_IMM16_X0_HW1_LAST",
    "R_TILEGX_IMM16_X1_HW1_LAST", "R_TILEGX_IMM16_X0_HW2_LAST", "R_TILEGX_IMM16_X1_HW2_LAST",
    "R_TILEGX_IMM16_X0_HW0_PCREL", "R_TILEGX_IMM16_X1_HW0_PCREL", "R_TILEGX_IMM16_X0_HW1_PCREL",
    "R_TILEGX_IMM16_X1_HW1_PCREL", "R_TILEGX_IMM16_X0_HW2_PCREL", "R_TILEGX_IMM16_X1_HW2_PCREL",
    "R_TILEGX_IMM16_X0_HW3_PCREL", "R_TILEGX_IMM16_X1_HW3_PCREL", "R_TILEGX_IMM16_X0_HW0_LAST_PCREL",
    "R_TILEGX_IMM16_X1_HW0_LAST_PCREL", "R_TILEGX_IMM16_X0_HW1_LAST_PCREL",
    "R_TILEGX_IMM16_X1_HW1_LAST_PCREL", "R_TILEGX_IMM16_X0_HW2_LAST_PCREL",
    "R_TILEGX_IMM16_X1_HW2_LAST_PCREL", "R_TILEGX_IMM16_X0_HW0_GOT", "R_TILEGX_IMM16_X1_HW0_GOT",
    "R_TILEGX_IMM16_X0_HW0_PLT_PCREL", "R_TILEGX_IMM16_X1_HW0_PLT_PCREL",
    "R_TILEGX_IMM16_X0_HW1_PLT_PCREL", "R_TILEGX_IMM16_X1_HW1_PLT_PCREL",
    "R_TILEGX_IMM16_X0_HW2_PLT_PCREL", "R_TILEGX_IMM16_X1_HW2_PLT_PCREL",
    "R_TILEGX_IMM16_X0_HW0_LAST_GOT", "R_TILEGX_IMM16_X1_HW0_LAST_GOT",
    "R_TILEGX_IMM16_X0_HW1_LAST_GOT", "R_TILEGX_IMM16_X1_HW1_LAST_GOT",
    "R_TILEGX_IMM16_X0_HW3_PLT_PCREL", "R_TILEGX_IMM16_X1_HW3_PLT_PCREL",
    "R_TILEGX_IMM16_X0_HW0_TLS_GD", "R_TILEGX_IMM16_X1_HW0_TLS_GD", "R_TILEGX_IMM16_X0_HW0_TLS_LE",
    "R_TILEGX_IMM16_X1_HW0_TLS_LE", "R_TILEGX_IMM16_X0_HW0_LAST_TLS_LE",
    "R_TILEGX_IMM16_X1_HW0_LAST_TLS_LE", "R_TILEGX_IMM16_X0_HW1_LAST_TLS_LE",
    "R_TILEGX_IMM16_X1_HW1_LAST_TLS_LE", "R_TILEGX_IMM16_X0_HW0_LAST_TLS_GD",
    "R_TILEGX_IMM16_X1_HW0_LAST_TLS_GD", "R_TILEGX_IMM16_X0_HW1_LAST_TLS_GD",
    "R_TILEGX_IMM16_X1_HW1_LAST_TLS_GD", [92]="R_TILEGX_IMM16_X0_HW0_TLS_IE",
    "R_TILEGX_IMM16_X1_HW0_TLS_IE", "R_TILEGX_IMM16_X0_HW0_LAST_PLT_PCREL",
    "R_TILEGX_IMM16_X1_HW0_LAST_PLT_PCREL", "R_TILEGX_IMM16_X0_HW1_LAST_PLT_PCREL",
    "R_TILEGX_IMM16_X1_HW1_LAST_PLT_PCREL", "R_TILEGX_IMM16_X0_HW2_LAST_PLT_PCREL",
    "R_TILEGX_IMM16_X1_HW2_LAST_PLT_PCREL", "R_TILEGX_IMM16_X0_HW0_LAST_TLS_IE",
    "R_TILEGX_IMM16_X1_HW0_LAST_TLS_IE", "R_TILEGX_IMM16_X0_HW1_LAST_TLS_IE",
    "R_TILEGX_IMM16_X1_HW1_LAST_TLS_IE", [106]="R_TILEGX_TLS_DTPMOD64", "R_TILEGX_TLS_DTPOFF64",
    "R_TILEGX_TLS_TPOFF64", "R_TILEGX_TLS_DTPMOD32", "R_TILEGX_TLS_DTPOFF32", "R_TILEGX_TLS_TPOFF32",
    "R_TILEGX_TLS_GD_CALL", "R_TILEGX_IMM8_X0_TLS_GD_ADD", "R_TILEGX_IMM8_X1_TLS_GD_ADD",
    "R_TILEGX_IMM8_Y0_TLS_GD_ADD", "R_TILEGX_IMM8_Y1_TLS_GD_ADD", "R_TILEGX_TLS_IE_LOAD",
    "R_TILEGX_IMM8_X0_TLS_ADD", "R_TILEGX_IMM8_X1_TLS_ADD", "R_TILEGX_IMM8_Y0_TLS_ADD",
    "R_TILEGX_IMM8_Y1_TLS_ADD", [128]="R_TILEGX_GNU_VTINHERIT", "R_TILEGX_GNU_VTENTRY",
};

static const char *const re_relocation_197_0[] = {
    "R_RL78_NONE", "R_RL78_DIR32", "R_RL78_DIR24S", "R_RL78_DIR16", "R_RL78_DIR16U", "R_RL78_DIR16S",
    "R_RL78_DIR8", "R_RL78_DIR8U", "R_RL78_DIR8S", "R_RL78_DIR24S_PCREL", "R_RL78_DIR16S_PCREL",
    "R_RL78_DIR8S_PCREL", "R_RL78_DIR16UL", "R_RL78_DIR16UW", "R_RL78_DIR8UL", "R_RL78_DIR8UW",
    "R_RL78_DIR32_REV", "R_RL78_DIR16_REV", "R_RL78_DIR3U_PCREL",
};

static const char *const re_relocation_197_2d[] = {
    "R_RL78_RH_RELAX", "R_RL78_RH_SFR", "R_RL78_RH_SADDR",
};

static const char *const re_relocation_197_41[] = {
    "R_RL78_ABS32", "R_RL78_ABS24S", "R_RL78_ABS16", "R_RL78_ABS16U", "R_RL78_ABS16S", "R_RL78_ABS8",
    "R_RL78_ABS8U", "R_RL78_ABS8S", "R_RL78_ABS24S_PCREL", "R_RL78_ABS16S_PCREL", "R_RL78_ABS8S_PCREL",
    "R_RL78_ABS16UL", "R_RL78_ABS16UW", "R_RL78_ABS8UL", "R_RL78_ABS8UW", "R_RL78_ABS32_REV",
    "R_RL78_ABS16_REV",
};

static const char *const re_relocation_197_80[] = {
    "R_RL78_SYM", "R_RL78_OPneg", "R_RL78_OPadd", "R_RL78_OPsub", "R_RL78_OPmul", "R_RL78_OPdiv",
    "R_RL78_OPshla", "R_RL78_OPshra", "R_RL78_OPsctsize", [13]="R_RL78_OPscttop", [16]="R_RL78_OPand",
    "R_RL78_OPor", "R_RL78_OPxor", "R_RL78_OPnot", "R_RL78_OPmod", "R_RL78_OPromtop",
    "R_RL78_OPramtop",
};

static const char *const re_relocation_220_0[] = {
    "R_Z80_NONE", "R_Z80_8", "R_Z80_8_DIS", "R_Z80_8_PCREL", "R_Z80_16", "R_Z80_24", "R_Z80_32",
    "R_Z80_BYTE0", "R_Z80_BYTE1", "R_Z80_BYTE2", "R_Z80_BYTE3", "R_Z80_WORD0", "R_Z80_WORD1",
    "R_Z80_16_BE",
};

static const char *const re_relocation_221_0[] = {
    "R_VISIUM_NONE", "R_VISIUM_8", "R_VISIUM_16", "R_VISIUM_32", "R_VISIUM_8_PCREL",
    "R_VISIUM_16_PCREL", "R_VISIUM_32_PCREL", "R_VISIUM_PC16", "R_VISIUM_HI16", "R_VISIUM_LO16",
    "R_VISIUM_IM16", "R_VISIUM_HI16_PCREL", "R_VISIUM_LO16_PCREL", "R_VISIUM_IM16_PCREL",
};

static const char *const re_relocation_221_c8[] = {
    "R_VISIUM_GNU_VTINHERIT", "R_VISIUM_GNU_VTENTRY",
};

static const char *const re_relocation_222_0[] = {
    "R_FT32_NONE", "R_FT32_32", "R_FT32_16", "R_FT32_8", "R_FT32_10", "R_FT32_20", "R_FT32_17",
    "R_FT32_18", "R_FT32_RELAX", "R_FT32_SC0", "R_FT32_SC1", "R_FT32_15", "R_FT32_DIFF32",
};

static const char *const re_relocation_223_0[] = {
    "R_MOXIE_NONE", "R_MOXIE_32", "R_MOXIE_PCREL10",
};

static const char *const re_relocation_224_0[] = {
    "R_AMDGPU_NONE", "R_AMDGPU_ABS32_LO", "R_AMDGPU_ABS32_HI", "R_AMDGPU_ABS64", "R_AMDGPU_REL32",
    "R_AMDGPU_REL64", "R_AMDGPU_ABS32", "R_AMDGPU_GOTPCREL", "R_AMDGPU_GOTPCREL32_LO",
    "R_AMDGPU_GOTPCREL32_HI", "R_AMDGPU_REL32_LO", "R_AMDGPU_REL32_HI", [13]="R_AMDGPU_RELATIVE64",
    [16]="R_AMDGPU_REL16",
};

static const char *const re_relocation_243_0[] = {
    "R_RISCV_NONE", "R_RISCV_32", "R_RISCV_64", "R_RISCV_RELATIVE", "R_RISCV_COPY",
    "R_RISCV_JUMP_SLOT", "R_RISCV_TLS_DTPMOD32", "R_RISCV_TLS_DTPMOD64", "R_RISCV_TLS_DTPREL32",
    "R_RISCV_TLS_DTPREL64", "R_RISCV_TLS_TPREL32", "R_RISCV_TLS_TPREL64", "R_RISCV_TLSDESC",
    [16]="R_RISCV_BRANCH", "R_RISCV_JAL", "R_RISCV_CALL", "R_RISCV_CALL_PLT", "R_RISCV_GOT_HI20",
    "R_RISCV_TLS_GOT_HI20", "R_RISCV_TLS_GD_HI20", "R_RISCV_PCREL_HI20", "R_RISCV_PCREL_LO12_I",
    "R_RISCV_PCREL_LO12_S", "R_RISCV_HI20", "R_RISCV_LO12_I", "R_RISCV_LO12_S", "R_RISCV_TPREL_HI20",
    "R_RISCV_TPREL_LO12_I", "R_RISCV_TPREL_LO12_S", "R_RISCV_TPREL_ADD", "R_RISCV_ADD8",
    "R_RISCV_ADD16", "R_RISCV_ADD32", "R_RISCV_ADD64", "R_RISCV_SUB8", "R_RISCV_SUB16",
    "R_RISCV_SUB32", "R_RISCV_SUB64", [43]="R_RISCV_ALIGN", "R_RISCV_RVC_BRANCH", "R_RISCV_RVC_JUMP",
    "R_RISCV_RVC_LUI", "R_RISCV_GPREL_I", "R_RISCV_GPREL_S", "R_RISCV_TPREL_I", "R_RISCV_TPREL_S",
    "R_RISCV_RELAX", "R_RISCV_SUB6", "R_RISCV_SET6", "R_RISCV_SET8", "R_RISCV_SET16", "R_RISCV_SET32",
    "R_RISCV_32_PCREL", "R_RISCV_IRELATIVE", [60]="R_RISCV_SET_ULEB128", "R_RISCV_SUB_ULEB128",
    "R_RISCV_TLSDESC_HI20", "R_RISCV_TLSDESC_LOAD_LO12", "R_RISCV_TLSDESC_ADD_LO12",
    "R_RISCV_TLSDESC_CALL",
};

static const char *const re_relocation_247_0[] = {
    "R_BPF_NONE", "R_BPF_64_64", "R_BPF_64_ABS64", "R_BPF_64_ABS32", "R_BPF_64_NODYLD32",
    [10]="R_BPF_64_32",
};

static const char *const re_relocation_250_0[] = {
    "R_NFP_NOTYPE", "R_NFP_W32LE", "R_NFP_SRC8_A", "R_NFP_SRC8_B", "R_NFP_IMMED8_I", "R_NFP_SC",
    "R_NFP_IMMED_LO16_I_A", "R_NFP_IMMED_LO16_I_B", "R_NFP_SRC7_B", "R_NFP_SRC7_A", "R_NFP_SRC8_I_B",
    "R_NFP_SRC8_I_A", "R_NFP_IMMED_HI16_I_A", "R_NFP_IMMED_HI16_I_B", "R_NFP_W64LE", "R_NFP_SH_INFO",
    "R_NFP_W32BE", "R_NFP_W64BE", "R_NFP_W32_29_24", "R_NFP_W32LE_AND", "R_NFP_W32BE_AND",
    "R_NFP_W32LE_OR", "R_NFP_W32BE_OR", "R_NFP_W64LE_AND", "R_NFP_W64BE_AND", "R_NFP_W64LE_OR",
    "R_NFP_W64BE_OR",
};

static const char *const re_relocation_252_0[] = {
    "R_CKCORE_NONE", "R_CKCORE_ADDR32", "R_CKCORE_PCREL_IMM8BY4", "R_CKCORE_PCREL_IMM11BY2",
    "R_CKCORE_PCREL_IMM4BY2", "R_CKCORE_PCREL32", "R_CKCORE_PCREL_JSR_IMM11BY2",
    "R_CKCORE_GNU_VTINHERIT", "R_CKCORE_GNU_VTENTRY", "R_CKCORE_RELATIVE", "R_CKCORE_COPY",
    "R_CKCORE_GLOB_DAT", "R_CKCORE_JUMP_SLOT", "R_CKCORE_GOTOFF", "R_CKCORE_GOTPC", "R_CKCORE_GOT32",
    "R_CKCORE_PLT32", "R_CKCORE_ADDRGOT", "R_CKCORE_ADDRPLT", "R_CKCORE_PCREL_IMM26BY2",
    "R_CKCORE_PCREL_IMM16BY2", "R_CKCORE_PCREL_IMM16BY4", "R_CKCORE_PCREL_IMM10BY2",
    "R_CKCORE_PCREL_IMM10BY4", "R_CKCORE_ADDR_HI16", "R_CKCORE_ADDR_LO16", "R_CKCORE_GOTPC_HI16",
    "R_CKCORE_GOTPC_LO16", "R_CKCORE_GOTOFF_HI16", "R_CKCORE_GOTOFF_LO16", "R_CKCORE_GOT12",
    "R_CKCORE_GOT_HI16", "R_CKCORE_GOT_LO16", "R_CKCORE_PLT12", "R_CKCORE_PLT_HI16",
    "R_CKCORE_PLT_LO16", "R_CKCORE_ADDRGOT_HI16", "R_CKCORE_ADDRGOT_LO16", "R_CKCORE_ADDRPLT_HI16",
    "R_CKCORE_ADDRPLT_LO16", "R_CKCORE_PCREL_JSR_IMM26BY2", "R_CKCORE_TOFFSET_LO16",
    "R_CKCORE_DOFFSET_LO16", "R_CKCORE_PCREL_IMM18BY2", "R_CKCORE_DOFFSET_IMM18",
    "R_CKCORE_DOFFSET_IMM18BY2", "R_CKCORE_DOFFSET_IMM18BY4", "R_CKCORE_GOTOFF_IMM18",
    "R_CKCORE_GOT_IMM18BY4", "R_CKCORE_PLT_IMM18BY4", "R_CKCORE_PCREL_IMM7BY4", "R_CKCORE_TLS_LE32",
    "R_CKCORE_TLS_IE32", "R_CKCORE_TLS_GD32", "R_CKCORE_TLS_LDM32", "R_CKCORE_TLS_LDO32",
    "R_CKCORE_TLS_DTPMOD32", "R_CKCORE_TLS_DTPOFF32", "R_CKCORE_TLS_TPOFF32",
    "R_CKCORE_PCREL_FLRW_IMM8BY4", "R_CKCORE_NOJSRI", "R_CKCORE_CALLGRAPH", "R_CKCORE_IRELATIVE",
    "R_CKCORE_PCREL_BLOOP_IMM4BY4", "R_CKCORE_PCREL_BLOOP_IMM12BY4",
};

static const char *const re_relocation_256_0[] = {
    "R_KVX_NONE", "R_KVX_16", "R_KVX_32", "R_KVX_64", "R_KVX_S16_PCREL", "R_KVX_PCREL17",
    "R_KVX_PCREL27", "R_KVX_32_PCREL", "R_KVX_S37_PCREL_LO10", "R_KVX_S37_PCREL_UP27",
    "R_KVX_S43_PCREL_LO10", "R_KVX_S43_PCREL_UP27", "R_KVX_S43_PCREL_EX6", "R_KVX_S64_PCREL_LO10",
    "R_KVX_S64_PCREL_UP27", "R_KVX_S64_PCREL_EX27", "R_KVX_64_PCREL", "R_KVX_S16", "R_KVX_S32_LO5",
    "R_KVX_S32_UP27", "R_KVX_S37_LO10", "R_KVX_S37_UP27", "R_KVX_S37_GOTOFF_LO10",
    "R_KVX_S37_GOTOFF_UP27", "R_KVX_S43_GOTOFF_LO10", "R_KVX_S43_GOTOFF_UP27", "R_KVX_S43_GOTOFF_EX6",
    "R_KVX_32_GOTOFF", "R_KVX_64_GOTOFF", "R_KVX_32_GOT", "R_KVX_S37_GOT_LO10", "R_KVX_S37_GOT_UP27",
    "R_KVX_S43_GOT_LO10", "R_KVX_S43_GOT_UP27", "R_KVX_S43_GOT_EX6", "R_KVX_64_GOT", "R_KVX_GLOB_DAT",
    "R_KVX_COPY", "R_KVX_JMP_SLOT", "R_KVX_RELATIVE", "R_KVX_S43_LO10", "R_KVX_S43_UP27",
    "R_KVX_S43_EX6", "R_KVX_S64_LO10", "R_KVX_S64_UP27", "R_KVX_S64_EX27", "R_KVX_S37_GOTADDR_LO10",
    "R_KVX_S37_GOTADDR_UP27", "R_KVX_S43_GOTADDR_LO10", "R_KVX_S43_GOTADDR_UP27",
    "R_KVX_S43_GOTADDR_EX6", "R_KVX_S64_GOTADDR_LO10", "R_KVX_S64_GOTADDR_UP27",
    "R_KVX_S64_GOTADDR_EX27", "R_KVX_64_DTPMOD", "R_KVX_64_DTPOFF", "R_KVX_S37_TLS_DTPOFF_LO10",
    "R_KVX_S37_TLS_DTPOFF_UP27", "R_KVX_S43_TLS_DTPOFF_LO10", "R_KVX_S43_TLS_DTPOFF_UP27",
    "R_KVX_S43_TLS_DTPOFF_EX6", "R_KVX_S37_TLS_GD_LO10", "R_KVX_S37_TLS_GD_UP27",
    "R_KVX_S43_TLS_GD_LO10", "R_KVX_S43_TLS_GD_UP27", "R_KVX_S43_TLS_GD_EX6", "R_KVX_S37_TLS_LD_LO10",
    "R_KVX_S37_TLS_LD_UP27", "R_KVX_S43_TLS_LD_LO10", "R_KVX_S43_TLS_LD_UP27", "R_KVX_S43_TLS_LD_EX6",
    "R_KVX_64_TPOFF", "R_KVX_S37_TLS_IE_LO10", "R_KVX_S37_TLS_IE_UP27", "R_KVX_S43_TLS_IE_LO10",
    "R_KVX_S43_TLS_IE_UP27", "R_KVX_S43_TLS_IE_EX6", "R_KVX_S37_TLS_LE_LO10", "R_KVX_S37_TLS_LE_UP27",
    "R_KVX_S43_TLS_LE_LO10", "R_KVX_S43_TLS_LE_UP27", "R_KVX_S43_TLS_LE_EX6", "R_KVX_8",
};

static const char *const re_relocation_258_0[] = {
    "R_LARCH_NONE", "R_LARCH_32", "R_LARCH_64", "R_LARCH_RELATIVE", "R_LARCH_COPY",
    "R_LARCH_JUMP_SLOT", "R_LARCH_TLS_DTPMOD32", "R_LARCH_TLS_DTPMOD64", "R_LARCH_TLS_DTPREL32",
    "R_LARCH_TLS_DTPREL64", "R_LARCH_TLS_TPREL32", "R_LARCH_TLS_TPREL64", "R_LARCH_IRELATIVE",
    "R_LARCH_TLS_DESC32", "R_LARCH_TLS_DESC64", [20]="R_LARCH_MARK_LA", "R_LARCH_MARK_PCREL",
    "R_LARCH_SOP_PUSH_PCREL", "R_LARCH_SOP_PUSH_ABSOLUTE", "R_LARCH_SOP_PUSH_DUP",
    "R_LARCH_SOP_PUSH_GPREL", "R_LARCH_SOP_PUSH_TLS_TPREL", "R_LARCH_SOP_PUSH_TLS_GOT",
    "R_LARCH_SOP_PUSH_TLS_GD", "R_LARCH_SOP_PUSH_PLT_PCREL", "R_LARCH_SOP_ASSERT", "R_LARCH_SOP_NOT",
    "R_LARCH_SOP_SUB", "R_LARCH_SOP_SL", "R_LARCH_SOP_SR", "R_LARCH_SOP_ADD", "R_LARCH_SOP_AND",
    "R_LARCH_SOP_IF_ELSE", "R_LARCH_SOP_POP_32_S_10_5", "R_LARCH_SOP_POP_32_U_10_12",
    "R_LARCH_SOP_POP_32_S_10_12", "R_LARCH_SOP_POP_32_S_10_16", "R_LARCH_SOP_POP_32_S_10_16_S2",
    "R_LARCH_SOP_POP_32_S_5_20", "R_LARCH_SOP_POP_32_S_0_5_10_16_S2",
    "R_LARCH_SOP_POP_32_S_0_10_10_16_S2", "R_LARCH_SOP_POP_32_U", "R_LARCH_ADD8", "R_LARCH_ADD16",
    "R_LARCH_ADD24", "R_LARCH_ADD32", "R_LARCH_ADD64", "R_LARCH_SUB8", "R_LARCH_SUB16",
    "R_LARCH_SUB24", "R_LARCH_SUB32", "R_LARCH_SUB64", "R_LARCH_GNU_VTINHERIT", "R_LARCH_GNU_VTENTRY",
    [64]="R_LARCH_B16", "R_LARCH_B21", "R_LARCH_B26", "R_LARCH_ABS_HI20", "R_LARCH_ABS_LO12",
    "R_LARCH_ABS64_LO20", "R_LARCH_ABS64_HI12", "R_LARCH_PCALA_HI20", "R_LARCH_PCALA_LO12",
    "R_LARCH_PCALA64_LO20", "R_LARCH_PCALA64_HI12", "R_LARCH_GOT_PC_HI20", "R_LARCH_GOT_PC_LO12",
    "R_LARCH_GOT64_PC_LO20", "R_LARCH_GOT64_PC_HI12", "R_LARCH_GOT_HI20", "R_LARCH_GOT_LO12",
    "R_LARCH_GOT64_LO20", "R_LARCH_GOT64_HI12", "R_LARCH_TLS_LE_HI20", "R_LARCH_TLS_LE_LO12",
    "R_LARCH_TLS_LE64_LO20", "R_LARCH_TLS_LE64_HI12", "R_LARCH_TLS_IE_PC_HI20",
    "R_LARCH_TLS_IE_PC_LO12", "R_LARCH_TLS_IE64_PC_LO20", "R_LARCH_TLS_IE64_PC_HI12",
    "R_LARCH_TLS_IE_HI20", "R_LARCH_TLS_IE_LO12", "R_LARCH_TLS_IE64_LO20", "R_LARCH_TLS_IE64_HI12",
    "R_LARCH_TLS_LD_PC_HI20", "R_LARCH_TLS_LD_HI20", "R_LARCH_TLS_GD_PC_HI20", "R_LARCH_TLS_GD_HI20",
    "R_LARCH_32_PCREL", "R_LARCH_RELAX", "R_LARCH_DELETE", "R_LARCH_ALIGN", "R_LARCH_PCREL20_S2",
    "R_LARCH_CFA", "R_LARCH_ADD6", "R_LARCH_SUB6", "R_LARCH_ADD_ULEB128", "R_LARCH_SUB_ULEB128",
    "R_LARCH_64_PCREL", "R_LARCH_CALL36", "R_LARCH_TLS_DESC_PC_HI20", "R_LARCH_TLS_DESC_PC_LO12",
    "R_LARCH_TLS_DESC64_PC_LO20", "R_LARCH_TLS_DESC64_PC_HI12", "R_LARCH_TLS_DESC_HI20",
    "R_LARCH_TLS_DESC_LO12", "R_LARCH_TLS_DESC64_LO20", "R_LARCH_TLS_DESC64_HI12",
    "R_LARCH_TLS_DESC_LD", "R_LARCH_TLS_DESC_CALL", "R_LARCH_TLS_LE_HI20_R", "R_LARCH_TLS_LE_ADD_R",
    "R_LARCH_TLS_LE_LO12_R", "R_LARCH_TLS_LD_PCREL20_S2", "R_LARCH_TLS_GD_PCREL20_S2",
    "R_LARCH_TLS_DESC_PCREL20_S2",
};

static const char *const re_relocation_36902_0[] = {
    "R_ALPHA_NONE", "R_ALPHA_REFLONG", "R_ALPHA_REFQUAD", "R_ALPHA_GPREL32", "R_ALPHA_LITERAL",
    "R_ALPHA_LITUSE", "R_ALPHA_GPDISP", "R_ALPHA_BRADDR", "R_ALPHA_HINT", "R_ALPHA_SREL16",
    "R_ALPHA_SREL32", "R_ALPHA_SREL64", [17]="R_ALPHA_GPRELHIGH", "R_ALPHA_GPRELLOW",
    "R_ALPHA_GPREL16", [24]="R_ALPHA_COPY", "R_ALPHA_GLOB_DAT", "R_ALPHA_JMP_SLOT", "R_ALPHA_RELATIVE",
    "R_ALPHA_BRSGP", "R_ALPHA_TLSGD", "R_ALPHA_TLSLDM", "R_ALPHA_DTPMOD64", "R_ALPHA_GOTDTPREL",
    "R_ALPHA_DTPREL64", "R_ALPHA_DTPRELHI", "R_ALPHA_DTPRELLO", "R_ALPHA_DTPREL16", "R_ALPHA_GOTTPREL",
    "R_ALPHA_TPREL64", "R_ALPHA_TPRELHI", "R_ALPHA_TPRELLO", "R_ALPHA_TPREL16",
};

static const char *re_relocation(unsigned machine, unsigned value)
{
    switch (machine) {
    case 2: case 11: case 18: case 43:
        if (value<89) return re_relocation_2_0[value];
        if (value-0xf8u<5) return re_relocation_2_f8[value-0xf8u];
        break;
    case 3: case 6:
        if (value<44) return re_relocation_3_0[value];
        if (value==0xc8) return "R_386_USED_BY_INTEL_200";
        if (value-0xfau<2) return re_relocation_3_fa[value-0xfau];
        break;
    case 4:
        if (value<43) return re_relocation_4_0[value];
        break;
    case 7:
        if (value<6) return re_relocation_7_0[value];
        if (value-0x30u<3) return re_relocation_7_30[value-0x30u];
        if (value-0x40u<49) return re_relocation_7_40[value-0x40u];
        if (value==0x80) return "R_860_HIGHADJ";
        if (value==0x90) return "R_860_HAGOT";
        if (value==0xa0) return "R_860_HAGOTOFF";
        if (value==0xb0) return "R_860_HAPC";
        if (value==0xc0) return "R_860_HIGH";
        if (value==0xd0) return "R_860_HIGOT";
        if (value==0xe0) return "R_860_HIGOTOFF";
        break;
    case 8: case 10:
        if (value<66) return re_relocation_8_0[value];
        if (value-0x64u<14) return re_relocation_8_64[value-0x64u];
        if (value-0x7eu<48) return re_relocation_8_7e[value-0x7eu];
        if (value-0xf8u<7) return re_relocation_8_f8[value-0xf8u];
        break;
    case 9:
        if (value<12) return re_relocation_9_0[value];
        break;
    case 15:
        if (value<131) return re_relocation_15_0[value];
        if (value-0x99u<15) return re_relocation_15_99[value-0x99u];
        if (value-0xd8u<30) return re_relocation_15_d8[value-0xd8u];
        break;
    case 19:
        if (value<8) return re_relocation_19_0[value];
        break;
    case 20:
        if (value<38) return re_relocation_20_0[value];
        if (value-0x43u<54) return re_relocation_20_43[value-0x43u];
        if (value-0xd8u<18) return re_relocation_20_d8[value-0xd8u];
        if (value-0xf6u<10) return re_relocation_20_f6[value-0xf6u];
        break;
    case 21:
        if (value<152) return re_relocation_21_0[value];
        if (value-0xf0u<15) return re_relocation_21_f0[value-0xf0u];
        break;
    case 22:
        if (value<66) return re_relocation_22_0[value];
        if (value-0xfau<2) return re_relocation_22_fa[value-0xfau];
        break;
    case 23:
        if (value<18) return re_relocation_23_0[value];
        break;
    case 36:
        if (value==0x0) return "R_V800_NONE";
        if (value-0x30u<86) return re_relocation_36_30[value-0x30u];
        if (value==0xa0) return "R_V810_ABS32";
        if (value-0xe0u<5) return re_relocation_36_e0[value-0xe0u];
        break;
    case 39:
        if (value<13) return re_relocation_39_0[value];
        break;
    case 40:
        if (value<112) return re_relocation_40_0[value];
        if (value-0x80u<11) return re_relocation_40_80[value-0x80u];
        if (value-0xa0u<8) return re_relocation_40_a0[value-0xa0u];
        if (value-0xf9u<7) return re_relocation_40_f9[value-0xf9u];
        break;
    case 42:
        if (value<54) return re_relocation_42_0[value];
        if (value-0x90u<65) return re_relocation_42_90[value-0x90u];
        if (value-0xf2u<14) return re_relocation_42_f2[value-0xf2u];
        break;
    case 45: case 93: case 195: case 253: case 255:
        if (value<79) return re_relocation_45_0[value];
        if (value==0x69) return "R_ARC_32_ME_S";
        break;
    case 46: case 47: case 48:
        if (value<34) return re_relocation_46_0[value];
        if (value-0x3bu<7) return re_relocation_46_3b[value-0x3bu];
        if (value-0x7fu<15) return re_relocation_46_7f[value-0x7fu];
        break;
    case 50:
        if (value==0x0) return "R_IA64_NONE";
        if (value-0x21u<154) return re_relocation_50_21[value-0x21u];
        break;
    case 53: case 70:
        if (value<22) return re_relocation_53_0[value];
        break;
    case 62: case 180: case 181:
        if (value<52) return re_relocation_62_0[value];
        if (value-0xfau<2) return re_relocation_62_fa[value-0xfau];
        break;
    case 75:
        if (value<25) return re_relocation_75_0[value];
        break;
    case 76:
        if (value<32) return re_relocation_76_0[value];
        break;
    case 80:
        if (value<37) return re_relocation_80_0[value];
        break;
    case 83:
        if (value<37) return re_relocation_83_0[value];
        break;
    case 84:
        if (value<13) return re_relocation_84_0[value];
        break;
    case 85:
        if (value<9) return re_relocation_85_0[value];
        break;
    case 86:
        if (value<13) return re_relocation_86_0[value];
        break;
    case 87:
        if (value<52) return re_relocation_87_0[value];
        break;
    case 88:
        if (value<13) return re_relocation_88_0[value];
        if (value-0x21u<32) return re_relocation_88_21[value-0x21u];
        break;
    case 89:
        if (value<35) return re_relocation_89_0[value];
        break;
    case 90:
        if (value<8) return re_relocation_90_0[value];
        break;
    case 91: case 99:
        if (value<17) return re_relocation_91_0[value];
        break;
    case 92:
        if (value<55) return re_relocation_92_0[value];
        break;
    case 94:
        if (value<63) return re_relocation_94_0[value];
        break;
    case 101:
        if (value<15) return re_relocation_101_0[value];
        break;
    case 105:
        if (value-0x1u<23) return re_relocation_105_1[value-0x1u];
        break;
    case 106:
        if (value<34) return re_relocation_106_0[value];
        if (value-0x40u<4) return re_relocation_106_40[value-0x40u];
        if (value-0xe0u<20) return re_relocation_106_e0[value-0xe0u];
        break;
    case 113:
        if (value<46) return re_relocation_113_0[value];
        if (value-0x40u<14) return re_relocation_113_40[value-0x40u];
        break;
    case 114:
        if (value<21) return re_relocation_114_0[value];
        break;
    case 115:
        if (value<20) return re_relocation_115_0[value];
        break;
    case 120:
        if (value<13) return re_relocation_120_0[value];
        break;
    case 135:
        if (value<22) return re_relocation_135_0[value];
        break;
    case 138:
        if (value<18) return re_relocation_138_0[value];
        break;
    case 140:
        if (value<31) return re_relocation_140_0[value];
        if (value-0xfdu<3) return re_relocation_140_fd[value-0xfdu];
        break;
    case 144:
        if (value<19) return re_relocation_144_0[value];
        if (value-0x40u<7) return re_relocation_144_40[value-0x40u];
        break;
    case 167:
        if (value<124) return re_relocation_167_0[value];
        if (value-0xc0u<30) return re_relocation_167_c0[value-0xc0u];
        break;
    case 173:
        if (value<19) return re_relocation_173_0[value];
        if (value-0x20u<14) return re_relocation_173_20[value-0x20u];
        if (value-0x41u<17) return re_relocation_173_41[value-0x41u];
        if (value-0x80u<23) return re_relocation_173_80[value-0x80u];
        break;
    case 174:
        if (value<17) return re_relocation_174_0[value];
        if (value-0x1eu<32) return re_relocation_174_1e[value-0x1eu];
        break;
    case 177:
        if (value<32) return re_relocation_177_0[value];
        break;
    case 183:
        if (value<29) return re_relocation_183_0[value];
        if (value-0x50u<48) return re_relocation_183_50[value-0x50u];
        if (value-0xb4u<9) return re_relocation_183_b4[value-0xb4u];
        if (value-0x100u<58) return re_relocation_183_100[value-0x100u];
        if (value-0x200u<62) return re_relocation_183_200[value-0x200u];
        if (value-0x400u<9) return re_relocation_183_400[value-0x400u];
        break;
    case 188:
        if (value<93) return re_relocation_188_0[value];
        if (value-0x80u<2) return re_relocation_188_80[value-0x80u];
        break;
    case 189:
        if (value<34) return re_relocation_189_0[value];
        break;
    case 191:
        if (value<130) return re_relocation_191_0[value];
        break;
    case 197:
        if (value<19) return re_relocation_197_0[value];
        if (value-0x2du<3) return re_relocation_197_2d[value-0x2du];
        if (value-0x41u<17) return re_relocation_197_41[value-0x41u];
        if (value-0x80u<23) return re_relocation_197_80[value-0x80u];
        break;
    case 220:
        if (value<14) return re_relocation_220_0[value];
        break;
    case 221:
        if (value<14) return re_relocation_221_0[value];
        if (value-0xc8u<2) return re_relocation_221_c8[value-0xc8u];
        break;
    case 222:
        if (value<13) return re_relocation_222_0[value];
        break;
    case 223:
        if (value<3) return re_relocation_223_0[value];
        break;
    case 224:
        if (value<17) return re_relocation_224_0[value];
        break;
    case 243:
        if (value<66) return re_relocation_243_0[value];
        break;
    case 247:
        if (value<11) return re_relocation_247_0[value];
        if (value==0x100) return "R_BPF_GNU_64_16";
        break;
    case 250:
        if (value<27) return re_relocation_250_0[value];
        break;
    case 252:
        if (value<65) return re_relocation_252_0[value];
        break;
    case 256:
        if (value<83) return re_relocation_256_0[value];
        break;
    case 258:
        if (value<127) return re_relocation_258_0[value];
        break;
    case 36902:
        if (value<42) return re_relocation_36902_0[value];
        break;
    }
    return NULL;
}

#endif
