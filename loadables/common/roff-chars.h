/* SPDX-License-Identifier: MIT */
/* roff-chars.h — the characters roff knows by name, as groff_char(7) lists
 * them, and what stands for a character on a terminal without it.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_CHARS_H
#define BASH_OS_ROFF_CHARS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define rf_minus '-'            /* \- , as Debian sets it up for man */

/* In the order of strcmp. */
static const struct { char name[16]; uint32_t c; } rf_names[] = {
    { "!=", 0x2260 }, { "%0", 0x2030 }, { "'A", 0xC1 }, { "'C", 0x106 }, { "'E", 0xC9 }, { "'I", 0xCD },
    { "'O", 0xD3 }, { "'U", 0xDA }, { "'Y", 0xDD }, { "'a", 0xE1 }, { "'c", 0x107 }, { "'e", 0xE9 }, { "'i", 0xED },
    { "'o", 0xF3 }, { "'u", 0xFA }, { "'y", 0xFD }, { "**", 0x2217 }, { "*A", 0x391 }, { "*B", 0x392 },
    { "*C", 0x39E }, { "*D", 0x394 }, { "*E", 0x395 }, { "*F", 0x3A6 }, { "*G", 0x393 }, { "*H", 0x398 },
    { "*I", 0x399 }, { "*K", 0x39A }, { "*L", 0x39B }, { "*M", 0x39C }, { "*N", 0x39D }, { "*O", 0x39F },
    { "*P", 0x3A0 }, { "*Q", 0x3A8 }, { "*R", 0x3A1 }, { "*S", 0x3A3 }, { "*T", 0x3A4 }, { "*U", 0x3A5 },
    { "*W", 0x3A9 }, { "*X", 0x3A7 }, { "*Y", 0x397 }, { "*Z", 0x396 }, { "*a", 0x3B1 }, { "*b", 0x3B2 },
    { "*c", 0x3BE }, { "*d", 0x3B4 }, { "*e", 0x3B5 }, { "*f", 0x3D5 }, { "*g", 0x3B3 }, { "*h", 0x3B8 },
    { "*i", 0x3B9 }, { "*k", 0x3BA }, { "*l", 0x3BB }, { "*m", 0x3BC }, { "*n", 0x3BD }, { "*o", 0x3BF },
    { "*p", 0x3C0 }, { "*q", 0x3C8 }, { "*r", 0x3C1 }, { "*s", 0x3C3 }, { "*t", 0x3C4 }, { "*u", 0x3C5 },
    { "*w", 0x3C9 }, { "*x", 0x3C7 }, { "*y", 0x3B7 }, { "*z", 0x3B6 }, { "+-", 0xB1 }, { "+e", 0x3F5 },
    { "+f", 0x3C6 }, { "+h", 0x3D1 }, { "+p", 0x3D6 }, { ",C", 0xC7 }, { ",c", 0xE7 }, { "-+", 0x2213 },
    { "->", 0x2192 }, { "-D", 0xD0 }, { "-h", 0x210F }, { ".i", 0x131 }, { ".j", 0x237 }, { "/L", 0x141 },
    { "/O", 0xD8 }, { "/_", 0x2220 }, { "/l", 0x142 }, { "/o", 0xF8 }, { "12", 0xBD }, { "14", 0xBC },
    { "18", 0x215B }, { "34", 0xBE }, { "38", 0x215C }, { "3d", 0x2234 }, { "58", 0x215D }, { "78", 0x215E },
    { ":A", 0xC4 }, { ":E", 0xCB }, { ":I", 0xCF }, { ":O", 0xD6 }, { ":U", 0xDC }, { ":Y", 0x178 }, { ":a", 0xE4 },
    { ":e", 0xEB }, { ":i", 0xEF }, { ":o", 0xF6 }, { ":u", 0xFC }, { ":y", 0xFF }, { "<-", 0x2190 },
    { "<<", 0x226A }, { "<=", 0x2264 }, { "<>", 0x2194 }, { "==", 0x2261 }, { "=~", 0x2245 }, { ">=", 0x2265 },
    { ">>", 0x226B }, { "AE", 0xC6 }, { "AN", 0x2227 }, { "Ah", 0x2135 }, { "Bq", 0x201E }, { "CL", 0x2663 },
    { "CR", 0x21B5 }, { "Cs", 0xA4 }, { "DI", 0x2666 }, { "Do", 0x24 }, { "Eu", 0x20AC }, { "Fc", 0xBB },
    { "Fi", 0xFB03 }, { "Fl", 0xFB04 }, { "Fn", 0x192 }, { "Fo", 0xAB }, { "HE", 0x2665 }, { "IJ", 0x132 },
    { "Im", 0x2111 }, { "OE", 0x152 }, { "OK", 0x2713 }, { "OR", 0x2228 }, { "Of", 0xAA }, { "Om", 0xBA },
    { "Po", 0xA3 }, { "Re", 0x211C }, { "S1", 0xB9 }, { "S2", 0xB2 }, { "S3", 0xB3 }, { "SP", 0x2660 },
    { "Sd", 0xF0 }, { "TP", 0xDE }, { "Tp", 0xFE }, { "Ye", 0xA5 }, { "^A", 0xC2 }, { "^E", 0xCA }, { "^I", 0xCE },
    { "^O", 0xD4 }, { "^U", 0xDB }, { "^a", 0xE2 }, { "^e", 0xEA }, { "^i", 0xEE }, { "^o", 0xF4 }, { "^u", 0xFB },
    { "`A", 0xC0 }, { "`E", 0xC8 }, { "`I", 0xCC }, { "`O", 0xD2 }, { "`U", 0xD9 }, { "`a", 0xE0 }, { "`e", 0xE8 },
    { "`i", 0xEC }, { "`o", 0xF2 }, { "`u", 0xF9 }, { "a\"", 0x2DD }, { "a-", 0xAF }, { "a.", 0x2D9 }, { "a^", 0x5E },
    { "aa", 0xB4 }, { "ab", 0x2D8 }, { "ac", 0xB8 }, { "ad", 0xA8 }, { "ae", 0xE6 }, { "ah", 0x2C7 },
    { "an", 0x23AF }, { "ao", 0x2DA }, { "ap", 0x223C }, { "aq", 0x27 }, { "at", 0x40 }, { "a~", 0x7E },
    { "ba", 0x7C }, { "bb", 0xA6 }, { "bq", 0x201A }, { "br", 0x2502 }, { "braceex", 0x23AA },
    { "braceleftbt", 0x23A9 }, { "braceleftex", 0x23AA }, { "braceleftmid", 0x23A8 }, { "bracelefttp", 0x23A7 },
    { "bracerightbt", 0x23AD }, { "bracerightex", 0x23AA }, { "bracerightmid", 0x23AC }, { "bracerighttp", 0x23AB },
    { "bracketleftbt", 0x23A3 }, { "bracketleftex", 0x23A2 }, { "bracketlefttp", 0x23A1 },
    { "bracketrightbt", 0x23A6 }, { "bracketrightex", 0x23A5 }, { "bracketrighttp", 0x23A4 }, { "bu", 0x2022 },
    { "bv", 0x23AA }, { "c*", 0x2297 }, { "c+", 0x2295 }, { "ca", 0x2229 }, { "ci", 0x25CB }, { "co", 0xA9 },
    { "coproduct", 0x2210 }, { "cq", 0x2019 }, { "ct", 0xA2 }, { "cu", 0x222A }, { "dA", 0x21D3 }, { "da", 0x2193 },
    { "dd", 0x2021 }, { "de", 0xB0 }, { "dg", 0x2020 }, { "di", 0xF7 }, { "dq", 0x22 }, { "em", 0x2014 },
    { "en", 0x2013 }, { "eq", 0x3D }, { "es", 0x2205 }, { "eu", 0x20AC }, { "f/", 0x2044 }, { "fa", 0x2200 },
    { "fc", 0x203A }, { "ff", 0xFB00 }, { "fi", 0xFB01 }, { "fl", 0xFB02 }, { "fm", 0x2032 }, { "fo", 0x2039 },
    { "ga", 0x60 }, { "gr", 0x2207 }, { "hA", 0x21D4 }, { "ha", 0x5E }, { "hbar", 0x210F }, { "ho", 0x2DB },
    { "hy", 0x2010 }, { "ib", 0x2286 }, { "if", 0x221E }, { "ij", 0x133 }, { "integral", 0x222B }, { "ip", 0x2287 },
    { "is", 0x222B }, { "lA", 0x21D0 }, { "lB", 0x5B }, { "lC", 0x7B }, { "la", 0x27E8 }, { "lb", 0x23A9 },
    { "lc", 0x2308 }, { "lf", 0x230A }, { "lh", 0x261C }, { "lk", 0x23A8 }, { "lq", 0x201C }, { "lt", 0x23A7 },
    { "lz", 0x25CA }, { "mc", 0xB5 }, { "md", 0x22C5 }, { "mi", 0x2212 }, { "mo", 0x2208 }, { "mu", 0xD7 },
    { "nb", 0x2284 }, { "nbsp", 0xA0 }, { "ne", 0x2262 }, { "nm", 0x2209 }, { "no", 0xAC }, { "oA", 0xC5 },
    { "oa", 0xE5 }, { "oe", 0x153 }, { "oq", 0x2018 }, { "parenleftbt", 0x239D }, { "parenleftex", 0x239C },
    { "parenlefttp", 0x239B }, { "parenrightbt", 0x23A0 }, { "parenrightex", 0x239F }, { "parenrighttp", 0x239E },
    { "pc", 0xB7 }, { "pd", 0x2202 }, { "pl", 0x2B }, { "pp", 0x22A5 }, { "product", 0x220F }, { "ps", 0xB6 },
    { "pt", 0x221D }, { "r!", 0xA1 }, { "r?", 0xBF }, { "rA", 0x21D2 }, { "rB", 0x5D }, { "rC", 0x7D },
    { "ra", 0x27E9 }, { "radicalex", 0x203E }, { "rb", 0x23AD }, { "rc", 0x2309 }, { "rf", 0x230B }, { "rg", 0xAE },
    { "rh", 0x261E }, { "rk", 0x23AC }, { "rn", 0x203E }, { "rq", 0x201D }, { "rs", 0x5C }, { "rt", 0x23AB },
    { "ru", 0x5F }, { "sb", 0x2282 }, { "sc", 0xA7 }, { "sd", 0x2033 }, { "sh", 0x23 }, { "sl", 0x2F },
    { "sp", 0x2283 }, { "sq", 0x25A1 }, { "sqrt", 0x221A }, { "sqrtex", 0x203E }, { "sr", 0x221A }, { "ss", 0xDF },
    { "st", 0x220B }, { "sum", 0x2211 }, { "t+-", 0xB1 }, { "tdi", 0xF7 }, { "te", 0x2203 }, { "tf", 0x2234 },
    { "ti", 0x7E }, { "tm", 0x2122 }, { "tmu", 0xD7 }, { "tno", 0xAC }, { "u2665", 0x2665 }, { "u2666", 0x2666 },
    { "uA", 0x21D1 }, { "ua", 0x2191 }, { "ul", 0x5F }, { "vA", 0x21D5 }, { "vS", 0x160 }, { "vZ", 0x17D },
    { "va", 0x2195 }, { "vs", 0x161 }, { "vz", 0x17E }, { "wp", 0x2118 }, { "|=", 0x2243 }, { "~=", 0x2248 },
    { "~A", 0xC3 }, { "~N", 0xD1 }, { "~O", 0xD5 }, { "~a", 0xE3 }, { "~n", 0xF1 }, { "~o", 0xF5 }, { "~~", 0x2248 },
};

/* In the order of the code. */
static const struct { uint32_t c; const char *s; } rf_asciis[] = {
    { 0xA1, "!" }, { 0xA2, "c" }, { 0xA3, "L" }, { 0xA4, "x" }, { 0xA5, "Y" }, { 0xA6, "|" }, { 0xA7, "<section>" },
    { 0xA8, "\"" }, { 0xA9, "(C)" }, { 0xAA, "a" }, { 0xAB, "<<" }, { 0xAC, "~" }, { 0xAE, "(R)" },
    { 0xB0, "<degree>" }, { 0xB1, "+-" }, { 0xB2, "^2" }, { 0xB3, "^3" }, { 0xB4, "'" }, { 0xB5, "<micro>" },
    { 0xB6, "<paragraph>" }, { 0xB7, "." }, { 0xB8, "," }, { 0xB9, "^1" }, { 0xBA, "o" }, { 0xBB, ">>" },
    { 0xBC, "1/4" }, { 0xBD, "1/2" }, { 0xBE, "3/4" }, { 0xBF, "?" }, { 0xC0, "A" }, { 0xC1, "A" }, { 0xC2, "A" },
    { 0xC3, "A" }, { 0xC4, "A" }, { 0xC5, "A" }, { 0xC6, "AE" }, { 0xC7, "C" }, { 0xC8, "E" }, { 0xC9, "E" },
    { 0xCA, "E" }, { 0xCB, "E" }, { 0xCC, "I" }, { 0xCD, "I" }, { 0xCE, "I" }, { 0xCF, "I" }, { 0xD0, "Dh" },
    { 0xD1, "N" }, { 0xD2, "O" }, { 0xD3, "O" }, { 0xD4, "O" }, { 0xD5, "O" }, { 0xD6, "O" }, { 0xD7, "x" },
    { 0xD8, "O" }, { 0xD9, "U" }, { 0xDA, "U" }, { 0xDB, "U" }, { 0xDC, "U" }, { 0xDD, "Y" }, { 0xDE, "Th" },
    { 0xDF, "ss" }, { 0xE0, "a" }, { 0xE1, "a" }, { 0xE2, "a" }, { 0xE3, "a" }, { 0xE4, "a" }, { 0xE5, "a" },
    { 0xE6, "ae" }, { 0xE7, "c" }, { 0xE8, "e" }, { 0xE9, "e" }, { 0xEA, "e" }, { 0xEB, "e" }, { 0xEC, "i" },
    { 0xED, "i" }, { 0xEE, "i" }, { 0xEF, "i" }, { 0xF0, "dh" }, { 0xF1, "n" }, { 0xF2, "o" }, { 0xF3, "o" },
    { 0xF4, "o" }, { 0xF5, "o" }, { 0xF6, "o" }, { 0xF7, "/" }, { 0xF8, "o" }, { 0xF9, "u" }, { 0xFA, "u" },
    { 0xFB, "u" }, { 0xFC, "u" }, { 0xFD, "y" }, { 0xFE, "th" }, { 0xFF, "y" }, { 0x100, "A" }, { 0x101, "a" },
    { 0x102, "A" }, { 0x103, "a" }, { 0x104, "A" }, { 0x105, "a" }, { 0x106, "C" }, { 0x107, "c" }, { 0x108, "C" },
    { 0x109, "c" }, { 0x10A, "C" }, { 0x10B, "c" }, { 0x10C, "C" }, { 0x10D, "c" }, { 0x10E, "D" }, { 0x10F, "d" },
    { 0x110, "D" }, { 0x111, "d" }, { 0x112, "E" }, { 0x113, "e" }, { 0x114, "E" }, { 0x115, "e" }, { 0x116, "E" },
    { 0x117, "e" }, { 0x118, "E" }, { 0x119, "e" }, { 0x11A, "E" }, { 0x11B, "e" }, { 0x11C, "G" }, { 0x11D, "g" },
    { 0x11E, "G" }, { 0x11F, "g" }, { 0x120, "G" }, { 0x121, "g" }, { 0x122, "G" }, { 0x123, "g" }, { 0x124, "H" },
    { 0x125, "h" }, { 0x126, "H" }, { 0x127, "h" }, { 0x128, "I" }, { 0x129, "i" }, { 0x12A, "I" }, { 0x12B, "i" },
    { 0x12C, "I" }, { 0x12D, "i" }, { 0x12E, "I" }, { 0x12F, "i" }, { 0x130, "I" }, { 0x131, "i" }, { 0x132, "IJ" },
    { 0x133, "ij" }, { 0x134, "J" }, { 0x135, "j" }, { 0x136, "K" }, { 0x137, "k" }, { 0x139, "L" }, { 0x13A, "l" },
    { 0x13B, "L" }, { 0x13C, "l" }, { 0x13D, "L" }, { 0x13E, "l" }, { 0x141, "L" }, { 0x142, "l" }, { 0x143, "N" },
    { 0x144, "n" }, { 0x145, "N" }, { 0x146, "n" }, { 0x147, "N" }, { 0x148, "n" }, { 0x14C, "O" }, { 0x14D, "o" },
    { 0x14E, "O" }, { 0x14F, "o" }, { 0x150, "O" }, { 0x151, "o" }, { 0x152, "OE" }, { 0x153, "oe" }, { 0x154, "R" },
    { 0x155, "r" }, { 0x156, "R" }, { 0x157, "r" }, { 0x158, "R" }, { 0x159, "r" }, { 0x15A, "S" }, { 0x15B, "s" },
    { 0x15C, "S" }, { 0x15D, "s" }, { 0x15E, "S" }, { 0x15F, "s" }, { 0x160, "S" }, { 0x161, "s" }, { 0x162, "T" },
    { 0x163, "t" }, { 0x164, "T" }, { 0x165, "t" }, { 0x168, "U" }, { 0x169, "u" }, { 0x16A, "U" }, { 0x16B, "u" },
    { 0x16C, "U" }, { 0x16D, "u" }, { 0x16E, "U" }, { 0x16F, "u" }, { 0x170, "U" }, { 0x171, "u" }, { 0x172, "U" },
    { 0x173, "u" }, { 0x174, "W" }, { 0x175, "w" }, { 0x176, "Y" }, { 0x177, "y" }, { 0x178, "Y" }, { 0x179, "Z" },
    { 0x17A, "z" }, { 0x17B, "Z" }, { 0x17C, "z" }, { 0x17D, "Z" }, { 0x17E, "z" }, { 0x192, "f" }, { 0x1A0, "O" },
    { 0x1A1, "o" }, { 0x1AF, "U" }, { 0x1B0, "u" }, { 0x1CD, "A" }, { 0x1CE, "a" }, { 0x1CF, "I" }, { 0x1D0, "i" },
    { 0x1D1, "O" }, { 0x1D2, "o" }, { 0x1D3, "U" }, { 0x1D4, "u" }, { 0x1D5, "U" }, { 0x1D6, "u" }, { 0x1D7, "U" },
    { 0x1D8, "u" }, { 0x1D9, "U" }, { 0x1DA, "u" }, { 0x1DB, "U" }, { 0x1DC, "u" }, { 0x1DE, "A" }, { 0x1DF, "a" },
    { 0x1E0, "A" }, { 0x1E1, "a" }, { 0x1E6, "G" }, { 0x1E7, "g" }, { 0x1E8, "K" }, { 0x1E9, "k" }, { 0x1EA, "O" },
    { 0x1EB, "o" }, { 0x1EC, "O" }, { 0x1ED, "o" }, { 0x1F0, "j" }, { 0x1F4, "G" }, { 0x1F5, "g" }, { 0x1F8, "N" },
    { 0x1F9, "n" }, { 0x1FA, "A" }, { 0x1FB, "a" }, { 0x200, "A" }, { 0x201, "a" }, { 0x202, "A" }, { 0x203, "a" },
    { 0x204, "E" }, { 0x205, "e" }, { 0x206, "E" }, { 0x207, "e" }, { 0x208, "I" }, { 0x209, "i" }, { 0x20A, "I" },
    { 0x20B, "i" }, { 0x20C, "O" }, { 0x20D, "o" }, { 0x20E, "O" }, { 0x20F, "o" }, { 0x210, "R" }, { 0x211, "r" },
    { 0x212, "R" }, { 0x213, "r" }, { 0x214, "U" }, { 0x215, "u" }, { 0x216, "U" }, { 0x217, "u" }, { 0x218, "S" },
    { 0x219, "s" }, { 0x21A, "T" }, { 0x21B, "t" }, { 0x21E, "H" }, { 0x21F, "h" }, { 0x226, "A" }, { 0x227, "a" },
    { 0x228, "E" }, { 0x229, "e" }, { 0x22A, "O" }, { 0x22B, "o" }, { 0x22C, "O" }, { 0x22D, "o" }, { 0x22E, "O" },
    { 0x22F, "o" }, { 0x230, "O" }, { 0x231, "o" }, { 0x232, "Y" }, { 0x233, "y" }, { 0x237, "j" }, { 0x2C7, "v" },
    { 0x2D8, "`" }, { 0x2D9, "." }, { 0x2DA, "o" }, { 0x2DB, "," }, { 0x2DD, "\"" }, { 0x391, "A" }, { 0x392, "B" },
    { 0x393, "<Gamma>" }, { 0x394, "<Delta>" }, { 0x395, "E" }, { 0x396, "Z" }, { 0x397, "H" }, { 0x398, "<Theta>" },
    { 0x399, "I" }, { 0x39A, "K" }, { 0x39B, "<Lambda>" }, { 0x39C, "M" }, { 0x39D, "N" }, { 0x39E, "<Xi>" },
    { 0x39F, "O" }, { 0x3A0, "<Pi>" }, { 0x3A1, "P" }, { 0x3A3, "<Sigma>" }, { 0x3A4, "T" }, { 0x3A5, "Y" },
    { 0x3A6, "<Phi>" }, { 0x3A7, "X" }, { 0x3A8, "<Psi>" }, { 0x3A9, "<Omega>" }, { 0x3B1, "<alpha>" },
    { 0x3B2, "<beta>" }, { 0x3B3, "<gamma>" }, { 0x3B4, "<delta>" }, { 0x3B5, "<epsilon>" }, { 0x3B6, "<zeta>" },
    { 0x3B7, "<eta>" }, { 0x3B8, "<theta>" }, { 0x3B9, "<iota>" }, { 0x3BA, "<kappa>" }, { 0x3BB, "<lambda>" },
    { 0x3BC, "<mu>" }, { 0x3BD, "<nu>" }, { 0x3BE, "<xi>" }, { 0x3BF, "o" }, { 0x3C0, "<pi>" }, { 0x3C1, "<rho>" },
    { 0x3C2, "<sigma>" }, { 0x3C3, "<sigma>" }, { 0x3C4, "<tau>" }, { 0x3C5, "<upsilon>" }, { 0x3C6, "<phi>" },
    { 0x3C7, "<chi>" }, { 0x3C8, "<psi>" }, { 0x3C9, "<omega>" }, { 0x3D1, "<theta>" }, { 0x3D5, "<phi>" },
    { 0x3D6, "<pi>" }, { 0x3F5, "<epsilon>" }, { 0x2010, "-" }, { 0x2012, "-" }, { 0x2013, "-" }, { 0x2014, "--" },
    { 0x2015, "--" }, { 0x2016, "||" }, { 0x2018, "`" }, { 0x2019, "'" }, { 0x201A, "," }, { 0x201C, "\"" },
    { 0x201D, "\"" }, { 0x201E, ",," }, { 0x2020, "<*>" }, { 0x2021, "<**>" }, { 0x2022, "o" }, { 0x2024, "." },
    { 0x2025, ".." }, { 0x2026, "..." }, { 0x2027, "." }, { 0x2030, "<permille>" }, { 0x2032, "'" }, { 0x2033, "\"" },
    { 0x2039, "<" }, { 0x203A, ">" }, { 0x2044, "/" }, { 0x20AC, "EUR" }, { 0x2111, "<Im>" }, { 0x2118, "p" },
    { 0x211C, "<Re>" }, { 0x2122, "tm" }, { 0x2135, "<Aleph>" }, { 0x215B, "1/8" }, { 0x215C, "3/8" },
    { 0x215D, "5/8" }, { 0x215E, "7/8" }, { 0x2190, "<-" }, { 0x2191, "^" }, { 0x2192, "->" }, { 0x2193, "v" },
    { 0x2194, "<->" }, { 0x21B5, "<cr>" }, { 0x21D0, "<=" }, { 0x21D1, "^" }, { 0x21D2, "=>" }, { 0x21D3, "v" },
    { 0x21D4, "<=>" }, { 0x2200, "<for all>" }, { 0x2202, "<del>" }, { 0x2203, "<there exists>" }, { 0x2205, "{}" },
    { 0x2207, "<nabla>" }, { 0x2208, "<element of>" }, { 0x2209, "<not element of>" }, { 0x220B, "<such that>" },
    { 0x220F, "<product>" }, { 0x2210, "<coproduct>" }, { 0x2211, "<sum>" }, { 0x2212, "-" }, { 0x2213, "-+" },
    { 0x2217, "*" }, { 0x221A, "<sqrt>" }, { 0x221D, "<proportional to>" }, { 0x221E, "<infinity>" },
    { 0x2220, "<angle>" }, { 0x2227, "^" }, { 0x2228, "v" }, { 0x2229, "<intersection>" }, { 0x222A, "<union>" },
    { 0x222B, "<integral>" }, { 0x2234, "<therefore>" }, { 0x223C, "~" }, { 0x2243, "-~" }, { 0x2245, "=~" },
    { 0x2248, "~~" }, { 0x2260, "!=" }, { 0x2261, "==" }, { 0x2262, "!==" }, { 0x2264, "<=" }, { 0x2265, ">=" },
    { 0x226A, ">>" }, { 0x226B, "<<" }, { 0x2282, "<proper subset>" }, { 0x2283, "<proper superset>" },
    { 0x2284, "<not subset>" }, { 0x2286, "<subset or equal>" }, { 0x2287, "<superset or equal>" }, { 0x2295, "+" },
    { 0x2297, "x" }, { 0x22A5, "<perpendicular>" }, { 0x22C5, "." }, { 0x2308, "|~" }, { 0x2309, "~|" },
    { 0x230A, "|_" }, { 0x230B, "_|" }, { 0x23A7, ",-" }, { 0x23A8, "{" }, { 0x23A9, "`-" }, { 0x23AA, "|" },
    { 0x23AB, "-." }, { 0x23AC, "}" }, { 0x23AD, "-'" }, { 0x23AF, "-" }, { 0x2500, "-" }, { 0x2502, "|" },
    { 0x250C, "+" }, { 0x2510, "+" }, { 0x2514, "+" }, { 0x2518, "+" }, { 0x251C, "+" }, { 0x2524, "+" },
    { 0x252C, "+" }, { 0x2534, "+" }, { 0x253C, "+" }, { 0x2550, "=" }, { 0x2551, "|" }, { 0x2552, "+" },
    { 0x2553, "+" }, { 0x2554, "+" }, { 0x2555, "+" }, { 0x2556, "+" }, { 0x2557, "+" }, { 0x2558, "+" },
    { 0x2559, "+" }, { 0x255A, "+" }, { 0x255B, "+" }, { 0x255C, "+" }, { 0x255D, "+" }, { 0x255E, "+" },
    { 0x255F, "+" }, { 0x2560, "+" }, { 0x2561, "+" }, { 0x2562, "+" }, { 0x2563, "+" }, { 0x2564, "+" },
    { 0x2565, "+" }, { 0x2566, "+" }, { 0x2567, "+" }, { 0x2568, "+" }, { 0x2569, "+" }, { 0x256A, "+" },
    { 0x256B, "+" }, { 0x256C, "+" }, { 0x25A1, "[]" }, { 0x25CA, "<>" }, { 0x25CB, "O" }, { 0x261C, "<=" },
    { 0x261E, "=>" }, { 0x2660, "S" }, { 0x2663, "C" }, { 0x2665, "H" }, { 0x2666, "D" }, { 0x27E8, "<" },
    { 0x27E9, ">" }, { 0xFB00, "ff" }, { 0xFB01, "fi" }, { 0xFB02, "fl" }, { 0xFB03, "ffi" }, { 0xFB04, "ffl" },
};

static int rf_name_order (const void *key, const void *at) { return strcmp (key, at); }

/* 0 when there is none of that name. */
static uint32_t
rf_named (const char *name)
{
    const uint32_t *found;
    if (strlen (name) > 15) return 0;
    const char *at = bsearch (name, rf_names, sizeof rf_names / sizeof *rf_names, sizeof *rf_names, rf_name_order);
    if (!at) return 0;
    found = (const uint32_t *) (const void *) (at + sizeof rf_names[0].name);
    return *found;
}

static const char *
rf_ascii_of (uint32_t c)
{
    size_t low = 0, high = sizeof rf_asciis / sizeof *rf_asciis;
    while (low < high) {
        size_t mid = (low + high) / 2;
        if (rf_asciis[mid].c == c) return rf_asciis[mid].s;
        if (rf_asciis[mid].c < c) low = mid + 1; else high = mid;
    }
    return NULL;
}

/* \[a aa] and the like: a letter and the name of what goes on it. */
static uint32_t
rf_composed (const char *base, const char *accent)
{
    static const struct { char name[3], mark; } marks[] = {
        { "aa", '\'' }, { "'", '\'' }, { "ga", '`' }, { "`", '`' }, { "a^", '^' }, { "ha", '^' }, { "^", '^' },
        { "a~", '~' }, { "ti", '~' }, { "~", '~' }, { "ad", ':' }, { ":", ':' }, { "ac", ',' }, { ",", ',' },
        { "ah", 'v' }, { "v", 'v' }, { "ao", 'o' }, { "o", 'o' },
    };
    if (!base[0] || base[1]) return 0;
    for (size_t i = 0; i < sizeof marks / sizeof *marks; i++)
        if (!strcmp (marks[i].name, accent)) {
            char name[3] = { marks[i].mark, *base, 0 };
            return rf_named (name);
        }
    return 0;
}

static int
rf_combining (uint32_t c)
{
    return (c >= 0x300 && c <= 0x36F) || (c >= 0x20D0 && c <= 0x20F0) || (c >= 0x200B && c <= 0x200F) || c == 0xFE0F;
}

/* How many columns it takes. */
static int
rf_columns (uint32_t c)
{
    if (c < 0x300) return 1;
    if (rf_combining (c)) return 0;
    return (c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0x303E) || (c >= 0x3041 && c <= 0xA4CF) ||
           (c >= 0xAC00 && c <= 0xD7A3) || (c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFE30 && c <= 0xFE6F) ||
           (c >= 0xFF00 && c <= 0xFF60) || (c >= 0xFFE0 && c <= 0xFFE6) || (c >= 0x20000 && c <= 0x3FFFD) ||
           (c >= 0x1F300 && c <= 0x1F64F) || (c >= 0x1F680 && c <= 0x1F6D2) || (c >= 0x1F90C && c <= 0x1FAFF) ||
           c == 0x2705 || c == 0x274C || c == 0x274E || c == 0x2728 || c == 0x2B50 || (c >= 0x2753 && c <= 0x2757) ? 2 : 1;
}

#endif
