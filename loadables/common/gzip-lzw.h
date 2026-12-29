/* SPDX-License-Identifier: MIT AND Zlib */
/* Streaming Unix compress decoder adapted and changed from unlzw() in
   pigz.c in pigz 2.8 by Mark Adler.

   Copyright (C) 2007-2023 Mark Adler

  This software is provided 'as-is', without any express or implied
  warranty. In no event will the author be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.

*/
#ifndef BASHOS_GZIP_LZW_H
#define BASHOS_GZIP_LZW_H

/* Eight codes occupy a whole number of bytes. Width changes and clear
   codes discard the rest of the group, even if it crosses a read. */
struct gzip_lzw_table {
    unsigned short prefix[65536];
    unsigned char suffix[65536], reverse[65536], out[32768];
};

enum gzip_lzw_result { LZW_OK, LZW_SHORT, LZW_BAD, LZW_WRITE, LZW_MEMORY };

static enum gzip_lzw_result
gzip_lzw (unsigned flags, int strict, int (*get_byte) (void *), void *input,
          int (*put_bytes) (int, const unsigned char *, size_t), int out, uint64_t *total)
{
    unsigned max = flags & 31, block = flags & 128, width = 9;
    unsigned next = block ? 257 : 256, previous = 0, first = 1, initial = 0;
    struct gzip_lzw_table *table = malloc (sizeof *table);
    enum gzip_lzw_result result = LZW_OK;
    size_t made = 0;

    if (!table)
        return LZW_MEMORY;
    if (max == 9)
        max = 10;
    *total = 0;
    for (;;) {
        unsigned char group[16] = { 0 };
        unsigned bytes = 0;
        while (bytes < width) {
            int c = get_byte (input);
            if (c < 0)
                break;
            group[bytes++] = (unsigned char) c;
        }
        if (!bytes)
            break;
        unsigned bits = 0, left = 0, pos = 0;
        while (pos < bytes) {
            while (left < width && pos < bytes) {
                bits |= (unsigned) group[pos++] << left;
                left += 8;
            }
            if (left < width) {
                if (strict)
                    result = LZW_SHORT;
                goto done;
            }
            unsigned code = bits & ((1U << width) - 1);
            bits >>= width;
            left -= width;
            if (!first && block && code == 256) {
                if (strict && bytes != width) {
                    result = LZW_SHORT;
                    goto done;
                }
                width = 9;
                next = 257;
                first = 1;
                break;
            }
            unsigned saved = code, depth = 0;
            if ((first && code >= 256) || code > next) {
                result = LZW_BAD;
                goto done;
            }
            if (code == next) {
                table->reverse[depth++] = (unsigned char) initial;
                code = previous;
            }
            while (code >= 256) {
                table->reverse[depth++] = table->suffix[code];
                code = table->prefix[code];
            }
            table->reverse[depth++] = (unsigned char) (initial = code);
            if (!first && next < (1U << width)) {
                table->prefix[next] = (unsigned short) previous;
                table->suffix[next++] = (unsigned char) initial;
            }
            first = 0;
            previous = saved;
            while (depth) {
                table->out[made++] = table->reverse[--depth];
                if (made == sizeof table->out) {
                    if (put_bytes (out, table->out, made)) {
                        result = LZW_WRITE;
                        goto done;
                    }
                    *total += made;
                    made = 0;
                }
            }
            if (next == (1U << width) && width < max) {
                width++;
                break;
            }
        }
    }
done:
    if (made && (result == LZW_OK || (!strict && result == LZW_BAD))) {
        if (put_bytes (out, table->out, made))
            result = LZW_WRITE;
        *total += made;
    }
    free (table);
    return result;
}
#endif
