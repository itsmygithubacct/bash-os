/* SPDX-License-Identifier: MIT */
/* The inode uses three words with fields packed in native bitfield order
   on the target. Name lengths and offsets count four-byte units. */
#include <endian.h>
#include <linux/fs.h>
#include <zlib.h>
#define CRAM_MAGIC 0x28cd3d45u
#define CRAM_LIMIT (272u << 20)
#define CRAM_HEADER 76
static int big = __BYTE_ORDER == __BIG_ENDIAN, verbose;
static unsigned block;
static unsigned char *image;
static uint32_t length;

static inline unsigned
aligned4 (unsigned n)
{
    return (n+3) & ~3u;
}

static inline void
put32 (unsigned at, uint32_t n)
{
    n = big ? htobe32 (n) : htole32 (n);
    memcpy (image+at,&n,4);
}

static inline uint32_t
get32 (unsigned at)
{
    uint32_t n;
    memcpy (&n,image+at,4);
    return big ? be32toh (n) : le32toh (n);
}

static inline void
block_size (const char *arg)
{
    block = arg ? number (arg,10,1u<<24,"invalid blocksize argument",16) : 0;
    if (!block) block = getpagesize ();
}

static inline void
read_bytes (int fd, unsigned char *to, size_t n, const char *path)
{
    while (n) {
        ssize_t got = read (fd,to,n);
        if (got <= 0) fail (8,"read failed: %s: %s",path,got ? strerror (errno) : "unexpected EOF");
        n -= got;
        to += got;
    }
}
