/* SPDX-License-Identifier: MIT */
/* Ext2 Image 1.0 stores a superblock, group descriptors, inode tables,
   then packed block and inode bitmaps. Offsets in the header are bytes. */
#ifndef BOS_EXT_IMAGE_H
#define BOS_EXT_IMAGE_H
#include "ext-make.h"
#define IMAGE_MAGIC 0x7f2bb710u
static const char *
image_read (struct xf *x, const char *path, unsigned char *h)
{
    const char *why = "Wrong magic number for Ext2 Image Header";
    memset (x,0,sizeof *x);
    x->fd = open (path,O_RDONLY|O_CLOEXEC);
    if (x->fd < 0) return strerror (errno);
    if (xf_pread (x->fd,h,512,0) || xf_g32 (h) != IMAGE_MAGIC) goto fail;
    unsigned bs = xf_g32 (h+204);
    why = "Bad magic number in super-block";
    if (bs < 1024 || bs > 65536 || xf_pread (x->fd,x->sb,1024,bs) || xf_g16 (x->sb+56) != 0xef53) goto fail;
    why = xf_understand (x,0);
    if (why) goto fail;
    why = "Invalid image file";
    if (x->bs != bs || (uint64_t)x->desc_blocks*bs > 1u<<28) goto fail;
    x->gdt = xf_alloc ((size_t)x->desc_blocks*bs);
    if (xf_pread (x->fd,x->gdt,(size_t)x->desc_blocks*bs,2*bs)) goto fail;
    return NULL;
fail:
    xf_close (x);
    return why;
}

static const char *XF_UNUSED
image_open (struct xf *x, const char *path)
{
    unsigned char h[512];
    const char *why = image_read (x,path,h);
    if (why) return why;
    for (unsigned g = 0; g < x->groups; g++)
    {
        xw_set_block (x,g,GD_TABLE,xf_g32 (h+288)/x->bs+(uint64_t)g*x->table_blocks);
        xw_set_block (x,g,GD_BLOCK_MAP,xf_g32 (h+296)/x->bs+g);
        xw_set_block (x,g,GD_INODE_MAP,xf_g32 (h+292)/x->bs+g);
    }
    return NULL;
}
#endif
