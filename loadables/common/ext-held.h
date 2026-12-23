/* SPDX-License-Identifier: MIT */
/* Writes that wait: while they are held, xf_pwrite keeps blocks in memory and
   xf_pread shows them as if they were written. So a program can go through all
   that it was asked to do, find that the last thing is wrong, and end without
   having touched the filesystem. Included by ext-fs.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_HELD_H
#define BASHOS_EXT_HELD_H

struct xh_piece
{
    uint64_t name;                      /* the number of the block, and one; 0: free */
    unsigned char *data;                /* NULL: all zeros */
};

static struct
{
    int on;
    size_t size;                        /* bytes in a block */
    struct xh_piece *piece;
    size_t n, room;                     /* ROOM is a power of two */
    unsigned char *spare;
} xh;

static struct xh_piece *
xh_find (uint64_t block)
{
    size_t i = (size_t) (block * 0x9E3779B97F4A7C15u >> 20) & (xh.room - 1);

    while (xh.piece[i].name && xh.piece[i].name != block + 1)
        i = (i + 1) & (xh.room - 1);
    return &xh.piece[i];
}

/* From now on blocks of SIZE bytes are held. */
static void XF_UNUSED
xh_begin (size_t size)
{
    xh.on = 1;
    xh.size = size;
    xh.n = 0;
    xh.room = 1024;
    xh.piece = xf_alloc (xh.room * sizeof *xh.piece);
    xh.spare = xf_alloc (size);
}

/* Forget what is held; writes go to the device again. */
static void XF_UNUSED
xh_drop (void)
{
    if (!xh.on)
        return;
    xh.on = 0;
    for (size_t i = 0; i < xh.room; i++)
        free (xh.piece[i].data);
    free (xh.piece);
    free (xh.spare);
    xh.piece = NULL;
    xh.spare = NULL;
}

static void
xh_grow (void)
{
    struct xh_piece *old = xh.piece;
    size_t room = xh.room;

    xh.room *= 2;
    xh.piece = xf_alloc (xh.room * sizeof *xh.piece);
    for (size_t i = 0; i < room; i++)
        if (old[i].name)
            *xh_find (old[i].name - 1) = old[i];
    free (old);
}

static int
xh_write (int fd, const unsigned char *from, size_t n, uint64_t at)
{
    while (n)
    {
        uint64_t block = at / xh.size;
        size_t skip = at % xh.size, some = xh.size - skip < n ? xh.size - skip : n, i;
        struct xh_piece *p;

        if (xh.n * 2 >= xh.room)
            xh_grow ();
        p = xh_find (block);
        if (p->name == 0)
        {
            if (some < xh.size)
            {
                int r = xf_pread_now (fd, xh.spare, xh.size, block * xh.size);

                if (r)
                    return r < 0 ? EIO : r;
                p->data = xf_alloc (xh.size);
                memcpy (p->data, xh.spare, xh.size);
            }
            p->name = block + 1;
            xh.n++;
        }
        for (i = 0; i < some && from[i] == 0; i++)
            ;
        if (i == some && some == xh.size)
        {   /* a new journal is all zeros */
            free (p->data);
            p->data = NULL;
        }
        else if (i < some || p->data)
        {
            if (p->data == NULL)
                p->data = xf_alloc (xh.size);
            memcpy (p->data + skip, from, some);
        }
        from += some;
        at += some;
        n -= some;
    }
    return 0;
}

/* Put what is held over the N bytes at AT that were read. */
static void
xh_show (unsigned char *to, size_t n, uint64_t at)
{
    while (n)
    {
        size_t skip = at % xh.size, some = xh.size - skip < n ? xh.size - skip : n;
        const struct xh_piece *p = xh_find (at / xh.size);

        if (p->name && p->data)
            memcpy (to, p->data + skip, some);
        else if (p->name)
            memset (to, 0, some);
        to += some;
        at += some;
        n -= some;
    }
}

/* When it is set, blocks are written in stages, those of a lower number first,
   and each stage is on the disk before the next one begins. */
static int (*xh_stage) (uint64_t block);

static int
xh_order (const void *a, const void *b)
{
    uint64_t x = ((const struct xh_piece *) a)->name, y = ((const struct xh_piece *) b)->name;
    int first = xh_stage ? xh_stage (x - 1) - xh_stage (y - 1) : 0;

    if (first)
        return first;
    return x < y ? -1 : x > y;
}

static int
xh_name_order (const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;

    return x < y ? -1 : x > y;
}

/* Fill the holes of an image where something is going to be written, so that it cannot
   fail in the middle for want of room; 0, ENOSPC or EDQUOT. */
static int XF_UNUSED
xh_reserve (int fd)
{
    struct stat st;
    uint64_t *name;
    size_t n = 0;
    int r = 0;

    if (!xh.on || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode))
        return 0;
    name = xf_alloc (xh.n * sizeof *name);
    for (size_t i = 0; i < xh.room; i++)
        if (xh.piece[i].name)
            name[n++] = xh.piece[i].name - 1;
    qsort (name, n, sizeof *name, xh_name_order);
    for (size_t i = 0, k; i < n && r == 0; i += k)
    {
        for (k = 1; i + k < n && name[i + k] == name[i] + k; k++)
            ;
        while ((r = fallocate (fd, FALLOC_FL_KEEP_SIZE, (off_t) (name[i] * xh.size), (off_t) (k * xh.size)) < 0 ? errno : 0) == EINTR)
            ;
        if (r && r != ENOSPC && r != EDQUOT)
        {   /* not every filesystem can do it */
            r = 0;
            break;
        }
    }
    free (name);
    return r;
}

/* Write what is held, in the order of the device; 0 or an error. */
static int XF_UNUSED
xh_release (int fd)
{
    enum { MANY = 1 << 20 };
    unsigned char *buffer;
    size_t n = 0, many;
    int r = 0;

    if (!xh.on)
        return 0;
    many = xh.size < MANY ? MANY / xh.size : 1;
    buffer = xf_alloc (many * xh.size);
    for (size_t i = 0; i < xh.room; i++)
        if (xh.piece[i].name)
        {
            struct xh_piece p = xh.piece[i];

            xh.piece[i].name = 0;
            xh.piece[i].data = NULL;
            xh.piece[n++] = p;
        }
    qsort (xh.piece, n, sizeof *xh.piece, xh_order);
    for (size_t i = 0, k; i < n && r == 0; i += k)
    {
        int stage = xh_stage ? xh_stage (xh.piece[i].name - 1) : 0;

        if (i && xh_stage && stage != xh_stage (xh.piece[i - 1].name - 1) && fsync (fd) < 0 && errno != EINVAL)
        {
            r = errno;
            break;
        }
        for (k = 0; i + k < n && k < many && xh.piece[i + k].name == xh.piece[i].name + k
             && (xh_stage == NULL || xh_stage (xh.piece[i + k].name - 1) == stage); k++)
            if (xh.piece[i + k].data)
                memcpy (buffer + k * xh.size, xh.piece[i + k].data, xh.size);
            else
                memset (buffer + k * xh.size, 0, xh.size);
        r = xf_pwrite_now (fd, buffer, k * xh.size, (xh.piece[i].name - 1) * xh.size);
    }
    free (buffer);
    xh_drop ();
    return r;
}

#endif
