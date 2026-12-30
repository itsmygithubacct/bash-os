/* SPDX-License-Identifier: MIT */
/* The digests rotate words all the time. BMI2 has rotations that leave their
   operand as it is, so a second copy of the same C function is compiled for
   processors with it. The shell itself still runs on every processor.

   With AVX2 the message schedules of a few blocks are made together, each
   block in its own lane of the vectors, which takes a part of the time; the
   rounds then follow for one block after the other. */
#ifndef BASHOS_BMI2_H
#define BASHOS_BMI2_H

#if (defined (__x86_64__) || defined (__i386__)) && \
    ((defined (__GNUC__) && !defined (__clang__) && __GNUC__ >= 5) || \
     (defined (__clang__) && __clang_major__ >= 5))
#define BMI2_BODY static inline __attribute__ ((always_inline)) void
/* Defines NAME, which calls BODY in the copy that suits the processor. */
#define BMI2_CHOICE(name, body, context)                                     \
__attribute__ ((target ("bmi2"), noinline)) static void                      \
name##_bmi2 (context *ctx, const unsigned char *data, size_t blocks)         \
{                                                                            \
    body (ctx, data, blocks);                                                \
}                                                                            \
static void                                                                  \
name (context *ctx, const unsigned char *data, size_t blocks)                \
{                                                                            \
    if (__builtin_cpu_supports ("bmi2")) name##_bmi2 (ctx, data, blocks);    \
    else body (ctx, data, blocks);                                           \
}
#ifdef __x86_64__
#define AVX2_BODY __attribute__ ((target ("avx2,bmi2"), noinline)) static size_t
/* Defines NAME as BMI2_CHOICE does. WIDE does the blocks of SIZE bytes in
   groups of LANES and returns how many are done. */
#define AVX2_CHOICE(name, wide, lanes, size, body, context)                  \
BMI2_CHOICE(name##_each, body, context)                                      \
static void                                                                  \
name (context *ctx, const unsigned char *data, size_t blocks)                \
{                                                                            \
    size_t done = 0;                                                         \
    if (blocks >= (lanes) && __builtin_cpu_supports ("avx2")                 \
        && __builtin_cpu_supports ("bmi2"))                                  \
        done = wide (ctx, data, blocks);                                     \
    if (blocks > done)                                                       \
        name##_each (ctx, data + done * (size), blocks - done);              \
}
#endif
#else
#define BMI2_BODY static inline void
#define BMI2_CHOICE(name, body, context)                                     \
static void                                                                  \
name (context *ctx, const unsigned char *data, size_t blocks)                \
{                                                                            \
    body (ctx, data, blocks);                                                \
}
#endif

#ifndef AVX2_BODY
#define AVX2_CHOICE(name, wide, lanes, size, body, context) BMI2_CHOICE(name, body, context)
#endif

#endif
