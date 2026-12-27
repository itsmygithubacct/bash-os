/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <linux/pr.h>

static int
lookup (const char **names, const char *arg, const char *what)
{
    for (int i = 0; names[i]; i++)
        if (!strcmp (names[i], arg)) return i;
    fail (1, "unknown %s: Invalid argument", what);
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {
        {"command",1,'c'}, {"key",1,'k'}, {"oldkey",1,'K'}, {"flag",1,'f'}, {"type",1,'t'}, STANDARD};
    const char *commands[] = {"register","reserve","release","preempt","preempt-abort","clear",NULL};
    const char *types[] = {"write-exclusive","exclusive-access","write-exclusive-reg-only",
        "exclusive-access-reg-only","write-exclusive-all-regs","exclusive-access-all-regs",NULL};
    const char *flags[] = {"ignore-key",NULL};
    int c, cmd = -1, flag = 0, type = 0;
    uint64_t key = 0, old = 0;
    parse ("c:k:K:f:t:hV", options);
    while ((c = option ("\nUsage:\n blkpr [options] <device>\n"
        " -c, --command register|reserve|release|preempt|preempt-abort|clear\n"
        " -k, --key NUM   -K, --oldkey NUM   -f, --flag ignore-key\n"
        " -t, --type write-exclusive or exclusive-access, optionally ending in -reg-only or -all-regs")) != -1)
        switch (c) {
        case 'c': cmd = lookup (commands, opts.optarg, "command"); break;
        case 't': type = lookup (types, opts.optarg, "type")+1; break;
        case 'f': flag = 1 << lookup (flags, opts.optarg, "flag"); break;
        case 'k': key = quantity (opts.optarg, "failed to parse key"); break;
        case 'K': old = quantity (opts.optarg, "failed to parse old key"); break;
        }
    if (!opts.noperands) fail (1, "no device specified");
    if (opts.noperands > 1) fail (0, "unexpected number of arguments");
    int fd = device_open (opts.operands[0], O_RDONLY), rc;
    switch (cmd) {
    case 0: rc = ioctl (fd, IOC_PR_REGISTER, &(struct pr_registration){old,key,flag,0}); break;
    case 1: case 2:
        rc = ioctl (fd, cmd == 1 ? IOC_PR_RESERVE : IOC_PR_RELEASE,
                    &(struct pr_reservation){key,type,flag}); break;
    case 3: case 4:
        rc = ioctl (fd, cmd == 3 ? IOC_PR_PREEMPT : IOC_PR_PREEMPT_ABORT,
                    &(struct pr_preempt){old,key,type,flag}); break;
    case 5: rc = ioctl (fd, IOC_PR_CLEAR, &(struct pr_clear){key,flag,0}); break;
    default: fail (1, "unknown command: Invalid argument");
    }
    if (rc < 0) fail (1, "pr ioctl failed: %s", strerror (errno));
    if (rc) fail (1, "error code 0x%x, for more detailed information see specification of device model.", rc);
}

DISK_TOOL (blkpr, "blkpr", "Manage block device reservations.",
           "blkpr [options] <device>");
