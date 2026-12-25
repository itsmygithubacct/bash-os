/* SPDX-License-Identifier: MIT */
/* systemd-detect-virt: which container or virtual machine this is. Written for
   bash-os from systemd-detect-virt(1), the container interface that systemd
   describes and what the hypervisors document about themselves. */
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined (__x86_64__) || defined (__i386__)
#  include <cpuid.h>
#endif
#include "loadables.h"
#include "gnu-longopt.h"

static const char *const dv_machines[] = { "kvm", "amazon", "qemu", "bochs", "xen", "uml", "vmware", "oracle", "microsoft", "zvm", "parallels",
    "bhyve", "qnx", "acrn", "powervm", "apple", "sre", "google", "vm-other", NULL };
static const char *const dv_containers[] = { "systemd-nspawn", "lxc-libvirt", "lxc", "openvz", "docker", "podman", "rkt", "wsl", "proot", "pouch",
    "container-other", NULL };
static const char *const dv_secret[] = { "none", "sev", "sev-es", "sev-snp", "tdx", "protvirt", NULL };

/* The start of a file, without the end of the line; 0 when there is none. */
static size_t
dv_read (const char *path, char *text, size_t room)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ssize_t n = 0, got = 0;
    if (fd >= 0) {
        while ((size_t) got + 1 < room && (n = read (fd, text + got, room - 1 - got)) > 0) got += n;
        close (fd);
    }
    text[got] = 0;
    if (got && text[got - 1] == '\n') text[got - 1] = 0;
    return got;
}

static const char *
dv_named (const char *name)
{
    if (!strcmp (name, "oci")) return NULL;     /* says nothing about whose it is */
    for (int i = 0; dv_containers[i]; i++) if (!strcmp (dv_containers[i], name)) return dv_containers[i];
    return "container-other";
}

static const char *
dv_container (void)
{
    char text[65536], path[64];
    const char *found;
    if (!access ("/proc/vz", F_OK) && access ("/proc/bc", F_OK)) return "openvz";
    if (dv_read ("/proc/sys/kernel/osrelease", text, sizeof text) && (strstr (text, "Microsoft") || strstr (text, "WSL"))) return "wsl";
    /* proot is what traces this process. */
    if (dv_read ("/proc/self/status", text, sizeof text)) {
        char *p = strstr (text, "\nTracerPid:");
        long pid = p ? strtol (p + 11, NULL, 10) : 0;
        if (pid > 0) {
            snprintf (path, sizeof path, "/proc/%ld/comm", pid);
            dv_read (path, text, sizeof text);
            if (!strncmp (text, "proot", 5)) return "proot";
        }
    }
    /* Its manager says so to the first process, and systemd to all. */
    if (dv_read ("/run/host/container-manager", text, sizeof text) && (found = dv_named (text))) return found;
    if (dv_read ("/run/systemd/container", text, sizeof text) && *text && (found = dv_named (text))) return found;
    size_t n = dv_read ("/proc/1/environ", text, sizeof text);
    for (size_t at = 0; at < n; at += strlen (text + at) + 1)
        if (!strncmp (text + at, "container=", 10) && text[at + 10] && (found = dv_named (text + at + 10))) return found;
    if (!access ("/run/.containerenv", F_OK)) return "podman";
    if (!access ("/.dockerenv", F_OK)) return "docker";
    return NULL;
}

/* What the processor says about a hypervisor, on x86. */
static int
dv_processor (char *name)
{
#if defined (__x86_64__) || defined (__i386__)
    unsigned a, b, c, d;
    if (!__get_cpuid (1, &a, &b, &c, &d) || !(c >> 31)) return 0;
    __cpuid (0x40000000, a, b, c, d);
    memcpy (name, &b, 4);
    memcpy (name + 4, &c, 4);
    memcpy (name + 8, &d, 4);
    name[12] = 0;
    return 1;
#else
    (void) name;
    return 0;
#endif
}

static const char *
dv_firmware (void)
{
    static const char *const files[] = { "product_name", "sys_vendor", "board_vendor", "bios_vendor", "product_version", NULL };
    static const struct { const char *start, *name; } known[] = {
        { "KVM", "kvm" }, { "OpenStack", "kvm" }, { "KubeVirt", "kvm" }, { "Amazon EC2", "amazon" }, { "QEMU", "qemu" }, { "VMware", "vmware" },
        { "VMW", "vmware" }, { "innotek GmbH", "oracle" }, { "VirtualBox", "oracle" }, { "Oracle Corporation", "oracle" }, { "Xen", "xen" },
        { "Bochs", "bochs" }, { "Parallels", "parallels" }, { "BHYVE", "bhyve" }, { "Hyper-V", "microsoft" }, { "Apple Virtualization", "apple" },
        { "Google Compute Engine", "google" }, { NULL, NULL } };
    char text[256], path[64];
    for (int i = 0; files[i]; i++) {
        snprintf (path, sizeof path, "/sys/class/dmi/id/%s", files[i]);
        if (!dv_read (path, text, sizeof text)) continue;
        for (int k = 0; known[k].start; k++) if (!strncmp (text, known[k].start, strlen (known[k].start))) return known[k].name;
    }
    return NULL;
}

static const char *
dv_machine (void)
{
    static const struct { const char *sign, *name; } known[] = {
        { "XenVMMXenVMM", "xen" }, { "KVMKVMKVM", "kvm" }, { "Linux KVM Hv", "kvm" }, { "TCGTCGTCGTCG", "qemu" }, { "VMwareVMware", "vmware" },
        { "Microsoft Hv", "microsoft" }, { "bhyve bhyve ", "bhyve" }, { "QNXQVMBSQG", "qnx" }, { "ACRNACRNACRN", "acrn" }, { "SRESRESRESRE", "sre" },
        { NULL, NULL } };
    char text[4096], sign[13] = "";
    const char *firmware = dv_firmware ();
    /* These run on others, or on what others are based on, and say so only here. */
    if (firmware && (!strcmp (firmware, "oracle") || !strcmp (firmware, "xen") || !strcmp (firmware, "amazon") || !strcmp (firmware, "parallels")
                     || !strcmp (firmware, "google"))) {
        int metal = !strcmp (firmware, "amazon") && dv_read ("/sys/class/dmi/id/product_name", text, sizeof text) && strstr (text, ".metal");
        if (!metal && (strcmp (firmware, "google") || dv_processor (sign))) return firmware;
        if (metal) firmware = NULL;
    }
    if (dv_read ("/proc/cpuinfo", text, sizeof text) && strstr (text, "\nvendor_id\t: User Mode Linux")) return "uml";
    /* The first domain of Xen is on the machine itself. */
    if (dv_read ("/proc/xen/capabilities", text, sizeof text)) return strstr (text, "control_d") ? NULL : "xen";
    if (dv_processor (sign)) {
        for (int i = 0; known[i].sign; i++) if (!strncmp (sign, known[i].sign, 12)) return known[i].name;
        return firmware ? firmware : "vm-other";
    }
    if (firmware) return firmware;
    if (dv_read ("/sys/hypervisor/type", text, sizeof text)) return !strcmp (text, "xen") ? "xen" : "vm-other";
    if (dv_read ("/proc/device-tree/hypervisor/compatible", text, sizeof text))
        return !strcmp (text, "linux,kvm") ? "kvm" : strstr (text, "xen") ? "xen" : strstr (text, "vmware") ? "vmware" : "vm-other";
    if (!access ("/proc/device-tree/ibm,partition-name", F_OK) && !access ("/proc/device-tree/hmc-managed?", F_OK)
        && access ("/proc/device-tree/chosen/qemu,graphic-width", F_OK)) return "powervm";
    if (!access ("/proc/device-tree/fw-cfg", F_OK)) return "qemu";
    if (dv_read ("/proc/device-tree/compatible", text, sizeof text) && !strcmp (text, "qemu,pseries")) return "qemu";
    if (dv_read ("/proc/sysinfo", text, sizeof text)) {
        char *p = strstr (text, "VM00 Control Program:");
        if (p) return strstr (p, "z/VM") ? "zvm" : "kvm";
    }
    return NULL;
}

/* A machine whose memory its host cannot read. */
static const char *
dv_protected (void)
{
    char text[64];
#if defined (__x86_64__) || defined (__i386__)
    char sign[13];
    unsigned a, b, c, d;
    if (dv_processor (sign)) {
        if (__get_cpuid_count (0x21, 0, &a, &b, &c, &d) && b == 0x65746e49 && d == 0x5844546c && c == 0x20202020) return "tdx";
        if (__get_cpuid (0x8000001f, &a, &b, &c, &d) && a & 2) {
            uint64_t state = 0;
            int fd = open ("/dev/cpu/0/msr", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                if (pread (fd, &state, sizeof state, 0xc0010131) != sizeof state) state = 0;
                close (fd);
            }
            if (state & 1) return state & 4 ? "sev-snp" : state & 2 ? "sev-es" : "sev";
        }
    }
#endif
    if (dv_read ("/sys/firmware/uv/prot_virt_guest", text, sizeof text) && !strcmp (text, "1")) return "protvirt";
    return NULL;
}

static int
dv_chroot (void)
{
    struct stat here, first;
    if (stat ("/proc/1/root/", &first) < 0 || stat ("/", &here) < 0) {
        fprintf (stderr, "Failed to check for chroot() environment: %s\n", strerror (errno));
        return -1;
    }
    return here.st_dev != first.st_dev || here.st_ino != first.st_ino;
}

/* Whether users here are others outside. */
static int
dv_own_users (void)
{
    char text[4096];
    unsigned long inside, outside, count;
    if (!dv_read ("/proc/self/uid_map", text, sizeof text)) return 0;
    return sscanf (text, "%lu %lu %lu", &inside, &outside, &count) != 3 || inside || outside || count != 4294967295UL;
}

int
systemd_detect_virt_builtin (WORD_LIST *list)
{
    enum { DV_VERSION = 1, DV_USERS, DV_SECRET, DV_LIST, DV_LIST_SECRET };
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, DV_VERSION }, { "container", BOS_NO_ARG, 'c' }, { "vm", BOS_NO_ARG, 'v' },
        { "chroot", BOS_NO_ARG, 'r' }, { "private-users", BOS_NO_ARG, DV_USERS }, { "quiet", BOS_NO_ARG, 'q' }, { "cvm", BOS_NO_ARG, DV_SECRET },
        { "list", BOS_NO_ARG, DV_LIST }, { "list-cvm", BOS_NO_ARG, DV_LIST_SECRET }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, status = -1, what = 0, quiet = 0, yes;
    const char *found = NULL;
    bos_getopt_init (&g, "systemd-detect-virt", "hqcvr", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'h': builtin_help (); status = 0; break;
            case DV_VERSION: puts ("systemd-detect-virt (bash-os)"); status = 0; break;
            case 'q': quiet = 1; break;
            case 'c': case 'v': case 'r': case DV_USERS: case DV_SECRET: what = c; break;
            case DV_LIST:
                puts ("none");
                for (int i = 0; dv_machines[i]; i++) puts (dv_machines[i]);
                for (int i = 0; dv_containers[i]; i++) puts (dv_containers[i]);
                status = 0;
                break;
            case DV_LIST_SECRET:
                for (int i = 0; dv_secret[i]; i++) puts (dv_secret[i]);
                status = 0;
                break;
            default: status = 1; break;
        }
    if (status < 0 && g.noperands) {
        fputs ("systemd-detect-virt takes no arguments.\n", stderr);
        status = 1;
    }
    bos_getopt_free (&g);
    if (status >= 0) return sh_chkwrite (status);
    if (what == 'r' || what == DV_USERS) {
        yes = what == 'r' ? dv_chroot () : dv_own_users ();
        return yes == 1 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
    if (what == DV_SECRET) found = dv_protected ();
    else {
        if (what != 'v') found = dv_container ();
        if (what != 'c' && !found) found = dv_machine ();
    }
    if (!quiet) puts (found ? found : "none");
    return sh_chkwrite (found ? EXECUTION_SUCCESS : EXECUTION_FAILURE);
}

char *systemd_detect_virt_doc[] = {
    "Tell which container or virtual machine this runs in, or `none'.",
    "",
    "  -c, --container      only containers",
    "  -v, --vm             only virtual machines, also below a container",
    "  -r, --chroot         no name: whether this is in a chroot",
    "      --private-users  no name: whether users here are others outside",
    "      --cvm            only machines whose memory their host cannot read",
    "  -q, --quiet          no name",
    "      --list, --list-cvm  all names there are",
    "",
    "Exit status: 0 when there is one, 1 when there is none.",
    (char *) NULL
};

struct builtin systemd_detect_virt_struct = {
    "systemd-detect-virt", systemd_detect_virt_builtin, BUILTIN_ENABLED, systemd_detect_virt_doc, "systemd-detect-virt [-cvrq] [--private-users] [--cvm] [--list]", 0
};
