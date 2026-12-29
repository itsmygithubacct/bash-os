/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* capsh: capability descriptions adapted from libcap 2.75
   progs/capshdoc.c, progs/capsh.c.

Copyright (c) 2008-11,16,19,2020 Andrew G. Morgan <morgan@kernel.org>

Redistribution and use in source and binary forms of libcap, with
or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain any existing copyright
   notice, and this entire permission notice in its entirety,
   including the disclaimer of warranties.

2. Redistributions in binary form must reproduce all prior and current
   copyright notices, this list of conditions, and the following
   disclaimer in the documentation and/or other materials provided
   with the distribution.

3. The name of any author may not be used to endorse or promote
   products derived from this software without their specific prior
   written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
*/

static const char *const cs_about[] = {
    [0] =
        "Allows a process to arbitrarily change the user and\n"
        "group ownership of a file.\n",
    [1] =
        "Allows a process to override of all Discretionary\n"
        "Access Control (DAC) access, including ACL execute\n"
        "access. That is read, write or execute files that the\n"
        "process would otherwise not have access to. This\n"
        "excludes DAC access covered by CAP_LINUX_IMMUTABLE.\n",
    [2] =
        "Allows a process to override all DAC restrictions\n"
        "limiting the read and search of files and\n"
        "directories. This excludes DAC access covered by\n"
        "CAP_LINUX_IMMUTABLE.\n",
    [3] =
        "Allows a process to perform operations on files, even\n"
        "where file owner ID should otherwise need be equal to\n"
        "the UID, except where CAP_FSETID is applicable. It\n"
        "doesn't override MAC and DAC restrictions.\n"
        "\n"
        "This capability permits the deletion of a file owned\n"
        "by another UID in a directory protected by the sticky\n"
        "(t) bit.\n",
    [4] =
        "Allows a process to set the S_ISUID and S_ISUID bits of\n"
        "the file permissions, even when the process' effective\n"
        "UID or GID/supplementary GIDs do not match that of the\n"
        "file.\n",
    [5] =
        "Allows a process to send a kill(2) signal to any other\n"
        "process - overriding the limitation that there be a\n"
        "[E]UID match between source and target process.\n",
    [6] =
        "Allows a process to freely manipulate its own GIDs:\n"
        "  - arbitrarily set the GID, EGID, REGID, RESGID values\n"
        "  - arbitrarily set the supplementary GIDs\n"
        "  - allows the forging of GID credentials passed over a\n"
        "    socket\n",
    [7] =
        "Allows a process to freely manipulate its own UIDs:\n"
        "  - arbitrarily set the UID, EUID, REUID and RESUID\n"
        "    values\n"
        "  - allows the forging of UID credentials passed over a\n"
        "    socket\n",
    [8] =
        "Allows a process to freely manipulate its inheritable\n"
        "capabilities.\n"
        "\n"
        "Linux supports the POSIX.1e Inheritable set, the POXIX.1e (X\n"
        "vector) known in Linux as the Bounding vector, as well as\n"
        "the Linux extension Ambient vector.\n"
        "\n"
        "This capability permits dropping bits from the Bounding\n"
        "vector (ie. raising B bits in the libcap IAB\n"
        "representation). It also permits the process to raise\n"
        "Ambient vector bits that are both raised in the Permitted\n"
        "and Inheritable sets of the process. This capability cannot\n"
        "be used to raise Permitted bits, Effective bits beyond those\n"
        "already present in the process' permitted set, or\n"
        "Inheritable bits beyond those present in the Bounding\n"
        "vector.\n"
        "\n"
        "[Historical note: prior to the advent of file capabilities\n"
        "(2008), this capability was suppressed by default, as its\n"
        "unsuppressed behavior was not auditable: it could\n"
        "asynchronously grant its own Permitted capabilities to and\n"
        "remove capabilities from other processes arbitrarily. The\n"
        "former leads to undefined behavior, and the latter is better\n"
        "served by the kill system call.]\n",
    [9] =
        "Allows a process to modify the S_IMMUTABLE and\n"
        "S_APPEND file attributes.\n",
    [10] =
        "Allows a process to bind to privileged ports:\n"
        "  - TCP/UDP sockets below 1024\n"
        "  - ATM VCIs below 32\n",
    [11] =
        "Allows a process to broadcast to the network and to\n"
        "listen to multicast.\n",
    [12] =
        "Allows a process to perform network configuration\n"
        "operations:\n"
        "  - interface configuration\n"
        "  - administration of IP firewall, masquerading and\n"
        "    accounting\n"
        "  - setting debug options on sockets\n"
        "  - modification of routing tables\n"
        "  - setting arbitrary process, and process group\n"
        "    ownership on sockets\n"
        "  - binding to any address for transparent proxying\n"
        "    (this is also allowed via CAP_NET_RAW)\n"
        "  - setting TOS (Type of service)\n"
        "  - setting promiscuous mode\n"
        "  - clearing driver statistics\n"
        "  - multicasing\n"
        "  - read/write of device-specific registers\n"
        "  - activation of ATM control sockets\n",
    [13] =
        "Allows a process to use raw networking:\n"
        "  - RAW sockets\n"
        "  - PACKET sockets\n"
        "  - binding to any address for transparent proxying\n"
        "    (also permitted via CAP_NET_ADMIN)\n",
    [14] =
        "Allows a process to lock shared memory segments for IPC\n"
        "purposes.  Also enables mlock and mlockall system\n"
        "calls.\n",
    [15] =
        "Allows a process to override IPC ownership checks.\n",
    [16] =
        "Allows a process to initiate the loading and unloading\n"
        "of kernel modules. This capability can effectively\n"
        "modify kernel without limit.\n",
    [17] =
        "Allows a process to perform raw IO:\n"
        "  - permit ioper/iopl access\n"
        "  - permit sending USB messages to any device via\n"
        "    /dev/bus/usb\n",
    [18] =
        "Allows a process to perform a chroot syscall to change\n"
        "the effective root of the process' file system:\n"
        "redirect to directory \"/\" to some other location.\n",
    [19] =
        "Allows a process to perform a ptrace() of any other\n"
        "process.\n",
    [20] =
        "Allows a process to configure process accounting.\n",
    [21] =
        "Allows a process to perform a somewhat arbitrary\n"
        "grab-bag of privileged operations. Over time, this\n"
        "capability should weaken as specific capabilities are\n"
        "created for subsets of CAP_SYS_ADMINs functionality:\n"
        "  - configuration of the secure attention key\n"
        "  - administration of the random device\n"
        "  - examination and configuration of disk quotas\n"
        "  - setting the domainname\n"
        "  - setting the hostname\n"
        "  - calling bdflush()\n"
        "  - mount() and umount(), setting up new SMB connection\n"
        "  - some autofs root ioctls\n"
        "  - nfsservctl\n"
        "  - VM86_REQUEST_IRQ\n"
        "  - to read/write pci config on alpha\n"
        "  - irix_prctl on mips (setstacksize)\n"
        "  - flushing all cache on m68k (sys_cacheflush)\n"
        "  - removing semaphores\n"
        "  - Used instead of CAP_CHOWN to \"chown\" IPC message\n"
        "    queues, semaphores and shared memory\n"
        "  - locking/unlocking of shared memory segment\n"
        "  - turning swap on/off\n"
        "  - forged pids on socket credentials passing\n"
        "  - setting readahead and flushing buffers on block\n"
        "    devices\n"
        "  - setting geometry in floppy driver\n"
        "  - turning DMA on/off in xd driver\n"
        "  - administration of md devices (mostly the above, but\n"
        "    some extra ioctls)\n"
        "  - tuning the ide driver\n"
        "  - access to the nvram device\n"
        "  - administration of apm_bios, serial and bttv (TV)\n"
        "    device\n"
        "  - manufacturer commands in isdn CAPI support driver\n"
        "  - reading non-standardized portions of PCI\n"
        "    configuration space\n"
        "  - DDI debug ioctl on sbpcd driver\n"
        "  - setting up serial ports\n"
        "  - sending raw qic-117 commands\n"
        "  - enabling/disabling tagged queuing on SCSI\n"
        "    controllers and sending arbitrary SCSI commands\n"
        "  - setting encryption key on loopback filesystem\n"
        "  - setting zone reclaim policy\n",
    [22] =
        "Allows a process to initiate a reboot of the system.\n",
    [23] =
        "Allows a process to maipulate the execution priorities\n"
        "of arbitrary processes:\n"
        "  - those involving different UIDs\n"
        "  - setting their CPU affinity\n"
        "  - alter the FIFO vs. round-robin (realtime)\n"
        "    scheduling for itself and other processes.\n",
    [24] =
        "Allows a process to adjust resource related parameters\n"
        "of processes and the system:\n"
        "  - set and override resource limits\n"
        "  - override quota limits\n"
        "  - override the reserved space on ext2 filesystem\n"
        "    (this can also be achieved via CAP_FSETID)\n"
        "  - modify the data journaling mode on ext3 filesystem,\n"
        "    which uses journaling resources\n"
        "  - override size restrictions on IPC message queues\n"
        "  - configure more than 64Hz interrupts from the\n"
        "    real-time clock\n"
        "  - override the maximum number of consoles for console\n"
        "    allocation\n"
        "  - override the maximum number of keymaps\n",
    [25] =
        "Allows a process to perform time manipulation of clocks:\n"
        "  - alter the system clock\n"
        "  - enable irix_stime on MIPS\n"
        "  - set the real-time clock\n",
    [26] =
        "Allows a process to manipulate tty devices:\n"
        "  - configure tty devices\n"
        "  - perform vhangup() of a tty\n",
    [27] =
        "Allows a process to perform privileged operations with\n"
        "the mknod() system call.\n",
    [28] =
        "Allows a process to take leases on files.\n",
    [29] =
        "Allows a process to write to the audit log via a\n"
        "unicast netlink socket.\n",
    [30] =
        "Allows a process to configure audit logging via a\n"
        "unicast netlink socket.\n",
    [31] =
        "Allows a process to set capabilities on files.\n"
        "Permits a process to uid_map the uid=0 of the\n"
        "parent user namespace into that of the child\n"
        "namespace. Also, permits a process to override\n"
        "securebits locks through user namespace\n"
        "creation.\n",
    [32] =
        "Allows a process to override Manditory Access Control\n"
        "(MAC) access. Not all kernels are configured with a MAC\n"
        "mechanism, but this is the capability reserved for\n"
        "overriding them.\n",
    [33] =
        "Allows a process to configure the Mandatory Access\n"
        "Control (MAC) policy. Not all kernels are configured\n"
        "with a MAC enabled, but if they are this capability is\n"
        "reserved for code to perform administration tasks.\n",
    [34] =
        "Allows a process to configure the kernel's syslog\n"
        "(printk) behavior.\n",
    [35] =
        "Allows a process to trigger something that can wake the\n"
        "system up.\n",
    [36] =
        "Allows a process to block system suspends - prevent the\n"
        "system from entering a lower power state.\n",
    [37] =
        "Allows a process to read the audit log via a multicast\n"
        "netlink socket.\n",
    [38] =
        "Allows a process to enable observability of privileged\n"
        "operations related to performance. The mechanisms\n"
        "include perf_events, i915_perf and other kernel\n"
        "subsystems.\n",
    [39] =
        "Allows a process to manipulate aspects of the kernel\n"
        "enhanced Berkeley Packet Filter (BPF) system. This is\n"
        "an execution subsystem of the kernel, that manages BPF\n"
        "programs. CAP_BPF permits a process to:\n"
        "  - create all types of BPF maps\n"
        "  - advanced verifier features:\n"
        "    - indirect variable access\n"
        "    - bounded loops\n"
        "    - BPF to BPF function calls\n"
        "    - scalar precision tracking\n"
        "    - larger complexity limits\n"
        "    - dead code elimination\n"
        "    - potentially other features\n"
        "\n"
        "Other capabilities can be used together with CAP_BFP to\n"
        "further manipulate the BPF system:\n"
        "  - CAP_PERFMON relaxes the verifier checks as follows:\n"
        "    - BPF programs can use pointer-to-integer\n"
        "      conversions\n"
        "    - speculation attack hardening measures can be\n"
        "      bypassed\n"
        "    - bpf_probe_read to read arbitrary kernel memory is\n"
        "      permitted\n"
        "    - bpf_trace_printk to print the content of kernel\n"
        "      memory\n"
        "  - CAP_SYS_ADMIN permits the following:\n"
        "    - use of bpf_probe_write_user\n"
        "    - iteration over the system-wide loaded programs,\n"
        "      maps, links BTFs and convert their IDs to file\n"
        "      descriptors.\n"
        "  - CAP_PERFMON is required to load tracing programs.\n"
        "  - CAP_NET_ADMIN is required to load networking\n"
        "    programs.\n",
    [40] =
        "Allows a process to perform checkpoint\n"
        "and restore operations. Also permits\n"
        "explicit PID control via clone3() and\n"
        "also writing to ns_last_pid.\n",
};
