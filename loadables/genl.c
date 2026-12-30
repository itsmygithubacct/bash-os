/* SPDX-License-Identifier: MIT */
#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>

#include "loadables.h"
#include "netlink-ask.h"
#include "run-apart.h"
#include <poll.h>

#ifndef SOCK_CLOEXEC
#  define SOCK_CLOEXEC 02000000
#endif

#ifndef NLA_ALIGNTO
#  define NLA_ALIGNTO 4
#endif
#ifndef NLA_F_NESTED
#  define NLA_F_NESTED (1 << 15)
#endif
#ifndef NLA_F_NET_BYTEORDER
#  define NLA_F_NET_BYTEORDER (1 << 14)
#endif
#ifndef NLA_TYPE_MASK
#  define NLA_TYPE_MASK (~(NLA_F_NESTED | NLA_F_NET_BYTEORDER))
#endif

#ifndef GENL_ADMIN_PERM
#  define GENL_ADMIN_PERM 0x01
#endif
#ifndef GENL_CMD_CAP_DO
#  define GENL_CMD_CAP_DO 0x02
#endif
#ifndef GENL_CMD_CAP_DUMP
#  define GENL_CMD_CAP_DUMP 0x04
#endif
#ifndef GENL_CMD_CAP_HASPOL
#  define GENL_CMD_CAP_HASPOL 0x08
#endif


struct bgenl_print_ctx {
    unsigned families;
};

static void
bgenl_print_caps (uint32_t flags)
{
    int any = 0;

    printf ("\t\tCapabilities (0x%x):\n", flags);
    printf (" \t\t  ");
    if (flags & GENL_ADMIN_PERM) {
        printf ("requires admin permission; ");
        any = 1;
    }
    if (flags & GENL_CMD_CAP_DO) {
        printf ("can doit; ");
        any = 1;
    }
    if (flags & GENL_CMD_CAP_DUMP) {
        printf ("can dumpit;%s", flags & GENL_CMD_CAP_HASPOL ? " " : "");
        any = 1;
    }
    if (flags & GENL_CMD_CAP_HASPOL) {
        printf ("has policy");
        any = 1;
    }
    if (!any)
        printf ("none");
    printf ("\n");
}

static void
bgenl_print_ops (struct nlattr *ops)
{
    const void *at = bos_nl_data (ops);
    size_t rem = bos_nl_size (ops);
    struct nlattr *entry;
    unsigned idx = 1;

    if (rem == 0)
        return;

    printf ("\tcommands supported: \n");
    while ((entry = bos_nl_next (&at, &rem)) != NULL) {
        struct nlattr *tb[CTRL_ATTR_OP_MAX + 1];
        if (bos_nl_index (tb, CTRL_ATTR_OP_MAX, bos_nl_data (entry), bos_nl_size (entry)) == 0
            && tb[CTRL_ATTR_OP_ID] != NULL) {
            uint32_t id = bos_nl_u32 (tb[CTRL_ATTR_OP_ID]);
            uint32_t flags = tb[CTRL_ATTR_OP_FLAGS] != NULL
                ? bos_nl_u32 (tb[CTRL_ATTR_OP_FLAGS]) : 0;

            printf ("\t\t#%u:  ID-0x%x \n", idx, id);
            bgenl_print_caps (flags);
            printf ("\n");
            idx++;
        }
    }

    printf ("\n");
}

static void
bgenl_print_groups (struct nlattr *groups)
{
    const void *at = bos_nl_data (groups);
    size_t rem = bos_nl_size (groups);
    struct nlattr *entry;
    unsigned idx = 1;

    if (rem == 0)
        return;

    printf ("\tmulticast groups:\n");
    while ((entry = bos_nl_next (&at, &rem)) != NULL) {
        struct nlattr *tb[CTRL_ATTR_MCAST_GRP_MAX + 1];
        if (bos_nl_index (tb, CTRL_ATTR_MCAST_GRP_MAX, bos_nl_data (entry), bos_nl_size (entry)) == 0
            && tb[CTRL_ATTR_MCAST_GRP_ID] != NULL
            && tb[CTRL_ATTR_MCAST_GRP_NAME] != NULL) {
            uint32_t id = bos_nl_u32 (tb[CTRL_ATTR_MCAST_GRP_ID]);
            const char *name = bos_nl_text (tb[CTRL_ATTR_MCAST_GRP_NAME]);
            printf ("\t\t#%u:  ID-0x%x  name: %s \n", idx, id, name);
            idx++;
        }
    }

    printf ("\n");
}

static unsigned long long
bgenl_u64 (struct nlattr *a)
{
    uint64_t n = 0;
    if (bos_nl_size (a) >= sizeof n) memcpy (&n, bos_nl_data (a), sizeof n);
    return n;
}

/* GETPOLICY replies have two nesting levels indexed by policy and
   attribute number. Neither index is bounded by CTRL_ATTR_MAX. */
static struct nlattr *
bgenl_child (struct nlattr *a)
{
    size_t len = bos_nl_size (a);
    struct nlattr *p = bos_nl_data (a);
    return len >= BOS_NL_HEAD && p->nla_len >= BOS_NL_HEAD && p->nla_len <= len ? p : NULL;
}

static void
bgenl_policy (unsigned id, struct nlattr **tb)
{
    static const char *const types[] = {"INVALID","FLAG","U8","U16","U32","U64",
        "S8","S16","S32","S64","BINARY","STRING","NUL_STRING","NESTED","NESTED_ARRAY","BITFIELD32","SINT","UINT"};
    if (tb[CTRL_ATTR_OP_POLICY]) {
        struct nlattr *op = bgenl_child (tb[CTRL_ATTR_OP_POLICY]), *p[CTRL_ATTR_POLICY_DUMP_MAX+1];
        if (!op || bos_nl_index (p, CTRL_ATTR_POLICY_DUMP_MAX, bos_nl_data (op), bos_nl_size (op))) return;
        printf ("\tID: 0x%x  op %d policies:", id, op->nla_type & NLA_TYPE_MASK);
        if (p[CTRL_ATTR_POLICY_DO]) printf (" do=%u", bos_nl_u32 (p[CTRL_ATTR_POLICY_DO]));
        if (p[CTRL_ATTR_POLICY_DUMP]) printf (" dump=%u", bos_nl_u32 (p[CTRL_ATTR_POLICY_DUMP]));
        putchar ('\n');
    }
    if (!tb[CTRL_ATTR_POLICY]) return;
    struct nlattr *policy = bgenl_child (tb[CTRL_ATTR_POLICY]);
    struct nlattr *a = policy ? bgenl_child (policy) : NULL, *p[NL_POLICY_TYPE_ATTR_MAX+1];
    if (!a || bos_nl_index (p, NL_POLICY_TYPE_ATTR_MAX, bos_nl_data (a), bos_nl_size (a))) return;
#define PA(key) p[NL_POLICY_TYPE_ATTR_##key]
    if (!PA (TYPE)) return;
    unsigned type = bos_nl_u32 (PA (TYPE));
    printf ("\tID: 0x%x  policy[%d]:attr[%d]: type=%s", id, policy->nla_type & NLA_TYPE_MASK, a->nla_type & NLA_TYPE_MASK,
            type < sizeof types / sizeof *types ? types[type] : "UNKNOWN");
    if (PA (MIN_VALUE_U) && PA (MAX_VALUE_U))
        printf (" range:[%llu,%llu]", bgenl_u64 (PA (MIN_VALUE_U)), bgenl_u64 (PA (MAX_VALUE_U)));
    if (PA (MIN_VALUE_S) && PA (MAX_VALUE_S))
        printf (" range:[%lld,%lld]", (long long)bgenl_u64 (PA (MIN_VALUE_S)), (long long)bgenl_u64 (PA (MAX_VALUE_S)));
    if (PA (MIN_LENGTH)) printf (" min len:%u", bos_nl_u32 (PA (MIN_LENGTH)));
    if (PA (MAX_LENGTH)) printf (" max len:%u", bos_nl_u32 (PA (MAX_LENGTH)));
    if (PA (POLICY_IDX)) printf (" policy:%u", bos_nl_u32 (PA (POLICY_IDX)));
    if (PA (POLICY_MAXTYPE)) printf (" maxattr:%u", bos_nl_u32 (PA (POLICY_MAXTYPE)));
    putchar ('\n');
#undef PA
}

static int
bgenl_print_family_cb (struct nlmsghdr *h, void *vctx)
{
    struct bgenl_print_ctx *ctx = (struct bgenl_print_ctx *) vctx;

    if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct genlmsghdr)))
        return 0;

    struct genlmsghdr *gh = (struct genlmsghdr *) NLMSG_DATA (h);
    size_t rem = h->nlmsg_len - NLMSG_LENGTH (sizeof *gh);
    struct nlattr *attrs = (struct nlattr *) ((unsigned char *) gh + sizeof *gh);
    struct nlattr *tb[CTRL_ATTR_MAX + 1];

    if (bos_nl_index (tb, CTRL_ATTR_MAX, attrs, rem) < 0)
        return 0;

    if (gh->cmd == CTRL_CMD_GETPOLICY && tb[CTRL_ATTR_FAMILY_ID]) {
        bgenl_policy (bos_nl_u32 (tb[CTRL_ATTR_FAMILY_ID]), tb);
        return 0;
    }
    if (tb[CTRL_ATTR_FAMILY_NAME] == NULL || tb[CTRL_ATTR_FAMILY_ID] == NULL)
        return 0;

    const char *name = bos_nl_text (tb[CTRL_ATTR_FAMILY_NAME]);
    uint32_t id = bos_nl_u32 (tb[CTRL_ATTR_FAMILY_ID]);
    uint32_t version = tb[CTRL_ATTR_VERSION] != NULL
        ? bos_nl_u32 (tb[CTRL_ATTR_VERSION]) : 0;
    uint32_t hdrsize = tb[CTRL_ATTR_HDRSIZE] != NULL
        ? bos_nl_u32 (tb[CTRL_ATTR_HDRSIZE]) : 0;
    uint32_t maxattr = tb[CTRL_ATTR_MAXATTR] != NULL
        ? bos_nl_u32 (tb[CTRL_ATTR_MAXATTR]) : 0;

    printf ("\n");
    printf ("Name: %s\n", name);
    printf ("\tID: 0x%x  Version: 0x%x  header size: %u  max attribs: %u \n",
            id, version, hdrsize, maxattr);

    if (tb[CTRL_ATTR_OPS] != NULL)
        bgenl_print_ops (tb[CTRL_ATTR_OPS]);
    if (tb[CTRL_ATTR_MCAST_GROUPS] != NULL)
        bgenl_print_groups (tb[CTRL_ATTR_MCAST_GROUPS]);

    ctx->families++;
    return 0;
}

static int
bgenl_ctrl_query (int dump, const char *name, int by_id, uint16_t id)
{
    unsigned char buf[1024];
    memset (buf, 0, sizeof buf);

    struct nlmsghdr *nh = (struct nlmsghdr *) buf;
    nh->nlmsg_type = GENL_ID_CTRL;
    nh->nlmsg_flags = NLM_F_REQUEST | (dump ? NLM_F_DUMP : 0);
    nh->nlmsg_seq = bos_nl_number ();
    nh->nlmsg_pid = 0;

    struct genlmsghdr *gh = (struct genlmsghdr *) NLMSG_DATA (nh);
    gh->cmd = dump == 2 ? CTRL_CMD_GETPOLICY : CTRL_CMD_GETFAMILY;
    gh->version = 1;

    size_t off = NLMSG_LENGTH (sizeof *gh);
    char family[GENL_NAMSIZ];
    if (name != NULL) {
        snprintf (family, sizeof family, "%s", name);
        if (bos_nl_put_text (buf, &off, sizeof buf, CTRL_ATTR_FAMILY_NAME, family) < 0) {
            builtin_error ("genetlink: family-name request too large");
            return EXECUTION_FAILURE;
        }
    } else if (by_id) {
        if (bos_nl_put (buf, &off, sizeof buf, CTRL_ATTR_FAMILY_ID, &id, sizeof id) < 0) {
            builtin_error ("genetlink: family-id request too large");
            return EXECUTION_FAILURE;
        }
    }
    nh->nlmsg_len = off;

    int fd = bos_netlink_open (NETLINK_GENERIC, 1);
    if (fd < 0)
        return EXECUTION_FAILURE;

    struct bgenl_print_ctx ctx;
    memset (&ctx, 0, sizeof ctx);

    int rc = bos_nl_ask (fd, buf, off, "generic netlink controller", bgenl_print_family_cb, &ctx);
    if (rc == BOS_NL_REFUSED) {
        fprintf (stderr, "RTNETLINK answers: %s\n", strerror (errno));
        if (dump != 2) fputs ("Error talking to the kernel\n", stderr);
    }
    close (fd);

    if (dump == 2) return 0;
    return rc == BOS_NL_FAILED || rc == BOS_NL_REFUSED || !ctx.families ? 255 : 0;
}

static int
bgenl_parse_family_id (const char *s, uint16_t *out)
{
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul (s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xffffUL)
        return -1;
    *out = (uint16_t) v;
    return 0;
}

static int
prefix (const char *word, const char *full)
{
    return *word && !strncmp (word, full, strlen (word));
}

static void
monitor_main (int argc, char **argv)
{
    (void)argc; (void)argv;
    bos_pipe_as_given ();
    int fd = bos_netlink_open (NETLINK_GENERIC, 1), group = GENL_ID_CTRL;
    if (fd < 0) _exit (255);
    if (setsockopt (fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof group)) {
        perror ("setsockopt");
        _exit (255);
    }
    struct bgenl_print_ctx ctx = {0};
    unsigned char buf[BOS_NL_ROOM];
    for (;;) {
        struct sockaddr_nl from = {0};
        socklen_t size = sizeof from;
        int n = recvfrom (fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &size);
        if (n < 0) _exit (255);
        if (from.nl_pid) continue;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK (h, n); h = NLMSG_NEXT (h, n))
            bgenl_print_family_cb (h, &ctx);
        fflush (stdout);
    }
}

int
genl_builtin (WORD_LIST *list)
{
    while (list && list->word->word[0] == '-') {
        const char *w = list->word->word;
        list = list->next;
        if (prefix (w, "-statistics") || prefix (w, "-details") || prefix (w, "-raw")) continue;
        if (prefix (w, "-Version")) { puts ("genl utility, iproute2-6.15.0"); return 0; }
        if (prefix (w, "-help")) { list = NULL; break; }
        fprintf (stderr, "Option \"%s\" is unknown, try \"genl -help\".\n", w);
        return 255;
    }
    if (!list) {
        fputs ("Usage: genl [ OPTIONS ] OBJECT [help] }\n"
               "       ctrl  -s[tatistics] -d[etails] -r[aw] -V[ersion] -h[elp]\n", stderr);
        return 255;
    }
    const char *object = list->word->word;
    if (strcmp (object, "ctrl")) {
        fprintf (stderr, "Unknown genl \"%s\", hence option \"%s\" is unparsable\n", object,
                 object);
        return 255;
    }
    if (!(list = list->next)) { fputs ("wrong controller params\n", stderr); return 255; }
    const char *cmd = list->word->word;
    list = list->next;
    if (prefix (cmd, "list") || prefix (cmd, "show") || !strcmp (cmd, "ls"))
        return bgenl_ctrl_query (1, NULL, 0, 0);
    if (prefix (cmd, "monitor")) return bos_run_apart (list, monitor_main);
    if (prefix (cmd, "help")) {
        fputs ("Usage: ctrl <CMD>\n  list | monitor | get name NAME | get id ID | policy name NAME | policy id ID\n", stderr);
        return 255;
    }
    int mode = prefix (cmd, "policy") ? 2 : 0;
    if (!mode && !prefix (cmd, "get")) {
        fprintf (stderr, "ctrl command \"%s\" is unknown, try \"ctrl help\".\n", cmd);
        return 255;
    }
    if (!list || !list->next || list->next->next) {
        fputs ("Wrong number of params\n", stderr);
        return 255;
    }
    const char *kind = list->word->word, *value = list->next->word->word;
    if (prefix (kind, "name")) return bgenl_ctrl_query (mode, value, 0, 0);
    if (prefix (kind, "id")) {
        uint16_t id;
        if (bgenl_parse_family_id (value, &id) < 0) {
            fputs ("Illegal \"id\"\n", stderr);
            return 255;
        }
        return bgenl_ctrl_query (mode, NULL, 1, id);
    }
    fputs ("Wrong params\n", stderr);
    return 255;
}

char *genl_doc[] = {
    "Generic-netlink controller reader.",
    "",
    "    genl ctrl list",
    "    genl ctrl get name NAME",
    "    genl ctrl get id ID",
    "",
    "Read-only CTRL_CMD_GETFAMILY frontend used by /bash-os/genl.sh.",
    "    genl ctrl policy name NAME | policy id ID | monitor",
    (char *) NULL
};

struct builtin genl_struct = {
    "genl",
    genl_builtin,
    BUILTIN_ENABLED,
    genl_doc,
    "genl ctrl list|get name NAME|get id ID",
    0
};
