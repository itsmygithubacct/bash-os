/* SPDX-License-Identifier: MIT */
/* ethtool -- Linux Ethernet configuration and diagnostics.
   Generic netlink preserves the distinction between zero and an absent
   setting. Driver-specific operations also use the SIOCETHTOOL ABI. */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include <stdint.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/sockios.h>
#include <linux/ethtool.h>
#include <linux/ethtool_netlink.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define EQ(a,b) (strcmp((a),(b)) == 0)
#define MSG(x) ETHTOOL_MSG_##x

/* Linux 6.8 headers lack these ethtool netlink IDs. Use the wire
   values so the running kernel decides which requests it supports. */
enum {
    ETHNL_MSG_MODULE_FW_FLASH_ACT = 44, ETHNL_MSG_PHY_GET = 45,
    ETHNL_HEADER_PHY_INDEX = 4, ETHNL_TSINFO_HWTSTAMP_PROVIDER = 7,
    ETHNL_MODULE_FW_FLASH_FILE_NAME = 2, ETHNL_MODULE_FW_FLASH_PASSWORD = 3,
    ETHNL_PHY_INDEX = 2, ETHNL_PHY_DRVNAME = 3, ETHNL_PHY_NAME = 4
};

/* All state is private to bos_run_apart's child. */
static const char *dev, *option;
static int fd, json, legacy, statistics, phy_given;
static uint32_t phy;
static int wildcard, section, objects, multiline;
static const char *commands[] = {
    "-s|--change",
    "-a|--show-pause",
    "-A|--pause",
    "-c|--show-coalesce",
    "-C|--coalesce",
    "-g|--show-ring",
    "-G|--set-ring",
    "-k|--show-features|--show-offload",
    "-K|--features|--offload",
    "-i|--driver",
    "-d|--register-dump",
    "-e|--eeprom-dump",
    "-E|--change-eeprom",
    "-r|--negotiate",
    "-p|--identify",
    "-t|--test",
    "-S|--statistics",
    "--phy-statistics",
    "-n|-u|--show-nfc|--show-ntuple",
    "-N|-U|--config-nfc|--config-ntuple",
    "-T|--show-time-stamping",
    "--get-hwtimestamp-cfg",
    "--set-hwtimestamp-cfg",
    "-x|--show-rxfh-indir|--show-rxfh",
    "-X|--set-rxfh-indir|--rxfh",
    "-f|--flash",
    "-P|--show-permaddr",
    "-w|--get-dump",
    "-W|--set-dump",
    "-l|--show-channels",
    "-L|--set-channels",
    "--show-priv-flags",
    "--set-priv-flags",
    "-m|--dump-module-eeprom|--module-info",
    "--show-eee",
    "--set-eee",
    "--set-phy-tunable",
    "--get-phy-tunable",
    "--get-tunable",
    "--set-tunable",
    "--reset",
    "--show-fec",
    "--set-fec",
    "-Q|--per-queue",
    "--cable-test",
    "--cable-test-tdr",
    "--show-tunnels",
    "--show-module",
    "--set-module",
    "--get-plca-cfg",
    "--set-plca-cfg",
    "--get-plca-status",
    "--show-mm",
    "--set-mm",
    "--show-pse",
    "--set-pse",
    "--flash-module-firmware",
    "--show-phys",
    "-h|--help",
    "--version",
    "--monitor",
};

static void finish(int rc) __attribute__((noreturn));
static void finish(int rc)
{
    fflush(stdout);
    fflush(stderr);
    _exit(rc);
}

static void bad(const char *why)
{
    fputs("ethtool: bad command line argument(s)\n", stderr);
    if (why) fprintf(stderr, "%s\n", why);
    fputs("For more information run ethtool -h\n", stderr);
    finish(1);
}

static void invalid(const char *fmt, ...)
{
    if (legacy) bad(NULL);
    va_list ap;
    fprintf(stderr, "ethtool (%s): ", option);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    finish(1);
}

static int number(const char *s, uint32_t *v)
{
    char *end;
    if (!s || !*s || *s == '-') return 0;
    errno = 0;
    unsigned long n = strtoul(s, &end, 0);
    if (errno || *end || n > UINT32_MAX) return 0;
    *v = n;
    return 1;
}

static int index_of(const char *s, const char *list)
{
    for (int i = 0; list && *list; i++) {
        size_t n = strcspn(list, "|");
        if (strlen(s) == n && !strncmp(s, list, n)) return i;
        list += n;
        if (*list) list++;
    }
    return -1;
}

static void *space(size_t size)
{
    void *p = size <= 16*1024*1024 ? calloc(1, size) : NULL;
    if (!p) { errno = ENOMEM; perror("ethtool"); finish(1); }
    return p;
}

static int request(void *data)
{
    struct ifreq ifr = {0};
    if (strlen(dev) >= IFNAMSIZ) { errno = ENODEV; return -1; }
    strcpy(ifr.ifr_name, dev);
    ifr.ifr_data = data;
    return ioctl(fd, SIOCETHTOOL, &ifr);
}

static const char *on(int b) { return b ? "on" : "off"; }
static const char *yes(int b) { return b ? "yes" : "no"; }
static const char *boolean(int b) { return b ? "true" : "false"; }

static void quoted(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        if ((unsigned char)*s < 32) printf("\\u%04x", (unsigned char)*s);
        else putchar(*s);
    }
    putchar('"');
}

static void field(const char *key);

static void begin_json(void)
{
    if (wildcard) {
        if (section && objects) {
            field("ifname");
            quoted(dev);
            return;
        }
        if (multiline) putchar('\n');
        if (objects++) putchar(',');
    } else printf("[ ");
    printf("{\n        \"ifname\": ");
    quoted(dev);
}

static void field(const char *key)
{
    printf(",\n        ");
    quoted(key);
    printf(": ");
}

static void end_json(void)
{
    if (!wildcard) puts("\n    } ]");
    else if (!section) printf("\n    }");
}

static void heading(const char *name)
{
    if (json) begin_json();
    else printf("%s%s for %s:\n",wildcard && !section ? "\n" : "",name,dev);
}

static int nl_error(int err, int status)
{
    if (wildcard) return 0;
    if (err == ENODEV && !phy_given)
        fputs("netlink error: no device matches name (offset 24)\n", stderr);
    fprintf(stderr, "netlink error: %s\n", strerror(err));
    return status;
}

/* One request per exchange. Keep the reply alive until the next exchange. */
struct packet {
    struct nlmsghdr h;
    struct genlmsghdr gen;
    unsigned char data[32768];
};
static struct packet tx, reply;
static int nl = -1, family;
static struct nlattr *attrs[128];

static void start(int type, int cmd)
{
    memset(&tx, 0, sizeof(tx));
    tx.h.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    tx.h.nlmsg_type = type;
    tx.h.nlmsg_flags = NLM_F_REQUEST;
    tx.gen.cmd = cmd;
    tx.gen.version = 1;
}

static struct nlattr *add(int type, const void *p, size_t len)
{
    size_t n = NLA_HDRLEN + len;
    if (n > sizeof(tx.data) || tx.h.nlmsg_len + NLA_ALIGN(n) > sizeof(tx)) bad(NULL);
    struct nlattr *a = (void *)((char *)&tx + tx.h.nlmsg_len);
    a->nla_type = type;
    a->nla_len = n;
    if (len) memcpy((char *)a + NLA_HDRLEN, p, len);
    tx.h.nlmsg_len += NLA_ALIGN(n);
    return a;
}

static struct nlattr *nest(int type) { return add(type | NLA_F_NESTED, NULL, 0); }
static void close_nest(struct nlattr *a)
{
    a->nla_len = (char *)&tx + tx.h.nlmsg_len - (char *)a;
}

static void *payload(struct nlattr *a) { return (char *)a + NLA_HDRLEN; }

static uint32_t val(int i)
{
    uint32_t v = 0;
    if (attrs[i]) {
        size_t n = attrs[i]->nla_len - NLA_HDRLEN;
        if (n <= sizeof(v)) memcpy(&v, payload(attrs[i]), n);
    }
    return v;
}

static void parse_attrs(unsigned char *p, size_t len)
{
    memset(attrs, 0, sizeof(attrs));
    while (len >= NLA_HDRLEN) {
        struct nlattr *a = (void *)p;
        unsigned type = a->nla_type & NLA_TYPE_MASK;
        size_t n = NLA_ALIGN(a->nla_len);
        if (a->nla_len < NLA_HDRLEN || n > len) break;
        if (type < COUNT(attrs)) attrs[type] = a;
        p += n;
        len -= n;
    }
}

static int exchange(int set)
{
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    if (set) tx.h.nlmsg_flags |= NLM_F_ACK;
    if (sendto(nl, &tx, tx.h.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) < 0)
        return errno;
    ssize_t n = recv(nl, &reply, sizeof(reply), 0);
    if (n < 0) return errno;
    if (n < NLMSG_HDRLEN || reply.h.nlmsg_len > n) return EPROTO;
    size_t len = reply.h.nlmsg_len;
    if (reply.h.nlmsg_type == NLMSG_ERROR) {
        if (len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) return EPROTO;
        struct nlmsgerr *e = NLMSG_DATA(&reply.h);
        if (reply.h.nlmsg_flags & NLM_F_ACK_TLVS) {
            size_t skip = NLMSG_LENGTH(sizeof(*e));
            if (!(reply.h.nlmsg_flags & NLM_F_CAPPED))
                skip += NLMSG_ALIGN(e->msg.nlmsg_len) - NLMSG_HDRLEN;
            if (skip < len) {
                parse_attrs((unsigned char *)&reply + skip, len - skip);
                struct nlattr *a = attrs[NLMSGERR_ATTR_MSG];
                if (a && !wildcard && (e->error != -ENODEV || phy_given)) {
                    fprintf(stderr, "netlink error: %.*s", (int)(a->nla_len-NLA_HDRLEN), (char *)payload(a));
                    if (attrs[NLMSGERR_ATTR_OFFS]) fprintf(stderr, " (offset %u)", val(NLMSGERR_ATTR_OFFS));
                    fputc('\n', stderr);
                }
            }
        }
        return -e->error;
    }
    if (len < NLMSG_LENGTH(GENL_HDRLEN)) return EPROTO;
    parse_attrs(reply.data, len - NLMSG_LENGTH(GENL_HDRLEN));
    return 0;
}

static void prepare(int cmd)
{
    if (nl < 0) {
        int one = 1;
        nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
        if (nl < 0) { perror("netlink"); finish(1); }
        struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
        if (connect(nl,(void *)&kernel,sizeof(kernel))<0) { perror("netlink"); finish(1); }
        setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one));
        start(GENL_ID_CTRL, CTRL_CMD_GETFAMILY);
        add(CTRL_ATTR_FAMILY_NAME, "ethtool", sizeof("ethtool"));
        int err = exchange(0);
        if (err || !(family = val(CTRL_ATTR_FAMILY_ID))) finish(nl_error(err ?: ENOENT, 1));
    }
    start(family, cmd);
    struct nlattr *h = nest(cmd==MSG(STATS_GET) ? ETHTOOL_A_STATS_HEADER : 1);
    add(ETHTOOL_A_HEADER_DEV_NAME, dev, strlen(dev)+1);
    if (phy_given) add(ETHNL_HEADER_PHY_INDEX, &phy, sizeof(phy));
    if (statistics && cmd!=MSG(FEATURES_SET)) {
        uint32_t flags = ETHTOOL_FLAG_STATS;
        add(ETHTOOL_A_HEADER_FLAGS, &flags, sizeof(flags));
    }
    close_nest(h);
}

typedef char label[ETH_GSTRING_LEN + 1];

static label *strings(unsigned set, unsigned *count)
{
    struct ethtool_sset_info *info = space(sizeof(*info)+4);
    info->cmd = ETHTOOL_GSSET_INFO;
    info->sset_mask = 1ULL << set;
    *count = 0;
    if (request(info)) return NULL;
    unsigned n = info->sset_mask ? info->data[0] : 0;
    if (n > 65536) { errno = EOVERFLOW; return NULL; }
    label *names = space((n+1)*sizeof(label));
    if (!n) return names;
    struct ethtool_gstrings *s = space(sizeof(*s)+n*ETH_GSTRING_LEN);
    s->cmd = ETHTOOL_GSTRINGS;
    s->string_set = set;
    s->len = n;
    if (request(s)) return NULL;
    for (unsigned i=0; i<n; i++)
        memcpy(names[i], s->data + i*ETH_GSTRING_LEN, ETH_GSTRING_LEN);
    *count = n;
    return names;
}

static int driver(struct ethtool_drvinfo *d, int status)
{
    d->cmd = ETHTOOL_GDRVINFO;
    if (request(d)) { perror("Cannot get driver information"); return status; }
    return 0;
}

static int show_driver(void)
{
    struct ethtool_drvinfo d = {0};
    if (driver(&d, 71)) return 71;
    printf("driver: %.32s\nversion: %.32s\nfirmware-version: %.32s\n"
           "expansion-rom-version: %.32s\nbus-info: %.32s\n"
           "supports-statistics: %s\nsupports-test: %s\nsupports-eeprom-access: %s\n"
           "supports-register-dump: %s\nsupports-priv-flags: %s\n",
           d.driver, d.version, d.fw_version, d.erom_version, d.bus_info,
           yes(d.n_stats), yes(d.testinfo_len), yes(d.eedump_len),
           yes(d.regdump_len), yes(d.n_priv_flags));
    return 0;
}

static int permaddr(void)
{
    struct ethtool_perm_addr *p = space(sizeof(*p)+64);
    p->cmd = ETHTOOL_GPERMADDR;
    p->size = 64;
    if (request(p)) {
        perror(legacy ? "Cannot read permanent address" : "netlink error");
        return legacy ? 255 : 1;
    }
    int any = 0;
    for (unsigned i=0; i<p->size && i<64; i++) any |= p->data[i];
    if (wildcard && !any) return 0;
    if (wildcard) printf("Permanent address of %s: ",dev);
    else printf("Permanent address: ");
    if (!legacy && !any) printf("not set");
    else for (unsigned i=0; i<p->size && i<64; i++) printf("%s%02x", i ? ":" : "", p->data[i]);
    putchar('\n');
    return 0;
}

static void item(const char *title, const char *key, const char *value, int string)
{
    if (!json) printf("\t%s: %s\n", title, value);
    else {
        field(key);
        if (string) quoted(value);
        else fputs(value, stdout);
    }
}

static void modes(uint32_t *mask, unsigned words, label *names, unsigned count, int group)
{
    const char *title[] = {"Supported", "Advertised", "Link partner advertised"};
    const char *prefix[] = {"supported", "advertised", "link-partner-advertised"};
    char key[96], text[96];
    if (!group) {
        const char *ports[] = {"TP","AUI","MII","FIBRE","BNC","Backplane"};
        int bits[] = {7,8,9,10,11,16};
        if (json) { field("supported-ports"); printf("[ "); }
        else printf("\tSupported ports: [ ");
        int n=0;
        for (unsigned i=0; i<COUNT(bits); i++)
            if (*mask & (1U<<bits[i])) {
                if (json) { if (n) putchar(','); quoted(ports[i]); }
                else printf("%s%s", n ? " " : "", ports[i]);
                n++;
            }
        if (n || (!json && !legacy)) putchar(' ');
        printf(json ? "]" : "]\n");
    }
    snprintf(key,sizeof(key),"%s-link-modes",prefix[group]);
    if (json) { field(key); printf("[ "); }
    else printf("\t%s link modes:%s",title[group],group ? "  " : "   ");
    int printed=0;
    const char *prev = "";
    for (unsigned i=0; i<count && i<words*32; i++) {
        if (!(mask[i/32] & (1U<<(i%32))) || !strchr(names[i],'/')) continue;
        if (json) {
            if (printed) putchar(',');
            quoted(names[i]);
        } else {
            if (printed) {
                size_t n = strcspn(prev,"/");
                if (strncmp(prev,names[i],n) || names[i][n]!='/')
                    printf("\n\t%*s",group==2 ? 37 : 24,"");
                else if (!legacy) putchar(' ');
            }
            printf("%s%s",names[i],legacy ? " " : "");
        }
        prev = names[i];
        printed++;
    }
    if (json) printf(printed ? " ]" : "]");
    else puts(printed ? "" : "Not reported");
    const char *pause[] = {"No","Symmetric","Transmit-only","Symmetric Receive-only"};
    snprintf(text,sizeof(text),"%s pause frame use",title[group]);
    snprintf(key,sizeof(key),"%s-pause-frame-use",prefix[group]);
    item(text,key,pause[(*mask>>13)&3],1);
    snprintf(text,sizeof(text),"%s auto-negotiation",group ? title[group] : "Supports");
    snprintf(key,sizeof(key),"%s-auto-negotiation",group ? prefix[group] : "supports");
    int autoneg = !!(*mask & (1U<<6));
    item(text,key,json ? boolean(autoneg) : autoneg ? "Yes" : "No",0);
    snprintf(text,sizeof(text),"%s FEC modes",title[group]);
    snprintf(key,sizeof(key),"%s-fec-modes",prefix[group]);
    item(text,key,json ? "[ ]" : "Not reported",0);
}

static void wol_string(unsigned bits, char *buf)
{
    const char *flags = "pumbagsf";
    for (int i=0; i<8; i++) if (bits & (1U<<i)) *buf++ = flags[i];
    if (!bits) *buf++='d';
    *buf=0;
}

static const char *levels[] = {"drv","probe","link","timer","ifdown","ifup","rx_err",
    "tx_err","tx_queued","intr","tx_done","rx_status","pktdata","hw","wol"};

static void link_modes(struct ethtool_link_settings *s)
{
    unsigned words=s->link_mode_masks_nwords, n;
    label *names=strings(ETH_SS_LINK_MODES,&n);
    for (int g=0; g<3; g++) {
        uint32_t *mask=s->link_mode_masks+words*g;
        unsigned any=0;
        for (unsigned j=0; j<words; j++) any |= mask[j];
        if (g<2 || any) modes(mask,words,names,n,g);
    }
    char num[48];
    if (s->speed && s->speed!=UINT32_MAX) {
        snprintf(num,sizeof(num),"%u%s",s->speed,json ? "" : "Mb/s");
        item("Speed","speed",num,0);
    } else if (!json) puts("\tSpeed: Unknown!");
    if (s->duplex<=1) item("Duplex","duplex",s->duplex ? "Full" : "Half",1);
    else if (!json) printf("\tDuplex: Unknown! (%u)\n",s->duplex);
    if (!legacy) item("Auto-negotiation","auto-negotiation",json ? boolean(s->autoneg) : on(s->autoneg),0);
}

static void link_port(struct ethtool_link_settings *s)
{
    char num[48];
    const char *ports[]={"Twisted Pair","AUI","MII","FIBRE","BNC","Direct Attach Copper"};
    item("Port","port",s->port<COUNT(ports) ? ports[s->port] : s->port==PORT_NONE ? "None" : "Other",1);
    snprintf(num,sizeof(num),"%u",s->phy_address);
    item("PHYAD","phyad",num,0);
    item("Transceiver","transceiver",s->transceiver ? "external" : "internal",1);
    if (legacy) printf("\tAuto-negotiation: %s\n",on(s->autoneg));
    if (s->eth_tp_mdix) {
        int auto_mdix=s->eth_tp_mdix_ctrl==ETH_TP_MDI_AUTO;
        if (json) {
            field("mdi-x"); printf("%s",boolean(s->eth_tp_mdix==ETH_TP_MDI_X));
            field("mdi-x-forced"); printf("%s",boolean(!auto_mdix && s->eth_tp_mdix_ctrl));
            field("mdi-x-auto"); printf("%s",boolean(auto_mdix));
        } else printf("\tMDI-X: %s%s\n",on(s->eth_tp_mdix==ETH_TP_MDI_X),
                      auto_mdix ? " (auto)" : s->eth_tp_mdix_ctrl ? " (forced)" : "");
    }
}

/* Wildcard dumps visit all interfaces once for each message type. */
static int settings(void)
{
    int found=0;
    if (section<=2) {
        struct ethtool_link_settings *s = space(sizeof(*s)+3*128*4);
        s->cmd = ETHTOOL_GLINKSETTINGS;
        int rc = request(s);
        if (!rc && s->link_mode_masks_nwords < 0 && s->link_mode_masks_nwords > -128) {
            s->link_mode_masks_nwords = -s->link_mode_masks_nwords;
            rc = request(s);
        }
        if (rc && errno == ENODEV && !legacy) {
            /* Each netlink query reports its own failure. In particular
               the wake-on-LAN query checks privilege before lookup. */
            const int queries[]={MSG(LINKMODES_GET),MSG(LINKINFO_GET),MSG(WOL_GET),
                                 MSG(DEBUG_GET),MSG(LINKSTATE_GET),MSG(EEE_GET),MSG(FEC_GET)};
            for (unsigned i=0; i<COUNT(queries); i++) {
                prepare(queries[i]);
                int err=exchange(0);
                if (err) nl_error(err,1);
            }
            if (json) puts("[ {} ]");
            else puts("No data available");
            return 75;
        }
        if (!section) heading("Settings");
        if (!rc && s->link_mode_masks_nwords > 0) {
            found=1;
            if (section==1 || section==2) heading("Settings");
            if (section!=2) link_modes(s);
            if (section!=1) link_port(s);
        } else if (legacy && rc && errno!=EOPNOTSUPP) perror("Cannot get device settings");
    }
    if (!section || section==3) {
        struct ethtool_wolinfo w={.cmd=ETHTOOL_GWOL};
        if (!request(&w)) {
            if (section) heading("Settings");
            char flags[12];
            wol_string(w.supported,flags); item("Supports Wake-on","supports-wake-on",flags,1);
            wol_string(w.wolopts,flags); item("Wake-on","wake-on",flags,1);
            found=1;
        } else if (legacy && errno!=EOPNOTSUPP) perror("Cannot get wake-on-lan settings");
        else if (!legacy && errno==EPERM) nl_error(errno,1);
    }
    if (!section || section==4) {
        struct ethtool_value v={.cmd=ETHTOOL_GMSGLVL};
        if (!request(&v)) {
            found=1;
            if (section) heading("Settings");
            if (json) { field("current-message-level"); printf("%u",v.data); }
            else {
                printf("%sCurrent message level: 0x%08x (%u)\n",legacy ? "\t" : "        ",v.data,v.data);
                printf("%s",legacy ? "\t\t\t      " : "                              ");
                for (unsigned i=0; i<COUNT(levels); i++)
                    if (v.data & (1U<<i)) printf(" %s",levels[i]);
                putchar('\n');
            }
        } else if (legacy && errno!=EOPNOTSUPP) perror("Cannot get message level");
    }
    if (!section || section==5) {
        struct ethtool_value v={.cmd=ETHTOOL_GLINK};
        if (!request(&v)) {
            found=1;
            if (section) heading("Settings");
            item("Link detected","link-detected",json ? boolean(v.data) : yes(v.data),0);
        } else if (legacy && errno!=EOPNOTSUPP) perror("Cannot get link status");
    }
    if (section) return 0;
    if (json) end_json();
    else if (!found) puts("No data available");
    return found ? 0 : 75;
}

/* Display names and command-line aliases for groups of kernel features. */
static const struct { const char *shortname, *title, *kernel; } groups[] = {
    {"rx","rx-checksumming","rx-checksum"},
    {"tx","tx-checksumming","tx-checksum-"},
    {"sg","scatter-gather","tx-scatter-gather"},
    {"tso","tcp-segmentation-offload","tx-tcp"},
    {"ufo","udp-fragmentation-offload","tx-udp-fragmentation"},
    {"gso","generic-segmentation-offload","tx-generic-segmentation"},
    {"gro","generic-receive-offload","rx-gro"},
    {"lro","large-receive-offload","rx-lro"},
    {"rxvlan","rx-vlan-offload","rx-vlan-hw-parse"},
    {"txvlan","tx-vlan-offload","tx-vlan-hw-insert"},
    {"ntuple","ntuple-filters","rx-ntuple-filter"},
    {"rxhash","receive-hashing","rx-hashing"}
};

static int group_of(const char *name)
{
    for (unsigned g=0; g<COUNT(groups); g++) {
        const char *k=groups[g].kernel;
        if (g>=1 && g<=3 ? !strncmp(name,k,strlen(k)) : EQ(name,k)) return g;
    }
    return COUNT(groups);
}

struct feature { int active, fixed, wanted; };

static struct feature *read_features(unsigned n)
{
    unsigned blocks=(n+31)/32;
    struct ethtool_gfeatures *f=space(sizeof(*f)+blocks*sizeof(f->features[0]));
    f->cmd=ETHTOOL_GFEATURES;
    f->size=blocks;
    if (request(f)) { perror("Cannot get device features"); finish(1); }
    struct feature *features=space((n+1)*sizeof(*features));
    for (unsigned i=0; i<n; i++) {
        struct ethtool_get_features_block b=f->features[i/32];
        unsigned bit=1U<<(i%32);
        features[i]=(struct feature){!!(b.active&bit), !(b.available & ~b.never_changed & bit), !!(b.requested&bit)};
    }
    return features;
}

static void show_feature(const char *name, struct feature f, int sub)
{
    if (json) {
        field(name);
        printf("{\n            \"active\": %s,\n            \"fixed\": %s,\n"
               "            \"requested\": %s\n        }",boolean(f.active),
               f.fixed<0 ? "null" : boolean(f.fixed),f.fixed<0 ? "null" : boolean(f.wanted));
    } else {
        printf("%s%s: %s",sub ? "\t" : "",name,on(f.active));
        if (f.fixed>0) printf(" [fixed]");
        else if (!f.fixed && f.wanted!=f.active) printf(" [requested %s]",on(f.wanted));
        putchar('\n');
    }
}

static void named_bit(const char *name, int enabled)
{
    struct nlattr *bit=nest(ETHTOOL_A_BITSET_BITS_BIT);
    add(ETHTOOL_A_BITSET_BIT_NAME,name,strlen(name)+1);
    if (enabled) add(ETHTOOL_A_BITSET_BIT_VALUE,NULL,0);
    close_nest(bit);
}

static int old_flags(char **args, label *names, unsigned n)
{
    if (!*args) { puts("no features changed"); return 0; }
    if (!names) { perror("Cannot get device feature names"); return 1; }
    struct feature *f=read_features(n);
    unsigned blocks=(n+31)/32;
    struct ethtool_sfeatures *s=space(sizeof(*s)+blocks*sizeof(s->features[0]));
    s->cmd=ETHTOOL_SFEATURES;
    s->size=blocks;
    int applied=0, rejected=0;
    for (; *args; args+=2) {
        if (!args[1] || index_of(args[1],"off|on")<0) bad(NULL);
        int group=-1,matched=0,possible=0,value=EQ(args[1],"on");
        for (unsigned g=0; g<COUNT(groups); g++)
            if (EQ(groups[g].shortname,*args)) group=g;
        for (unsigned i=0; i<n; i++) if (EQ(*args,names[i]) || group_of(names[i])==group) {
            matched++;
            if (f[i].fixed) continue;
            possible++;
            uint32_t bit=1U<<(i%32);
            s->features[i/32].valid|=bit;
            if (value) s->features[i/32].requested|=bit;
            else s->features[i/32].requested&=~bit;
        }
        if (!matched) bad(NULL);
        if (!possible) {
            fprintf(stderr,"Cannot change %s\n",group<0 ? *args : groups[group].title);
            rejected++;
        } else applied++;
    }
    if (!applied && rejected) { fputs("Could not change any device features\n",stderr); return 1; }
    if (request(s)<0) { perror("Cannot set device feature settings"); return 1; }
    return 0;
}

static int change_flags(int priv, char **args, label *names, unsigned n)
{
    int *asked=space((n+1)*sizeof(*asked));
    if (!priv && !*args) { fputs("Could not change any device features\n",stderr); return 1; }
    prepare(priv ? MSG(PRIVFLAGS_SET) : MSG(FEATURES_SET));
    if (!priv) {
        /* Feature change replies use compact bitsets. */
        struct nlattr *h=(void *)tx.data;
        uint32_t flags=ETHTOOL_FLAG_COMPACT_BITSETS | ETHTOOL_FLAG_OMIT_REPLY;
        add(ETHTOOL_A_HEADER_FLAGS,&flags,4);
        close_nest(h);
    }
    struct nlattr *set=nest(priv ? ETHTOOL_A_PRIVFLAGS_FLAGS : ETHTOOL_A_FEATURES_WANTED);
    struct nlattr *bits=nest(ETHTOOL_A_BITSET_BITS);
    for (; *args; args+=2) {
        if (!args[1] || index_of(args[1],"off|on")<0)
            invalid("flag '%s' for parameter '(null)' is not followed by 'on' or 'off'",
                    args[1] ?: (priv ? args[0] : "(null)"));
        int value=EQ(args[1],"on"), matched=0, group=-1;
        if (!priv)
            for (unsigned g=0; g<COUNT(groups); g++)
                if (EQ(groups[g].shortname,*args)) group=g;
        for (unsigned i=0; i<n; i++)
            if (EQ(names[i],*args) || group_of(names[i])==group) {
                asked[i]=value+1;
                named_bit(names[i],value);
                matched++;
            }
        if (!matched) named_bit(*args,value);
    }
    close_nest(bits);
    close_nest(set);
    struct feature *old=priv || !n ? NULL : read_features(n);
    int err=exchange(1);
    if (err) return nl_error(err,priv ? 1 : 92);
    if (priv || !n) return 0;
    struct feature *now=read_features(n);
    int changes=0, failures=0;
    for (unsigned i=0; i<n; i++) {
        int changed=now[i].active!=old[i].active;
        changes+=changed;
        if (asked[i] ? asked[i]-1!=now[i].active : changed) {
            if (!failures++) puts("Actual changes:");
            printf("%s: %s",names[i],on(now[i].active));
            if (asked[i]) printf(" [requested %s]",on(asked[i]-1));
            putchar('\n');
        }
    }
    if (failures && !changes) { fputs("Could not change any device features\n",stderr); return 1; }
    return 0;
}

static int features(int priv, int set, char **args)
{
    unsigned n;
    label *names=strings(priv ? ETH_SS_PRIV_FLAGS : ETH_SS_FEATURES,&n);
    if (legacy && set && !priv) return old_flags(args,names,n);
    if (set) return change_flags(priv,args,names,n);
    if (!names || !n) {
        if (legacy && priv && names) { fputs("No private flags defined\n",stderr); return 1; }
        int err=names ? EOPNOTSUPP : errno;
        if (legacy) { errno=err; perror("Cannot get device feature names"); }
        else nl_error(err,1);
        if (json && !wildcard) puts("[ ]");
        return 1;
    }
    if (priv) {
        struct ethtool_value v={.cmd=ETHTOOL_GPFLAGS};
        if (request(&v)) return nl_error(errno,1);
        heading("Private flags");
        for (unsigned i=0; i<n && i<32; i++) printf("%s: %s\n",names[i],on(v.data & (1U<<i)));
        return 0;
    }
    struct feature *f=read_features(n);
    heading("Features");
    for (unsigned g=0; g<=COUNT(groups); g++) {
        int aggregate=g>=1 && g<=3;
        if (aggregate) {
            struct feature summary={.fixed=-1};
            for (unsigned i=0; i<n; i++) if (group_of(names[i])==(int)g) summary.active |= f[i].active;
            show_feature(groups[g].title,summary,0);
        }
        for (unsigned i=0; i<n; i++)
            if (*names[i] && group_of(names[i])==(int)g)
                show_feature(aggregate || g==COUNT(groups) ? names[i] : groups[g].title,f[i],aggregate);
    }
    if (json) end_json();
    return 0;
}

static int counters(int physical)
{
    unsigned n;
    label *names=strings(physical ? ETH_SS_PHY_STATS : ETH_SS_STATS,&n);
    if (!names && errno!=EOPNOTSUPP) { perror("Cannot get stats strings information"); return 96; }
    if (!n) { fputs("no stats available\n",stderr); return 94; }
    struct ethtool_stats *s=space(sizeof(*s)+n*sizeof(*s->data));
    s->cmd=physical ? ETHTOOL_GPHYSTATS : ETHTOOL_GSTATS;
    s->n_stats=n;
    if (request(s)) { perror("Cannot get stats information"); return 97; }
    puts(physical ? "PHY statistics:" : "NIC statistics:");
    for (unsigned i=0; i<n; i++) printf("     %s: %llu\n",names[i],(unsigned long long)s->data[i]);
    return 0;
}

/* Indices follow the UAPI attribute numbers. */
static const char *ring[] = {NULL,NULL,"rx-max","rx-mini-max","rx-jumbo-max","tx-max",
    "rx","rx-mini","rx-jumbo","tx","rx-buf-len","tcp-data-split","cqe-size","tx-push",
    "rx-push","tx-push-buf-len","tx-push-buf-len-max",NULL};
static const char *channel[] = {NULL,NULL,"rx-max","tx-max","other-max","combined-max",
    "rx","tx","other","combined",NULL};
static const char *pause_opt[] = {NULL,NULL,"autoneg","rx","tx",NULL};
static const char *coal[] = {NULL,NULL,"rx-usecs","rx-frames","rx-usecs-irq","rx-frames-irq",
    "tx-usecs","tx-frames","tx-usecs-irq","tx-frames-irq","stats-block-usecs",
    "adaptive-rx","adaptive-tx","pkt-rate-low","rx-usecs-low","rx-frames-low",
    "tx-usecs-low","tx-frames-low","pkt-rate-high","rx-usecs-high","rx-frames-high",
    "tx-usecs-high","tx-frames-high","sample-interval","cqe-mode-tx","cqe-mode-rx",
    "tx-aggr-max-bytes","tx-aggr-max-frames","tx-aggr-time-usecs",NULL};

static int is_flag(const char **table,int i)
{
    return table==pause_opt || (table==coal && (i==11 || i==12 || i==24 || i==25))
        || (table==ring && (i==13 || i==14));
}

static uint32_t parameter(char **args, const char *choices)
{
    uint32_t v;
    if (!args[1]) invalid("no value for parameter '%s'",*args);
    if (choices) {
        int i=index_of(args[1],choices);
        if (i>=0) return i;
    } else if (number(args[1],&v)) return v;
    invalid("invalid value '%s' for parameter '%s'",args[1],*args);
    return 0;
}

static void put_number(int i, uint32_t v, int small)
{
    uint8_t b=v;
    if (small) add(i,&b,1);
    else add(i,&v,4);
}

/* In ioctl mode the entire settings structure is replaced. Preserve every
   field the caller did not specify, including zero-valued fields. */
static int old_params(const char **table, char **args)
{
    int r=table==ring, c=table==channel, p=table==pause_opt;
    int first=r || c ? 6 : 2, last=r || c ? 9 : p ? 4 : 23;
    uint32_t values[24]={0}, seen=0;
    for (; *args; args+=2) {
        int i=first;
        while (i<=last && !EQ(*args,table[i])) i++;
        if (i>last) bad(NULL);
        values[i]=parameter(args,is_flag(table,i) ? "off|on" : NULL);
        seen|=1U<<i;
    }
    uint32_t data[64]={r ? ETHTOOL_GRINGPARAM : c ? ETHTOOL_GCHANNELS :
                       p ? ETHTOOL_GPAUSEPARAM : ETHTOOL_GCOALESCE};
    if (request(data)) {
        perror(r ? "Cannot get device ring settings" : c ? "Cannot get device channel parameters" :
               p ? "Cannot get device pause settings" : "Cannot get device coalesce settings");
        return c ? 1 : p ? 77 : 76;
    }
    int changed=0;
    for (int i=first; i<=last; i++) if (seen&(1U<<i)) {
        if (data[i-1]==values[i]) fprintf(stderr,"%s unmodified, ignoring\n",table[i]);
        else { data[i-1]=values[i]; changed++; }
    }
    if (!changed) {
        if (c) {
            fprintf(stderr,"no channel parameters changed.\ncurrent values: rx %u tx %u other %u combined %u\n",
                    data[5],data[6],data[7],data[8]);
            return 0;
        }
        fprintf(stderr,"no %s parameters changed, aborting\n",r ? "ring" : p ? "pause" : "coalesce");
        return p ? 78 : 80;
    }
    data[0]=r ? ETHTOOL_SRINGPARAM : c ? ETHTOOL_SCHANNELS :
            p ? ETHTOOL_SPAUSEPARAM : ETHTOOL_SCOALESCE;
    if (request(data)) {
        perror(r ? "Cannot set device ring parameters" : c ? "Cannot set device channel parameters" :
               p ? "Cannot set device pause parameters" : "Cannot set device coalesce parameters");
        return c ? 1 : p ? 79 : 81;
    }
    return 0;
}

static int set_params(int cmd, const char **table, char **args, int status)
{
    if (legacy) return old_params(table,args);
    prepare(cmd);
    unsigned seen=0;
    for (; *args; args+=2) {
        int i=(table==ring || table==channel) ? 6 : 2;
        while (table[i] && !EQ(*args,table[i])) i++;
        if (!table[i] || (table==ring && i==16)) invalid("unknown parameter '%s'",*args);
        if (seen & (1U<<i)) invalid("duplicate parameter '%s'",*args);
        seen |= 1U<<i;
        const char *choices=is_flag(table,i) ? "off|on" : table==ring && i==11 ? "auto|off|on" : NULL;
        put_number(i,parameter(args,choices),!!choices);
    }
    int err=exchange(1);
    return err ? nl_error(err,status) : 0;
}

static uint32_t old_values[32];
static uint32_t setting(int i) { return legacy ? old_values[i] : val(i); }
static const char *toggle(int i) { return legacy || attrs[i] ? on(setting(i)) : "n/a"; }
static void line(const char *name, int i)
{
    printf("%s",name);
    if (legacy || attrs[i]) printf("%u\n",setting(i));
    else puts("n/a");
}

static void show_pause(void)
{
    int rx=setting(3),tx_enabled=setting(4);
    if (!json) printf("Autonegotiate:\t%s\nRX:\t\t%s\nTX:\t\t%s\n",toggle(2),on(rx),on(tx_enabled));
    struct ethtool_cmd link={.cmd=ETHTOOL_GSET};
    if (setting(2) && !request(&link) && link.lp_advertising) {
        unsigned a=link.advertising,b=link.lp_advertising;
        rx=tx_enabled=!!(a&b&ADVERTISED_Pause);
        if (!rx && (a&b&ADVERTISED_Asym_Pause)) {
            rx=!!(a&ADVERTISED_Pause);
            tx_enabled=!!(b&ADVERTISED_Pause);
        }
        if (json) {
            field("negotiated");
            printf("{\n            \"rx\": %s,\n            \"tx\": %s\n        }",boolean(rx),boolean(tx_enabled));
        } else {
            const char *sep=legacy ? "\t" : " ";
            printf("RX negotiated:%s%s\nTX negotiated:%s%s\n",sep,on(rx),sep,on(tx_enabled));
        }
    }
    if (statistics && json) { field("statistics"); printf("{}"); }
    if (!json && !wildcard) putchar('\n');
}

static void show_coalesce(void)
{
    printf("Adaptive RX: %s  TX: %s\n",toggle(11),toggle(12));
    int order[]={10,23,13,18,2,3,4,5,6,7,8,9,14,15,16,17,19,20,21,22,26,27,28};
    for (unsigned j=0; j<COUNT(order); j++) {
        int i=order[j];
        if (j==20) {
            if (legacy) break;
            printf("\nCQE mode RX: %s  TX: %s\n",toggle(25),toggle(24));
        }
        if (j && j%4==0) putchar('\n');
        const char *name=coal[i];
        if (!legacy && (i==15 || i==17 || i==20 || i==22)) {
            printf("%.8s%s",name,name+9);
        } else printf("%s",name);
        line(legacy ? ": " : i==13 || i==18 ? ":\t\t" : ":\t",i);
    }
    putchar('\n');
}

static int show_params(int cmd, const char **table)
{
    int r=table==ring, c=table==channel, p=table==pause_opt;
    const char *title=r ? "Ring" : c ? "Channel" : p ? "Pause" : "Coalesce";
    if (legacy) {
        printf("%s parameters for %s:\n",title,dev);
        uint32_t data[64]={r ? ETHTOOL_GRINGPARAM : c ? ETHTOOL_GCHANNELS : p ? ETHTOOL_GPAUSEPARAM : ETHTOOL_GCOALESCE};
        if (request(data)) {
            perror(r ? "Cannot get device ring settings" : c ? "Cannot get device channel parameters" :
                   p ? "Cannot get device pause settings" : "Cannot get device coalesce settings");
            return c ? 1 : table==coal ? 82 : 76;
        }
        memcpy(old_values+2,data+1,30*sizeof(uint32_t));
    } else {
        prepare(cmd);
        int err=exchange(0);
        if (err) {
            if (json && !wildcard) puts("[ ]");
            return nl_error(err,1);
        }
        if (!json) printf("%s%s parameters for %s:\n",wildcard ? "\n" : "",title,dev);
    }
    if (json) {
        begin_json();
        for (int j=2; table[j]; j++) {
            int i=table==coal && j<13 ? (j<=3 ? j+9 : j-2) : j;
            if (!attrs[i]) continue;
            field(p && i==2 ? "autonegotiate" : table[i]);
            if (is_flag(table,i)) printf("%s",boolean(val(i)));
            else printf("%u",val(i));
        }
        if (p) show_pause();
        end_json();
    } else if (p) show_pause();
    else if (table==coal) show_coalesce();
    else {
        for (int i=2; i<=6; i+=4) {
            puts(i==2 ? "Pre-set maximums:" : "Current hardware settings:");
            line(r && !legacy ? "RX:\t\t\t" : "RX:\t\t",i);
            line(c ? "TX:\t\t" : legacy ? "RX Mini:\t" : "RX Mini:\t\t",i+1);
            line(c ? "Other:\t\t" : legacy ? "RX Jumbo:\t" : "RX Jumbo:\t\t",i+2);
            line(c ? "Combined:\t" : legacy ? "TX:\t\t" : "TX:\t\t\t",i+3);
            if (r && !legacy) {
                if (i==6) {
                    line("RX Buf Len:\t\t",10);
                    line("CQE Size:\t\t",12);
                    printf("TX Push:\t\t%s\nRX Push:\t\t%s\n",toggle(13),toggle(14));
                }
                line("TX push buff len:\t",i==2 ? 16 : 15);
                if (i==6) printf("TCP data split:\t\t%s\n",attrs[11] ? val(11)==2 ? "on" : val(11) ? "off" : "auto" : "n/a");
            }
        }
        if (legacy) putchar('\n');
    }
    return 0;
}

static void stamp_bits(const char *title, unsigned mask, unsigned set)
{
    static const char *caps[]={"hardware-transmit","software-transmit","hardware-receive",
        "software-receive","software-system-clock","hardware-system-clock","hardware-raw-clock"};
    static const char *tx_modes[]={"off","on","onestep-sync","onestep-p2p"};
    static const char *filters[]={"none","all","some","ptpv1-l4-event","ptpv1-l4-sync",
        "ptpv1-l4-delay-req","ptpv2-l4-event","ptpv2-l4-sync","ptpv2-l4-delay-req",
        "ptpv2-l2-event","ptpv2-l2-sync","ptpv2-l2-delay-req","ptpv2-event","ptpv2-sync",
        "ptpv2-delay-req","ntp-all"};
    const char **names=set==ETH_SS_SOF_TIMESTAMPING ? caps : set==ETH_SS_TS_TX_TYPES ? tx_modes : filters;
    unsigned count=names==caps ? COUNT(caps) : names==tx_modes ? COUNT(tx_modes) : COUNT(filters);
    printf("%s:%s\n",title,mask ? "" : " none");
    for (unsigned i=0; i<count && i<32; i++) if (mask&(1U<<i)) {
        if (!legacy) printf("\t%s\n",names[i]);
        else {
            static const char *sof[]={"TX_HARDWARE","TX_SOFTWARE","RX_HARDWARE","RX_SOFTWARE","SOFTWARE","SYS_HARDWARE","RAW_HARDWARE"};
            char macro[64], *q=macro;
            for (const char *p=names[i]; *p; p++) {
                if (*p=='v' && p>names[i] && p[-1]=='p') *q++='_';
                *q++=*p=='-' ? '_' : *p>='a' && *p<='z' ? *p-32 : *p;
            }
            *q=0;
            printf("\t%-21s (%s%s)\n",names[i],set==ETH_SS_SOF_TIMESTAMPING ? "SOF_TIMESTAMPING_" :
                   set==ETH_SS_TS_TX_TYPES ? "HWTSTAMP_TX_" : "HWTSTAMP_FILTER_",
                   set==ETH_SS_SOF_TIMESTAMPING && i<COUNT(sof) ? sof[i] : macro);
        }
    }
}

static int stamps(void)
{
    struct ethtool_ts_info info={.cmd=ETHTOOL_GET_TS_INFO};
    if (request(&info)) {
        if (!legacy) return nl_error(errno,1);
        perror("Cannot get device time stamping settings");
        printf("Time stamping parameters for %s:\n",dev);
        return 255;
    }
    heading("Time stamping parameters");
    stamp_bits("Capabilities",info.so_timestamping,ETH_SS_SOF_TIMESTAMPING);
    if (info.phc_index<0) puts("PTP Hardware Clock: none");
    else printf("PTP Hardware Clock: %d\n",info.phc_index);
    stamp_bits("Hardware Transmit Timestamp Modes",info.tx_types,ETH_SS_TS_TX_TYPES);
    stamp_bits("Hardware Receive Filter Modes",info.rx_filters,ETH_SS_TS_RX_FILTERS);
    return 0;
}

static int dump(int regs, char **args)
{
    uint32_t off=0,len=UINT32_MAX;
    int raw=0,hex=0;
    for (; *args; args+=2) {
        if (!args[1]) bad(NULL);
        if (EQ(*args,"raw")) raw=index_of(args[1],"off|on");
        else if (regs && EQ(*args,"hex")) hex=index_of(args[1],"off|on");
        else if (!regs && EQ(*args,"offset") && number(args[1],&off)) continue;
        else if (!regs && EQ(*args,"length") && number(args[1],&len)) continue;
        else bad(NULL);
        if (raw<0 || hex<0 || (raw && hex)) bad(NULL);
    }
    struct ethtool_drvinfo d={0};
    if (driver(&d,regs ? 72 : 74)) return regs ? 72 : 74;
    unsigned char *data;
    if (regs) {
        len=d.regdump_len;
        struct ethtool_regs *r=space(sizeof(*r)+(size_t)len);
        r->cmd=ETHTOOL_GREGS;
        r->len=len;
        if (request(r)) { perror("Cannot get register dump"); return 74; }
        if (r->len<len) len=r->len;
        data=r->data;
    } else {
        if (off>d.eedump_len) { errno=ENOMEM; perror("Cannot allocate memory for EEPROM data"); return 75; }
        if (len>d.eedump_len-off) len=d.eedump_len-off;
        struct ethtool_eeprom *e=space(sizeof(*e)+(size_t)len);
        e->cmd=ETHTOOL_GEEPROM;
        e->offset=off;
        e->len=len;
        if (request(e)) { perror("Cannot get EEPROM data"); return 74; }
        if (e->len<len) len=e->len;
        data=e->data;
    }
    if (raw) return fwrite(data,1,len,stdout)!=len;
    puts("Offset\t\tValues\n------\t\t------");
    for (unsigned i=0; i<len; i++) {
        if (!(i%16)) printf("0x%04x:\t\t",off+i);
        printf("%02x ",data[i]);
        if (i%16==15 || i+1==len) putchar('\n');
    }
    return 0;
}

static int rx_info(char **args)
{
    struct ethtool_rxnfc r={.cmd=ETHTOOL_GRXRINGS};
    if (!*args) {
        if (request(&r)) perror("Cannot get RX rings");
        else printf("%llu RX rings available\n",(unsigned long long)r.data);
        r.cmd=ETHTOOL_GRXCLSRLCNT;
        if (request(&r)) {
            perror("rxclass: Cannot get RX class rule count");
            fputs("RX classification rule retrieval failed\n",stderr);
            return 1;
        }
        printf("Total %u rules\n\n",r.rule_cnt);
        return 0;
    }
    if (!args[1] || args[2]) bad(NULL);
    if (EQ(*args,"rule")) {
        r.cmd=ETHTOOL_GRXCLSRULE;
        if (!number(args[1],&r.fs.location)) bad(NULL);
        if (request(&r)) {
            perror("rxclass: Cannot get RX class rule");
            fputs("Cannot get RX classification rule\n",stderr);
            return 1;
        }
        printf("Filter: %u\n",r.fs.location);
        return 0;
    }
    if (!EQ(*args,"rx-flow-hash")) bad(NULL);
    int i=index_of(args[1],"tcp4|udp4|sctp4|ah4|esp4|tcp6|udp6|sctp6|ah6|esp6");
    if (i<0) bad(NULL);
    unsigned flows[]={TCP_V4_FLOW,UDP_V4_FLOW,SCTP_V4_FLOW,AH_V4_FLOW,ESP_V4_FLOW,
                      TCP_V6_FLOW,UDP_V6_FLOW,SCTP_V6_FLOW,AH_V6_FLOW,ESP_V6_FLOW};
    const char *proto[]={"TCP","UDP","SCTP","AH","ESP"};
    r.cmd=ETHTOOL_GRXFH;
    r.flow_type=flows[i];
    if (request(&r)) { perror("Cannot get RX network flow hashing options"); return 1; }
    printf("%s over IPV%d flows use these fields for computing Hash flow key:\n",proto[i%5],i<5 ? 4 : 6);
    if (!r.data) { puts("None"); return 0; }
    if (r.data&RXH_IP_SRC) puts("IP SA");
    if (r.data&RXH_IP_DST) puts("IP DA");
    if (r.data&RXH_L4_B_0_1) puts("L4 bytes 0 & 1 [TCP/UDP src port]");
    if (r.data&RXH_L4_B_2_3) puts("L4 bytes 2 & 3 [TCP/UDP dst port]");
    putchar('\n');
    return 0;
}

static void bitmask(int type, uint32_t value, uint32_t mask, unsigned width)
{
    struct nlattr *set=nest(type);
    put_number(ETHTOOL_A_BITSET_SIZE,width,0);
    add(ETHTOOL_A_BITSET_VALUE,&value,4);
    if (mask==UINT32_MAX) add(ETHTOOL_A_BITSET_NOMASK,NULL,0);
    else add(ETHTOOL_A_BITSET_MASK,&mask,4);
    close_nest(set);
}

/* Repeated nested attributes need iteration, rather than the single-value
   lookup used by settings queries. */
static struct nlattr *next_attr(unsigned char **cursor, size_t *remaining)
{
    if (*remaining<NLA_HDRLEN) return NULL;
    struct nlattr *a=(void *)*cursor;
    size_t n=NLA_ALIGN(a->nla_len);
    if (a->nla_len<NLA_HDRLEN || n>*remaining) return NULL;
    *cursor+=n;
    *remaining-=n;
    return a;
}

static void stat_group(struct nlattr *group)
{
    const char *names[]={"eth-phy","eth-mac","eth-ctrl","rmon"};
    size_t len=group->nla_len-NLA_HDRLEN;
    unsigned char *p=payload(group);
    parse_attrs(p,len);
    unsigned id=val(ETHTOOL_A_STATS_GRP_ID), ss=val(ETHTOOL_A_STATS_GRP_SS_ID);
    if (id>=COUNT(names)) return;
    if (json) { field(names[id]); printf("{"); }
    int printed=0;
    unsigned count=0;
    label *labels=NULL;
    struct nlattr *a;
    while ((a=next_attr(&p,&len))) {
        if ((a->nla_type&NLA_TYPE_MASK)!=ETHTOOL_A_STATS_GRP_STAT) continue;
        size_t bytes=a->nla_len-NLA_HDRLEN;
        unsigned char *data=payload(a);
        struct nlattr *counter=next_attr(&data,&bytes);
        if (!counter || counter->nla_len!=NLA_HDRLEN+8) continue;
        unsigned index=counter->nla_type&NLA_TYPE_MASK;
        if (!labels && ss<64) labels=strings(ss,&count);
        char fallback[32];
        snprintf(fallback,sizeof(fallback),"%u",index);
        const char *key=index<count ? labels[index] : fallback;
        unsigned long long v;
        memcpy(&v,payload(counter),8);
        if (json) {
            printf("%s\n            ",printed++ ? "," : "");
            quoted(key);
            printf(": %llu",v);
        } else printf("     %s-%s: %llu\n",names[id],key,v);
    }
    if (json) printf(printed ? "\n        }" : "}");
}

static int standard_stats(char **args)
{
    prepare(MSG(STATS_GET));
    if (EQ(*args,"--all-groups") && !args[1])
        bitmask(ETHTOOL_A_STATS_GROUPS,15,UINT32_MAX,4);
    else if (EQ(*args,"--groups")) {
        if (!args[1]) invalid("no value for parameter '%s'",*args);
        struct nlattr *set=nest(ETHTOOL_A_STATS_GROUPS);
        add(ETHTOOL_A_BITSET_NOMASK,NULL,0);
        struct nlattr *bits=nest(ETHTOOL_A_BITSET_BITS);
        while (*++args) named_bit(*args,0);
        close_nest(bits);
        close_nest(set);
    } else invalid("unknown parameter '%s'",*args);
    int err=exchange(0);
    if (err) {
        if (json) puts("[ ]");
        return nl_error(err,1);
    }
    heading("Standard stats");
    size_t len=reply.h.nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN);
    unsigned char *p=reply.data;
    struct nlattr *a;
    while ((a=next_attr(&p,&len)))
        if ((a->nla_type&NLA_TYPE_MASK)==ETHTOOL_A_STATS_GRP) stat_group(a);
    if (json) end_json();
    return 0;
}

static int change_link(char **args);
static int other(const char *cmd, char **args);

static int run(const char *cmd,char **args)
{
    if (!*cmd) { if (legacy && *args) bad(NULL); return settings(); }
    if (*args && index_of(cmd,"-g|-k|-c|-l|--show-priv-flags|--show-eee|--show-fec|--show-tunnels|--show-module|--show-mm|--show-phys|--get-plca-cfg|--get-plca-status")>=0) {
        if (legacy) bad(NULL);
        fprintf(stderr,"ethtool: unexpected parameter '%s'\n",*args);
        return 1;
    }
    if (EQ(cmd,"-i")) { if (*args) bad(NULL); return show_driver(); }
    if (EQ(cmd,"-P")) return permaddr();
    if (EQ(cmd,"-s")) return change_link(args);
    if (EQ(cmd,"-k") || EQ(cmd,"-K")) return features(0,EQ(cmd,"-K"),args);
    if (EQ(cmd,"--show-priv-flags") || EQ(cmd,"--set-priv-flags"))
        return features(1,EQ(cmd,"--set-priv-flags"),args);
    if (EQ(cmd,"--phy-statistics") && *args) bad(NULL);
    if (EQ(cmd,"-S") && *args) { if (legacy) bad(NULL); return standard_stats(args); }
    if (EQ(cmd,"-S") || EQ(cmd,"--phy-statistics")) return counters(!EQ(cmd,"-S"));
    if (EQ(cmd,"-T") || EQ(cmd,"-a")) {
        if (*args && EQ(cmd,"-a") && EQ(*args,"--src")) {
            uint32_t src=parameter(args,"aggregate|emac|pmac");
            if (args[2]) invalid("unknown parameter '%s'",args[2]);
            prepare(MSG(PAUSE_GET));
            put_number(ETHTOOL_A_PAUSE_STATS_SRC,src,0);
            int err=exchange(0);
            if (err) return nl_error(err,1);
        } else if (*args && EQ(cmd,"-T")) {
            prepare(MSG(TSINFO_GET));
            struct nlattr *provider=nest(ETHNL_TSINFO_HWTSTAMP_PROVIDER);
            for (; *args; args+=2) {
                if (EQ(*args,"index")) put_number(1,parameter(args,NULL),0);
                else if (EQ(*args,"qualifier")) {
                    if (!args[1] || index_of(args[1],"precise|approx")<0) return 1;
                    put_number(2,EQ(args[1],"approx"),0);
                } else invalid("unknown parameter '%s'",*args);
            }
            close_nest(provider);
            int err=exchange(0);
            if (err) return nl_error(err,1);
        } else if (*args) invalid("unknown parameter '%s'",*args);
        return EQ(cmd,"-T") ? stamps() : show_params(MSG(PAUSE_GET),pause_opt);
    }
    if (EQ(cmd,"-g")) return show_params(MSG(RINGS_GET),ring);
    if (EQ(cmd,"-l")) return show_params(MSG(CHANNELS_GET),channel);
    if (EQ(cmd,"-c")) return show_params(MSG(COALESCE_GET),coal);
    if (EQ(cmd,"-A")) return set_params(MSG(PAUSE_SET),pause_opt,args,76);
    if (EQ(cmd,"-G")) return set_params(MSG(RINGS_SET),ring,args,81);
    if (EQ(cmd,"-C")) return set_params(MSG(COALESCE_SET),coal,args,1);
    if (EQ(cmd,"-L")) return set_params(MSG(CHANNELS_SET),channel,args,1);
    if (EQ(cmd,"-e") || EQ(cmd,"-d")) return dump(EQ(cmd,"-d"),args);
    if (EQ(cmd,"-n")) return rx_info(args);
    return other(cmd,args);
}

/* The monitor has its own multicast socket. Render each notification in a
   short-lived child so driver strings and reply buffers never accumulate. */
static int monitor(char **args)
{
    static const struct { int event, part; const char *query, *options; } events[]={
        {MSG(LINKMODES_NTF),1,"","-s|--change"},
        {MSG(LINKINFO_NTF),2,"","-s|--change"},
        {MSG(WOL_NTF),3,"","-s|--change"},
        {MSG(DEBUG_NTF),4,"","-s|--change"},
        {MSG(FEATURES_NTF),0,"-k","-k|-K|--show-features|--show-offload|--features|--offload"},
        {MSG(PRIVFLAGS_NTF),0,"--show-priv-flags","--show-priv-flags|--set-priv-flags"},
        {MSG(RINGS_NTF),0,"-g","-g|-G|--show-ring|--set-ring"},
        {MSG(CHANNELS_NTF),0,"-l","-l|-L|--show-channels|--set-channels"},
        {MSG(COALESCE_NTF),0,"-c","-c|-C|--show-coalesce|--coalesce"},
        {MSG(PAUSE_NTF),0,"-a","-a|-A|--show-pause|--pause"},
        {MSG(EEE_NTF),0,"--show-eee","--show-eee|--set-eee"},
        {MSG(MODULE_NTF),0,"--show-module","--show-module|--set-module"},
        {MSG(CABLE_TEST_NTF),0,NULL,"--cable-test"},
        {MSG(CABLE_TEST_TDR_NTF),0,NULL,"--cable-test-tdr"}
    };
    const char *filter=*args && **args=='-' ? *args++ : "--all";
    int all=EQ(filter,"--all"), supported=all;
    for (unsigned i=0; i<COUNT(events); i++) supported |= index_of(filter,events[i].options)>=0;
    if (!supported) {
        fprintf(stderr,"monitoring for option '%s' not supported\n",*args ?: "(null)");
        return 1;
    }
    dev=*args ?: "*";
    if (!EQ(dev,"*") && !if_nametoindex(dev)) nl_error(ENODEV,1);
    prepare(MSG(LINKINFO_GET));
    struct nlattr *groups_attr=attrs[CTRL_ATTR_MCAST_GROUPS];
    if (!groups_attr) return nl_error(ENOENT,1);
    size_t len=groups_attr->nla_len-NLA_HDRLEN;
    unsigned char *p=payload(groups_attr);
    struct nlattr *a;
    int group=0;
    while ((a=next_attr(&p,&len))) {
        parse_attrs(payload(a),a->nla_len-NLA_HDRLEN);
        struct nlattr *name=attrs[CTRL_ATTR_MCAST_GRP_NAME];
        if (name && name->nla_len==NLA_HDRLEN+sizeof(ETHTOOL_MCGRP_MONITOR_NAME) &&
            !memcmp(payload(name),ETHTOOL_MCGRP_MONITOR_NAME,sizeof(ETHTOOL_MCGRP_MONITOR_NAME)))
            group=val(CTRL_ATTR_MCAST_GRP_ID);
    }
    if (!group || setsockopt(nl,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group))<0)
        return nl_error(group ? errno : ENOENT,1);
    puts("listening...");
    fflush(stdout);
    for (;;) {
        struct sockaddr_nl from={0};
        socklen_t size=sizeof(from);
        ssize_t n=recvfrom(nl,&reply,sizeof(reply),0,(void *)&from,&size);
        if (n<0) { if (errno==EINTR) continue; return nl_error(errno,1); }
        if (from.nl_pid || (size_t)n<NLMSG_LENGTH(GENL_HDRLEN) || reply.h.nlmsg_type!=family ||
            reply.h.nlmsg_len>n || reply.h.nlmsg_len<NLMSG_LENGTH(GENL_HDRLEN)) continue;
        unsigned i=0;
        while (i<COUNT(events) && events[i].event!=reply.gen.cmd) i++;
        if (i==COUNT(events) || !events[i].query || (!all && index_of(filter,events[i].options)<0)) continue;
        parse_attrs(reply.data,reply.h.nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN));
        if (!attrs[1]) continue;
        parse_attrs(payload(attrs[1]),attrs[1]->nla_len-NLA_HDRLEN);
        a=attrs[ETHTOOL_A_HEADER_DEV_NAME];
        if (!a || !memchr(payload(a),0,a->nla_len-NLA_HDRLEN)) continue;
        if (!EQ(dev,"*") && !EQ(dev,payload(a))) continue;
        pid_t child=fork();
        if (child<0) { perror("fork"); return 1; }
        if (!child) {
            char *empty[]={NULL};
            char name[IFNAMSIZ];
            snprintf(name,sizeof(name),"%s",(char *)payload(a));
            dev=name;
            close(nl); nl=-1;
            section=events[i].part;
            wildcard=!json;
            finish(run(events[i].query,empty));
        }
        while (waitpid(child,NULL,0)<0 && errno==EINTR) {}
    }
}

static void et_main(int argc,char **argv)
{
    (void)argc;
    bos_pipe_as_given();
    char **a=argv+1;
    char *end;
    while (*a) {
        if (EQ(*a,"--json") || EQ(*a,"-j")) json=1;
        else if (EQ(*a,"--disable-netlink")) legacy=1;
        else if (EQ(*a,"--include-statistics") || EQ(*a,"-I")) statistics=1;
        else if (EQ(*a,"--debug")) {
            if (!*++a) bad(NULL);
            strtol(*a,&end,0);
            if (end==*a || *end) bad(NULL);
        }
        else if (EQ(*a,"--phy")) {
            if (!*++a) bad("--phy parameters expects a phy index");
            phy=strtoul(*a,&end,0);
            if (end==*a || *end) bad("invalid phy index");
            phy_given=phy!=0;
        } else break;
        a++;
    }
    if (!*a) bad(NULL);
    char cmd[64]="";
    option=*a;
    if (**a=='-') {
        for (unsigned i=0; i<COUNT(commands); i++) if (index_of(*a,commands[i])>=0) {
            size_t len=strcspn(commands[i],"|");
            memcpy(cmd,commands[i],len);
            break;
        }
        if (!*cmd) bad(NULL);
        a++;
    }
    int help=EQ(cmd,"-h"), version=EQ(cmd,"--version");
    if (!*a && !help && !version && !EQ(cmd,"--monitor")) bad(NULL);
    if (json && *cmd && index_of(cmd,"-k|-g|-a|-c|-S|-x|-m|--show-module|--show-eee|--show-fec|--show-mm|--show-pse|--cable-test|--cable-test-tdr|--monitor")<0)
        bad("JSON output not available for this subcommand");
    if (phy_given && index_of(cmd,"--cable-test|--cable-test-tdr|--get-plca-cfg|--get-plca-status|--set-plca-cfg|--show-pse|--set-pse")<0)
        bad("Unexpected --phy parameter");
    if (help || version) {
        puts("ethtool version 6.14.2");
        if (help) {
            puts("Usage:\n        ethtool [ FLAGS ] [COMMAND] DEVNAME [ARG]...\n"
                 "Read link settings or select a command for a network interface.\n"
                 "Use -i for driver details, -k for features and -S for counters.\n"
                 "Use -s to change link settings or -K to switch features on or off.\n"
                 "\nCommon arguments after DEVNAME:\n"
                 "  -s     speed MBPS | duplex half|full | autoneg on|off | wol MODES | msglvl MASK\n"
                 "  -K     FEATURE on|off ...  (for example, gro off or tso on)\n"
                 "  -A     autoneg on|off | rx on|off | tx on|off\n"
                 "  -C     adaptive-rx on|off | rx-usecs N | tx-usecs N | rx-frames N | tx-frames N\n"
                 "  -G     rx N | rx-mini N | rx-jumbo N | tx N\n"
                 "  -L     rx N | tx N | other N | combined N\n"
                 "  -S     --all-groups | --groups GROUP ...\n"
                 "  -e     offset N | length N | raw on|off\n"
                 "  -n     rx-flow-hash TYPE | rule N\n"
                 "  -t     online | offline | external_lb\n"
                 "\nUse a quoted '*' as DEVNAME for queries across interfaces.\n"
                 "Commands and aliases:");
            for (unsigned i=0; i<COUNT(commands); i++) printf("  %s\n",commands[i]);
            puts("Flags: -j|--json  -I|--include-statistics  --disable-netlink  --debug MASK  --phy INDEX");
        }
        return;
    }
    if (json && (legacy || (EQ(cmd,"-S") && !a[1]))) {
        fputs("ethtool: parameter '--json' can be used only with netlink\n",stderr);
        finish(1);
    }
    if (EQ(cmd,"--monitor")) {
        fd=socket(AF_INET,SOCK_DGRAM,0);
        if (fd<0) { perror("Cannot get control socket"); finish(1); }
        finish(monitor(a));
    }
    dev=*a++;
    if (strlen(dev)>=IFNAMSIZ && (legacy || index_of(cmd,"-i|-d|-e|-E|-n|-N|-r|-p|-t|-w|-W|-f|-X|-Q|--phy-statistics")>=0)) {
        fprintf(stderr,"%s, device name longer than %d not supported\n",legacy ? "netlink disabled" : "ethtool netlink support for subcommand missing",IFNAMSIZ-1);
        finish(1);
    }
    fd=socket(AF_INET,SOCK_DGRAM,0);
    if (fd<0) { perror("Cannot get control socket"); finish(1); }
    if (EQ(dev,"*") && (legacy || index_of(cmd,"-i|-d|-e|-E|-n|-N|-r|-p|-t|-w|-W|-f|-X|-Q|--phy-statistics|-S")>=0)) {
        fprintf(stderr,"%s, wildcard dump not supported\n",legacy ? "netlink disabled" :
                EQ(cmd,"-S") ? "ioctl-only request" : "ethtool netlink support for subcommand missing");
        finish(1);
    }
    if (EQ(dev,"*") && (!*cmd || index_of(cmd,"-k|-a|-g|-c|-l|-T|-P|--show-priv-flags|--show-eee|--show-fec|--show-module|--show-tunnels|--show-mm|--show-pse|--show-phys")>=0)) {
        struct if_nameindex *interfaces=if_nameindex();
        if (!interfaces) { perror("if_nameindex"); finish(1); }
        wildcard=1;
        multiline=EQ(cmd,"-k");
        if (json) printf("[ ");
        for (section=*cmd ? 0 : 1; section<=(*cmd ? 0 : 5); section++) {
            for (struct if_nameindex *p=interfaces; p->if_index; p++) {
                dev=p->if_name;
                run(cmd,a);
            }
        }
        if (json) {
            if (!*cmd && objects) printf("\n    }");
            if (!objects && EQ(cmd,"--show-eee")) printf("{}");
            puts(objects || EQ(cmd,"--show-eee") ? " ]" : "]");
        }
        finish(0);
    }
    finish(run(cmd,a));
}

int ethtool_builtin(WORD_LIST *list) { return bos_run_apart(list,et_main); }
char *ethtool_doc[] = {
    "Read or change Ethernet link settings and driver features.",
    "Run ethtool -h for commands and global flags.", NULL
};
struct builtin ethtool_struct = {
    "ethtool", ethtool_builtin, BUILTIN_ENABLED, ethtool_doc,
    "ethtool [FLAGS] [COMMAND] DEVNAME [ARG]...", 0
};

static int change_link(char **args)
{
    static const struct { const char *name,*choices; int cmd,id,width,base; } opts[]={
        {"speed",NULL,MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_SPEED,4,0},
        {"lanes",NULL,MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_LANES,4,0},
        {"duplex","half|full",MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_DUPLEX,1,0},
        {"autoneg","off|on",MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_AUTONEG,1,0},
        {"master-slave","preferred-master|preferred-slave|forced-master|forced-slave",MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG,1,2},
        {"port","tp|aui|mii|fibre|bnc|da",MSG(LINKINFO_SET),ETHTOOL_A_LINKINFO_PORT,1,0},
        {"phyad",NULL,MSG(LINKINFO_SET),ETHTOOL_A_LINKINFO_PHYADDR,1,0},
        {"mdix","off|on|auto",MSG(LINKINFO_SET),ETHTOOL_A_LINKINFO_TP_MDIX_CTRL,1,1},
        {"xcvr","internal|external",MSG(LINKINFO_SET),ETHTOOL_A_LINKINFO_TRANSCEIVER,1,0},
        {"advertise",NULL,MSG(LINKMODES_SET),ETHTOOL_A_LINKMODES_OURS,0,0},
        {"wol",NULL,MSG(WOL_SET),ETHTOOL_A_WOL_MODES,0,0},
        {"sopass",NULL,MSG(WOL_SET),ETHTOOL_A_WOL_SOPASS,6,0},
        {"msglvl",NULL,MSG(DEBUG_SET),ETHTOOL_A_DEBUG_MSGMASK,0,0}
    };
    uint32_t value[COUNT(opts)]={0},mask[COUNT(opts)]={0};
    unsigned seen=0;
    unsigned char password[6];
    while (*args) {
        unsigned i=0;
        while (i<COUNT(opts) && !EQ(*args,opts[i].name)) i++;
        if (i==COUNT(opts)) invalid("unknown parameter '%s'",*args);
        if (seen&(1U<<i)) invalid("duplicate parameter '%s'",*args);
        seen |= 1U<<i;
        char *key=*args, *s=args[1];
        if (!s) invalid("no value for parameter '%s'",key);
        if (opts[i].width==6) {
            int used=0;
            if (sscanf(s,"%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx%n",password,password+1,password+2,
                       password+3,password+4,password+5,&used)!=6 || s[used])
                invalid("invalid value '%s' of parameter '%s'",s,key);
        } else if (opts[i].width) {
            value[i]=parameter(args,opts[i].choices)+opts[i].base;
            if (opts[i].width==1 && value[i]>255) invalid("invalid value '%s' for parameter '%s'",s,key);
        } else if (EQ(key,"wol") && !number(s,&value[i])) {
            const char *flags="pumbagsf";
            for (char *p=s; *p; p++) {
                if (*p=='d') { value[i]=0; continue; }
                const char *where=strchr(flags,*p);
                if (!where) invalid("invalid char '%c' in '%s' for parameter 'wol'",*p,s);
                value[i] |= 1U<<(where-flags);
            }
            mask[i]=UINT32_MAX;
        } else {
            char *end;
            unsigned long v=strtoul(s,&end,EQ(key,"advertise") ? 16 : 0);
            if (end!=s && (!*end || *end=='/') && v<=UINT32_MAX) {
                value[i]=v;
                mask[i]=UINT32_MAX;
                if (*end && !number(end+1,&mask[i])) invalid("invalid value '%s' for parameter '%s'",s,key);
            } else {
                unsigned count=COUNT(levels);
                label *names=NULL;
                if (EQ(key,"advertise")) names=strings(ETH_SS_LINK_MODES,&count);
                while (args[1]) {
                    unsigned j=0;
                    while (j<count && !EQ(args[1],names ? names[j] : levels[j])) j++;
                    if (j==count && mask[i]) break;
                    if (!args[2] || index_of(args[2],"off|on")<0)
                        invalid("flag '%s' for parameter '%s' is not followed by 'on' or 'off'",args[1],key);
                    if (j>=count || j>=32) invalid("unknown flag '%s' for parameter '%s'",args[1],key);
                    mask[i]|=1U<<j;
                    if (EQ(args[2],"on")) value[i]|=1U<<j;
                    args+=2;
                }
                args++;
                continue;
            }
        }
        args+=2;
    }
    if (legacy) {
        unsigned link=seen&0x3ff;
        if (link) {
            struct ethtool_cmd c={.cmd=ETHTOOL_GSET};
            int rc=request(&c);
            if (rc) perror("Cannot get current device settings");
            else {
                if (link&1) ethtool_cmd_speed_set(&c,value[0]);
                if (link&4) c.duplex=value[2];
                if (link&8) c.autoneg=value[3];
                if (link&32) c.port=value[5];
                if (link&64) c.phy_address=value[6];
                if (link&128) c.eth_tp_mdix_ctrl=value[7];
                if (link&256) c.transceiver=value[8];
                if (link&512) c.advertising=(c.advertising&~mask[9])|value[9];
                c.cmd=ETHTOOL_SSET;
                if ((rc=request(&c))) perror("Cannot set new settings");
            }
            if (rc) for (unsigned i=0; i<10; i++) if (link&(1U<<i))
                fprintf(stderr,"  not setting %s\n",opts[i].name);
        }
        if (seen&0xc00) {
            struct ethtool_wolinfo w={.cmd=ETHTOOL_GWOL};
            if (request(&w)) {
                perror("Cannot get current wake-on-lan settings");
                if (seen&0x400) fputs("  not setting wol\n",stderr);
                if (seen&0x800) fputs("  not setting sopass\n",stderr);
            } else {
                if (seen&0x400) w.wolopts=value[10];
                if (seen&0x800) memcpy(w.sopass,password,6);
                w.cmd=ETHTOOL_SWOL;
                if (request(&w)) perror("Cannot set new wake-on-lan settings");
            }
        }
        if (seen&0x1000) {
            struct ethtool_value v={.cmd=ETHTOOL_GMSGLVL};
            if (request(&v)) perror("Cannot get msglvl");
            else {
                v.cmd=ETHTOOL_SMSGLVL;
                v.data=(v.data&~mask[12])|value[12];
                if (request(&v)) perror("Cannot set msglvl");
            }
        }
        return 0;
    }
    int cmds[]={MSG(LINKINFO_SET),MSG(LINKMODES_SET),MSG(WOL_SET),MSG(DEBUG_SET)};
    for (unsigned k=0; k<COUNT(cmds); k++) {
        int started=0;
        for (unsigned i=0; i<COUNT(opts); i++) if ((seen&(1U<<i)) && opts[i].cmd==cmds[k]) {
            if (!started++) prepare(cmds[k]);
            int id=opts[i].id;
            if (opts[i].width==6) add(id,password,6);
            else if (opts[i].width) put_number(id,value[i],opts[i].width==1);
            else bitmask(id,value[i],mask[i],32);
        }
        if (started) {
            int err=exchange(1);
            if (err) return nl_error(err,75);
        }
    }
    return 0;
}

static int self_test(char **args)
{
    int mode=*args ? index_of(*args,"offline|online|external_lb") : 0;
    if (mode<0 || (*args && args[1])) bad(NULL);
    unsigned n;
    label *names=strings(ETH_SS_TEST,&n);
    if (!names || !n) { if (names) errno=EOPNOTSUPP; perror("Cannot test"); return 74; }
    struct ethtool_test *test=space(sizeof(*test)+8*n);
    test->cmd=ETHTOOL_TEST;
    test->len=n;
    test->flags=mode==1 ? 0 : ETH_TEST_FL_OFFLINE | (mode==2 ? ETH_TEST_FL_EXTERNAL_LB : 0);
    if (request(test)) { perror("Cannot test"); return 74; }
    int failed=!!(test->flags&ETH_TEST_FL_FAILED);
    printf("The test result is %s\nThe test extra info:\n",failed ? "FAIL" : "PASS");
    for (unsigned i=0; i<n; i++) printf("%s\t %llu\n",names[i],(unsigned long long)test->data[i]);
    putchar('\n');
    return failed;
}

static int tunable(const char *cmd,char **args)
{
    int physical=strstr(cmd,"phy")!=NULL, set=cmd[2]=='s';
    if (!*args) bad(NULL);
    while (*args) {
        char *key=*args++;
        int i=index_of(key,physical ? "downshift|fast-link-down|energy-detect-power-down" :
                       "rx-copybreak|tx-copybreak|pfc-prevention-tout|tx-buf-size");
        if (i<0) bad(NULL);
        struct ethtool_tunable *t=space(sizeof(*t)+4);
        t->cmd=physical ? (set ? ETHTOOL_PHY_STUNABLE : ETHTOOL_PHY_GTUNABLE) :
                          (set ? ETHTOOL_STUNABLE : ETHTOOL_GTUNABLE);
        t->id=i+1;
        t->len=i==2 ? 2 : physical ? 1 : 4;
        t->type_id=t->len==1 ? ETHTOOL_TUNABLE_U8 : t->len==2 ? ETHTOOL_TUNABLE_U16 : ETHTOOL_TUNABLE_U32;
        uint32_t v=0;
        if (set) {
            if (!*args) bad(NULL);
            if (physical) {
                int enable=index_of(*args++,"off|on");
                if (enable<0) bad(NULL);
                v=i==1 ? (enable ? 0 : 255) : enable ? (i==2 ? 65535 : 255) : 0;
                if (enable && *args && EQ(*args,i ? "msecs" : "count")) {
                    args++;
                    if (!number(*args++,&v)) bad(NULL);
                }
            } else if (!number(*args++,&v)) bad(NULL);
            memcpy(t->data,&v,t->len);
        }
        if (request(t)) {
            const char *desc[]={"downshift count","Fast Link Down value","Energy Detect Power Down value"};
            if (physical) fprintf(stderr,"Cannot %s PHY %s: %s\n",set ? "Set" : "Get",desc[i],strerror(errno));
            else fprintf(stderr,"%s: %s\n",key,set ? strerror(errno) : "Cannot get tunable");
            return physical ? 87 : 255;
        }
        if (!set) { memcpy(&v,t->data,t->len); printf("%s: %u\n",key,v); }
    }
    return 0;
}

static int rss(char **args)
{
    uint32_t context=0;
    if (*args) {
        if (!EQ(*args,"context")) invalid("unknown parameter '%s'",*args);
        context=parameter(args,NULL);
        if (args[2]) invalid("unknown parameter '%s'",args[2]);
    }
    struct ethtool_rxnfc r={.cmd=ETHTOOL_GRXRINGS};
    int rc=request(&r);
    if (legacy && rc) { perror("Cannot get RX ring count"); return 1; }
    prepare(MSG(RSS_GET));
    if (context) put_number(ETHTOOL_A_RSS_CONTEXT,context,0);
    int err=exchange(0);
    if (err) {
        if (json && !wildcard) puts("[ ]");
        return nl_error(err,1);
    }
    unsigned func=val(ETHTOOL_A_RSS_HFUNC), xfrm=val(ETHTOOL_A_RSS_INPUT_XFRM);
    const char *fn[]={"toeplitz","xor","crc32"};
    struct nlattr *indir=attrs[ETHTOOL_A_RSS_INDIR], *key=attrs[ETHTOOL_A_RSS_HKEY];
    if (json) begin_json();
    else printf("%sRX flow hash indirection table for %s with %llu RX ring(s):\n",
                legacy ? "" : "\n",dev,(unsigned long long)r.data);
    if (indir) {
        uint32_t *table=payload(indir);
        unsigned n=(indir->nla_len-NLA_HDRLEN)/4;
        if (json) { field("rss-indirection-table"); printf("[ "); }
        for (unsigned i=0; i<n; i++) {
            if (json) printf("%s%u",i ? "," : "",table[i]);
            else {
                if (!(i%8)) printf("%5u: ",i);
                printf("%5u",table[i]);
                if (i%8==7 || i+1==n) putchar('\n');
            }
        }
        if (json) printf(" ]");
    } else if (!json) puts("Operation not supported");
    if (!json) puts("RSS hash key:");
    if (key) {
        uint8_t *p=payload(key);
        if (json) { field("rss-hash-key"); putchar('"'); }
        for (int i=0; i<key->nla_len-NLA_HDRLEN; i++) printf("%s%02x",i ? ":" : "",p[i]);
        putchar(json ? '"' : '\n');
    } else if (!json) puts("Operation not supported");
    if (!json) puts("RSS hash function:");
    for (unsigned i=0; i<COUNT(fn); i++) {
        if (!json) printf("    %s: %s\n",fn[i],on(func&(1U<<i)));
        else if (func&(1U<<i)) { field("rss-hash-function"); quoted(fn[i]); }
    }
    if (json) {
        field("rss-input-transformation");
        printf("{\n            \"symmetric-xor\": %s\n        }",boolean(xfrm&1));
        end_json();
    } else printf("RSS input transformation:\n    symmetric-xor: %s\n",on(xfrm&1));
    return 0;
}

static int module_data(char **args)
{
    uint32_t value[]={0,0,0,128,0,0,0x50};
    int raw=0,hex=0;
    for (; *args; args+=2) {
        int i=index_of(*args,"raw|hex|offset|length|page|bank|i2c");
        if (i<0) invalid("unknown parameter '%s'",*args);
        value[i]=parameter(args,i<2 ? "off|on" : NULL);
    }
    raw=value[0]; hex=value[1];
    if (raw && hex) { fputs("Hex and raw dump cannot be specified together\n",stderr); return 1; }
    if (raw || hex || legacy) {
        struct ethtool_modinfo info={.cmd=ETHTOOL_GMODULEINFO};
        if (request(&info)) { perror("Cannot get module EEPROM information"); return 1; }
    }
    prepare(MSG(MODULE_EEPROM_GET));
    for (int i=2; i<=6; i++) put_number(i,value[i],i>3);
    int err=exchange(0);
    if (err) return nl_error(err,1);
    struct nlattr *a=attrs[ETHTOOL_A_MODULE_EEPROM_DATA];
    if (!a) return 1;
    unsigned char *data=payload(a);
    size_t n=a->nla_len-NLA_HDRLEN;
    if (raw) return fwrite(data,1,n,stdout)!=n;
    puts("Offset\t\tValues\n------\t\t------");
    for (unsigned i=0; i<n; i++) {
        if (!(i%16)) printf("0x%04x:\t\t",value[2]+i);
        printf("%02x ",data[i]);
        if (i%16==15 || i+1==n) putchar('\n');
    }
    return 0;
}

static int advanced(const char *cmd,char **args)
{
    static const struct { const char *name; int msg,status; } ops[]={
        {"--show-eee",MSG(EEE_GET),1},{"--show-fec",MSG(FEC_GET),1},
        {"--show-tunnels",MSG(TUNNEL_INFO_GET),1},{"--show-module",MSG(MODULE_GET),1},
        {"--get-plca-cfg",MSG(PLCA_GET_CFG),1},{"--get-plca-status",MSG(PLCA_GET_STATUS),1},
        {"--show-mm",MSG(MM_GET),1},{"--show-pse",MSG(PSE_GET),1},
        {"--cable-test",MSG(CABLE_TEST_ACT),1},{"--cable-test-tdr",MSG(CABLE_TEST_TDR_ACT),1},
        {"--set-module",MSG(MODULE_SET),83},{"--set-eee",MSG(EEE_SET),76},
        {"--set-plca-cfg",MSG(PLCA_SET_CFG),76},{"--set-mm",MSG(MM_SET),0},
        {"--set-pse",MSG(PSE_SET),83},{"--set-fec",MSG(FEC_SET),83}
    };
    unsigned i=0;
    while (i<COUNT(ops) && !EQ(cmd,ops[i].name)) i++;
    if (i==COUNT(ops)) bad(NULL);
    int msg=ops[i].msg, set=!strncmp(cmd,"--set-",6);
    if (legacy && msg!=MSG(EEE_GET) && msg!=MSG(FEC_GET)) {
        fputs("netlink disabled, subcommand not supported by ioctl\n",stderr);
        return 1;
    }
    if (set && !*args && msg!=MSG(MM_SET)) invalid("parameters missing");
    prepare(msg);
    if (msg==MSG(FEC_SET)) {
        if (!EQ(*args,"encoding")) invalid("unknown parameter '%s'",*args);
        if (!args[1]) invalid("no value for parameter 'encoding'");
        unsigned bits=0;
        while (*++args) {
            int enc=index_of(*args,"none|auto|off|rs|baser|llrs");
            if (enc<0) invalid("invalid value '%s' for parameter 'encoding'",*args);
            bits|=1U<<enc;
        }
        put_number(ETHTOOL_A_FEC_AUTO,!!(bits&ETHTOOL_FEC_AUTO),1);
        struct nlattr *m=nest(ETHTOOL_A_FEC_MODES);
        add(ETHTOOL_A_BITSET_NOMASK,NULL,0);
        struct nlattr *b=nest(ETHTOOL_A_BITSET_BITS);
        const char *fec[]={"None","RS","BASER","LLRS"};
        for (int j=0; j<4; j++) if (bits&(4U<<j)) named_bit(fec[j],0);
        close_nest(b); close_nest(m);
    } else for (; *args; args+=2) {
        static const struct { int msg,id; const char *name,*values; int base; } keys[]={
            {MSG(MODULE_SET),2,"power-mode-policy","high|auto",1},
            {MSG(EEE_SET),5,"eee","off|on",0},{MSG(EEE_SET),6,"tx-lpi","off|on",0},
            {MSG(EEE_SET),7,"tx-timer",NULL,0},
            {MSG(PLCA_SET_CFG),3,"enable","off|on",0},{MSG(PLCA_SET_CFG),5,"node-cnt",NULL,0},
            {MSG(PLCA_SET_CFG),6,"node-id",NULL,0},{MSG(PLCA_SET_CFG),7,"to-tmr",NULL,0},
            {MSG(PLCA_SET_CFG),8,"burst-cnt",NULL,0},{MSG(PLCA_SET_CFG),9,"burst-tmr",NULL,0},
            {MSG(MM_SET),2,"pmac-enabled","off|on",0},{MSG(MM_SET),3,"tx-enabled","off|on",0},
            {MSG(MM_SET),5,"tx-min-frag-size",NULL,0},{MSG(MM_SET),7,"verify-enabled","off|on",0},
            {MSG(MM_SET),9,"verify-time",NULL,0},
            {MSG(PSE_SET),3,"podl-pse-admin-control","disable|enable",1},
            {MSG(PSE_SET),6,"c33-pse-admin-control","disable|enable",1}
        };
        if (msg==MSG(EEE_SET) && EQ(*args,"advertise")) {
            bitmask(ETHTOOL_A_EEE_MODES_OURS,parameter(args,NULL),UINT32_MAX,32);
            continue;
        }
        unsigned j=0;
        while (j<COUNT(keys) && (msg!=keys[j].msg || !EQ(*args,keys[j].name))) j++;
        if (j==COUNT(keys)) invalid("unknown parameter '%s'",*args);
        put_number(keys[j].id,parameter(args,keys[j].values)+keys[j].base,
                   keys[j].values && msg!=MSG(PSE_SET));
    }
    int err=exchange(set || msg==MSG(CABLE_TEST_ACT) || msg==MSG(CABLE_TEST_TDR_ACT));
    if (err) {
        if (legacy) {
            errno=err;
            perror(msg==MSG(EEE_GET) ? "Cannot get EEE settings" : "Cannot get FEC settings");
            return msg==MSG(EEE_GET) ? 1 : 255;
        }
        if (json && !wildcard) puts(msg==MSG(EEE_GET) ? "[ {} ]" : "[ ]");
        return nl_error(err,ops[i].status);
    }
    if (set) return 0;
    if (msg==MSG(MODULE_GET)) {
        heading("Module parameters");
        if (attrs[2]) item("Power mode policy","power-mode-policy",val(2)==1 ? "high" : "auto",1);
        if (attrs[3]) item("Power mode","power-mode",val(3)==1 ? "low" : "high",1);
        if (json) end_json();
        return 0;
    }
    return nl_error(EOPNOTSUPP,1);
}

static int write_eeprom(char **args)
{
    uint32_t opt[4]={0,0,UINT32_MAX,UINT32_MAX};
    for (; *args; args+=2) {
        int i=index_of(*args,"magic|offset|length|value");
        if (i<0 || !number(args[1],&opt[i]) || (i==3 && opt[i]>255)) bad(NULL);
    }
    struct ethtool_drvinfo d={0};
    if (driver(&d,74)) return 74;
    uint32_t off=opt[1],len=opt[2];
    if (opt[3]!=UINT32_MAX) len=1;
    else if (len==UINT32_MAX && off<=d.eedump_len) len=d.eedump_len-off;
    if (off>d.eedump_len || !len || len>d.eedump_len-off) {
        fputs("offset & length out of bounds\n",stderr);
        return 1;
    }
    struct ethtool_eeprom *e=space(sizeof(*e)+(size_t)len);
    e->cmd=ETHTOOL_SEEPROM;
    e->magic=opt[0];
    e->offset=off;
    e->len=len;
    if (opt[3]!=UINT32_MAX) e->data[0]=opt[3];
    else {
        e->len=fread(e->data,1,len,stdin);
        if (!e->len || ferror(stdin)) return 1;
    }
    if (request(e)) { perror("Cannot set EEPROM data"); return 74; }
    return 0;
}

static int reset_device(char **args)
{
    struct ethtool_value v={.cmd=ETHTOOL_RESET};
    if (!*args) bad(NULL);
    for (; *args; args++) {
        if (EQ(*args,"flags")) {
            if (!number(*++args,&v.data)) bad(NULL);
        } else if (EQ(*args,"all")) v.data=UINT32_MAX;
        else if (EQ(*args,"dedicated")) v.data|=0xffff;
        else {
            char key[32];
            size_t n=strcspn(*args,"-");
            if (n>=sizeof(key) || ((*args)[n] && !EQ(*args+n,"-shared"))) bad(NULL);
            memcpy(key,*args,n); key[n]=0;
            int i=index_of(key,"mgmt|irq|dma|filter|offload|mac|phy|ram|ap");
            if (i<0) bad(NULL);
            v.data |= 1U<<(i+((*args)[n] ? 16 : 0));
        }
    }
    printf("ETHTOOL_RESET 0x%x\n",v.data);
    if (request(&v)) { perror("Cannot issue ETHTOOL_RESET"); return 1; }
    return 0;
}

static int per_queue(char **args)
{
    if (!*args) bad(NULL);
    struct ethtool_per_queue_op *op=space(sizeof(*op)+MAX_NUM_QUEUE*sizeof(struct ethtool_coalesce));
    op->cmd=ETHTOOL_PERQUEUE;
    op->sub_command=ETHTOOL_GCOALESCE;
    if (EQ(*args,"queue_mask")) {
        if (!args[1] || !args[2]) bad(NULL);
        const char *mask=args[1];
        if (!strncmp(mask,"0x",2)) mask+=2;
        size_t n=strlen(mask);
        if (!n || n>MAX_NUM_QUEUE/4) bad(NULL);
        for (unsigned i=0; i<n; i++) {
            char digit[2]={mask[n-1-i],0}, *end;
            uint32_t v=strtoul(digit,&end,16);
            if (*end) bad(NULL);
            op->queue_mask[i/8]|=v<<((i%8)*4);
        }
        args+=2;
    } else {
        struct ethtool_channels ch={.cmd=ETHTOOL_GCHANNELS};
        if (request(&ch)) { perror("Cannot get number of queues"); return 242; }
        unsigned n=ch.combined_count+(ch.rx_count>ch.tx_count ? ch.rx_count : ch.tx_count);
        if (n>MAX_NUM_QUEUE) bad(NULL);
        printf("The sub commands will be applied to all %u queues\n",n);
        for (unsigned i=0; i<n; i++) op->queue_mask[i/32]|=1U<<(i%32);
    }
    int set=index_of(*args,"-C|--coalesce")>=0;
    if (!set && index_of(*args,"-c|--show-coalesce")<0) {
        if (**args!='-') bad(NULL);
        fputs("The subcommand is not supported yet: Success\n",stderr);
        return 161;
    }
    if (request(op)) {
        perror("Cannot get device per queue parameters");
        fputs("Cannot get device per queue parameters: Invalid argument\n",stderr);
        return 242;
    }
    legacy=1;
    unsigned slot=0, changes=0;
    for (unsigned i=0; i<MAX_NUM_QUEUE; i++) {
        if (!(op->queue_mask[i/32]&(1U<<(i%32)))) continue;
        struct ethtool_coalesce *c=(void *)(op->data+slot++*sizeof(*c));
        memcpy(old_values+2,(char *)c+4,sizeof(*c)-4);
        if (!set) { printf("Queue: %u\n",i); show_coalesce(); continue; }
        int changed=0;
        for (char **a=args+1; *a; a+=2) {
            int j=2;
            while (j<=23 && !EQ(coal[j],*a)) j++;
            if (j>23) bad(NULL);
            uint32_t value=parameter(a,is_flag(coal,j) ? "off|on" : NULL);
            if (old_values[j]==value) fprintf(stderr,"%s unmodified, ignoring\n",*a);
            else { old_values[j]=value; changed=1; }
        }
        if (!changed) fprintf(stderr,"Queue %u, no coalesce parameters changed\n",i);
        else {
            memcpy((char *)c+4,old_values+2,sizeof(*c)-4);
            changes++;
        }
    }
    if (changes) {
        op->sub_command=ETHTOOL_SCOALESCE;
        if (request(op)) { perror("Cannot set device per queue parameters"); return 242; }
    }
    return 0;
}

static int flash(const char *cmd,char **args)
{
    if (EQ(cmd,"-f")) {
        struct ethtool_flash f={.cmd=ETHTOOL_FLASHDEV,.region=ETHTOOL_FLASH_ALL_REGIONS};
        if (!*args || strlen(*args)>=sizeof(f.data) ||
            (args[1] && (args[2] || !number(args[1],&f.region)))) bad(NULL);
        strcpy(f.data,*args);
        if (request(&f) && errno!=EOPNOTSUPP) { perror("Flashing failed"); return 255; }
        return 0;
    }
    if (!*args) invalid("parameters missing");
    prepare(ETHNL_MSG_MODULE_FW_FLASH_ACT);
    int file=0, password=0;
    for (; *args; args+=2) {
        if (EQ(*args,"file")) {
            if (file++) invalid("duplicate parameter 'file'");
            if (!args[1]) invalid("no value for parameter 'file'");
            add(ETHNL_MODULE_FW_FLASH_FILE_NAME,args[1],strlen(args[1])+1);
        } else if (EQ(*args,"pass")) {
            if (password++) invalid("duplicate parameter 'pass'");
            put_number(ETHNL_MODULE_FW_FLASH_PASSWORD,parameter(args,NULL),0);
        } else invalid("unknown parameter '%s'",*args);
    }
    /* A password alone is a nonempty request. The kernel checks the file. */
    int err=exchange(1);
    return err ? nl_error(err,1) : 0;
}

static int show_phys(void)
{
    prepare(ETHNL_MSG_PHY_GET);
    tx.h.nlmsg_flags|=NLM_F_DUMP;
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    if (sendto(nl,&tx,tx.h.nlmsg_len,0,(void *)&kernel,sizeof(kernel))<0)
        return nl_error(errno,1);
    int printed=0;
    for (;;) {
        ssize_t n=recv(nl,&reply,sizeof(reply),0);
        if (n<=0) return nl_error(n ? errno : EIO,1);
        for (struct nlmsghdr *h=&reply.h; NLMSG_OK(h,n); h=NLMSG_NEXT(h,n)) {
            if (h->nlmsg_type==NLMSG_DONE || h->nlmsg_type==NLMSG_ERROR) {
                int status=0;
                if (h->nlmsg_len>=NLMSG_LENGTH(sizeof(status))) memcpy(&status,NLMSG_DATA(h),sizeof(status));
                return status<0 ? nl_error(-status,1) : 0;
            }
            if (h->nlmsg_type!=family || h->nlmsg_len<NLMSG_LENGTH(GENL_HDRLEN)) continue;
            parse_attrs((unsigned char *)NLMSG_DATA(h)+GENL_HDRLEN,h->nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN));
            if (!attrs[ETHNL_PHY_INDEX]) continue;
            if (!printed++) printf("PHYs for %s:\n",dev);
            printf("PHY index: %u\n",val(ETHNL_PHY_INDEX));
            for (int i=ETHNL_PHY_DRVNAME; i<=ETHNL_PHY_NAME; i++)
                if (attrs[i]) printf("\t%s: %.*s\n",i==ETHNL_PHY_NAME ? "Name" : "Driver",
                                     (int)(attrs[i]->nla_len-NLA_HDRLEN),(char *)payload(attrs[i]));
        }
    }
}

static int other(const char *cmd, char **args)
{
    if (EQ(cmd,"-x")) return rss(args);
    if (EQ(cmd,"-m")) return module_data(args);
    if (EQ(cmd,"-E")) return write_eeprom(args);
    if (EQ(cmd,"-t")) return self_test(args);
    if (strstr(cmd,"tunable")) return tunable(cmd,args);
    if (EQ(cmd,"--reset")) return reset_device(args);
    if (EQ(cmd,"-r") || EQ(cmd,"-p")) {
        int identify=EQ(cmd,"-p");
        struct ethtool_value v={.cmd=identify ? ETHTOOL_PHYS_ID : ETHTOOL_NWAY_RST};
        if (*args && (!identify || args[1] || !number(*args,&v.data))) bad(NULL);
        if (request(&v)) { perror(identify ? "Cannot identify NIC" : "Cannot restart autonegotiation"); return 255; }
        return 0;
    }
    if (EQ(cmd,"-w") || EQ(cmd,"-W")) {
        int set=EQ(cmd,"-W");
        struct ethtool_dump d={.cmd=set ? ETHTOOL_SET_DUMP : ETHTOOL_GET_DUMP_FLAG};
        if (set ? !number(*args,&d.flag) || args[1] : (*args && (!EQ(*args,"data") || !args[1] || args[2]))) bad(NULL);
        if (request(&d)) { perror(set ? "Can not set dump level" : "Can not get dump level"); return 1; }
        if (!set) printf("flag: %u, version: %u, length: %u\n",d.flag,d.version,d.len);
        return 0;
    }
    if (EQ(cmd,"-N")) {
        if (!*args || !EQ(*args,"rx-flow-hash") || !args[1] || !args[2] || args[3]) bad(NULL);
        int flow=index_of(args[1],"tcp4|udp4|sctp4|tcp6|udp6|sctp6");
        unsigned types[]={TCP_V4_FLOW,UDP_V4_FLOW,SCTP_V4_FLOW,TCP_V6_FLOW,UDP_V6_FLOW,SCTP_V6_FLOW};
        if (flow<0) bad(NULL);
        struct ethtool_rxnfc r={.cmd=ETHTOOL_SRXFH,.flow_type=types[flow]};
        const char *flags="mvnfsdt";
        unsigned bits[]={RXH_L2DA,RXH_VLAN,RXH_L3_PROTO,RXH_L4_B_0_1,RXH_IP_SRC,RXH_IP_DST,RXH_L4_B_2_3};
        for (char *p=args[2]; *p; p++) {
            const char *b=strchr(flags,*p);
            if (!b) bad(NULL);
            r.data|=bits[b-flags];
        }
        if (request(&r)) { perror("Cannot change RX network flow hashing options"); return 1; }
        return 0;
    }
    if (EQ(cmd,"-X")) {
        uint32_t equal=0;
        if (!*args || (EQ(*args,"default") ? args[1]!=NULL :
            !EQ(*args,"equal") || !number(args[1],&equal) || args[2] || !equal)) bad(NULL);
        struct ethtool_rxnfc r={.cmd=ETHTOOL_GRXRINGS};
        if (request(&r)) { perror("Cannot get RX ring count"); return 1; }
        struct ethtool_rxfh h={.cmd=ETHTOOL_GRSSH};
        if (request(&h)) { perror("Cannot get RX flow hash configuration"); return 1; }
        if (equal>r.data) bad(NULL);
        struct ethtool_rxfh *s=space(sizeof(*s)+4ULL*h.indir_size);
        s->cmd=ETHTOOL_SRSSH;
        if (equal) {
            s->indir_size=h.indir_size;
            for (unsigned i=0; i<h.indir_size; i++) s->rss_config[i]=i%equal;
        }
        if (request(s)) { perror("Cannot set RX flow hash configuration"); return 1; }
        return 0;
    }
    if (EQ(cmd,"-Q")) return per_queue(args);
    if (legacy && index_of(cmd,"--show-phys|--get-hwtimestamp-cfg|--set-hwtimestamp-cfg")>=0) {
        fputs("netlink disabled, subcommand not supported by ioctl\n",stderr);
        return 1;
    }
    if (EQ(cmd,"--show-phys")) return show_phys();
    if (EQ(cmd,"--get-hwtimestamp-cfg")) return nl_error(EOPNOTSUPP,1);
    if (EQ(cmd,"--set-hwtimestamp-cfg")) return 1;
    if (EQ(cmd,"-f") || EQ(cmd,"--flash-module-firmware")) return flash(cmd,args);
    return advanced(cmd,args);
}
