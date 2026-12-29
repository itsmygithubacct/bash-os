/* SPDX-License-Identifier: MIT */
/* The options of a bond, as the kernel's bonding driver documents them: which
   there are, their values and what goes with which mode. See nm-conn.h. */
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

int nm_bond_goes (const struct nm_conn *c, const char *name);
int nm_bond_check (struct nm_conn *c, char *err, size_t errsize);
int nm_bond_name (const char *word, char out[32]);
int nm_bond_option (const char *name, const char *value, char out[256], char *err, size_t errsize);

/* i a number, w a word (or its number), a IPv4 addresses, 6 IPv6 addresses, n an interface, m a hardware address */
static const struct { const char *name; char kind; int64_t min, max; const char *words; } bond_option[] = {
    { "mode", 'w', 0, 0, "balance-rr,active-backup,balance-xor,broadcast,802.3ad,balance-tlb,balance-alb" },
    { "miimon", 'i', 0, INT32_MAX, NULL }, { "downdelay", 'i', 0, INT32_MAX, NULL }, { "updelay", 'i', 0, INT32_MAX, NULL }, { "arp_interval", 'i', 0, INT32_MAX, NULL },
    { "arp_ip_target", 'a', 0, 0, NULL }, { "arp_validate", 'w', 0, 0, "none,active,backup,all,filter,filter_active,filter_backup" }, { "balance-slb", 'i', 0, 1, NULL },
    { "primary", 'n', 0, 0, NULL }, { "primary_reselect", 'w', 0, 0, "always,better,failure" }, { "fail_over_mac", 'w', 0, 0, "none,active,follow" }, { "use_carrier", 'i', 0, 1, NULL },
    { "ad_select", 'w', 0, 0, "stable,bandwidth,count" }, { "xmit_hash_policy", 'w', 0, 0, "layer2,layer3+4,layer2+3,encap2+3,encap3+4,vlan+srcmac" }, { "resend_igmp", 'i', 0, 255, NULL },
    { "lacp_rate", 'w', 0, 0, "slow,fast" }, { "active_slave", 'n', 0, 0, NULL }, { "ad_actor_sys_prio", 'i', 1, 65535, NULL }, { "ad_actor_system", 'm', 0, 0, NULL }, { "ad_user_port_key", 'i', 0, 1023, NULL },
    { "all_slaves_active", 'i', 0, 1, NULL }, { "arp_all_targets", 'w', 0, 0, "any,all" }, { "min_links", 'i', 0, INT32_MAX, NULL }, { "num_grat_arp", 'i', 0, 255, NULL }, { "num_unsol_na", 'i', 0, 255, NULL },
    { "packets_per_slave", 'i', 0, 65535, NULL }, { "tlb_dynamic_lb", 'i', 0, 1, NULL }, { "lp_interval", 'i', 1, INT32_MAX, NULL }, { "peer_notif_delay", 'i', 0, INT32_MAX, NULL }, { "arp_missed_max", 'i', 0, 255, NULL }, { "lacp_active", 'w', 0, 0, "off,on" }, { "ns_ip6_target", '6', 0, 0, NULL } };
#define BOND_OPTIONS (sizeof bond_option / sizeof bond_option[0])

const char *
nm_bond_at (size_t i, const char **choices)
{
    if (i >= BOND_OPTIONS) return NULL;
    if (choices) *choices = bond_option[i].words;
    return bond_option[i].name;
}

/* The number of a word, or of a number that stands for one; -1. */
static int
bond_word (const char *words, const char *value)
{
    size_t k = strlen (value);
    int at = 0;
    for (const char *s = words; s; s = strchr (s, ',') ? strchr (s, ',') + 1 : NULL, at++)
        if ((k && !strncmp (s, value, k) && (!s[k] || s[k] == ',')) || (k == 1 && *value == '0' + at)) return at;
    return -1;
}

int
nm_bond_option (const char *name, const char *value, char out[256], char *err, size_t errsize)
{
    int64_t v;
    size_t i;
    unsigned char mac[6];
    char *copy, *save = NULL, ip[64];

    for (i = 0; i < BOND_OPTIONS && strcmp (bond_option[i].name, name); i++) ;
    if (i == BOND_OPTIONS) { snprintf (err, errsize, "a bond has no option '%s'", name); return -1; }
    snprintf (out, 256, "%s", value);
    switch (bond_option[i].kind) {
    case 'i': if (nm_parse_dec (value, bond_option[i].max, &v) || v < bond_option[i].min) goto wrong; return 0;
    case 'w': if ((v = bond_word (bond_option[i].words, value)) < 0) goto wrong; return 0;
    case 'n': if (!nm_is_ifname (value)) goto wrong; return 0;
    case 'm': if (nm_parse_mac (value, mac, 6) != 6) goto wrong; return 0;
    default:
        if (!*value || !(copy = strdup (value))) goto wrong;
        for (char *w = strtok_r (copy, ",", &save); w; w = strtok_r (NULL, ",", &save))
            if (w += strspn (w, " "), nm_ip_text (bond_option[i].kind == 'a' ? AF_INET : AF_INET6, w, ip)) { free (copy); goto wrong; }
        free (copy);
        return 0;
    }
wrong:
    snprintf (err, errsize, "wrong value '%s' of the bond option '%s'", value, name);
    return -1;
}

/* The option that WORD begins: 0, -1 for none, -2 for several. */
int
nm_bond_name (const char *word, char out[32])
{
    size_t k = strlen (word);
    int found = -1;

    for (size_t i = 0; k && i < BOND_OPTIONS; i++) {
        if (strncasecmp (bond_option[i].name, word, k)) continue;
        if (found < 0 || !bond_option[i].name[k]) snprintf (out, 32, "%s", bond_option[i].name);
        if (!bond_option[i].name[k]) return 0;
        found = found == -1 ? 0 : -2;
    }
    return found;
}

static const char *
bond_get (const struct nm_value *v, const char *name)
{
    for (size_t i = 0; i < v->n; i++) if (!strcmp (v->key[i], name)) return v->item[i];
    return NULL;
}
static int64_t bond_num (const struct nm_value *v, const char *name) { const char *t = bond_get (v, name); return t ? strtoll (t, NULL, 10) : 0; }

int
nm_bond_check (struct nm_conn *c, char *err, size_t errsize)
{
    struct nm_value *v = nm_value_get (c, "bond", "options");
    struct nm_setting *s = nm_setting_get (c, "bond");
    const char *t;
    char out[256], *name;
    int mode;

    if (!s) return 0;
    /* what the driver would refuse is left out of a file */
    for (size_t i = 0; v && i < v->n; ) if (nm_bond_option (v->key[i], v->item[i], out, err, errsize)) nm_value_drop (v, i); else i++;
    if (!v) v = nm_value_make (s, nm_prop_named (s->section, "options"));
    if (!(t = bond_get (v, "mode")) && c->checked) { snprintf (err, errsize, "bond.options: 'mode' has to be set"); return -1; }
    if (!t) { nm_value_push (v, "balance-rr", "mode"); t = "balance-rr"; }
    mode = bond_word (bond_option[0].words, t);
    for (size_t i = 0; i < v->n; i++)
        if (!strcmp (v->key[i], "mode")) {
            const char *w = bond_option[0].words;
            for (int k = 0; k < mode; k++) w = strchr (w, ',') + 1;
            if (!(name = strndup (w, strcspn (w, ",")))) abort ();
            free (v->item[i]); v->item[i] = name;
        }
#define NO(...) do { snprintf (err, errsize, "bond.options: " __VA_ARGS__); return -1; } while (0)
    if (nm_setting_get (c, "infiniband") && mode != 1) NO ("with InfiniBand the mode is 'active-backup'");
    if (bond_num (v, "arp_missed_max") > 0 && mode >= 5) NO ("'arp_missed_max' does not go with this mode");
    if (bond_num (v, "arp_interval") > 0 && mode >= 5) NO ("'arp_interval' does not go with this mode");
    if (bond_get (v, "miimon") && !bond_num (v, "miimon") && (bond_num (v, "updelay") || bond_num (v, "downdelay") || bond_num (v, "peer_notif_delay"))) NO ("'updelay', 'downdelay' and 'peer_notif_delay' need 'miimon'");
    if (bond_get (v, "primary") && mode != 1 && mode != 5 && mode != 6) NO ("'primary' does not go with this mode");
    if (mode != 4 && bond_get (v, "lacp_rate") && bond_word ("slow,fast", bond_get (v, "lacp_rate")) != 0) NO ("'lacp_rate' needs the mode '802.3ad'");
    if (mode != 4 && bond_get (v, "lacp_active")) NO ("'lacp_active' needs the mode '802.3ad'");
    if (bond_num (v, "arp_interval") > 0) {
        if (!bond_get (v, "arp_ip_target") && !(bond_get (v, "ns_ip6_target") && mode != 4)) NO ("'arp_interval' needs 'arp_ip_target' or 'ns_ip6_target'");
    } else if (bond_get (v, "arp_ip_target") || bond_get (v, "ns_ip6_target")) NO ("'arp_ip_target' and 'ns_ip6_target' need 'arp_interval'");
    if (bond_num (v, "num_grat_arp") != bond_num (v, "num_unsol_na") && bond_get (v, "num_grat_arp") && bond_get (v, "num_unsol_na")) NO ("'num_grat_arp' and 'num_unsol_na' differ");
    if (bond_num (v, "balance-slb") && mode != 2) NO ("'balance-slb' needs the mode 'balance-xor'");
    if (bond_num (v, "balance-slb") && (t = bond_get (v, "xmit_hash_policy")) && bond_word ("layer2,layer3+4,layer2+3,encap2+3,encap3+4,vlan+srcmac", t) != 5) NO ("'balance-slb' needs the xmit_hash_policy 'vlan+srcmac'");
#undef NO
    return 0;
}

/* Whether the option NAME means something in the mode of the bond; what does
   not is left out of a file. */
int
nm_bond_goes (const struct nm_conn *c, const char *name)
{
    static const struct { const char *names; unsigned modes; } only[] = {
        { "arp_interval,arp_ip_target,arp_validate,ns_ip6_target", 1 << 0 | 1 << 1 | 1 << 2 | 1 << 3 },
        { "active_slave", 1 << 1 | 1 << 5 | 1 << 6 }, { "packets_per_slave", 1 << 0 }, { "tlb_dynamic_lb", 1 << 5 | 1 << 6 },
        { "lacp_rate,lacp_active,ad_actor_sys_prio,ad_actor_system,ad_user_port_key", 1 << 4 } };
    const struct nm_value *v = nm_value_get (c, "bond", "options");
    const char *mode = v ? bond_get (v, "mode") : NULL;
    int at = mode ? bond_word (bond_option[0].words, mode) : -1;

    for (size_t i = 0; at >= 0 && i < sizeof only / sizeof only[0]; i++)
        if (nm_word_in (only[i].names, name)) return (only[i].modes >> at) & 1;
    return 1;
}
