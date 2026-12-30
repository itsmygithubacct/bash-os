/* SPDX-License-Identifier: MIT */
/* The kinds of links that ip knows more about than their name: how their
   settings are shown and how they are read. */
#ifndef BASHOS_IP_KINDS_H
#define BASHOS_IP_KINDS_H

#include <grp.h>
#include <linux/if_bridge.h>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <linux/if_tunnel.h>
#include <linux/veth.h>
#include <pwd.h>

/* How a field is stored and shown. */
enum ip_field_type {
    IF_U8 = 1, IF_U16, IF_U32, IF_U64, IF_BE16,
    IF_ON,                      /* a byte; on or off, a truth value in JSON */
    IF_ON_TEXT,                 /* the same, but JSON does not show it */
    IF_TIMER, IF_VLAN, IF_BRIDGE_ID, IF_MAC,
    IF_HEX16, IF_HEX16_0,       /* the second without 0x for 0 only in JSON */
    IF_PORT, IF_NHID,           /* a device or number, shown unless it is 0 */
    IF_STATE,                   /* a word, but read as a number */
    IF_DEVICE, IF_WORD8, IF_WORD32, IF_INET, IF_INET6, IF_SKIP
};

struct ip_field {
    unsigned short attr;
    unsigned char type;
    const char *text;                   /* its name in text and as a word */
    const char *json;                   /* in JSON, if that differs */
    const char *const *words;           /* the names of its values */
    const char *wrong;                  /* what a bad value is called */
};

static const char *const ik_bond_modes[] = { "balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb", NULL };
static const char *const ik_bond_validate[] = { "none", "active", "backup", "all", "filter", "filter_active", "filter_backup", NULL };
static const char *const ik_bond_targets[] = { "any", "all", NULL };
static const char *const ik_bond_reselect[] = { "always", "better", "failure", NULL };
static const char *const ik_bond_mac[] = { "none", "active", "follow", NULL };
static const char *const ik_bond_hash[] = { "layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4", "vlan+srcmac", NULL };
static const char *const ik_off_on[] = { "off", "on", NULL };
static const char *const ik_slow_fast[] = { "slow", "fast", NULL };
static const char *const ik_bond_select[] = { "stable", "bandwidth", "count", NULL };
static const char *const ik_port_states[] = { "disabled", "listening", "learning", "forwarding", "blocking", NULL };
static const char *const ik_bond_slave_state[] = { "ACTIVE", "BACKUP", NULL };
static const char *const ik_bond_slave_mii[] = { "UP", "GOING_DOWN", "DOWN", "GOING_BACK", NULL };

static const struct ip_field ik_bridge[] = {
    { IFLA_BR_FORWARD_DELAY, IF_U32, "forward_delay", 0, 0, 0 }, { IFLA_BR_HELLO_TIME, IF_U32, "hello_time", 0, 0, 0 },
    { IFLA_BR_MAX_AGE, IF_U32, "max_age", 0, 0, 0 }, { IFLA_BR_AGEING_TIME, IF_U32, "ageing_time", 0, 0, 0 },
    { IFLA_BR_STP_STATE, IF_U32, "stp_state", 0, 0, 0 }, { IFLA_BR_PRIORITY, IF_U16, "priority", 0, 0, 0 },
    { IFLA_BR_VLAN_FILTERING, IF_U8, "vlan_filtering", 0, 0, 0 }, { IFLA_BR_VLAN_PROTOCOL, IF_VLAN, "vlan_protocol", 0, 0, 0 },
    { IFLA_BR_BRIDGE_ID, IF_BRIDGE_ID, "bridge_id", 0, 0, 0 }, { IFLA_BR_ROOT_ID, IF_BRIDGE_ID, "designated_root", "root_id", 0, 0 },
    { IFLA_BR_ROOT_PORT, IF_U16, "root_port", 0, 0, 0 }, { IFLA_BR_ROOT_PATH_COST, IF_U32, "root_path_cost", 0, 0, 0 },
    { IFLA_BR_TOPOLOGY_CHANGE, IF_U8, "topology_change", 0, 0, 0 }, { IFLA_BR_TOPOLOGY_CHANGE_DETECTED, IF_U8, "topology_change_detected", 0, 0, 0 },
    { IFLA_BR_HELLO_TIMER, IF_TIMER, "hello_timer", 0, 0, 0 }, { IFLA_BR_TCN_TIMER, IF_TIMER, "tcn_timer", 0, 0, 0 },
    { IFLA_BR_TOPOLOGY_CHANGE_TIMER, IF_TIMER, "topology_change_timer", 0, 0, 0 }, { IFLA_BR_GC_TIMER, IF_TIMER, "gc_timer", 0, 0, 0 },
    { IFLA_BR_FDB_N_LEARNED, IF_U32, "fdb_n_learned", 0, 0, 0 }, { IFLA_BR_FDB_MAX_LEARNED, IF_U32, "fdb_max_learned", 0, 0, 0 },
    { IFLA_BR_VLAN_DEFAULT_PVID, IF_U16, "vlan_default_pvid", 0, 0, 0 }, { IFLA_BR_VLAN_STATS_ENABLED, IF_U8, "vlan_stats_enabled", 0, 0, 0 },
    { IFLA_BR_VLAN_STATS_PER_PORT, IF_U8, "vlan_stats_per_port", 0, 0, 0 }, { IFLA_BR_GROUP_FWD_MASK, IF_HEX16, "group_fwd_mask", 0, 0, 0 },
    { IFLA_BR_GROUP_ADDR, IF_MAC, "group_address", "group_addr", 0, 0 }, { IFLA_BR_MCAST_SNOOPING, IF_U8, "mcast_snooping", 0, 0, 0 },
    { IFLA_BR_MULTI_BOOLOPT, IF_SKIP, NULL, 0, 0, 0 },
    { IFLA_BR_MCAST_ROUTER, IF_U8, "mcast_router", 0, 0, 0 }, { IFLA_BR_MCAST_QUERY_USE_IFADDR, IF_U8, "mcast_query_use_ifaddr", 0, 0, 0 },
    { IFLA_BR_MCAST_QUERIER, IF_U8, "mcast_querier", 0, 0, 0 }, { IFLA_BR_MCAST_HASH_ELASTICITY, IF_U32, "mcast_hash_elasticity", 0, 0, 0 },
    { IFLA_BR_MCAST_HASH_MAX, IF_U32, "mcast_hash_max", 0, 0, 0 },
    { IFLA_BR_MCAST_LAST_MEMBER_CNT, IF_U32, "mcast_last_member_count", "mcast_last_member_cnt", 0, 0 },
    { IFLA_BR_MCAST_STARTUP_QUERY_CNT, IF_U32, "mcast_startup_query_count", "mcast_startup_query_cnt", 0, 0 },
    { IFLA_BR_MCAST_LAST_MEMBER_INTVL, IF_U64, "mcast_last_member_interval", "mcast_last_member_intvl", 0, 0 },
    { IFLA_BR_MCAST_MEMBERSHIP_INTVL, IF_U64, "mcast_membership_interval", "mcast_membership_intvl", 0, 0 },
    { IFLA_BR_MCAST_QUERIER_INTVL, IF_U64, "mcast_querier_interval", "mcast_querier_intvl", 0, 0 },
    { IFLA_BR_MCAST_QUERY_INTVL, IF_U64, "mcast_query_interval", "mcast_query_intvl", 0, 0 },
    { IFLA_BR_MCAST_QUERY_RESPONSE_INTVL, IF_U64, "mcast_query_response_interval", "mcast_query_response_intvl", 0, 0 },
    { IFLA_BR_MCAST_STARTUP_QUERY_INTVL, IF_U64, "mcast_startup_query_interval", "mcast_startup_query_intvl", 0, 0 },
    { IFLA_BR_MCAST_STATS_ENABLED, IF_U8, "mcast_stats_enabled", 0, 0, 0 }, { IFLA_BR_MCAST_IGMP_VERSION, IF_U8, "mcast_igmp_version", 0, 0, 0 },
    { IFLA_BR_MCAST_MLD_VERSION, IF_U8, "mcast_mld_version", 0, 0, 0 }, { IFLA_BR_NF_CALL_IPTABLES, IF_U8, "nf_call_iptables", 0, 0, 0 },
    { IFLA_BR_NF_CALL_IP6TABLES, IF_U8, "nf_call_ip6tables", 0, 0, 0 }, { IFLA_BR_NF_CALL_ARPTABLES, IF_U8, "nf_call_arptables", 0, 0, 0 },
    { 0, 0, 0, 0, 0, 0 } };

static const struct ip_field ik_bridge_port[] = {
    { IFLA_BRPORT_STATE, IF_STATE, "state", 0, ik_port_states, "state is invalid" }, { IFLA_BRPORT_PRIORITY, IF_U16, "priority", 0, 0, "priority is invalid" },
    { IFLA_BRPORT_COST, IF_U32, "cost", 0, 0, "cost is invalid" }, { IFLA_BRPORT_MODE, IF_ON, "hairpin", 0, 0, 0 }, { IFLA_BRPORT_GUARD, IF_ON, "guard", 0, 0, 0 },
    { IFLA_BRPORT_PROTECT, IF_ON, "root_block", 0, 0, 0 }, { IFLA_BRPORT_FAST_LEAVE, IF_ON, "fastleave", 0, 0, 0 },
    { IFLA_BRPORT_LEARNING, IF_ON, "learning", 0, 0, 0 }, { IFLA_BRPORT_UNICAST_FLOOD, IF_ON, "flood", 0, 0, 0 },
    { IFLA_BRPORT_ID, IF_HEX16, "port_id", "id", 0, 0 }, { IFLA_BRPORT_NO, IF_HEX16, "port_no", "no", 0, 0 },
    { IFLA_BRPORT_DESIGNATED_PORT, IF_U16, "designated_port", 0, 0, 0 }, { IFLA_BRPORT_DESIGNATED_COST, IF_U16, "designated_cost", 0, 0, 0 },
    { IFLA_BRPORT_BRIDGE_ID, IF_BRIDGE_ID, "designated_bridge", "bridge_id", 0, 0 }, { IFLA_BRPORT_ROOT_ID, IF_BRIDGE_ID, "designated_root", "root_id", 0, 0 },
    { IFLA_BRPORT_HOLD_TIMER, IF_TIMER, "hold_timer", 0, 0, 0 }, { IFLA_BRPORT_MESSAGE_AGE_TIMER, IF_TIMER, "message_age_timer", 0, 0, 0 },
    { IFLA_BRPORT_FORWARD_DELAY_TIMER, IF_TIMER, "forward_delay_timer", 0, 0, 0 }, { IFLA_BRPORT_TOPOLOGY_CHANGE_ACK, IF_U8, "topology_change_ack", 0, 0, 0 },
    { IFLA_BRPORT_CONFIG_PENDING, IF_U8, "config_pending", 0, 0, 0 }, { IFLA_BRPORT_PROXYARP, IF_ON, "proxy_arp", 0, 0, 0 },
    { IFLA_BRPORT_PROXYARP_WIFI, IF_ON, "proxy_arp_wifi", 0, 0, 0 }, { IFLA_BRPORT_MULTICAST_ROUTER, IF_U8, "mcast_router", "multicast_router", 0, 0 },
    { IFLA_BRPORT_FAST_LEAVE, IF_ON_TEXT, "mcast_fast_leave", 0, 0, 0 }, { IFLA_BRPORT_MCAST_FLOOD, IF_ON, "mcast_flood", 0, 0, 0 },
    { IFLA_BRPORT_BCAST_FLOOD, IF_ON, "bcast_flood", 0, 0, 0 }, { IFLA_BRPORT_MCAST_TO_UCAST, IF_ON, "mcast_to_unicast", 0, 0, 0 },
    { IFLA_BRPORT_NEIGH_SUPPRESS, IF_ON, "neigh_suppress", 0, 0, 0 }, { IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, IF_ON, "neigh_vlan_suppress", 0, 0, 0 },
    { IFLA_BRPORT_GROUP_FWD_MASK, IF_HEX16, "group_fwd_mask", 0, 0, 0 }, { IFLA_BRPORT_GROUP_FWD_MASK, IF_HEX16_0, "group_fwd_mask_str", 0, 0, 0 },
    { IFLA_BRPORT_VLAN_TUNNEL, IF_ON, "vlan_tunnel", 0, 0, 0 }, { IFLA_BRPORT_ISOLATED, IF_ON, "isolated", 0, 0, 0 },
    { IFLA_BRPORT_LOCKED, IF_ON, "locked", 0, 0, 0 }, { IFLA_BRPORT_MAB, IF_ON, "mab", 0, 0, 0 },
    { IFLA_BRPORT_BACKUP_PORT, IF_PORT, "backup_port", 0, 0, 0 }, { IFLA_BRPORT_BACKUP_NHID, IF_NHID, "backup_nhid", 0, 0, "backup_nhid is invalid" }, { 0, 0, 0, 0, 0, 0 } };

static const struct ip_field ik_bond[] = {
    { IFLA_BOND_MODE, IF_WORD8, "mode", 0, ik_bond_modes, "invalid mode" }, { IFLA_BOND_ACTIVE_SLAVE, IF_DEVICE, "active_slave", 0, 0, 0 },
    { IFLA_BOND_MIIMON, IF_U32, "miimon", 0, 0, "invalid miimon" }, { IFLA_BOND_UPDELAY, IF_U32, "updelay", 0, 0, "invalid updelay" },
    { IFLA_BOND_DOWNDELAY, IF_U32, "downdelay", 0, 0, "invalid downdelay" }, { IFLA_BOND_PEER_NOTIF_DELAY, IF_U32, "peer_notify_delay", 0, 0, "invalid peer_notify_delay" },
    { IFLA_BOND_USE_CARRIER, IF_U8, "use_carrier", 0, 0, "invalid use_carrier" }, { IFLA_BOND_ARP_INTERVAL, IF_U32, "arp_interval", 0, 0, "invalid arp_interval" },
    { IFLA_BOND_MISSED_MAX, IF_U8, "arp_missed_max", 0, 0, "invalid arp_missed_max" },
    { IFLA_BOND_ARP_IP_TARGET, IF_INET, "arp_ip_target", 0, 0, 0 }, { IFLA_BOND_NS_IP6_TARGET, IF_INET6, "ns_ip6_target", 0, 0, 0 },
    { IFLA_BOND_ARP_VALIDATE, IF_WORD32, "arp_validate", 0, ik_bond_validate, "invalid arp_validate" },
    { IFLA_BOND_ARP_ALL_TARGETS, IF_WORD32, "arp_all_targets", 0, ik_bond_targets, "invalid arp_all_targets" }, { IFLA_BOND_PRIMARY, IF_DEVICE, "primary", 0, 0, 0 },
    { IFLA_BOND_PRIMARY_RESELECT, IF_WORD8, "primary_reselect", 0, ik_bond_reselect, "invalid primary_reselect" },
    { IFLA_BOND_FAIL_OVER_MAC, IF_WORD8, "fail_over_mac", 0, ik_bond_mac, "invalid fail_over_mac" },
    { IFLA_BOND_XMIT_HASH_POLICY, IF_WORD8, "xmit_hash_policy", 0, ik_bond_hash, "invalid xmit_hash_policy" },
    { IFLA_BOND_RESEND_IGMP, IF_U32, "resend_igmp", 0, 0, "invalid resend_igmp" }, { IFLA_BOND_NUM_PEER_NOTIF, IF_U8, "num_grat_arp", "num_peer_notif", 0, "invalid num_grat_arp|num_unsol_na" },
    { IFLA_BOND_ALL_SLAVES_ACTIVE, IF_U8, "all_slaves_active", 0, 0, "invalid all_slaves_active" }, { IFLA_BOND_MIN_LINKS, IF_U32, "min_links", 0, 0, "invalid min_links" },
    { IFLA_BOND_LP_INTERVAL, IF_U32, "lp_interval", 0, 0, "invalid lp_interval" }, { IFLA_BOND_PACKETS_PER_SLAVE, IF_U32, "packets_per_slave", 0, 0, "invalid packets_per_slave" },
    { IFLA_BOND_AD_LACP_ACTIVE, IF_WORD8, "lacp_active", "ad_lacp_active", ik_off_on, "invalid lacp_active" },
    { IFLA_BOND_AD_LACP_RATE, IF_WORD8, "lacp_rate", "ad_lacp_rate", ik_slow_fast, "invalid lacp_rate" },
    { IFLA_BOND_COUPLED_CONTROL, IF_ON, "coupled_control", 0, 0, 0 },
    { IFLA_BOND_AD_SELECT, IF_WORD8, "ad_select", 0, ik_bond_select, "invalid ad_select" },
    { IFLA_BOND_AD_ACTOR_SYS_PRIO, IF_U16, "ad_actor_sys_prio", 0, 0, "invalid ad_actor_sys_prio" }, { IFLA_BOND_AD_USER_PORT_KEY, IF_U16, "ad_user_port_key", 0, 0, "invalid ad_user_port_key" },
    { IFLA_BOND_AD_ACTOR_SYSTEM, IF_MAC, "ad_actor_system", 0, 0, 0 }, { IFLA_BOND_TLB_DYNAMIC_LB, IF_U8, "tlb_dynamic_lb", 0, 0, "invalid tlb_dynamic_lb" },
    { 0, 0, 0, 0, 0, 0 } };

static const struct ip_field ik_bond_slave[] = {
    { IFLA_BOND_SLAVE_STATE, IF_WORD8, "state", 0, ik_bond_slave_state, 0 }, { IFLA_BOND_SLAVE_MII_STATUS, IF_WORD8, "mii_status", 0, ik_bond_slave_mii, 0 },
    { IFLA_BOND_SLAVE_LINK_FAILURE_COUNT, IF_U32, "link_failure_count", 0, 0, 0 }, { IFLA_BOND_SLAVE_PERM_HWADDR, IF_MAC, "perm_hwaddr", 0, 0, 0 },
    { IFLA_BOND_SLAVE_QUEUE_ID, IF_U16, "queue_id", 0, 0, "queue_id is invalid" }, { IFLA_BOND_SLAVE_PRIO, IF_U32, "prio", 0, 0, "prio is invalid" },
    { IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, IF_U16, "ad_aggregator_id", 0, 0, 0 }, { IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE, IF_U8, "ad_actor_oper_port_state", 0, 0, 0 },
    { IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE, IF_U16, "ad_partner_oper_port_state", 0, 0, 0 }, { 0, 0, 0, 0, 0, 0 } };

static const char *
ik_vlan_name (unsigned p)
{
    return p == 0x8100 ? "802.1Q" : p == 0x88a8 ? "802.1ad" : ip_text ("[%u]", p);
}

static void
ik_show_fields (const struct ip_field *f, ip_attrs *tb)
{
    for (; f->type; f++) {
        const struct rtattr *a = tb[f->attr];
        const char *json = f->json ? f->json : f->text;
        if (!a)
            continue;
        unsigned long long v = ip_value (a);
        const uint8_t *b = RTA_DATA (a);
        switch (f->type) {
        case IF_U8: case IF_U16: case IF_U32: case IF_U64: case IF_BE16:
            ip_only ("%s ", f->text);
            ip_put_u (json, "%llu ", f->type == IF_BE16 ? ntohs ((uint16_t) v) : v);
            break;
        case IF_ON: ip_put_on (json, f->text, v != 0); break;
        case IF_ON_TEXT:
            ip_only ("%s %s ", f->text, v ? "on" : "off");
            break;
        case IF_TIMER:
            ip_only ("%s %4llu.%.2llu ", f->text, v / 100, v % 100);
            if (ip.json) {
                ip_json_next (json);
                printf ("%llu.%.2llu", v / 100, v % 100);
            }
            break;
        case IF_VLAN:
            ip_only ("%s ", f->text);
            ip_put (json, "%s ", ik_vlan_name (ntohs ((uint16_t) v)));
            break;
        case IF_BRIDGE_ID:
            if (ip_size (a) < 8)
                break;
            ip_only ("%s ", f->text);
            ip_put (json, "%s ", ip_text ("%.2x%.2x.%x:%x:%x:%x:%x:%x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]));
            break;
        case IF_MAC:
            ip_only ("%s ", f->text);
            ip_put (json, "%s ", ip_mac (b, ip_size (a)));
            break;
        case IF_HEX16:
            ip_only ("%s ", f->text);
            ip_put_x (json, "%#llx ", v);
            break;
        case IF_HEX16_0:
            ip_only ("%s ", f->text);
            ip_put (json, "%s ", ip_text ("0x%llx", v));
            break;
        case IF_NHID:
            if (v)
                ip_only ("%s ", f->text), ip_put_u (json, "%llu ", v);
            break;
        case IF_DEVICE: case IF_PORT:
            if (v) {
                ip_only ("%s ", f->text);
                ip_put (json, "%s ", ip_device ((unsigned) v));
            }
            break;
        case IF_STATE: case IF_WORD8: case IF_WORD32: {
            unsigned i = 0;
            while (f->words[i] && i != v)
                i++;
            ip_only ("%s ", f->text);
            if (f->words == ik_bond_validate && !v)
                ip_put_null (json, "none ");
            else if (f->words[i])
                ip_put (json, "%s ", f->words[i]);
            else
                ip_put_u (json, "%llu ", v);
            break;
        }
        case IF_INET: case IF_INET6: {
            ip_attrs in[17];
            ip_nested (in, 16, a);
            if (!in[0])
                break;
            ip_only ("%s ", f->text);
            ip_open (json, '[');
            for (int i = 0; i < 16; i++)
                if (in[i]) {
                    ip_only ("%s", i ? "," : "");
                    ip_put ("", "%s", ip_address_of (f->type == IF_INET ? AF_INET : AF_INET6, in[i]));
                }
            ip_only (" ");
            ip_close ();
            break;
        }
        case IF_SKIP: {
            static const char *const names[] = { "no_linklocal_learn", "mcast_vlan_snooping", "mst_enabled" };
            struct br_boolopt_multi m;
            if (ip_size (a) < sizeof m)
                break;
            memcpy (&m, b, sizeof m);
            for (int i = 0; i < 3; i++)
                if (m.optmask & 1u << i) {
                    ip_only ("%s ", names[i]);
                    ip_put_u (names[i], "%llu ", !!(m.optval & 1u << i));
                }
            break;
        }
        }
    }
}

/* ---- the kinds one by one ---- */

static void
ik_show_vlan (ip_attrs *tb)
{
    static const char *const names[] = { "REORDER_HDR", "GVRP", "MVRP", "LOOSE_BINDING", "BRIDGE_BINDING" };
    static const unsigned bits[] = { 1, 2, 8, 4, 16 };
    if (tb[IFLA_VLAN_PROTOCOL])
        ip_put ("protocol", "protocol %s ", ik_vlan_name (ntohs ((uint16_t) ip_value (tb[IFLA_VLAN_PROTOCOL]))));
    if (tb[IFLA_VLAN_ID])
        ip_put_u ("id", "id %llu ", ip_value (tb[IFLA_VLAN_ID]));
    if (tb[IFLA_VLAN_FLAGS]) {
        struct ifla_vlan_flags f = { 0, 0 };
        memcpy (&f, RTA_DATA (tb[IFLA_VLAN_FLAGS]), ip_size (tb[IFLA_VLAN_FLAGS]) < sizeof f ? 0 : sizeof f);
        int more = 0;
        ip_open ("flags", '[');
        ip_only ("<");
        for (int i = 0; i < 5; i++)
            if (f.flags & bits[i]) {
                f.flags &= ~bits[i];
                ip_only ("%s", more++ ? "," : "");
                ip_put ("", "%s", names[i]);
            }
        if (f.flags)
            ip_put ("", more ? ",%s" : "%s", ip_text ("%x", f.flags));
        ip_only ("> ");
        ip_close ();
    }
    for (int way = 0; way < 2; way++) {
        const struct rtattr *a = tb[way ? IFLA_VLAN_EGRESS_QOS : IFLA_VLAN_INGRESS_QOS];
        const char *name = way ? "egress" : "ingress";
        if (!a)
            continue;
        ip_open (ip_text ("%s_qos", name), '[');
        ip_only ("%s      %s-qos-map { ", ip.oneline ? "\\" : "\n", name);
        int n = (int) ip_size (a);
        for (const struct rtattr *i = RTA_DATA (a); RTA_OK (i, n); i = RTA_NEXT (i, n))
            if (i->rta_type == IFLA_VLAN_QOS_MAPPING && ip_size (i) >= sizeof (struct ifla_vlan_qos_mapping)) {
                struct ifla_vlan_qos_mapping m;
                memcpy (&m, RTA_DATA (i), sizeof m);
                ip_open (NULL, '{');
                ip_put_u ("from", "%llu", m.from);
                ip_put_u ("to", ":%llu ", m.to);
                ip_close ();
            }
        ip_only ("} ");
        ip_close ();
    }
}

static const struct ip_label ik_macvlan_modes[] = { { 1, "private" }, { 2, "vepa" }, { 4, "bridge" }, { 8, "passthru" }, { 16, "source" }, { 0, NULL } };

static void
ik_show_macvlan (ip_attrs *tb)
{
    if (!tb[IFLA_MACVLAN_MODE])
        return;
    unsigned mode = (unsigned) ip_value (tb[IFLA_MACVLAN_MODE]);
    ip_put ("mode", "mode %s ", ip_label_of (ik_macvlan_modes, mode));
    if (tb[IFLA_MACVLAN_FLAGS] && ip_value (tb[IFLA_MACVLAN_FLAGS]) & 1)
        ip_put_true ("nopromisc", "nopromisc ", 1);
    if (tb[IFLA_MACVLAN_FLAGS] && ip_value (tb[IFLA_MACVLAN_FLAGS]) & 2)
        ip_put_true ("nodst", "nodst ", 1);
    if (tb[IFLA_MACVLAN_BC_QUEUE_LEN])
        ip_put_u ("bcqueuelen", "bcqueuelen %llu ", ip_value (tb[IFLA_MACVLAN_BC_QUEUE_LEN]));
    if (tb[IFLA_MACVLAN_BC_QUEUE_LEN_USED])
        ip_put_u ("usedbcqueuelen", "usedbcqueuelen %llu ", ip_value (tb[IFLA_MACVLAN_BC_QUEUE_LEN_USED]));
    if (tb[IFLA_MACVLAN_BC_CUTOFF])
        ip_put_u ("bclim", "bclim %llu ", ip_value (tb[IFLA_MACVLAN_BC_CUTOFF]));
    if (mode == MACVLAN_MODE_SOURCE && tb[IFLA_MACVLAN_MACADDR_COUNT]) {
        ip_put_u ("macaddr_count", "remotes (%llu) ", ip_value (tb[IFLA_MACVLAN_MACADDR_COUNT]));
        ip_open ("macaddr_data", '[');
        int n = (int) ip_size (tb[IFLA_MACVLAN_MACADDR_DATA]);
        if (tb[IFLA_MACVLAN_MACADDR_DATA])
            for (const struct rtattr *a = RTA_DATA (tb[IFLA_MACVLAN_MACADDR_DATA]); RTA_OK (a, n); a = RTA_NEXT (a, n))
                if (a->rta_type == IFLA_MACVLAN_MACADDR)
                    ip_put ("", "%s ", ip_mac (RTA_DATA (a), ip_size (a)));
        ip_close ();
    }
}

static const char *const ik_ipvlan_modes[] = { "l2", "l3", "l3s", NULL };

static void
ik_show_ipvlan (ip_attrs *tb)
{
    if (tb[IFLA_IPVLAN_MODE]) {
        unsigned long long v = ip_value (tb[IFLA_IPVLAN_MODE]);
        ip_put ("mode", " mode %s ", v < 3 ? ik_ipvlan_modes[v] : "unknown");
    }
    if (tb[IFLA_IPVLAN_FLAGS]) {
        unsigned long long v = ip_value (tb[IFLA_IPVLAN_FLAGS]);
        ip_put_true (v & 1 ? "private" : v & 2 ? "vepa" : "bridge", v & 1 ? "private " : v & 2 ? "vepa " : "bridge ", 1);
    }
}

static void
ik_show_table (ip_attrs *tb)
{
    if (tb[IFLA_VRF_TABLE])
        ip_put_u ("table", "table %llu ", ip_value (tb[IFLA_VRF_TABLE]));
}

static void
ik_show_tun (ip_attrs *tb)
{
    if (tb[IFLA_TUN_TYPE]) {
        unsigned long long v = ip_value (tb[IFLA_TUN_TYPE]);
        ip_put ("type", "type %s ", v == IFF_TUN ? "tun" : v == IFF_TAP ? "tap" : "UNKNOWN");
    }
    ip_put_on ("pi", "pi", tb[IFLA_TUN_PI] && ip_value (tb[IFLA_TUN_PI]));
    ip_put_on ("vnet_hdr", "vnet_hdr", tb[IFLA_TUN_VNET_HDR] && ip_value (tb[IFLA_TUN_VNET_HDR]));
    if (tb[IFLA_TUN_MULTI_QUEUE]) {
        int many = ip_value (tb[IFLA_TUN_MULTI_QUEUE]) != 0;
        if (many || ip.json)
            ip_put_on ("multi_queue", "multi_queue", many);
        if (many && tb[IFLA_TUN_NUM_QUEUES] && tb[IFLA_TUN_NUM_DISABLED_QUEUES]) {
            ip_put_u ("numqueues", "numqueues %llu ", ip_value (tb[IFLA_TUN_NUM_QUEUES]));
            ip_put_u ("numdisabled", "numdisabled %llu ", ip_value (tb[IFLA_TUN_NUM_DISABLED_QUEUES]));
        }
    }
    ip_put_on ("persist", "persist", tb[IFLA_TUN_PERSIST] && ip_value (tb[IFLA_TUN_PERSIST]));
    struct passwd *user = tb[IFLA_TUN_OWNER] && !ip.numeric ? getpwuid ((uid_t) ip_value (tb[IFLA_TUN_OWNER])) : NULL;
    struct group *group = tb[IFLA_TUN_GROUP] && !ip.numeric ? getgrgid ((gid_t) ip_value (tb[IFLA_TUN_GROUP])) : NULL;
    if (user)
        ip_put ("user", "user %s ", user->pw_name);
    else if (tb[IFLA_TUN_OWNER])
        ip_put_u ("user", "user %llu ", ip_value (tb[IFLA_TUN_OWNER]));
    if (group)
        ip_put ("group", "group %s ", group->gr_name);
    else if (tb[IFLA_TUN_GROUP])
        ip_put_u ("group", "group %llu ", ip_value (tb[IFLA_TUN_GROUP]));
}

static int
ik_multicast (int family, const struct rtattr *a)
{
    const uint8_t *b = RTA_DATA (a);
    return family == AF_INET ? (b[0] & 0xf0) == 0xe0 : b[0] == 0xff;
}

static int
ik_is_any (const struct rtattr *a)
{
    const uint8_t *b = RTA_DATA (a);
    for (size_t i = 0; i < ip_size (a); i++)
        if (b[i])
            return 0;
    return 1;
}

static void
ik_show_vxlan (ip_attrs *tb)
{
    static const struct { unsigned short attr; const char *json, *text; int shown; } flags[] = {
        { IFLA_VXLAN_LEARNING, "learning", "nolearning ", 0 }, { IFLA_VXLAN_PROXY, "proxy", "proxy ", 1 }, { IFLA_VXLAN_RSC, "rsc", "rsc ", 1 },
        { IFLA_VXLAN_L2MISS, "l2miss", "l2miss ", 1 }, { IFLA_VXLAN_L3MISS, "l3miss", "l3miss ", 1 },
        { IFLA_VXLAN_UDP_CSUM, "udp_csum", "noudp_csum ", 0 }, { IFLA_VXLAN_UDP_ZERO_CSUM6_TX, "udp_zero_csum6_tx", "udp_zero_csum6_tx ", 1 },
        { IFLA_VXLAN_UDP_ZERO_CSUM6_RX, "udp_zero_csum6_rx", "udp_zero_csum6_rx ", 1 }, { IFLA_VXLAN_REMCSUM_TX, "remcsum_tx", "remcsum_tx ", 1 },
        { IFLA_VXLAN_REMCSUM_RX, "remcsum_rx", "remcsum_rx ", 1 }, { IFLA_VXLAN_LOCALBYPASS, "localbypass", "nolocalbypass ", 0 } };
    static const char *const df[] = { "unset", "set", "inherit" };
    const struct rtattr *a;

    int external = tb[IFLA_VXLAN_COLLECT_METADATA] && ip_value (tb[IFLA_VXLAN_COLLECT_METADATA]);
    if (!tb[IFLA_VXLAN_ID])
        return;
    ip_put_u ("id", "id %llu ", ip_value (tb[IFLA_VXLAN_ID]));
    for (int family = AF_INET;; family = AF_INET6) {
        a = tb[family == AF_INET ? IFLA_VXLAN_GROUP : IFLA_VXLAN_GROUP6];
        const char *six = family == AF_INET ? "" : "6";
        if (a && ip_size (a) >= (size_t) ip_bits (family) / 8 && !ik_is_any (a))
            ip_put (ik_multicast (family, a) ? ip_text ("group%s", six) : ip_text ("remote%s", six),
                    ik_multicast (family, a) ? "group %s " : "remote %s ", ip_address_of (family, a));
        a = tb[family == AF_INET ? IFLA_VXLAN_LOCAL : IFLA_VXLAN_LOCAL6];
        if (a && !ik_is_any (a))
            ip_put (ip_text ("local%s", six), "local %s ", ip_address_of (family, a));
        if (family == AF_INET6)
            break;
    }
    if (tb[IFLA_VXLAN_LINK] && ip_value (tb[IFLA_VXLAN_LINK]))
        ip_put ("link", "dev %s ", ip_device ((unsigned) ip_value (tb[IFLA_VXLAN_LINK])));
    if (ip_size (tb[IFLA_VXLAN_PORT_RANGE]) >= sizeof (struct ifla_vxlan_port_range)) {
        struct ifla_vxlan_port_range r;
        memcpy (&r, RTA_DATA (tb[IFLA_VXLAN_PORT_RANGE]), sizeof r);
        ip_open ("port_range", '{');
        ip_put_u ("low", "srcport %llu ", ntohs (r.low));
        ip_put_u ("high", "%llu ", ntohs (r.high));
        ip_close ();
    }
    if (tb[IFLA_VXLAN_PORT])
        ip_put_u ("port", "dstport %llu ", ntohs ((uint16_t) ip_value (tb[IFLA_VXLAN_PORT])));
    if (tb[IFLA_VXLAN_TOS] && ip_value (tb[IFLA_VXLAN_TOS])) {
        unsigned long long v = ip_value (tb[IFLA_VXLAN_TOS]);
        if (v == 1 && !ip.json)
            ip_only ("tos inherit ");
        else
            ip_put_x ("tos", "tos %#llx ", v);
    }
    if (tb[IFLA_VXLAN_TTL_INHERIT] && ip_value (tb[IFLA_VXLAN_TTL_INHERIT]))
        ip_only ("ttl inherit ");
    else if (tb[IFLA_VXLAN_TTL]) {
        unsigned long long v = ip_value (tb[IFLA_VXLAN_TTL]);
        if (v || ip.json)
            ip_put_u ("ttl", "ttl %llu ", v);
        else
            ip_only ("ttl auto ");
    }
    if (tb[IFLA_VXLAN_DF]) {
        unsigned long long v = ip_value (tb[IFLA_VXLAN_DF]);
        ip_put ("df", v ? "df %s " : NULL, v < 3 ? df[v] : "unknown");
    }
    if (tb[IFLA_VXLAN_LABEL] && ip_value (tb[IFLA_VXLAN_LABEL]))
        ip_put_x ("label", "flowlabel %#llx ", ntohl ((uint32_t) ip_value (tb[IFLA_VXLAN_LABEL])));
    if (tb[IFLA_VXLAN_AGEING]) {
        unsigned long long v = ip_value (tb[IFLA_VXLAN_AGEING]);
        if (v || ip.json)
            ip_put_u ("ageing", "ageing %llu ", v);
        else
            ip_only ("ageing none ");
    }
    if (tb[IFLA_VXLAN_LIMIT] && ip_value (tb[IFLA_VXLAN_LIMIT]))
        ip_put_u ("limit", "maxaddr %llu ", ip_value (tb[IFLA_VXLAN_LIMIT]));
    if (tb[IFLA_VXLAN_GBP])
        ip_put_null ("gbp", "gbp ");
    if (tb[IFLA_VXLAN_GPE])
        ip_put_null ("gpe", "gpe ");
    if (tb[IFLA_VXLAN_COLLECT_METADATA])
        ip_put_true ("external", external ? "external " : NULL, external);
    if (tb[IFLA_VXLAN_VNIFILTER] && ip_value (tb[IFLA_VXLAN_VNIFILTER]))
        ip_put_true ("vnifilter", "vnifilter ", 1);
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++)
        if (tb[flags[i].attr]) {
            int v = ip_value (tb[flags[i].attr]) != 0;
            if (ip.json)
                ip_put_true (flags[i].json, NULL, v);
            else if (v == flags[i].shown)
                fputs (flags[i].text, stdout);
        }
}

static const struct ip_label ik_tunnel_modes[] = { { 4, "ipip" }, { 41, "ip6ip" }, { 137, "mplsip" }, { 0, "any" }, { 4, "ip4ip4" }, { 4, "ipv4/ipv4" },
    { 41, "ipv6/ipv4" }, { 137, "mpls/ipv4" }, { 0, "any/ipv4" }, { 0, NULL } };

/* Tunnels over IPv4: ipip, sit, gre and gretap. */
static void
ik_show_tunnel (ip_attrs *tb, int gre)
{
    int local = gre ? IFLA_GRE_LOCAL : IFLA_IPTUN_LOCAL, remote = gre ? IFLA_GRE_REMOTE : IFLA_IPTUN_REMOTE;
    int link = gre ? IFLA_GRE_LINK : IFLA_IPTUN_LINK, ttl = gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, tos = gre ? IFLA_GRE_TOS : IFLA_IPTUN_TOS;
    int df = gre ? IFLA_GRE_PMTUDISC : IFLA_IPTUN_PMTUDISC, plain = gre ? IFLA_GRE_IGNORE_DF : 0;
    int external = gre ? IFLA_GRE_COLLECT_METADATA : IFLA_IPTUN_COLLECT_METADATA;

    if (tb[external])
        ip_put_true ("external", "external ", 1);
    if (!gre && tb[IFLA_IPTUN_PROTO])
        ip_put ("proto", "%s ", ip_label_of (ik_tunnel_modes, (unsigned) ip_value (tb[IFLA_IPTUN_PROTO])));
    for (int i = 0; i < 2; i++) {
        const struct rtattr *a = tb[i ? local : remote];
        const char *name = i ? "local" : "remote";
        ip_only ("%s ", name);
        ip_put (name, "%s ", a && ip_size (a) >= 4 && !ik_is_any (a) ? ip_address_of (AF_INET, a) : "any");
    }
    if (tb[link] && ip_value (tb[link]))
        ip_put ("link", "dev %s ", ip_device ((unsigned) ip_value (tb[link])));
    unsigned long long v = ip_value (tb[ttl]);
    if (v || ip.json)
        ip_put_u ("ttl", "ttl %llu ", v);
    else
        ip_only ("ttl inherit ");
    v = ip_value (tb[tos]);
    if (v == 1)
        ip_put ("tos", "tos %s ", "inherit");
    else if (v)
        ip_put_x ("tos", "tos %#llx ", v);
    if (tb[df] && !ip_value (tb[df]))
        ip_put_true ("pmtudisc", NULL, 0), ip_only ("nopmtudisc ");
    else if (tb[df])
        ip_put_true ("pmtudisc", NULL, 1), ip_only (gre ? "" : "pmtudisc ");
    if (plain && tb[plain] && ip_value (tb[plain]))
        ip_put_true ("ignore_df", "ignore-df ", 1);
    if (gre) {
        unsigned long long in = ip_value (tb[IFLA_GRE_IFLAGS]), out = ip_value (tb[IFLA_GRE_OFLAGS]);
        if (in & GRE_KEY && tb[IFLA_GRE_IKEY])
            ip_put ("ikey", "ikey %s ", ip_address_of (AF_INET, tb[IFLA_GRE_IKEY]));
        if (out & GRE_KEY && tb[IFLA_GRE_OKEY])
            ip_put ("okey", "okey %s ", ip_address_of (AF_INET, tb[IFLA_GRE_OKEY]));
        if (in & GRE_SEQ)
            ip_put_true ("iseq", "iseq ", 1);
        if (out & GRE_SEQ)
            ip_put_true ("oseq", "oseq ", 1);
        if (in & GRE_CSUM)
            ip_put_true ("icsum", "icsum ", 1);
        if (out & GRE_CSUM)
            ip_put_true ("ocsum", "ocsum ", 1);
        if (tb[IFLA_GRE_ERSPAN_INDEX])
            ip_put_u ("erspan_index", "erspan_index %llu ", ip_value (tb[IFLA_GRE_ERSPAN_INDEX]));
        if (tb[IFLA_GRE_ERSPAN_VER])
            ip_put_u ("erspan_ver", "erspan_ver %llu ", ip_value (tb[IFLA_GRE_ERSPAN_VER]));
    } else {
        if (tb[IFLA_IPTUN_FLAGS] && ip_value (tb[IFLA_IPTUN_FLAGS]) & SIT_ISATAP)
            ip_put_true ("isatap", "isatap ", 1);
        if (ip_size (tb[IFLA_IPTUN_6RD_PREFIX]) >= 16 && ip_value (tb[IFLA_IPTUN_6RD_PREFIXLEN])) {
            ip_only ("6rd-prefix ");
            ip_put ("prefix", "%s", ip_address_of (AF_INET6, tb[IFLA_IPTUN_6RD_PREFIX]));
            ip_put_u ("prefixlen", "/%llu ", ip_value (tb[IFLA_IPTUN_6RD_PREFIXLEN]));
            if (ip_size (tb[IFLA_IPTUN_6RD_RELAY_PREFIX]) >= 4 && ip_value (tb[IFLA_IPTUN_6RD_RELAY_PREFIX])) {
                ip_only ("6rd-relay_prefix ");
                ip_put ("relay_prefix", "%s", ip_address_of (AF_INET, tb[IFLA_IPTUN_6RD_RELAY_PREFIX]));
                ip_put_u ("relay_prefixlen", "/%llu ", ip_value (tb[IFLA_IPTUN_6RD_RELAY_PREFIXLEN]));
            }
        }
    }
    v = ip_value (tb[gre ? IFLA_GRE_FWMARK : IFLA_IPTUN_FWMARK]);
    if (v)
        ip_put_x ("fwmark", "fwmark %#llx ", v);
}

static int
ik_is_gre (const char *kind)
{
    return !strcmp (kind, "gre") || !strcmp (kind, "gretap");
}

static int
ik_is_iptun (const char *kind)
{
    return !strcmp (kind, "ipip") || !strcmp (kind, "sit");
}

/* What is known of the link of this KIND, or of its place in a SLAVE's group. */
#include <linux/if_macsec.h>
#include <endian.h>

static const char *const ic_offloads[] = {"off","phy","mac",NULL};
static const char *const ic_validate[] = {"disabled","check","strict",NULL};
static const char *const ic_cipher[] = {"GCM-AES-128","GCM-AES-256","GCM-AES-XPN-128","GCM-AES-XPN-256"};
static const struct { const char *name, *key; int attr; } ik_macsec_bits[] = {
    {"protect","protect",IFLA_MACSEC_PROTECT}, {"encrypt","encrypt",IFLA_MACSEC_ENCRYPT},
    {"send_sci","inc_sci",IFLA_MACSEC_INC_SCI}, {"end_station","es",IFLA_MACSEC_ES},
    {"scb","scb",IFLA_MACSEC_SCB}, {"replay","replay_protect",IFLA_MACSEC_REPLAY_PROTECT}, {NULL,NULL,0}
};

static void
ik_show_macsec (ip_attrs *t)
{
    unsigned c = ip_value (t[IFLA_MACSEC_CIPHER_SUITE]) - MACSEC_CIPHER_ID_GCM_AES_128;
    unsigned v = ip_value (t[IFLA_MACSEC_VALIDATION]), off = ip_value (t[IFLA_MACSEC_OFFLOAD]);
    ip_put ("sci", "sci %s ", ip_text ("%016llx", (unsigned long long) be64toh (ip_value (t[IFLA_MACSEC_SCI]))));
    ip_put_on ("protect", "protect", ip_value (t[IFLA_MACSEC_PROTECT]));
    ip_put ("cipher_suite", "cipher %s ", ic_cipher[c < 4 ? c : 0]);
    ip_put_u ("icv_len", "icvlen %llu ", ip_value (t[IFLA_MACSEC_ICV_LEN]));
    ip_put_u ("encoding_sa", "encodingsa %llu ", ip_value (t[IFLA_MACSEC_ENCODING_SA]));
    ip_put ("validation", "validate %s ", v < 3 ? ic_validate[v] : "?");
    ip_put ("offload", "offload %s ", off < 3 ? ic_offloads[off] : "?");
    for (int i = 1; ik_macsec_bits[i].name; i++)
        ip_put_on (ik_macsec_bits[i].key, ik_macsec_bits[i].name, ip_value (t[ik_macsec_bits[i].attr]));
    if (t[IFLA_MACSEC_WINDOW]) ip_put_u ("window", "window %llu ", ip_value (t[IFLA_MACSEC_WINDOW]));
}

static void
ik_show (const char *kind, const struct rtattr *data, int slave)
{
    enum { MOST = 128 };
    ip_attrs tb[MOST + 1];
    if (!data)
        return;
    int known = slave ? !strcmp (kind, "bridge") || !strcmp (kind, "bond") || !strcmp (kind, "vrf")
                : !strcmp (kind, "macsec") || !strcmp (kind, "bridge") || !strcmp (kind, "bond") || !strcmp (kind, "vlan") || !strcmp (kind, "macvlan") || !strcmp (kind, "macvtap")
                  || !strcmp (kind, "ipvlan") || !strcmp (kind, "ipvtap") || !strcmp (kind, "vrf") || !strcmp (kind, "tun") || !strcmp (kind, "vxlan")
                  || ik_is_gre (kind) || ik_is_iptun (kind) || !strcmp (kind, "erspan");
    if (!known)
        return;
    ip_nested (tb, MOST, data);
    ip_open (slave ? "info_slave_data" : "info_data", '{');
    if (!strcmp (kind, "bridge"))
        ik_show_fields (slave ? ik_bridge_port : ik_bridge, tb);
    else if (!strcmp (kind, "bond"))
        ik_show_fields (slave ? ik_bond_slave : ik_bond, tb);
    else if (!strcmp (kind, "vrf"))
        ik_show_table (tb);
    else if (!strcmp (kind, "vlan"))
        ik_show_vlan (tb);
    else if (!strcmp (kind, "macsec"))
        ik_show_macsec (tb);
    else if (!strncmp (kind, "macv", 4))
        ik_show_macvlan (tb);
    else if (!strncmp (kind, "ipv", 3))
        ik_show_ipvlan (tb);
    else if (!strcmp (kind, "tun"))
        ik_show_tun (tb);
    else if (!strcmp (kind, "vxlan"))
        ik_show_vxlan (tb);
    else
        ik_show_tunnel (tb, !ik_is_iptun (kind));
    ip_close ();
}

/* ---- settings of a new or changed link ---- */

static const struct { const char *kind, *words; } ik_help_texts[] = {
    { "macsec", "macsec [ address MAC port PORT | sci SCI ] [ cipher NAME ] [ icvlen N ] [ encrypt on | off ]\n"
                "\t[ validate strict | check | disabled ] [ protect on | off ] [ replay on | off ] [ window N ]" },
    { "vlan", "vlan id VLANID\n\t[ protocol { 802.1Q | 802.1ad } ]\n\t[ reorder_hdr { on | off } ] [ gvrp { on | off } ]\n"
              "\t[ mvrp { on | off } ] [ loose_binding { on | off } ]\n\t[ bridge_binding { on | off } ]\n"
              "\t[ ingress-qos-map FROM:TO ... ] [ egress-qos-map FROM:TO ... ]" },
    { "vxlan", "vxlan id VNI\n\t[ { group | remote } ADDR ] [ local ADDR ] [ dev DEV ]\n\t[ ttl TTL ] [ tos TOS ] [ df { unset | set | inherit } ]\n"
               "\t[ flowlabel LABEL ] [ dstport PORT ] [ srcport MIN MAX ]\n\t[ ageing SECONDS ] [ maxaddress NUMBER ]\n"
               "\t[ [no]learning ] [ [no]proxy ] [ [no]rsc ] [ [no]l2miss ] [ [no]l3miss ]\n"
               "\t[ [no]udpcsum ] [ [no]udp6zerocsumtx ] [ [no]udp6zerocsumrx ]\n\t[ [no]external ] [ gbp ] [ gpe ] [ [no]localbypass ]" },
    { "macvlan", "macvlan mode MODE [ flag FLAG ] [ bcqueuelen NUMBER ] [ bclim NUMBER ]\nFLAG: null | nopromisc | nodst\nMODE: private | vepa | bridge | passthru | source" },
    { "macvtap", "macvtap mode MODE [ flag FLAG ] [ bcqueuelen NUMBER ] [ bclim NUMBER ]\nFLAG: null | nopromisc | nodst\nMODE: private | vepa | bridge | passthru | source" },
    { "ipvlan", "ipvlan [ mode { l2 | l3 | l3s } ] [ bridge | private | vepa ]" },
    { "ipvtap", "ipvtap [ mode { l2 | l3 | l3s } ] [ bridge | private | vepa ]" },
    { "vrf", "vrf table TABLEID" },
    { "ipip", "ipip [ remote ADDR ] [ local ADDR ] [ ttl TTL ] [ tos TOS ]\n\t[ [no]pmtudisc ] [ dev DEV ] [ external ] [ fwmark MARK ]\n"
              "\t[ mode { ipip | mplsip | any } ]" },
    { "sit", "sit [ remote ADDR ] [ local ADDR ] [ ttl TTL ] [ tos TOS ]\n\t[ [no]pmtudisc ] [ dev DEV ] [ external ] [ fwmark MARK ]\n"
             "\t[ mode { ip6ip | ipip | mplsip | any } ] [ isatap ]\n\t[ 6rd-prefix PREFIX ] [ 6rd-relay_prefix PREFIX ] [ 6rd-reset ]" },
    { "gre", "gre [ remote ADDR ] [ local ADDR ] [ [i|o]key KEY | no[i|o]key ]\n\t[ [no][i|o]seq ] [ [no][i|o]csum ] [ ttl TTL ] [ tos TOS ] [ [no]pmtudisc ]\n"
        "\t[ [no]ignore-df ] [ dev DEV ] [ fwmark MARK ] [ external ]" },
    { "gretap", "gretap [ remote ADDR ] [ local ADDR ] [ [i|o]key KEY | no[i|o]key ]\n\t[ [no][i|o]seq ] [ [no][i|o]csum ] [ ttl TTL ] [ tos TOS ] [ [no]pmtudisc ]\n"
        "\t[ [no]ignore-df ] [ dev DEV ] [ fwmark MARK ] [ external ]" },
    { NULL, NULL } };

static const struct ip_field *
ik_fields (const char *kind)
{
    return !strcmp (kind, "bridge") ? ik_bridge : !strcmp (kind, "bond") ? ik_bond : !strcmp (kind, "bridge_slave") ? ik_bridge_port
           : !strcmp (kind, "bond_slave") ? ik_bond_slave : NULL;
}

static int
ik_help (FILE *f, const char *kind)
{
    static const char *const plain[] = { "dummy", "ifb", "nlmon", "vcan", "netdevsim", "virt_wifi", "team", "team_slave", NULL };
    const struct ip_field *field = ik_fields (kind);
    for (int i = 0; plain[i]; i++)
        if (!strcmp (kind, plain[i])) {
            fprintf (f, "Usage: ... %s\n", kind);
            return 1;
        }
    for (int i = 0; ik_help_texts[i].kind; i++)
        if (!strcmp (kind, ik_help_texts[i].kind)) {
            fprintf (f, "Usage: ... %s\n", ik_help_texts[i].words);
            return 1;
        }
    if (!strcmp (kind, "veth")) {
        fputs ("Usage: ip link <options> type veth [peer <options>]\nThe options are those of \"ip link add\".\n", f);
        return 1;
    }
    if (!field)
        return 0;
    fprintf (f, "Usage: ... %s", kind);
    for (; field->type; field++) {
        if (!field->text)
            continue;
        fprintf (f, "\n\t[ %s ", field->text);
        if (field->words)
            for (int i = 0; field->words[i]; i++)
                fprintf (f, "%s%s", i ? " | " : "{ ", field->words[i]);
        fprintf (f, "%s", field->words ? " } ]" : field->type == IF_ON ? "{ on | off } ]" : field->type == IF_DEVICE ? "DEV ]" : "VALUE ]");
    }
    fputc ('\n', f);
    return 1;
}

static void ik_unknown (const char *, const char *) __attribute__ ((noreturn));
static void
ik_unknown (const char *kind, const char *word)
{
    fflush (stdout);
    if (ip_is (word, "help")) {
        ik_help (stderr, kind);
        ip_die (1);
    }
    int option = !strcmp (kind, "vrf") || !strcmp (kind, "bond_slave") || !strcmp (kind, "bridge_slave") || strstr (kind, "macv") || strstr (kind, "ipv");
    if (strcmp (kind, "veth") && !ik_is_gre (kind) && !ik_is_iptun (kind))
        fprintf (stderr, "%s: unknown %s \"%s\"?\n", kind, option ? "option" : "command", word);
    ik_help (stderr, kind);
    ip_die (1);
}

static unsigned long long
ik_value (const char *why, unsigned long long most)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, most, &v) < 0)
        ip_bad (word, why);
    return v;
}

static uint16_t
ik_vlan_protocol (const char *word, const char *why)
{
    static const struct ip_label names[] = { { 0x8100, "802.1Q" }, { 0x88a8, "802.1ad" }, { 0x800, "ip" }, { 0x806, "arp" }, { 0x86dd, "ipv6" }, { 0, NULL } };
    unsigned long long v;
    for (const struct ip_label *l = names; l->name; l++)
        if (!strcasecmp (word, l->name))
            return htons ((uint16_t) l->number);
    if (ip_number (word, 65535, &v) < 0)
        ip_bad (word, why);
    return htons ((uint16_t) v);
}

static void
ik_read_fields (const char *kind, const struct ip_field *fields, struct ip_request *r)
{
    static const char *const multi[] = { "no_linklocal_learn", "mcast_vlan_snooping", "mst_enabled" };
    /* What a short word means goes by this order. */
    static const char bridge[] =
        "forward_delay hello_time max_age ageing_time stp_state priority vlan_filtering vlan_protocol group_fwd_mask group_address fdb_flush "
        "=fdb_max_learned vlan_default_pvid vlan_stats_enabled vlan_stats_per_port mcast_router mcast_snooping =mcast_vlan_snooping "
        "mcast_query_use_ifaddr mcast_querier mcast_hash_elasticity mcast_hash_max mcast_last_member_count mcast_startup_query_count "
        "mcast_last_member_interval mcast_membership_interval mcast_querier_interval mcast_query_interval mcast_query_response_interval "
        "mcast_startup_query_interval mcast_stats_enabled mcast_igmp_version mcast_mld_version nf_call_iptables nf_call_ip6tables "
        "nf_call_arptables =no_linklocal_learn =mst_enabled help";
    static const char port[] =
        "fdb_flush state priority cost hairpin guard root_block fastleave learning flood proxy_arp proxy_arp_wifi "
        "mcast_flood mcast_router mcast_fast_leave bcast_flood mcast_to_unicast group_fwd_mask neigh_suppress =neigh_vlan_suppress vlan_tunnel "
        "isolated locked =mab backup_port nobackup_port =backup_nhid help";
    static const char bond[] =
        "mode active_slave clear_active_slave miimon updelay downdelay peer_notify_delay use_carrier arp_interval arp_validate "
        "arp_all_targets arp_ip_target =ns_ip6_target primary primary_reselect fail_over_mac xmit_hash_policy resend_igmp num_grat_arp "
        "num_unsol_na all_slaves_active min_links lp_interval packets_per_slave lacp_rate =lacp_active =coupled_control ad_select "
        "ad_user_port_key ad_actor_sys_prio ad_actor_system tlb_dynamic_lb =arp_missed_max help";
    const char *names = fields == ik_bridge ? bridge : fields == ik_bridge_port ? port : fields == ik_bond ? bond : "queue_id =prio help";
    struct br_boolopt_multi m = { 0, 0 };
    while (ip.w) {
        const char *word = ip_full (ip_need (), names), *why;
        const struct ip_field *f = fields;
        int bit = 0;
        while (bit < 3 && (fields != ik_bridge || strcmp (word, multi[bit])))
            bit++;
        if (bit < 3) {
            m.optmask |= 1u << bit;
            m.optval |= (uint32_t) (ik_value (ip_text ("invalid %s", word), 1) << bit);
            continue;
        }
        if (fields == ik_bridge && ip_same (word, "fdb_flush")) {
            ip_add (r, IFLA_BR_FDB_FLUSH, NULL, 0);
            continue;
        }
        if (fields == ik_bridge_port && ip_same (word, "fdb_flush")) {
            ip_add (r, IFLA_BRPORT_FLUSH, NULL, 0);
            continue;
        }
        if (fields == ik_bridge_port && ip_same (word, "nobackup_port")) {
            ip_add_u32 (r, IFLA_BRPORT_BACKUP_PORT, 0);
            continue;
        }
        if (fields == ik_bond && ip_same (word, "num_unsol_na"))
            word = "num_grat_arp";
        if (fields == ik_bond && ip_same (word, "clear_active_slave")) {
            ip_add_u32 (r, IFLA_BOND_ACTIVE_SLAVE, 0);
            continue;
        }
        while (f->type && (!f->text || strcmp (word, f->text)))
            f++;
        if (!f->type || f->type == IF_TIMER || f->type == IF_BRIDGE_ID)
            ik_unknown (kind, word);
        why = f->wrong ? f->wrong : ip_text ("invalid %s", f->text);
        switch (f->type) {
        case IF_U8: ip_add_u8 (r, f->attr, (uint8_t) ik_value (why, 255)); break;
        case IF_U16: case IF_HEX16: ip_add_u16 (r, f->attr, (uint16_t) ik_value (why, 65535)); break;
        case IF_U32: ip_add_u32 (r, f->attr, (uint32_t) ik_value (why, UINT32_MAX)); break;
        case IF_U64: { uint64_t v = ik_value (why, UINT64_MAX); ip_add (r, f->attr, &v, 8); break; }
        case IF_ON: case IF_ON_TEXT: ip_add_u8 (r, f->attr, (uint8_t) ip_off_on (f->text, 1)); break;
        case IF_STATE: ip_add_u8 (r, f->attr, (uint8_t) ik_value (why, 255)); break;
        case IF_NHID: ip_add_u32 (r, f->attr, (uint32_t) ik_value (why, UINT32_MAX)); break;
        case IF_PORT: {
            const char *value = ip_need ();
            unsigned index = ip_index (value);
            if (!index)
                ip_bad2 (value, "Device does not exist");
            ip_add_u32 (r, f->attr, index);
            break;
        }
        case IF_DEVICE: ip_add_u32 (r, f->attr, ip_need_device (ip_need ())); break;
        case IF_VLAN: {
            const char *value = ip_need ();
            ip_add_u16 (r, f->attr, ik_vlan_protocol (value, why));
            break;
        }
        case IF_MAC: {
            uint8_t b[32] = { 0 };
            size_t n = ip_read_mac (ip_need (), b, sizeof b);
            ip_add (r, f->attr, b, n);
            break;
        }
        case IF_WORD8: case IF_WORD32: {
            const char *value = ip_need ();
            unsigned long long v = 0, n;
            while (f->words[v] && strcmp (value, f->words[v]))
                v++;
            n = v;
            if (!f->words[v] && ip_number (value, n - 1, &v) < 0)
                ip_bad (value, why);
            if (f->type == IF_WORD8)
                ip_add_u8 (r, f->attr, (uint8_t) v);
            else
                ip_add_u32 (r, f->attr, (uint32_t) v);
            break;
        }
        case IF_INET: case IF_INET6: {
            int family = f->type == IF_INET ? AF_INET : AF_INET6, n = 0;
            struct rtattr *nest = ip_nest (r, f->attr);
            for (char *list = ip_copy (ip.w ? ip_need () : ""), *one; (one = strsep (&list, ","));)
                if (*one) {
                    struct ip_prefix p;
                    if (family == AF_INET6)
                        p = ip_need_address (one, family);
                    else if (ip_read_address (&p, one, family) < 0)
                        ip_fail (1, "Error: an IP address is expected rather than \"%s\"", one);
                    ip_add (r, n++, p.b, (size_t) ip_bits (family) / 8);
                }
            ip_nest_end (r, nest);
            break;
        }
        }
    }
    if (m.optmask)
        ip_add (r, IFLA_BR_MULTI_BOOLOPT, &m, sizeof m);
}

static void
ik_read_vlan (struct ip_request *r)
{
    static const struct { const char *name; unsigned bit; } flags[] = {
        { "reorder_hdr", 1 }, { "gvrp", 2 }, { "loose_binding", 4 }, { "mvrp", 8 }, { "bridge_binding", 16 } };
    struct ifla_vlan_flags f = { 0, 0 };
    while (ip.w) {
        const char *word = ip_full (ip_need (), "protocol id reorder_hdr gvrp mvrp loose_binding bridge_binding ingress-qos-map egress-qos-map help");
        size_t i = 0;
        while (i < 5 && !ip_is (word, flags[i].name))
            i++;
        if (ip_is (word, "protocol")) {
            const char *value = ip_need ();
            ip_add_u16 (r, IFLA_VLAN_PROTOCOL, ik_vlan_protocol (value, "protocol is invalid"));
        } else if (ip_is (word, "id"))
            ip_add_u16 (r, IFLA_VLAN_ID, (uint16_t) ik_value ("id is invalid", 65535));
        else if (i < 5) {
            f.mask |= flags[i].bit;
            if (ip_on_off (flags[i].name))
                f.flags |= flags[i].bit;
        } else if (ip_is (word, "ingress-qos-map") || ip_is (word, "egress-qos-map")) {
            struct rtattr *nest = ip_nest (r, *word == 'i' ? IFLA_VLAN_INGRESS_QOS : IFLA_VLAN_EGRESS_QOS);
            if (!ip.w)
                ip_need ();             /* says that it is missing */
            while (ip.w && strchr (ip_word (), ':')) {
                struct ifla_vlan_qos_mapping m;
                unsigned from, to;
                char rest;
                const char *pair = ip_need ();
                if (sscanf (pair, "%u:%u%c", &from, &to, &rest) != 2) {
                    char *first = ip_copy (pair);
                    first[strcspn (first, ":")] = '\0';
                    ip_bad (first, ip_text ("invalid %s", word));
                }
                m.from = from;
                m.to = to;
                ip_add (r, IFLA_VLAN_QOS_MAPPING, &m, sizeof m);
            }
            ip_nest_end (r, nest);
        } else
            ik_unknown ("vlan", word);
    }
    if (f.mask)
        ip_add (r, IFLA_VLAN_FLAGS, &f, sizeof f);
}

static void
ik_read_macvlan (const char *kind, struct ip_request *r)
{
    unsigned mode = 0, flags = 0;
    int have_mode = 0;
    while (ip.w) {
        const char *word = ip_full (ip_need (), "mode flag nopromisc nodst macaddr bcqueuelen =bclim help");
        if (ip_is (word, "mode")) {
            const char *value = ip_need ();
            const struct ip_label *l = ik_macvlan_modes;
            while (l->name && strcmp (value, l->name))
                l++;
            if (!l->name)
                ip_fail (1, "Error: argument of \"mode\" must be \"private\", \"vepa\", \"bridge\", \"passthru\" or \"source\", not \"%s\"", value);
            mode = l->number;
            have_mode = 1;
        } else if (ip_is (word, "flag")) {
            const char *value = ip_need ();
            if (!ip_same (value, "null") && !ip_same (value, "nopromisc") && !ip_same (value, "nodst"))
                ip_fail (1, "Error: argument of \"flag\" must be \"nopromisc\", \"nodst\" or \"null\", not \"%s\"", value);
            flags |= ip_same (value, "nopromisc") ? 1 : ip_same (value, "nodst") ? 2 : 0;
        } else if (ip_same (word, "macaddr")) {
            /* The senders that mode source lets in. */
            const char *what = ip_full (ip_need (), "=add =del =set =flush");
            uint8_t b[32] = { 0 };
            int set = ip_same (what, "set"), one = ip_same (what, "add") || ip_same (what, "del");
            if (!set && !one && strcmp (what, "flush")) {
                ik_help (stderr, kind);
                ip_die (1);
            }
            ip_add_u32 (r, IFLA_MACVLAN_MACADDR_MODE, set ? MACVLAN_MACADDR_SET : *what == 'a' ? MACVLAN_MACADDR_ADD : one ? MACVLAN_MACADDR_DEL
                                                                                                                       : MACVLAN_MACADDR_FLUSH);
            if (one) {
                size_t n = ip_read_mac (ip_need (), b, sizeof b);
                ip_add (r, IFLA_MACVLAN_MACADDR, b, n);
            } else if (set) {
                struct rtattr *nest = ip_nest (r, IFLA_MACVLAN_MACADDR_DATA);
                while (ip.w) {
                    const char *value = ip_word ();
                    if (!strchr (value, ':'))
                        break;
                    size_t n = ip_read_mac (ip_need (), b, sizeof b);
                    ip_add (r, IFLA_MACVLAN_MACADDR, b, n);
                }
                ip_nest_end (r, nest);
            }
        } else if (ip_same (word, "nopromisc"))
            flags |= 1;
        else if (ip_same (word, "nodst"))
            flags |= 2;
        else if (ip_same (word, "bclim")) {
            unsigned long long v;
            const char *value = ip_need ();
            if (ip_number (value, INT_MAX, &v) < 0)
                ip_fail (1, "Error: illegal value for \"bclim\": \"%s\"", value);
            ip_add_u32 (r, IFLA_MACVLAN_BC_CUTOFF, (uint32_t) v);
        } else if (ip_is (word, "bcqueuelen")) {
            unsigned long long v;
            const char *value = ip_need ();
            if (ip_number (value, UINT32_MAX, &v) < 0)
                ip_fail (1, "Error: argument of \"bcqueuelen\" must be a positive integer [0-4294967295], not \"%s\"", value);
            ip_add_u32 (r, IFLA_MACVLAN_BC_QUEUE_LEN, (uint32_t) v);
        }
        else
            ik_unknown (kind, word);
    }
    if (have_mode)
        ip_add_u32 (r, IFLA_MACVLAN_MODE, mode);
    if (flags) {
        if (flags & 1 && mode != 8) {
            fflush (stdout);
            fprintf (stderr, "%s: nopromisc flag only valid in passthru mode\n", kind);
            ik_help (stderr, kind);
            ip_die (1);
        }
        ip_add_u16 (r, IFLA_MACVLAN_FLAGS, (uint16_t) flags);
    }
}

static void
ik_read_ipvlan (const char *kind, struct ip_request *r)
{
    int flags = -1;
    while (ip.w) {
        const char *word = ip_full (ip_need (), "mode private vepa bridge help");
        if (ip_is (word, "mode")) {
            const char *value = ip_need ();
            uint16_t mode = 0;
            while (mode < 3 && strcmp (value, ik_ipvlan_modes[mode]))
                mode++;
            if (mode == 3)
                ip_fail (1, "Error: argument of \"mode\" must be either \"l2\", \"l3\" or \"l3s\"");
            ip_add_u16 (r, IFLA_IPVLAN_MODE, mode);
        } else if (ip_is (word, "private") && flags <= 0)
            flags = 1;
        else if (ip_is (word, "vepa") && flags <= 0)
            flags = 2;
        else if (ip_is (word, "bridge") && flags <= 0)
            flags = 0;
        else
            ik_unknown (kind, word);
    }
    if (flags >= 0)
        ip_add_u16 (r, IFLA_IPVLAN_FLAGS, (uint16_t) flags);
}

static unsigned
ik_ttl (const char *name)
{
    const char *word = ip_need ();
    unsigned long long v;
    if (ip_same (word, "inherit"))
        return *name == 't' && name[1] == 'o' ? 1 : 0;
    if (ip_number (word, 255, &v) < 0)
        !strcmp (name, "tos") ? ip_bad (word, "bad TOS value") : ip_bad2 (word, "invalid TTL");
    return (unsigned) v;
}

static unsigned
ik_vxlan_ttl (void)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, UINT32_MAX, &v) < 0)
        ip_bad (word, "invalid TTL");
    if (v > 255)
        ip_bad (word, "TTL must be <= 255");
    return (unsigned) v;
}

/* A device for a tunnel; the status differs from that of other places. */
static unsigned
ik_device (void)
{
    const char *name = ip_need ();
    unsigned index = ip_index (name);
    if (!index)
        ip_fail (255, "Cannot find device \"%s\"", name);
    return index;
}

static void
ik_read_vxlan (struct ip_request *r)
{
    static const struct { const char *name; unsigned short attr; } flags[] = {
        { "learning", IFLA_VXLAN_LEARNING }, { "proxy", IFLA_VXLAN_PROXY }, { "rsc", IFLA_VXLAN_RSC }, { "l2miss", IFLA_VXLAN_L2MISS },
        { "l3miss", IFLA_VXLAN_L3MISS }, { "udpcsum", IFLA_VXLAN_UDP_CSUM }, { "udp6zerocsumtx", IFLA_VXLAN_UDP_ZERO_CSUM6_TX },
        { "udp6zerocsumrx", IFLA_VXLAN_UDP_ZERO_CSUM6_RX }, { "remcsumtx", IFLA_VXLAN_REMCSUM_TX }, { "remcsumrx", IFLA_VXLAN_REMCSUM_RX },
        { "external", IFLA_VXLAN_COLLECT_METADATA }, { "vnifilter", IFLA_VXLAN_VNIFILTER }, { "localbypass", IFLA_VXLAN_LOCALBYPASS }, { NULL, 0 } };
    int have_id = 0, have_port = 0, have_learning = 0, external = 0, many_before = 0;
    unsigned device = 0, seen = 0, filter = 0;
    struct ip_prefix group = { 0 };
    size_t start = NLMSG_ALIGN (r->h.nlmsg_len), from = start;
    const char *last = NULL;
    for (;;) {
        /* Nothing may be said twice. */
        for (size_t at = start; from > start && at < from;) {
            const struct rtattr *a = (const void *) ((char *) &r->h + at), *added = (const void *) ((char *) &r->h + from);
            if (from < r->h.nlmsg_len && a->rta_type == added->rta_type)
                ip_twice (last, ip.last);
            at += RTA_ALIGN (a->rta_len);
        }
        from = NLMSG_ALIGN (r->h.nlmsg_len);
        if (!ip.w)
            break;
        const char *word = ip_full (ip_need (), "id vni group remote local dev ttl hoplimit tos dsfield df label flowlabel ageing maxaddress port srcport "
                                                "dstport nolearning learning noproxy proxy norsc rsc nol2miss l2miss nol3miss l3miss udpcsum noudpcsum "
                                                "udp6zerocsumtx noudp6zerocsumtx udp6zerocsumrx noudp6zerocsumrx remcsumtx noremcsumtx remcsumrx "
                                                "noremcsumrx external noexternal gbp gpe =localbypass =nolocalbypass =vnifilter =novnifilter help");
        const char *plain = strncmp (word, "no", 2) ? word : word + 2;
        last = ip_same (word, "vni") ? "id" : ip_same (word, "port") ? "srcport" : ip_same (word, "hoplimit") ? "ttl" : ip_same (word, "dsfield") ? "tos"
             : ip_same (word, "label") ? "flowlabel" : word;
        for (int i = 0; i < 13; i++) {
            /* These are found to be there already before their value is read. */
            static const char *const once[] = { "id", "local", "dev", "tos", "df", "ageing", "maxaddress", "srcport", "dstport", "ttl", "remote", "group", "flowlabel" };
            if (strcmp (last, once[i]))
                continue;
            if (seen & 1u << i && ip.w)
                ip_twice (last, ip_need ());
            seen |= 1u << i;
        }
        int i = 0;
        while (flags[i].name && strcmp (plain, flags[i].name))
            i++;
        if (flags[i].name) {
            ip_add_u8 (r, flags[i].attr, plain == word);
            if (flags[i].attr == IFLA_VXLAN_COLLECT_METADATA)
                external = plain == word;
            have_learning |= flags[i].attr == IFLA_VXLAN_LEARNING;
            filter |= flags[i].attr == IFLA_VXLAN_VNIFILTER && plain == word;
        } else if (ip_is (word, "id") || ip_same (word, "vni")) {
            unsigned long long v = ik_value ("invalid id", UINT32_MAX);
            if (v >= 1u << 24)
                ip_bad (ip_text ("%llu", v), "invalid id");
            ip_add_u32 (r, IFLA_VXLAN_ID, (uint32_t) v);
            have_id = 1;
        } else if (ip_is (word, "group") || ip_is (word, "remote")) {
            const char *value = ip_need ();
            if (group.family && ip_same (word, "group") != many_before)
                ip_fail (1, "vxlan: both group and remote cannot be specified");
            many_before = ip_same (word, "group");
            group = ip_need_address (value, 0);
            int many = group.family == AF_INET ? (group.b[0] & 0xf0) == 0xe0 : group.b[0] == 0xff;
            if (many != ip_same (word, "group"))
                ip_bad (value, many ? "invalid remote address" : "invalid group address");
            ip_add (r, group.family == AF_INET ? IFLA_VXLAN_GROUP : IFLA_VXLAN_GROUP6, group.b, (size_t) ip_bits (group.family) / 8);
        } else if (ip_is (word, "local")) {
            struct ip_prefix p = ip_need_address (ip_need (), 0);
            ip_add (r, p.family == AF_INET ? IFLA_VXLAN_LOCAL : IFLA_VXLAN_LOCAL6, p.b, (size_t) ip_bits (p.family) / 8);
        } else if (ip_is (word, "dev"))
            ip_add_u32 (r, IFLA_VXLAN_LINK, device = ik_device ());
        else if (ip_is (word, "ttl") || ip_is (word, "hoplimit")) {
            if (ip.w && ip_same (ip_word (), "inherit")) {
                ip_need ();
                ip_add (r, IFLA_VXLAN_TTL_INHERIT, NULL, 0);
            } else if (ip.w && ip_same (ip_word (), "auto")) {
                ip_need ();
                ip_add_u8 (r, IFLA_VXLAN_TTL, 0);
            } else
                ip_add_u8 (r, IFLA_VXLAN_TTL, (uint8_t) ik_vxlan_ttl ());
        } else if (ip_is (word, "tos") || ip_is (word, "dsfield"))
            ip_add_u8 (r, IFLA_VXLAN_TOS, (uint8_t) ik_ttl ("tos"));
        else if (ip_is (word, "df")) {
            const char *value = ip_need ();
            int v = ip_same (value, "unset") ? 0 : ip_same (value, "set") ? 1 : ip_same (value, "inherit") ? 2 : -1;
            if (v < 0)
                ip_bad (value, "DF must be 'unset', 'set' or 'inherit'");
            ip_add_u8 (r, IFLA_VXLAN_DF, (uint8_t) v);
        } else if (ip_is (word, "label") || ip_is (word, "flowlabel"))
            ip_add_u32 (r, IFLA_VXLAN_LABEL, htonl ((uint32_t) ik_value ("invalid flowlabel", 0xfffff)));
        else if (ip_is (word, "ageing")) {
            if (ip.w && ip_same (ip_word (), "none")) {
                ip_need ();
                ip_add_u32 (r, IFLA_VXLAN_AGEING, 0);
            } else
                ip_add_u32 (r, IFLA_VXLAN_AGEING, (uint32_t) ik_value ("ageing timer", UINT32_MAX));
        } else if (ip_is (word, "maxaddress"))
            ip_add_u32 (r, IFLA_VXLAN_LIMIT, (uint32_t) ik_value ("max addresses", UINT32_MAX));
        else if (ip_is (word, "port") || ip_is (word, "srcport")) {
            struct ifla_vxlan_port_range range;
            range.low = htons ((uint16_t) ik_value ("min port", 65535));
            range.high = htons ((uint16_t) ik_value ("max port", 65535));
            ip_add (r, IFLA_VXLAN_PORT_RANGE, &range, sizeof range);
        } else if (ip_is (word, "dstport")) {
            ip_add_u16 (r, IFLA_VXLAN_PORT, htons ((uint16_t) ik_value ("dst port", 65535)));
            have_port = 1;
        } else if (ip_same (word, "gbp"))
            ip_add (r, IFLA_VXLAN_GBP, NULL, 0);
        else if (ip_same (word, "gpe"))
            ip_add (r, IFLA_VXLAN_GPE, NULL, 0);
        else
            ik_unknown ("vxlan", word);
    }
    if (!external && !have_id && r->h.nlmsg_flags & NLM_F_CREATE)
        ip_fail (1, "vxlan: missing virtual network identifier");
    if (external && !have_learning)
        ip_add_u8 (r, IFLA_VXLAN_LEARNING, 0);
    if (external && have_id)
        ip_fail (1, "vxlan: both 'external' and vni cannot be specified");
    if (filter && !external)
        ip_fail (1, "vxlan: vnifilter is valid only when 'external' is set");
    if (group.family && !device && (group.family == AF_INET ? (group.b[0] & 0xf0) == 0xe0 : group.b[0] == 0xff))
        ip_fail (1, "vxlan: 'group' requires 'dev' to be specified");
    if (!have_port && r->h.nlmsg_flags & NLM_F_CREATE) {
        fputs ("vxlan: destination port not specified\nWill use Linux kernel default (non-standard value)\n"
               "Use 'dstport 4789' to get the IANA assigned value\nUse 'dstport 0' to get default and quiet this message\n", stderr);
    }
}

static void
ik_read_tunnel (const char *kind, struct ip_request *r)
{
    int gre = ik_is_gre (kind), sit = !strcmp (kind, "sit"), pmtu = -1, external = 0, plain = -1;
    unsigned ttl = 0, tos = 0;
    uint16_t in = 0, out = 0, flags = 0;
    uint8_t proto = 0;
    while (ip.w) {
        const char *word = ip_full (ip_need (), gre ? "key ikey okey seq iseq oseq csum icsum ocsum nokey noikey nookey noseq noiseq nooseq nocsum "
                                                      "noicsum noocsum pmtudisc nopmtudisc remote local dev ttl hoplimit hlim tos tclass dsfield"
                                                    : "=tc dev dsfield");
        if (ip_same (word, "noencap"))
            continue;
        if (ip_same (word, "encap")) {
            const char *value = ip_need ();
            if (ip_same (value, "none"))
                continue;
            if (strcmp (value, "fou") && strcmp (value, "gue"))
                ip_bad (value, "Invalid encap type.");
            ip_fail (1, "ip link: encap %s is not supported here.", value);
        }
        if (ip_same (word, "remote") || ip_same (word, "local")) {
            struct ip_prefix p = { .family = AF_INET };
            const char *value = ip_need ();
            if (strcmp (value, "any"))
                p = ip_need_address (value, AF_INET);
            ip_add (r, *word == 'r' ? (gre ? IFLA_GRE_REMOTE : IFLA_IPTUN_REMOTE) : gre ? IFLA_GRE_LOCAL : IFLA_IPTUN_LOCAL, p.b, 4);
        } else if (ip_is (word, "dev"))
            ip_add_u32 (r, gre ? IFLA_GRE_LINK : IFLA_IPTUN_LINK, ik_device ());
        else if (ip_same (word, "ttl") || ip_same (word, "hoplimit") || ip_same (word, "hlim"))
            ttl = ik_ttl ("ttl");
        else if (ip_same (word, "tos") || ip_same (word, "tclass") || ip_same (word, "tc") || ip_is (word, "dsfield"))
            tos = ik_ttl ("tos");
        else if (ip_same (word, "pmtudisc") || ip_same (word, "nopmtudisc"))
            pmtu = *word == 'p';
        else if (ip_same (word, "external"))
            external = 1;
        else if (ip_same (word, "fwmark"))
            ip_add_u32 (r, gre ? IFLA_GRE_FWMARK : IFLA_IPTUN_FWMARK, (uint32_t) ik_value ("invalid fwmark\n", UINT32_MAX));
        else if (!gre && ip_same (word, "mode")) {
            const char *value = ip_need ();
            const struct ip_label *l = ik_tunnel_modes;
            while (l->name && strcmp (value, l->name))
                l++;
            if (!l->name || (!sit && l->number == 41))
                ip_bad (value, "Cannot guess tunnel mode.");
            proto = (uint8_t) l->number;
        } else if (sit && ip_same (word, "isatap"))
            flags |= SIT_ISATAP;
        else if (sit && (ip_same (word, "6rd-prefix") || ip_same (word, "6rd-relay_prefix"))) {
            int relay = word[4] == 'r';
            const char *value = ip_need ();
            struct ip_prefix p = ip_need_prefix (value, relay ? AF_INET : AF_INET6);
            ip_add (r, relay ? IFLA_IPTUN_6RD_RELAY_PREFIX : IFLA_IPTUN_6RD_PREFIX, p.b, relay ? 4 : 16);
            ip_add_u16 (r, relay ? IFLA_IPTUN_6RD_RELAY_PREFIXLEN : IFLA_IPTUN_6RD_PREFIXLEN, (uint16_t) p.bits);
        } else if (sit && ip_same (word, "6rd-reset")) {
            struct ip_prefix p = ip_need_prefix ("2002::", AF_INET6);
            ip_add (r, IFLA_IPTUN_6RD_PREFIX, p.b, 16);
            ip_add_u16 (r, IFLA_IPTUN_6RD_PREFIXLEN, 16);
            ip_add_u32 (r, IFLA_IPTUN_6RD_RELAY_PREFIX, 0);
            ip_add_u16 (r, IFLA_IPTUN_6RD_RELAY_PREFIXLEN, 0);
        } else if (gre && (ip_same (word, "ignore-df") || ip_same (word, "noignore-df")))
            plain = *word == 'i';
        else if (gre && (ip_same (word, "nokey") || ip_same (word, "noikey") || ip_same (word, "nookey")))
            in &= (uint16_t) (word[2] == 'o' ? ~0 : ~GRE_KEY), out &= (uint16_t) (word[2] == 'i' ? ~0 : ~GRE_KEY);
        else if (gre && (ip_same (word, "noseq") || ip_same (word, "noiseq") || ip_same (word, "nooseq")))
            in &= (uint16_t) (word[2] == 'o' ? ~0 : ~GRE_SEQ), out &= (uint16_t) (word[2] == 'i' ? ~0 : ~GRE_SEQ);
        else if (gre && (ip_same (word, "nocsum") || ip_same (word, "noicsum") || ip_same (word, "noocsum")))
            in &= (uint16_t) (word[2] == 'o' ? ~0 : ~GRE_CSUM), out &= (uint16_t) (word[2] == 'i' ? ~0 : ~GRE_CSUM);
        else if (gre && (ip_same (word, "key") || ip_same (word, "ikey") || ip_same (word, "okey"))) {
            const char *value = ip_need ();
            unsigned long long v;
            struct ip_prefix p;
            if (strchr (value, '.'))
                p = ip_need_address (value, AF_INET);
            else {
                if (ip_number (value, UINT32_MAX, &v) < 0)
                    ip_fail (255, "invalid value for \"%s\": \"%s\"; it should be an unsigned integer", word, value);
                uint32_t n = htonl ((uint32_t) v);
                memcpy (p.b, &n, 4);
            }
            if (*word != 'o')
                in |= GRE_KEY, ip_add (r, IFLA_GRE_IKEY, p.b, 4);
            if (*word != 'i')
                out |= GRE_KEY, ip_add (r, IFLA_GRE_OKEY, p.b, 4);
        } else if (gre && (ip_same (word, "seq") || ip_same (word, "iseq") || ip_same (word, "oseq")))
            in |= *word == 'o' ? 0 : GRE_SEQ, out |= *word == 'i' ? 0 : GRE_SEQ;
        else if (gre && (ip_same (word, "csum") || ip_same (word, "icsum") || ip_same (word, "ocsum")))
            in |= *word == 'o' ? 0 : GRE_CSUM, out |= *word == 'i' ? 0 : GRE_CSUM;
        else
            ik_unknown (kind, word);
    }
    if (!gre && ttl && !pmtu)
        ip_fail (255, "ttl != 0 and nopmtudisc are incompatible");
    if (!gre)
        ip_add_u8 (r, IFLA_IPTUN_PROTO, proto);
    if (external) {
        ip_add (r, gre ? IFLA_GRE_COLLECT_METADATA : IFLA_IPTUN_COLLECT_METADATA, NULL, 0);
        return;
    }
    ip_add_u8 (r, gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, (uint8_t) ttl);
    ip_add_u8 (r, gre ? IFLA_GRE_TOS : IFLA_IPTUN_TOS, (uint8_t) tos);
    ip_add_u8 (r, gre ? IFLA_GRE_PMTUDISC : IFLA_IPTUN_PMTUDISC, (uint8_t) (pmtu != 0));
    if (gre) {
        ip_add_u16 (r, IFLA_GRE_IFLAGS, in);
        ip_add_u16 (r, IFLA_GRE_OFLAGS, out);
        if (plain >= 0)
            ip_add_u8 (r, IFLA_GRE_IGNORE_DF, (uint8_t) plain);
    } else if (sit && flags) {
        ip_add_u16 (r, IFLA_IPTUN_FLAGS, flags);
    }
}

static void
ik_read_macsec (struct ip_request *r)
{
    uint8_t sci[8] = {0};
    int address = 0, port = 0, replay = 0, window = 0;
    while (ip.w) {
        const char *w = ip_need (), *v;
        unsigned long long n;
        int i = 0;
        while (ik_macsec_bits[i].name && !ip_same (w, ik_macsec_bits[i].name)) i++;
        if (ik_macsec_bits[i].name) {
            int enable = ip_off_on (w, 255);
            ip_add_u8 (r, ik_macsec_bits[i].attr, enable);
            if (ip_same (w, "replay")) replay = enable;
        } else if (ip_same (w, "address") && !port) {
            v = ip_need ();
            if (ip_read_mac (v, sci, 6) != 6) ip_bad (v, "expected address");
            address = 1;
        } else if (ip_same (w, "port")) {
            v = ip_need ();
            if (ip_number (v, 65535, &n) || !n) ip_bad (v, "expected port != 0");
            port = n;
            sci[6] = n >> 8;
            sci[7] = n;
        } else if (ip_same (w, "sci")) {
            v = ip_need ();
            errno = 0;
            char *end;
            uint64_t id = htobe64 (strtoull (v, &end, 16));
            if (!*v || errno || *end) ip_bad (v, "expected sci");
            ip_add (r, IFLA_MACSEC_SCI, &id, 8);
        } else if (ip_same (w, "cipher")) {
            v = ip_need ();
            for (i = 0; i < 4 && strcasecmp (v, ic_cipher[i]); i++) {}
            if (ip_same (v, "default")) i = 0;
            if (i == 4) ip_bad (v, "expected: default, gcm-aes-128, gcm-aes-256, gcm-aes-xpn-128 or gcm-aes-xpn-256");
            uint64_t id = MACSEC_CIPHER_ID_GCM_AES_128 + i;
            ip_add (r, IFLA_MACSEC_CIPHER_SUITE, &id, 8);
        } else if (ip_same (w, "icvlen") || ip_same (w, "encodingsa")) {
            int icv = *w == 'i';
            v = ip_need ();
            if (ip_number (v, icv ? 16 : 3, &n) || (icv && n < 8))
                ip_bad (v, icv ? "expected icvlen { 8..16 }" : "expected an { 0..3 }");
            ip_add_u8 (r, icv ? IFLA_MACSEC_ICV_LEN : IFLA_MACSEC_ENCODING_SA, n);
        } else if (ip_same (w, "validate") || ip_same (w, "offload")) {
            const char *const *names = *w == 'v' ? ic_validate : ic_offloads;
            v = ip_need ();
            for (i = 0; names[i] && !ip_same (names[i], v); i++) {}
            if (!names[i]) ip_bad (v, "invalid mode");
            ip_add_u8 (r, *w == 'v' ? IFLA_MACSEC_VALIDATION : IFLA_MACSEC_OFFLOAD, i);
        } else if (ip_same (w, "window")) {
            ip_add_u32 (r, IFLA_MACSEC_WINDOW, ip_need_number ("invalid window", UINT32_MAX, 0));
            window = 1;
        } else ik_unknown ("macsec", w);
    }
    if (replay && !window) ip_fail (1, "replay protection enabled, but no window set. did you mean 'replay on window VALUE'?");
    if (address && !port) ip_fail (1, "expected port");
    if (address) ip_add (r, IFLA_MACSEC_SCI, sci, 8);
    else if (port) ip_add_u16 (r, IFLA_MACSEC_PORT, htons (port));
}

/* Read the words after "type KIND" into R. Returns 0 when this kind has no
   settings here; the words are then still there. */
static int
ik_read (const char *kind, struct ip_request *r)
{
    const struct ip_field *f = ik_fields (kind);
    if (f)
        ik_read_fields (kind, f, r);
    else if (!strcmp (kind, "vlan"))
        ik_read_vlan (r);
    else if (!strcmp (kind, "macsec"))
        ik_read_macsec (r);
    else if (!strcmp (kind, "macvlan") || !strcmp (kind, "macvtap"))
        ik_read_macvlan (kind, r);
    else if (!strcmp (kind, "ipvlan") || !strcmp (kind, "ipvtap"))
        ik_read_ipvlan (kind, r);
    else if (!strcmp (kind, "vxlan"))
        ik_read_vxlan (r);
    else if (ik_is_gre (kind) || ik_is_iptun (kind))
        ik_read_tunnel (kind, r);
    else if (!strcmp (kind, "vrf"))
        while (ip.w) {
            const char *word = ip_need (), *value;
            unsigned table;
            if (!ip_is (word, "table"))
                ik_unknown ("vrf", word);
            if (ip_name_number (IP_OF_TABLES, value = ip_need (), UINT32_MAX, &table) < 0)
                ip_bad (value, "invalid table ID\n");
            ip_add_u32 (r, IFLA_VRF_TABLE, table);
        }
    else
        return 0;
    return 1;
}

#endif
