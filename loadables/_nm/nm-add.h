/* SPDX-License-Identifier: MIT */
/* Questions for an online connection add, in the order in which nmcli
   1.52 asks them. Included by nm-line.c so answers use the same property
   readers as command line arguments. */

struct nl_field { const char *prop, *label; };
struct nl_group { const char *section, *title; struct nl_field fields[10]; };

static const struct nl_group nl_groups[] = {
    { "802-11-olpc-mesh", "OLPC Mesh connection", {
        { "channel", "OLPC Mesh channel [1]" }, { "dhcp-anycast-address", "DHCP anycast MAC address [none]" } } },
    { "802-11-wireless", "Wi-Fi connection", {
        { "mode", "Wi-Fi mode (infrastructure/ap/adhoc/mesh) [infrastructure]" },
        { "mac-address", "MAC [none]" }, { "cloned-mac-address", "Cloned MAC [none]" }, { "mtu", "MTU [auto]" } } },
    { "adsl", "ADSL connection", {
        { "password", "Password [none]" }, { "encapsulation", "ADSL encapsulation (vcmux/llc) [none]" } } },
    { "bluetooth", "bluetooth connection", {
        { "bdaddr", "Bluetooth device address" }, { "type", "Bluetooth type (panu/nap/dun-gsm/dun-cdma) [panu]" } } },
    { "bond-port", "Bond port", { { "queue-id", "Queue ID [0]" }, { "prio", "Port Priority [0]" } } },
    { "bridge", "Bridge device", {
        { "mac-address", "MAC [none]" }, { "stp", "Enable STP [yes]" }, { "priority", "STP priority [32768]" },
        { "forward-delay", "Forward delay [15]" }, { "hello-time", "Hello time [2]" }, { "max-age", "Max age [20]" },
        { "ageing-time", "MAC address ageing time [300]" }, { "group-forward-mask", "Group forward mask [0]" },
        { "multicast-snooping", "Enable IGMP snooping [yes]" } } },
    { "bridge-port", "Bridge port", {
        { "priority", "Bridge port priority [32]" }, { "path-cost", "Bridge port STP path cost [100]" },
        { "hairpin-mode", "Hairpin [no]" } } },
    { "cdma", "CDMA mobile broadband connection", {
        { "username", "Username [none]" }, { "password", "Password [none]" } } },
    { "gsm", "GSM mobile broadband connection", {
        { "username", "Username [none]" }, { "password", "Password [none]" }, { "apn", "APN [internet]" } } },
    { "hsr", NULL, { { "multicast-spec", "hsr multicast spec [0]" } } },
    { "infiniband", "InfiniBand connection", {
        { "mac-address", "MAC [none]" }, { "mtu", "MTU [auto]" },
        { "transport-mode", "Transport mode (datagram/connected) [datagram]" },
        { "p-key", "P_KEY [none] [default]" }, { "parent", "Parent interface [none]" } } },
    { "ip-tunnel", "IP-tunnel settings", { { "parent", "Parent device [none]" }, { "local", "Local endpoint [none]" } } },
    { "loopback", NULL, { { "mtu", "MTU [auto]" } } },
    { "macsec", "MACsec connection", {
        { "encrypt", "Enable encryption [yes]" }, { "mka-cak", "MKA CAK" }, { "mka-ckn", "MKA_CKN" }, { "port", "SCI port [1]" } } },
    { "macvlan", NULL, { { "tap", "Tap [no]" } } },
    { "pppoe", "PPPoE", {
        { "parent", "PPPoE parent device" }, { "service", "Service [none]" }, { "password", "Password [none]" } } },
    { "team", NULL, { { "config", "Team JSON configuration [none]" } } },
    { "team-port", NULL, { { "config", "Team JSON configuration [none]" } } },
    { "tun", "Tun device", {
        { "mode", "Tun mode (tun/tap) [tun]" }, { "owner", "User ID [none]" }, { "group", "Group ID [none]" },
        { "pi", "Enable PI [no]" }, { "vnet-hdr", "Enable VNET header [no]" }, { "multi-queue", "Enable multi queue [no]" } } },
    { "vlan", "VLAN connection", {
        { "flags", "VLAN flags (<0-7>) [none] [1]" }, { "ingress-priority-map", "Ingress priority maps [none]" },
        { "egress-priority-map", "Egress priority maps [none]" } } },
    { "vpn", NULL, { { "user-name", "Username [none]" } } },
    { "vxlan", "VXLAN connection", {
        { "parent", "Parent device [none]" }, { "local", "Local address [none]" }, { "remote", "Remote" },
        { "source-port-min", "Minimum source port [0]" }, { "source-port-max", "Maximum source port [0]" },
        { "destination-port", "Destination port [8472]" } } },
    { "wimax", NULL, { { "mac-address", "MAC [none]" } } },
    { "wpan", "WPAN settings", {
        { "mac-address", "MAC [none]" }, { "short-address", "Short address (<0x0000-0xffff>) [0xffff]" },
        { "page", "Page (<default|0-31>) [-1]" }, { "channel", "Channel (<default|0-26>) [-1]" } } },
    { "802-3-ethernet", "Wired Ethernet", {
        { "mac-address", "MAC [none]" }, { "cloned-mac-address", "Cloned MAC [none]" }, { "mtu", "MTU [auto]" } } },
    { "ipv4", "IPv4 protocol", {
        { "addresses", "IPv4 address (IP[/plen]) [none]" }, { "gateway", "IPv4 gateway [none]" } } },
    { "ipv6", "IPv6 protocol", {
        { "addresses", "IPv6 address (IP[/plen]) [none]" }, { "gateway", "IPv6 gateway [none]" } } },
    { "proxy", "Proxy", {
        { "method", "Proxy method (none/auto) [none]" }, { "browser-only", "Browser only [no]" },
        { "pac-url", "PAC URL" }, { "pac-script", "PAC script" } } }
};

static const struct { const char *section, *word, *label; } nl_required[] = {
    { "6lowpan", "dev", "IEEE 802.15.4 (WPAN) parent device or connection UUID" },
    { "802-11-olpc-mesh", "ssid", "SSID" }, { "802-11-wireless", "ssid", "SSID" },
    { "adsl", "username", "Username" }, { "adsl", "protocol", "Protocol (pppoa/pppoe/ipoatm)" },
    { "hsr", "port1", "hsr port1" }, { "hsr", "port2", "hsr port2" },
    { "ip-tunnel", "mode", "IP Tunnel mode [unknown]" }, { "ip-tunnel", "remote", "Remote" },
    { "ipvlan", "dev", "IPVLAN parent device or connection UUID" }, { "ipvlan", "mode", "IPVLAN mode [0]" },
    { "macsec", "dev", "MACsec parent device or connection UUID" }, { "macsec", "mode", "MACsec mode (psk/eap)" },
    { "macvlan", "dev", "MACVLAN parent device or connection UUID" }, { "macvlan", "mode", "MACVLAN mode [0]" },
    { "pppoe", "username", "PPPoE username" }, { "veth", "peer", "veth peer" },
    { "vlan", "dev", "VLAN parent device or connection UUID" }, { "vlan", "id", "VLAN ID (<0-4094>) [1]" },
    { "vpn", "vpn-type", "VPN type" }, { "vrf", "table", "Table [0]" }, { "vxlan", "id", "VXLAN ID [0]" },
    { "wifi-p2p", "peer", "Peer" }, { "wimax", "nsp", "WiMAX NSP name" },
    { "wpan", "pan-id", "PAN Identifier (<0x0000-0xffff>) [0xffff]" }
};

/* Normalization adds defaults and can remove settings before discovering
   a problem. Work on a copy of the typed settings. The service must see
   the original request on failure, without reading the answers again.
   A newly added profile has no peer records. */
static int
nl_normalize (struct nm_conn *c)
{
    struct nm_conn *copy = nm_conn_new ();
    char err[512];

    copy->checked = c->checked;
    for (size_t i = 0; i < c->n; i++) {
        struct nm_setting *s = nm_setting_add (copy, c->setting[i].section);
        for (size_t j = 0; j < c->setting[i].n; j++) {
            const struct nm_value *v = &c->setting[i].value[j];
            struct nm_value *to = nm_value_make (s, v->prop);
            for (size_t k = 0; k < v->n; k++) nm_value_push (to, v->item[k], v->key[k]);
        }
    }
    int ok = !nm_conn_check (copy, err, sizeof err);
    if (ok) {
        struct nm_conn original = *c;
        *c = *copy;
        *copy = original;
    }
    nm_conn_free (copy);
    return ok;
}

static int
nl_given (const struct nl *n, const char *section, const char *prop)
{
    for (size_t i = 0; i < NL_SHORTS; i++)
        if (n->given[i] && !strcmp (nl_shorts[i].section, section) && !strcmp (nl_shorts[i].prop, prop)) return 1;
    return 0;
}

static char *
nl_read (struct nl *n, const char *prompt, int visible)
{
    if (n->say && n->say->n) {
        fwrite (n->say->s, 1, n->say->n, stdout);
        n->say->s[n->say->n = 0] = 0;
    }
    return n->known->question (n->known->data, prompt, visible);
}

static void
nl_discard (char *answer)
{
    explicit_bzero (answer, strlen (answer));
    free (answer);
}

static int
nl_offer_group (struct nl *n, const char *title, int count)
{
    char prompt[256], *answer;

    if (count < 2) return count;
    snprintf (prompt, sizeof prompt, "There are %d optional settings for %s.\nDo you want to provide them? (yes/no) [yes] ", count, title);
    if (!(answer = nl_read (n, prompt, 1))) return -1;
    /* This prompt accepts an empty line and lowercase prefixes of yes. */
    const char *word = answer + strspn (answer, " \t\r");
    size_t len = strlen (word);
    while (len && strchr (" \t\r", word[len - 1])) len--;
    int yes = len <= 3 && !memcmp ("yes", word, len);
    nl_discard (answer);
    return yes;
}

/* A short word for special cases, otherwise the exact section and
   property. No shell expansion, even for an answer containing spaces. */
static int
nl_ask (struct nl *n, const char *section, const char *name, const char *label, const char *current)
{
    const struct nm_section *s = section ? nm_section_named (section) : NULL;
    const struct nm_prop *p = s ? nm_prop_named (s, name) : NULL;
    int visible = !p || !(p->flags & NM_SECRET);
    int many = p && p->kind == NM_ADDR;
    char prompt[512], *line;

    if (section && !p) return nl_no (n, "unknown property %s.%s", section, name);
    if (current) snprintf (prompt, sizeof prompt, "%s [%s]: ", label, current);
    else snprintf (prompt, sizeof prompt, "%s: ", label);
    if (many) puts ("You can specify this option more than once. Press <Enter> when you're done.");
    while ((line = nl_read (n, prompt, visible))) {
        if (!*line) {
            nl_discard (line);
            if (!p && !strcmp (name, "type")) continue;
            return 0;
        }
        int rc;
        if (!p) rc = nl_word (n, name, '=', line);
        else if (!strcmp (section, "bluetooth") && !strcmp (name, "type")) rc = nl_bluetooth (n, line);
        else rc = nl_apply (n, s, p, many ? '+' : '=', line);
        nl_discard (line);
        if (rc) {
            if (p || strcmp (name, "type"))
                fprintf (stderr, "Error: %s\n", visible ? n->err : "invalid value");
            if (n->errsize) n->err[0] = 0;
        } else if (!many) return 0;
    }
    return -2;
}

static int
nl_device_question (struct nl *n)
{
    return nl_ask (n, NULL, "ifname", "Interface name", nm_text (n->c, "connection", "interface-name"));
}

static int
nl_controller_question (struct nl *n)
{
    return nl_ask (n, NULL, "controller", "Controller", nm_text (n->c, "connection", "controller"));
}

static int
nl_virtual (const char *type)
{
    return nm_word_in ("bluetooth,bond,bridge,dummy,hsr,ovs-bridge,ovs-port,team,veth,vrf,wireguard", type);
}

static int
nl_primary (struct nl *n)
{
    const struct nm_value *options = nm_value_get (n->c, "bond", "options");
    int active = 0;

    for (size_t i = 0; options && i < options->n; i++) {
        if (!strcmp (options->key[i], "primary")) return 0;
        if (!strcmp (options->key[i], "mode") && nm_word_in ("active-backup,1", options->item[i])) active = 1;
    }
    return active ? nl_ask (n, NULL, "primary", "Bonding primary interface [none]", NULL) : 0;
}

static int
nl_bond_questions (struct nl *n)
{
    int mode = 1, rc;
    char *line;

    for (size_t i = 0; i < NL_SHORTS; i++)
        if (n->given[i] && !strcmp (nl_shorts[i].section, "bond") && !strcmp (nl_shorts[i].word, "mode")) mode = 0;
    int offer = nl_offer_group (n, "Bond device", 1 + mode);
    if (offer <= 0) return offer < 0 ? -2 : 0;
    if (mode) {
        if ((rc = nl_ask (n, NULL, "mode", "Bonding mode [balance-rr]", NULL))) return rc;
        if ((rc = nl_primary (n))) return rc;
    }
    while ((line = nl_read (n, "Bonding monitoring mode (miimon/arp) [miimon]: ", 1))) {
        int arp = *line && nl_begins ("arp", line), miimon = nl_begins ("miimon", line);
        nl_discard (line);
        if (arp) {
            if ((rc = nl_ask (n, NULL, "arp-interval", "Bonding arp-interval [0]", NULL))) return rc;
            return nl_ask (n, NULL, "arp-ip-target", "Bonding arp-ip-target [none]", NULL);
        }
        if (miimon) {
            if ((rc = nl_ask (n, NULL, "miimon", "Bonding miimon [100]", NULL))) return rc;
            if ((rc = nl_ask (n, NULL, "downdelay", "Bonding downdelay [0]", NULL))) return rc;
            return nl_ask (n, NULL, "updelay", "Bonding updelay [0]", NULL);
        }
        fputs ("Error: expected miimon or arp\n", stderr);
    }
    return -2;
}

/* If type itself is an answer, the interface for a virtual device and
   the controller of a port are requested with it, before choosing an id. */
static int
nl_ask_required (struct nl *n)
{
    int typed = n->typed, rc;
    const struct nl_type *t;

    if (!typed && (rc = nl_ask (n, NULL, "type", "Connection type", NULL))) return rc;
    if (!(t = nl_type_of (n))) return nl_no (n, "missing connection type");
    if (!typed && nl_virtual (t->name) && !nl_given (n, "connection", "interface-name")) {
        if ((rc = nl_device_question (n))) return rc;
    }
    if (!typed && nm_text (n->c, "connection", "port-type") && (rc = nl_controller_question (n))) return rc;
    for (size_t i = 0; i < sizeof nl_required / sizeof nl_required[0]; i++) {
        if (strcmp (t->name, nl_required[i].section)) continue;
        for (size_t j = 0; j < NL_SHORTS; j++) {
            if (n->given[j] || strcmp (nl_shorts[j].section, t->name) || strcmp (nl_shorts[j].word, nl_required[i].word)) continue;
            if ((rc = nl_ask (n, NULL, nl_shorts[j].word, nl_required[i].label, NULL))) return rc;
            break;
        }
    }
    return !strcmp (t->name, "bond") ? nl_primary (n) : 0;
}

static int
nl_group_questions (struct nl *n, const struct nl_group *group)
{
    const struct nl_field *f;
    int count = 0, rc;

    for (f = group->fields; f->prop; f++) count += !nl_given (n, group->section, f->prop);
    int offer = nl_offer_group (n, group->title, count);
    if (offer <= 0) return offer < 0 ? -2 : 0;
    for (f = group->fields; f->prop; f++) {
        if (nl_given (n, group->section, f->prop)) continue;
        if ((rc = nl_ask (n, group->section, f->prop, f->label, NULL))) return rc;
    }
    return 0;
}

static int
nl_ask_optional (struct nl *n, int typed, int *normalized)
{
    const struct nl_type *t = nl_type_of (n);
    int port = nm_text (n->c, "connection", "port-type") != NULL;
    int device = !nl_given (n, "connection", "interface-name") || (typed && nl_virtual (t->name));
    int controller = port && typed, rc;

    /* Keep defaults from a valid draft even if a later answer clears
       a required field. An incomplete draft can become valid in a group. */
    *normalized = nl_normalize (n->c);
    int offer = nl_offer_group (n, "General settings", device + controller);
    if (offer < 0) return -2;
    if (offer && device && (rc = nl_device_question (n))) return rc;
    if (offer && controller && (rc = nl_controller_question (n))) return rc;
    if (!strcmp (t->name, "bond") && (rc = nl_bond_questions (n))) return rc;

    /* Defaults such as IP settings and the wired section of a bridge
       are offered only when the connection can be normalized. */
    if (!*normalized) *normalized = nl_normalize (n->c);
    for (size_t i = 0; i < sizeof nl_groups / sizeof nl_groups[0]; i++) {
        const struct nl_group *group = &nl_groups[i];
        if (!nm_setting_get (n->c, group->section)) continue;
        if (port && !nm_word_in ("bridge-port,team-port,bond-port", group->section)) continue;
        if ((rc = nl_group_questions (n, group))) return rc;
        if (!*normalized) *normalized = nl_normalize (n->c);
    }
    return 0;
}
