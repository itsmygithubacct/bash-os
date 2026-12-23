/* SPDX-License-Identifier: MIT */
/* ip token: the part of an IPv6 address that a device puts behind the prefixes
   of its routers. */
#ifndef BASHOS_IP_TOKEN_H
#define BASHOS_IP_TOKEN_H

static unsigned
io_device (void)
{
    const char *name = ip_need ();
    unsigned index = ip_index (name);
    if (!index)
        ip_bad2 (name, "dev is invalid");
    return index;
}

static int
io_list (void)
{
    struct ip_request r;
    struct ip_answer links;
    unsigned index = 0;
    while (ip.w)
        if (ip_same (ip_need (), "dev")) {
            unsigned one = io_device ();
            index = index ? index : one;
        }
    ((struct ifinfomsg *) ip_request_of (&r, RTM_GETLINK, NLM_F_DUMP, sizeof (struct ifinfomsg)))->ifi_family = AF_INET6;
    if (ip_ask (&r, &links, 0) < 0) {
        fflush (stdout);
        fputs ("Dump terminated\n", stderr);
        return 1;
    }
    ip_begin ();
    for (struct ip_message *a = links.first; a; a = a->next) {
        ip_attrs tb[IFLA_MAX + 1], six[IFLA_INET6_MAX + 1];
        struct ifinfomsg *i = a->h.nlmsg_type == RTM_NEWLINK ? ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX) : NULL;
        if (!i || i->ifi_family != AF_INET6 || i->ifi_flags & (IFF_LOOPBACK | IFF_NOARP) || (index && (unsigned) i->ifi_index != index))
            continue;
        ip_nested (six, IFLA_INET6_MAX, tb[IFLA_PROTINFO]);
        if (ip_size (six[IFLA_INET6_TOKEN]) < 16)
            continue;
        ip_open (NULL, '{');
        ip_only ("token ");
        ip_put_in (IP_BLUE, "token", "%s", ip_address_of (AF_INET6, six[IFLA_INET6_TOKEN]));
        ip_only (" dev ");
        ip_put_in (IP_CYAN, "ifname", "%s\n", ip_device ((unsigned) i->ifi_index));
        ip_close ();
    }
    ip_end ();
    return 0;
}

/* Give the device a token, or with DEL none. The first of each counts. */
static int
io_change (int del)
{
    struct ip_request r;
    struct ip_prefix token = { 0 };
    unsigned index = 0;
    int have = 0;
    size_t size = 16;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev")) {
            if (!index)
                index = io_device ();
        } else if (!have && !del) {
            token = ip_need_prefix (word, AF_INET6);
            /* The kernel says what it thinks of an address without a length. */
            size = strcmp (word, "any") && strcmp (word, "all") ? 16 : 0;
            have = 1;
        }
    }
    if (!have && !del)
        ip_fail (1, "Not enough information: token is required.");
    if (!index)
        ip_fail (1, "Not enough information: \"dev\" argument is required.");
    struct ifinfomsg *i = ip_request_of (&r, RTM_SETLINK, 0, sizeof *i);
    i->ifi_index = (int) index;
    struct rtattr *spec = ip_nest (&r, IFLA_AF_SPEC), *six = ip_nest (&r, AF_INET6);
    ip_add (&r, IFLA_INET6_TOKEN, token.b, size);
    ip_nest_end (&r, six);
    ip_nest_end (&r, spec);
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

static const char io_usage[] =
    "Usage: ip token [ list | get ] [ dev DEV ]\n"
    "       ip token set TOKEN dev DEV\n"
    "       ip token del dev DEV\n";

static int
io_token (void)
{
    const char *word = ip.w ? ip_need () : "list";
    if (ip_is (word, "list") || ip_is (word, "show") || ip_is (word, "lst") || ip_is (word, "get"))
        return io_list ();
    if (ip_is (word, "set") || ip_is (word, "add"))
        return io_change (0);
    if (ip_is (word, "delete"))
        return io_change (1);
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip token help\".", word);
}

#endif
