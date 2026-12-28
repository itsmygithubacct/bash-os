/* SPDX-License-Identifier: MIT */
/* These readers run in the same isolated process as ip monitor. */
static void
ie_group (int id)
{
    if (setsockopt (ip.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &id, sizeof id))
        ip_fail (1, "Cannot subscribe to netlink group: %s", strerror (errno));
}

static void
ie_mp (struct nlmsghdr *h)
{
    static const char *const events[] = {
        [MPTCP_EVENT_CREATED] = "CREATED", [MPTCP_EVENT_ESTABLISHED] = "ESTABLISHED",
        [MPTCP_EVENT_CLOSED] = "CLOSED", [MPTCP_EVENT_ANNOUNCED] = "ANNOUNCED",
        [MPTCP_EVENT_REMOVED] = "REMOVED", [MPTCP_EVENT_SUB_ESTABLISHED] = "SUB_ESTABLISHED",
        [MPTCP_EVENT_SUB_CLOSED] = "SUB_CLOSED", [MPTCP_EVENT_SUB_PRIORITY] = "SUB_PRIORITY",
        [MPTCP_EVENT_LISTENER_CREATED] = "LISTENER_CREATED", [MPTCP_EVENT_LISTENER_CLOSED] = "LISTENER_CLOSED"
    };
    ip_attrs t[MPTCP_ATTR_MAX+1];
    struct genlmsghdr *g = ip_message_attrs (h, GENL_HDRLEN, t, MPTCP_ATTR_MAX);
    if (!g || g->cmd >= sizeof events/sizeof *events || !events[g->cmd]) return;
    ip_time ();
    printf ("[%16s]", events[g->cmd]);
    if (t[MPTCP_ATTR_TOKEN]) printf (" token=%08llx", ip_value (t[MPTCP_ATTR_TOKEN]));
    if (t[MPTCP_ATTR_REM_ID]) printf (" remid=%llu", ip_value (t[MPTCP_ATTR_REM_ID]));
    if (t[MPTCP_ATTR_LOC_ID]) printf (" locid=%llu", ip_value (t[MPTCP_ATTR_LOC_ID]));
    for (int i = 0; i < 4; i++) {
        ip_attrs addr = t[MPTCP_ATTR_SADDR4+i];
        if (addr) printf (" %caddr%d=%s", i >= 2 ? 'd' : 's', i%2 ? 6 : 4, ip_address_of (i%2 ? AF_INET6 : AF_INET, addr));
    }
    if (t[MPTCP_ATTR_SPORT]) printf (" sport=%u", ntohs (ip_value (t[MPTCP_ATTR_SPORT])));
    if (t[MPTCP_ATTR_DPORT]) printf (" dport=%u", ntohs (ip_value (t[MPTCP_ATTR_DPORT])));
    if (t[MPTCP_ATTR_BACKUP]) printf (" backup=%llu", ip_value (t[MPTCP_ATTR_BACKUP]));
    if (t[MPTCP_ATTR_ERROR]) printf (" error=%llu", ip_value (t[MPTCP_ATTR_ERROR]));
    if (t[MPTCP_ATTR_IF_IDX]) printf (" ifindex=%llu", ip_value (t[MPTCP_ATTR_IF_IDX]));
    puts ("");
}

/* The IOAM6 family predates the multicast group in the Linux headers.
   The running kernel decides whether the group is available. */
#ifndef IOAM6_GENL_EV_GRP_NAME
#define IOAM6_GENL_EV_GRP_NAME "ioam6_events"
enum {
    IOAM6_EVENT_ATTR_TRACE_NAMESPACE = 1, IOAM6_EVENT_ATTR_TRACE_NODELEN = 2,
    IOAM6_EVENT_ATTR_TRACE_TYPE = 3, IOAM6_EVENT_ATTR_TRACE_DATA = 4,
    IOAM6_EVENT_ATTR_MAX = IOAM6_EVENT_ATTR_TRACE_DATA
};
#endif

static void
ie_ioam (struct nlmsghdr *h)
{
    ip_attrs t[IOAM6_EVENT_ATTR_MAX+1];
    if (!ip_message_attrs (h, GENL_HDRLEN, t, IOAM6_EVENT_ATTR_MAX)) return;
    ip_time ();
    printf ("namespace %llu, node length %llu, type 0x%06llx, data: %s\n",
            ip_value (t[IOAM6_EVENT_ATTR_TRACE_NAMESPACE]), ip_value (t[IOAM6_EVENT_ATTR_TRACE_NODELEN]),
            ip_value (t[IOAM6_EVENT_ATTR_TRACE_TYPE]), ic_hex (t[IOAM6_EVENT_ATTR_TRACE_DATA]));
}

static void
ie_xfrm (struct nlmsghdr *h, int hide)
{
    ip_attrs t[IZ_ATTR_MAX+1];
    void *data;
    int del = h->nlmsg_type == XFRM_MSG_DELSA || h->nlmsg_type == XFRM_MSG_DELPOLICY;
    int policy = h->nlmsg_type == XFRM_MSG_NEWPOLICY || h->nlmsg_type == XFRM_MSG_UPDPOLICY || h->nlmsg_type == XFRM_MSG_DELPOLICY;
    size_t len = policy ? sizeof (struct xfrm_userpolicy_info) : sizeof (struct xfrm_usersa_info);
    if (h->nlmsg_type == XFRM_MSG_FLUSHPOLICY || h->nlmsg_type == XFRM_MSG_FLUSHSA) {
        puts (h->nlmsg_type == XFRM_MSG_FLUSHPOLICY ? "Flushed policy" : "Flushed state");
        return;
    }
    if (!policy && h->nlmsg_type != XFRM_MSG_NEWSA && h->nlmsg_type != XFRM_MSG_UPDSA && !del) return;
    if (del) {
        if (!ip_message_attrs (h, policy ? sizeof (struct xfrm_userpolicy_id) : sizeof (struct xfrm_usersa_id), t, IZ_ATTR_MAX)) return;
        ip_attrs obj = t[policy ? XFRMA_POLICY : XFRMA_SA];
        if (ip_size (obj) < len) return;
        data = ip_alloc (len);
        memcpy (data, RTA_DATA (obj), len);
    } else {
        data = ip_message_attrs (h, len, t, IZ_ATTR_MAX);
        if (!data) return;
    }
    ip_time ();
    if (del) printf ("Deleted ");
    if (policy) iz_policy (data, t);
    else iz_state (data, t, hide);
    if (ip.oneline) puts ("");
}

static int
ie_monitor (int protocol)
{
    int hide = 0, family = 0;
    if (protocol == NETLINK_XFRM) {
        static const char *const groups[] = {NULL,"acquire","expire","SA","policy","aevent","report"};
        unsigned chosen = 0;
        int all = 0, ns = 0;
        while (ip.w) {
            const char *w = ip_need ();
            if (ip_same (w, "nokeys")) hide = 1;
            else if (ip_same (w, "all")) all = 1;
            else if (ip_same (w, "all-nsid")) ns = 1;
            else if (ip_is (w, "help")) return -2;
            else {
                int i = 1;
                while (i <= 6 && !ip_is (w, groups[i])) i++;
                if (i > 6) ip_fail (255, "Argument \"%s\" is unknown, try \"ip xfrm monitor help\".", w);
                chosen |= 1U<<i;
            }
        }
        ip_socket_protocol (NETLINK_XFRM);
        if (ns) setsockopt (ip.fd, SOL_NETLINK, NETLINK_LISTEN_ALL_NSID, &ns, sizeof ns);
        for (int i = 1; i <= 6; i++)
            if (all || !chosen || (chosen & (1U<<i))) ie_group (i);
    } else {
        int mp = ip_same (ip.object, "mptcp");
        if (mp && ip.w) it_unknown ("mptcp", ip_need (), 255);
        int group = 0;
        family = ig_resolve (mp ? "mptcp_pm" : IOAM6_GENL_NAME, mp ? MPTCP_PM_EV_GRP_NAME : IOAM6_GENL_EV_GRP_NAME, &group);
        if (!group) ip_fail (1, "Cannot find multicast group");
        ie_group (group);
    }
    ip.json = 0;
    for (;;) {
        static _Alignas (max_align_t) char buf[65536];
        struct sockaddr_nl from;
        socklen_t size = sizeof from;
        ssize_t got = recvfrom (ip.fd, buf, sizeof buf, 0, (struct sockaddr *) &from, &size);
        if (got < 0 && (errno == EINTR || errno == ENOBUFS)) continue;
        if (got <= 0) return 1;
        if (size != sizeof from || from.nl_pid) continue;
        int n = got;
        for (struct nlmsghdr *h = (void *) buf; NLMSG_OK (h, n); h = NLMSG_NEXT (h, n)) {
            struct ip_piece *keep = ip.pieces;
            if (protocol == NETLINK_XFRM) ie_xfrm (h, hide);
            else if (h->nlmsg_type == family) {
                if (ip_same (ip.object, "mptcp")) ie_mp (h);
                else ie_ioam (h);
            }
            ip_free_until (keep);
        }
        if (fflush (stdout) || ferror (stdout)) return 1;
    }
}
