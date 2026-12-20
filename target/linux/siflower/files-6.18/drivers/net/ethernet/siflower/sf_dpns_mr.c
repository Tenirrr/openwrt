// SPDX-License-Identifier: GPL-2.0-only
/*
 * Siflower SF21 DPNS multicast routing offload, IPv4 and IPv6.
 *
 * The multicast routes (MFC entries) that a routing daemon such as igmpproxy
 * or smcroute sets up become rules of the L3 multicast TCAM block, so that
 * the NPU forwards the streams:
 *
 * - A rule matches the source and group addresses and the VLAN. It has the
 *   ports to send to, and the interface table entry with the source MAC
 *   address and the VLAN of the routed packets. The NPU decrements the TTL;
 *   it hands packets with TTL 1, and those that match no rule, to the host.
 *   A TCAM line holds four IPv4 rules or one IPv6 rule.
 * - Packets get to the L3 stage through a MAC table entry of the group
 *   address with the host port, like packets to the addresses of the router.
 *   The L2 isolation of the ingress port stays closed this way. The bridge
 *   forwards what its own ports send to such an address in software.
 * - The ingress port must not send packets with unknown source addresses to
 *   the host: nothing tells us the address of the upstream router.
 *
 * Like other flows, routed multicast is only offloaded while a flowtable with
 * hardware offload is in use, and after the firewall has let a packet of the
 * route pass: the netfilter hook below sees packets after the forward chain.
 * A change of the flowtables, as when the firewall is reloaded, makes the
 * routes wait for another packet.
 *
 * A route is offloaded if the NPU can serve it alone: from an Ethernet port
 * or a VLAN on it, to one interface, which is another port or a bridge with
 * Ethernet ports only, and without a receiver on the router. Other routes
 * stay in software. There are no counters per rule, so the packet counters of
 * an offloaded route stand still.
 *
 * A rule knows the ingress port of its route, but does not match it: packets
 * from another port with the addresses of an offloaded route are forwarded
 * like those of the stream, and the host gets a copy of them.
 */
#include <linux/bitmap.h>
#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/igmp.h>
#include <linux/inetdevice.h>
#include <linux/list.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <net/addrconf.h>
#include <net/fib_notifier.h>
#include <net/ip.h>
#include <net/ip6_fib.h>
#include <net/ipv6.h>

#include "dpns.h"
#include "sf_dpns_l2.h"
#include "sf_dpns_table.h"

/*
 * The TCAM block. IPv4 keys have two slices and are in table 2, IPv6 keys have
 * a whole line and are in table 3.
 */
#define TCAM_L3MC			2
#define TCAM_L3MC_MODE			(1 << 2 | 2)
#define TCAM_L3MC_MODE6			(3 << 2 | 3)
#define DPNS_MR_SLICES			2
#define DPNS_MR_PER_LINE		(DPNS_TCAM_SLICES / DPNS_MR_SLICES)
#define DPNS_MR_RULES			(DPNS_TCAM_LINES * DPNS_MR_PER_LINE)

/* rule: the action is a part of the key that is not compared */
#define DPNS_MR_WORDS			18
#define MR_INTF_OFS			0
#define MR_INTF_LEN			6
#define MR_PORTS_OFS			6
#define MR_PORTS_LEN			27
#define MR_IPORT_OFS			33	/* others: copy to the host */
#define MR_IPORT_LEN			5
#define MR_ACTION_OFS			0
#define MR_ACTION_LEN			68
#define MR_DIP_OFS			68
#define MR_DIP_LEN			32
#define MR_SIP_OFS			100
#define MR_SIP_LEN			32
#define MR_OVID_OFS			132
#define MR_OVID_LEN			12
#define MR6_ACTION_LEN			308
/* low, then high 64 bits */
#define MR6_DIP_OFS			308
#define MR6_SIP_OFS			436
#define MR6_OVID_OFS			564
#define MR6_OVID_LEN			12

/* how often to look for receivers on the router */
#define DPNS_MR_POLL			(5 * HZ)

/* what the NPU needs to know for a route */
struct dpns_mr_path {
	u16 in_port;
	u16 in_vid;
	u16 out_vid;
	u8 smac[ETH_ALEN];
	u32 ports;
};

struct dpns_mroute {
	struct list_head node;
	struct rcu_head rcu;
	struct mr_mfc *mfc;
	bool v6;
	union nf_inet_addr origin;
	union nf_inet_addr group;
	/* the input interface (VIF) */
	unsigned short parent;
	/* the output interface the firewall let a packet pass to, 0 for none */
	int accepted;
	/* number of the rule, -1 while the route is not offloaded */
	int rule;
	int intf;
	struct dpns_mr_path path;
	/* why a route the NPU could forward is not offloaded */
	int err;
};

struct dpns_mr {
	struct dpns_priv *priv;
	struct notifier_block fib_nb;
	/* changes of the routes in the order they were made */
	struct workqueue_struct *wq;
	struct work_struct sync_work;
	struct delayed_work poll_work;
	/* the firewall may have changed: what it accepted no longer counts */
	atomic_t reset;
	/* the state below is protected by RTNL */
	struct {
		struct net_device *dev;
		netdevice_tracker tracker;
	} vif[2][MAXVIFS];		/* IPv4, IPv6 */
	/* RCU for readers */
	struct list_head routes;
	DECLARE_BITMAP(used, DPNS_MR_RULES);
	/* offloaded routes from each port */
	unsigned int in_refs[DPNS_PHYS_PORTS];
	struct nf_hook_ops hook_ops[2];
	bool hook;
};

struct dpns_mr_work {
	struct work_struct work;
	struct dpns_mr *mr;
	unsigned long event;
	/* a route, or an interface */
	struct mr_mfc *mfc;
	struct net_device *dev;
	netdevice_tracker tracker;
	unsigned short vif;
	bool v6;
};

static void dpns_mr_group_mac(const struct dpns_mroute *r, u8 *addr)
{
	if (r->v6)
		ipv6_eth_mc_map(&r->group.in6, addr);
	else
		ip_eth_mc_map(r->group.ip, addr);
}

static bool dpns_mr_local_receiver4(struct net_device *dev, __be32 group)
{
	struct in_device *in_dev = __in_dev_get_rtnl(dev);
	struct ip_mc_list *im;

	if (!in_dev)
		return false;
	for (im = rtnl_dereference(in_dev->mc_list); im;
	     im = rtnl_dereference(im->next_rcu))
		if (im->multiaddr == group)
			return im->users > 1;

	return false;
}

static bool dpns_mr_local_receiver6(struct net_device *dev,
				    const struct in6_addr *group)
{
	struct inet6_dev *in6_dev;
	struct ifmcaddr6 *mc;
	bool ret = false;

	rcu_read_lock();
	in6_dev = __in6_dev_get(dev);
	for (mc = in6_dev ? rcu_dereference(in6_dev->mc_list) : NULL; mc;
	     mc = rcu_dereference(mc->next)) {
		if (ipv6_addr_equal(&mc->mca_addr, group)) {
			ret = READ_ONCE(mc->mca_users) > 1;
			break;
		}
	}
	rcu_read_unlock();

	return ret;
}

/* is there a receiver on the router, besides the routing daemon? */
static bool dpns_mr_local_receiver(struct net_device *dev,
				   const struct dpns_mroute *r)
{
	return r->v6 ? dpns_mr_local_receiver6(dev, &r->group.in6) :
		       dpns_mr_local_receiver4(dev, r->group.ip);
}

/* the input side of route @r: an Ethernet port, or a VLAN on one */
static struct net_device *dpns_mr_path_in(struct dpns_mr *mr,
					  const struct dpns_mroute *r,
					  struct dpns_mr_path *path)
{
	unsigned int vif = r->parent;
	struct net_device *in, *dev;
	int port;

	in = vif < MAXVIFS ? mr->vif[r->v6][vif].dev : NULL;
	if (!in || netif_is_bridge_port(in))
		return NULL;

	dev = in;
	if (is_vlan_dev(in)) {
		if (vlan_dev_vlan_proto(in) != htons(ETH_P_8021Q))
			return NULL;
		path->in_vid = vlan_dev_vlan_id(in);
		dev = vlan_dev_priv(in)->real_dev;
	}
	port = dpns_port_id(dev);
	if (port < 0 || mr->priv->ports[port].dev != dev ||
	    netif_is_bridge_port(dev))
		return NULL;
	path->in_port = port;

	return in;
}

/* the only output interface of route @r, or NULL */
static struct net_device *dpns_mr_out_dev(struct dpns_mr *mr,
					  const struct dpns_mroute *r)
{
	const struct mr_mfc *mfc = r->mfc;
	struct net_device *out = NULL;
	int i;

	for (i = mfc->mfc_un.res.minvif; i < mfc->mfc_un.res.maxvif; i++) {
		u8 ttl = mfc->mfc_un.res.ttls[i];

		if (ttl == 255 || !mr->vif[r->v6][i].dev)
			continue;
		/* the NPU forwards packets with any TTL above 1 */
		if (out || ttl > 1)
			return NULL;
		out = mr->vif[r->v6][i].dev;
	}

	return out;
}

/* the output side of route @r: a port, a bridge, or a VLAN of a bridge */
static int dpns_mr_path_out(struct dpns_mr *mr, const struct dpns_mroute *r,
			    struct net_device *out, struct dpns_mr_path *path)
{
	struct dpns_priv *priv = mr->priv;
	struct net_device *bridge = out;
	u8 addr[ETH_ALEN];
	bool tagged;
	int port, ret;

	ether_addr_copy(path->smac, out->dev_addr);

	if (is_vlan_dev(out)) {
		bridge = vlan_dev_priv(out)->real_dev;
		if (vlan_dev_vlan_proto(out) != htons(ETH_P_8021Q) ||
		    !netif_is_bridge_master(bridge) || !br_vlan_enabled(bridge))
			return -EOPNOTSUPP;
		path->out_vid = vlan_dev_vlan_id(out);
	}
	if (netif_is_bridge_master(bridge)) {
		if (bridge == out && br_vlan_enabled(bridge)) {
			ret = br_vlan_get_pvid(bridge, &path->out_vid);
			if (ret || !path->out_vid)
				return -EOPNOTSUPP;
		}
		dpns_mr_group_mac(r, addr);
		ret = dpns_br_mc_ports(priv, bridge, addr, path->out_vid,
				       &path->ports, &tagged);
		if (ret)
			return ret;
		/* the NPU would tag the packets on all ports */
		if (!tagged)
			path->out_vid = 0;
	} else {
		port = dpns_port_id(out);
		if (port < 0 || priv->ports[port].dev != out ||
		    netif_is_bridge_port(out))
			return -EOPNOTSUPP;
		path->ports = BIT(port);
	}

	if (path->ports & BIT(path->in_port))
		return -EOPNOTSUPP;
	return path->ports ? 0 : -ENOENT;
}

/* how the NPU can forward route @r, or an error */
static int dpns_mr_resolve(struct dpns_mr *mr, const struct dpns_mroute *r,
			   struct dpns_mr_path *path)
{
	struct net_device *in, *out;
	int ret;

	memset(path, 0, sizeof(*path));
	if (!atomic_read(&mr->priv->flowtables))
		return -EPERM;

	in = dpns_mr_path_in(mr, r, path);
	out = dpns_mr_out_dev(mr, r);
	if (!in || !out || in == out)
		return -EOPNOTSUPP;
	if (!(in->flags & IFF_UP) || !(out->flags & IFF_UP) ||
	    out->mtu < in->mtu)
		return -EOPNOTSUPP;
	if (dpns_mr_local_receiver(in, r))
		return -EOPNOTSUPP;
	ret = dpns_mr_path_out(mr, r, out, path);
	if (ret)
		return ret;

	return READ_ONCE(r->accepted) == out->ifindex ? 0 : -EAGAIN;
}

/* the rule number of an IPv6 route is the first one of its line */
static unsigned int dpns_mr_rule_size(const struct dpns_mroute *r)
{
	return r->v6 ? DPNS_MR_PER_LINE : 1;
}

static void dpns_mr_set_ip6(u32 *key, unsigned int ofs,
			    const struct in6_addr *addr)
{
	dpns_field_set(key, ofs, 64, get_unaligned_be64(&addr->s6_addr[8]));
	dpns_field_set(key, ofs + 64, 64, get_unaligned_be64(&addr->s6_addr[0]));
}

/* write rule @index of route @r, or clear it */
static int dpns_mr_rule_write(struct dpns_mr *mr, unsigned int index,
			      const struct dpns_mroute *r, bool clear)
{
	unsigned int slice = index % DPNS_MR_PER_LINE * DPNS_MR_SLICES;
	unsigned int slices = dpns_mr_rule_size(r) * DPNS_MR_SLICES;
	unsigned int line = index / DPNS_MR_PER_LINE, i;
	u32 key[DPNS_MR_WORDS] = {}, mask[DPNS_MR_WORDS] = {};
	u32 mode = r->v6 ? TCAM_L3MC_MODE6 : TCAM_L3MC_MODE, off = 0;
	int ret = 0;

	if (!clear) {
		DPNS_SET(key, MR_INTF, r->intf);
		DPNS_SET(key, MR_PORTS, r->path.ports);
		DPNS_SET(key, MR_IPORT, r->path.in_port);
		for (i = 0; i < (r->v6 ? MR6_ACTION_LEN : MR_ACTION_LEN); i++)
			dpns_field_set(mask, MR_ACTION_OFS + i, 1, 1);
		if (r->v6) {
			dpns_mr_set_ip6(key, MR6_DIP_OFS, &r->group.in6);
			dpns_mr_set_ip6(key, MR6_SIP_OFS, &r->origin.in6);
			DPNS_SET(key, MR6_OVID, r->path.in_vid);
		} else {
			DPNS_SET(key, MR_DIP, be32_to_cpu(r->group.ip));
			DPNS_SET(key, MR_SIP, be32_to_cpu(r->origin.ip));
			DPNS_SET(key, MR_OVID, r->path.in_vid);
		}
	}

	/*
	 * The line of a new IPv6 rule may have been in IPv4 mode: take it out
	 * of the lookups meanwhile.
	 */
	if (r->v6 && r->rule < 0)
		ret = dpns_tcam_write(mr->priv, DPNS_TCAM_MODE_ID(TCAM_L3MC),
				      line, &off, 1);
	/* an unused rule matches address 0.0.0.0 only, so never */
	if (!ret)
		ret = dpns_tcam_slices_write(mr->priv, TCAM_L3MC, slice, slices,
					     DPNS_TCAM_MASK(line), mask);
	if (!ret)
		ret = dpns_tcam_slices_write(mr->priv, TCAM_L3MC, slice, slices,
					     DPNS_TCAM_KEY(line), key);
	if (!ret && !clear)
		ret = dpns_tcam_write(mr->priv, DPNS_TCAM_MODE_ID(TCAM_L3MC),
				      line, &mode, 1);

	return ret;
}

static int dpns_mr_in_port_get(struct dpns_mr *mr, unsigned int port)
{
	int ret = 0;

	if (!mr->in_refs[port])
		ret = dpns_se_port_unknown_src(mr->priv, port, true);
	if (!ret)
		mr->in_refs[port]++;

	return ret;
}

static void dpns_mr_in_port_put(struct dpns_mr *mr, unsigned int port)
{
	if (!--mr->in_refs[port])
		dpns_se_port_unknown_src(mr->priv, port, false);
}

static void dpns_mr_unoffload(struct dpns_mr *mr, struct dpns_mroute *r)
{
	struct dpns_priv *priv = mr->priv;
	u8 addr[ETH_ALEN];

	if (r->rule < 0)
		return;

	/* back to the host first */
	dpns_mr_group_mac(r, addr);
	dpns_mac_mroute_put(priv, addr);
	dpns_mr_rule_write(mr, r->rule, r, true);
	dpns_vlan_mc_ports(priv, r->path.in_vid, 0, r->path.ports);
	dpns_mr_in_port_put(mr, r->path.in_port);
	dpns_vlan_put(priv, r->path.in_vid, r->path.in_port);
	dpns_intf_put(priv, r->intf);
	bitmap_clear(mr->used, r->rule, dpns_mr_rule_size(r));
	r->rule = -1;
	r->mfc->mfc_flags &= ~MFC_OFFLOAD;
}

static int dpns_mr_offload(struct dpns_mr *mr, struct dpns_mroute *r,
			   const struct dpns_mr_path *path)
{
	struct dpns_priv *priv = mr->priv;
	unsigned int size = dpns_mr_rule_size(r);
	unsigned long rule;
	u8 addr[ETH_ALEN];
	int ret;

	rule = bitmap_find_next_zero_area(mr->used, DPNS_MR_RULES, 0, size,
					  size - 1);
	if (rule >= DPNS_MR_RULES)
		return -ENOSPC;

	ret = dpns_intf_get(priv, path->smac, path->out_vid, DPNS_NO_PPPOE, 0);
	if (ret < 0)
		return ret;
	r->intf = ret;
	r->path = *path;

	if (path->in_vid) {
		ret = dpns_vlan_get(priv, path->in_vid, path->in_port);
		if (ret)
			goto err_intf;
	}
	ret = dpns_vlan_mc_ports(priv, path->in_vid, path->ports, 0);
	if (ret)
		goto err_mc_ports;
	ret = dpns_mr_in_port_get(mr, path->in_port);
	if (ret)
		goto err_mc_ports;
	ret = dpns_mr_rule_write(mr, rule, r, false);
	if (ret)
		goto err_rule;
	/* from here on the packets get to the rule */
	dpns_mr_group_mac(r, addr);
	ret = dpns_mac_mroute_get(priv, addr);
	if (ret)
		goto err_rule;

	bitmap_set(mr->used, rule, size);
	r->rule = rule;
	r->mfc->mfc_flags |= MFC_OFFLOAD;
	return 0;

err_rule:
	dpns_mr_rule_write(mr, rule, r, true);
	dpns_mr_in_port_put(mr, path->in_port);
err_mc_ports:
	dpns_vlan_mc_ports(priv, path->in_vid, 0, path->ports);
	dpns_vlan_put(priv, path->in_vid, path->in_port);
err_intf:
	dpns_intf_put(priv, r->intf);
	return ret;
}

/* send the packets of the offloaded route @r to @ports */
static int dpns_mr_ports_set(struct dpns_mr *mr, struct dpns_mroute *r,
			     u32 ports)
{
	u32 old = r->path.ports;
	int ret;

	ret = dpns_vlan_mc_ports(mr->priv, r->path.in_vid, ports, 0);
	r->path.ports = ports;
	if (!ret)
		ret = dpns_mr_rule_write(mr, r->rule, r, false);
	dpns_vlan_mc_ports(mr->priv, r->path.in_vid, 0, old);

	return ret;
}

/* bring the NPU up to date with route @r, RTNL */
static void dpns_mr_route_sync(struct dpns_mr *mr, struct dpns_mroute *r)
{
	struct dpns_mr_path path, old = r->path;
	int ret;

	ret = dpns_mr_resolve(mr, r, &path);
	if (ret) {
		dpns_mr_unoffload(mr, r);
		return;
	}

	if (r->rule >= 0) {
		if (!memcmp(&path, &r->path, sizeof(path)))
			return;
		/* receivers come and go: only the ports change */
		old.ports = path.ports;
		if (!memcmp(&path, &old, sizeof(path)) &&
		    !dpns_mr_ports_set(mr, r, path.ports))
			return;
		dpns_mr_unoffload(mr, r);
	}

	r->err = dpns_mr_offload(mr, r, &path);
}

/* packets that leave the router: those of a route were accepted */
static unsigned int dpns_mr_hook(void *arg, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	bool v6 = state->pf == NFPROTO_IPV6;
	union nf_inet_addr origin = {}, group = {};
	struct dpns_mr *mr = arg;
	struct dpns_mroute *r;

	if (v6) {
		if (!ipv6_addr_is_multicast(&ipv6_hdr(skb)->daddr) ||
		    !(IP6CB(skb)->flags & IP6SKB_FORWARDED))
			return NF_ACCEPT;
		origin.in6 = ipv6_hdr(skb)->saddr;
		group.in6 = ipv6_hdr(skb)->daddr;
	} else {
		if (!ipv4_is_multicast(ip_hdr(skb)->daddr) ||
		    !(IPCB(skb)->flags & IPSKB_FORWARDED))
			return NF_ACCEPT;
		origin.ip = ip_hdr(skb)->saddr;
		group.ip = ip_hdr(skb)->daddr;
	}

	list_for_each_entry_rcu(r, &mr->routes, node) {
		if (r->v6 != v6 || !nf_inet_addr_cmp(&r->group, &group) ||
		    !nf_inet_addr_cmp(&r->origin, &origin))
			continue;
		if (READ_ONCE(r->accepted) != state->out->ifindex) {
			WRITE_ONCE(r->accepted, state->out->ifindex);
			schedule_work(&mr->sync_work);
		}
		break;
	}

	return NF_ACCEPT;
}

/* see the packets only while there are routes to offload, RTNL */
static void dpns_mr_hook_update(struct dpns_mr *mr)
{
	bool want = !list_empty(&mr->routes) &&
		    atomic_read(&mr->priv->flowtables);

	if (want == mr->hook)
		return;
	if (!want)
		nf_unregister_net_hooks(&init_net, mr->hook_ops,
					ARRAY_SIZE(mr->hook_ops));
	else if (nf_register_net_hooks(&init_net, mr->hook_ops,
				       ARRAY_SIZE(mr->hook_ops)))
		return;
	mr->hook = want;
}

/* bring the NPU up to date with all routes, RTNL */
static void dpns_mr_sync(struct dpns_mr *mr)
{
	struct dpns_mroute *r;

	if (atomic_xchg(&mr->reset, 0))
		list_for_each_entry(r, &mr->routes, node)
			WRITE_ONCE(r->accepted, 0);

	list_for_each_entry(r, &mr->routes, node)
		dpns_mr_route_sync(mr, r);
	dpns_mr_hook_update(mr);

	/* nothing tells us about programs that join a group */
	if (!bitmap_empty(mr->used, DPNS_MR_RULES))
		schedule_delayed_work(&mr->poll_work, DPNS_MR_POLL);
}

static void dpns_mr_sync_work(struct work_struct *work)
{
	struct dpns_mr *mr = container_of(work, struct dpns_mr, sync_work);

	rtnl_lock();
	dpns_mr_sync(mr);
	rtnl_unlock();
}

static void dpns_mr_poll_work(struct work_struct *work)
{
	struct dpns_mr *mr = container_of(to_delayed_work(work), struct dpns_mr,
					  poll_work);

	rtnl_lock();
	dpns_mr_sync(mr);
	rtnl_unlock();
}

/* something the offload of the routes depends on has changed */
void dpns_mr_update(struct dpns_priv *priv)
{
	if (priv->mr)
		schedule_work(&priv->mr->sync_work);
}

/* the flowtables, and with them maybe the firewall rules, have changed */
void dpns_mr_reset(struct dpns_priv *priv)
{
	if (!priv->mr)
		return;
	atomic_set(&priv->mr->reset, 1);
	schedule_work(&priv->mr->sync_work);
}

static void dpns_mr_route_del(struct dpns_mr *mr, struct dpns_mroute *r)
{
	dpns_mr_unoffload(mr, r);
	list_del_rcu(&r->node);
	mr_cache_put(r->mfc);
	kfree_rcu(r, rcu);
}

/* a route was added, changed or removed, RTNL */
static void dpns_mr_route_event(struct dpns_mr *mr, unsigned long event,
				struct mr_mfc *mfc, bool v6)
{
	union nf_inet_addr origin = {}, group = {}, any = {};
	const struct mfc6_cache *c6;
	const struct mfc_cache *c;
	struct dpns_mroute *r;

	list_for_each_entry(r, &mr->routes, node) {
		if (r->mfc != mfc)
			continue;
		if (event == FIB_EVENT_ENTRY_DEL) {
			dpns_mr_route_del(mr, r);
		} else if (r->parent != mfc->mfc_parent) {
			/* not what the firewall has accepted */
			r->parent = mfc->mfc_parent;
			WRITE_ONCE(r->accepted, 0);
		}
		return;
	}

	if (v6) {
		c6 = container_of(mfc, struct mfc6_cache, _c);
		origin.in6 = c6->mf6c_origin;
		group.in6 = c6->mf6c_mcastgrp;
	} else {
		c = container_of(mfc, struct mfc_cache, _c);
		origin.ip = c->mfc_origin;
		group.ip = c->mfc_mcastgrp;
	}
	/* (*,G) routes get packets from the host for lack of an (S,G) rule */
	if (event == FIB_EVENT_ENTRY_DEL || nf_inet_addr_cmp(&origin, &any) ||
	    nf_inet_addr_cmp(&group, &any))
		return;
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return;
	mr_cache_hold(mfc);
	r->mfc = mfc;
	r->parent = mfc->mfc_parent;
	r->v6 = v6;
	r->origin = origin;
	r->group = group;
	r->rule = -1;
	list_add_tail_rcu(&r->node, &mr->routes);
}

static void dpns_mr_vif_set(struct dpns_mr *mr, bool v6, unsigned int vif,
			    struct net_device *dev)
{
	netdev_put(mr->vif[v6][vif].dev, &mr->vif[v6][vif].tracker);
	mr->vif[v6][vif].dev = dev;
	netdev_hold(dev, &mr->vif[v6][vif].tracker, GFP_KERNEL);
}

static void dpns_mr_event_work(struct work_struct *work)
{
	struct dpns_mr_work *w = container_of(work, struct dpns_mr_work, work);
	struct dpns_mr *mr = w->mr;

	rtnl_lock();
	switch (w->event) {
	case FIB_EVENT_VIF_ADD:
	case FIB_EVENT_VIF_DEL:
		dpns_mr_vif_set(mr, w->v6, w->vif,
				w->event == FIB_EVENT_VIF_ADD ? w->dev : NULL);
		atomic_set(&mr->reset, 1);
		netdev_put(w->dev, &w->tracker);
		break;
	default:
		dpns_mr_route_event(mr, w->event, w->mfc, w->v6);
		mr_cache_put(w->mfc);
		break;
	}
	dpns_mr_sync(mr);
	rtnl_unlock();

	kfree(w);
}

/* multicast interfaces and routes; atomic */
static int dpns_mr_fib_event(struct notifier_block *nb, unsigned long event,
			     void *ptr)
{
	struct dpns_mr *mr = container_of(nb, struct dpns_mr, fib_nb);
	struct mfc_entry_notifier_info *mfc = ptr;
	struct vif_entry_notifier_info *vif = ptr;
	struct fib_notifier_info *info = ptr;
	bool v6 = info->family == RTNL_FAMILY_IP6MR;
	u32 table = v6 ? RT6_TABLE_DFLT : RT_TABLE_DEFAULT;
	struct dpns_mr_work *w;

	BUILD_BUG_ON(MAXMIFS > MAXVIFS);
	if (info->family != RTNL_FAMILY_IPMR && !v6)
		return NOTIFY_DONE;

	switch (event) {
	case FIB_EVENT_VIF_ADD:
	case FIB_EVENT_VIF_DEL:
		if (vif->tb_id != table || vif->vif_index >= MAXVIFS)
			return NOTIFY_DONE;
		break;
	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_REPLACE:
	case FIB_EVENT_ENTRY_DEL:
		if (mfc->tb_id != table)
			return NOTIFY_DONE;
		break;
	default:
		return NOTIFY_DONE;
	}

	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return NOTIFY_BAD;
	INIT_WORK(&w->work, dpns_mr_event_work);
	w->mr = mr;
	w->event = event;
	w->v6 = v6;
	if (event == FIB_EVENT_VIF_ADD || event == FIB_EVENT_VIF_DEL) {
		w->vif = vif->vif_index;
		w->dev = vif->dev;
		netdev_hold(w->dev, &w->tracker, GFP_ATOMIC);
	} else {
		w->mfc = mfc->mfc;
		mr_cache_hold(w->mfc);
	}
	queue_work(mr->wq, &w->work);

	return NOTIFY_DONE;
}

static void dpns_mr_flush(struct dpns_mr *mr)
{
	struct dpns_mroute *r, *tmp;
	unsigned int i;

	flush_workqueue(mr->wq);

	rtnl_lock();
	list_for_each_entry_safe(r, tmp, &mr->routes, node)
		dpns_mr_route_del(mr, r);
	for (i = 0; i < MAXVIFS; i++) {
		dpns_mr_vif_set(mr, false, i, NULL);
		dpns_mr_vif_set(mr, true, i, NULL);
	}
	dpns_mr_hook_update(mr);
	rtnl_unlock();
}

/* the routes changed while they were replayed to us: start again */
static void dpns_mr_fib_flush(struct notifier_block *nb)
{
	dpns_mr_flush(container_of(nb, struct dpns_mr, fib_nb));
}

/* debugfs: the routes, and where they are forwarded */
void dpns_mr_show(struct dpns_priv *priv, struct seq_file *s)
{
	struct dpns_mr *mr = priv->mr;
	struct dpns_mr_path path;
	struct dpns_mroute *r;
	int ret;

	if (!mr)
		return;

	rtnl_lock();
	list_for_each_entry(r, &mr->routes, node) {
		if (r->v6)
			seq_printf(s, "%pI6c %pI6c", &r->origin, &r->group);
		else
			seq_printf(s, "%pI4 %pI4", &r->origin, &r->group);
		if (r->rule >= 0) {
			seq_printf(s, " port %u vlan %u to ports %#x vlan %u rule %d\n",
				   r->path.in_port, r->path.in_vid,
				   r->path.ports, r->path.out_vid, r->rule);
			continue;
		}
		ret = dpns_mr_resolve(mr, r, &path);
		seq_printf(s, " software: %s\n",
			   !ret ? (r->err ? "NPU tables full" : "being offloaded") :
			   ret == -EPERM ? "hardware flow offload is off" :
			   ret == -EAGAIN ? "not accepted by the firewall yet" :
			   ret == -ENOENT ? "no receivers" : "not supported");
	}
	rtnl_unlock();
}

int dpns_mr_init(struct dpns_priv *priv)
{
	struct dpns_mr *mr;
	int ret, i;

	mr = devm_kzalloc(priv->dev, sizeof(*mr), GFP_KERNEL);
	if (!mr)
		return -ENOMEM;
	mr->priv = priv;
	INIT_LIST_HEAD(&mr->routes);
	INIT_WORK(&mr->sync_work, dpns_mr_sync_work);
	INIT_DELAYED_WORK(&mr->poll_work, dpns_mr_poll_work);
	for (i = 0; i < ARRAY_SIZE(mr->hook_ops); i++) {
		mr->hook_ops[i].hook = dpns_mr_hook;
		mr->hook_ops[i].priv = mr;
		mr->hook_ops[i].pf = i ? NFPROTO_IPV6 : NFPROTO_IPV4;
		mr->hook_ops[i].hooknum = NF_INET_POST_ROUTING;
		mr->hook_ops[i].priority = INT_MAX;
	}
	mr->wq = alloc_ordered_workqueue("dpns_mr", 0);
	if (!mr->wq)
		return -ENOMEM;
	priv->mr = mr;

	/* replays the interfaces and routes there are */
	mr->fib_nb.notifier_call = dpns_mr_fib_event;
	ret = register_fib_notifier(&init_net, &mr->fib_nb, dpns_mr_fib_flush,
				    NULL);
	if (ret) {
		priv->mr = NULL;
		disable_work_sync(&mr->sync_work);
		disable_delayed_work_sync(&mr->poll_work);
		destroy_workqueue(mr->wq);
	}

	return ret;
}

void dpns_mr_exit(struct dpns_priv *priv)
{
	struct dpns_mr *mr = priv->mr;

	if (!mr)
		return;

	unregister_fib_notifier(&init_net, &mr->fib_nb);
	/* updates from the other parts of the driver do nothing from now on */
	disable_work_sync(&mr->sync_work);
	dpns_mr_flush(mr);
	disable_delayed_work_sync(&mr->poll_work);
	destroy_workqueue(mr->wq);
}
