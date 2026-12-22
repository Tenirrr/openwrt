// SPDX-License-Identifier: GPL-2.0-only
/*
 * Siflower SF21 DPNS L2 MAC table, L3 interface table and VLAN tables.
 *
 * The NPU looks up the destination MAC address and VLAN of every packet in
 * one MAC table of 2048 entries; VID 0 in an entry matches any VLAN. An
 * entry gives the egress ports and whether the packet goes on to the L3
 * (NAT) stage: the router's own addresses point to the host port with L3
 * enabled. Routed (NAT) entries refer to the entry of
 * the next hop by its number, the hardware takes the destination address
 * from there.
 *
 * Entries are found through ten hash sub-tables of decreasing size, spread
 * over two hash tables. A sub-table slot holds an entry number (0 = empty);
 * sub-table i is indexed by CRC-16 (polynomial i % 2) of the MAC address.
 *
 * The L3 interface table holds the source MAC address, VLAN and PPPoE
 * session of routed packets.
 *
 * Tagged packets are only forwarded for VLANs in the ingress and egress VLAN
 * lookup tables, on their member ports; everything else goes to the host.
 *
 * Multicast groups of a bridge have an entry of their group address, with
 * the ports of the members.
 *
 * Entries are shared and reference counted; the driver is the only writer.
 */
#include <linux/bitops.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/slab.h>

#include "dpns.h"
#include "sf_dpns_l2.h"
#include "sf_dpns_table.h"

#define DPNS_L2_SUB_TABLES	10
/* the first three sub-tables are in hash table 0, the others in hash table 1 */
#define DPNS_L2_HASH1_FIRST	3

static const u8 dpns_l2_hash_bits[DPNS_L2_SUB_TABLES] = {
	10, 9, 9, 8, 8, 7, 7, 7, 6, 6
};

static const u16 dpns_crc16_poly[] = {
	0x1021, 0x8005, 0xa097, 0x8bb7, 0xc867, 0x3d65, 0x0589, 0x509d,
};

/* CRC-16, MSB first, initial value 0, with one of the polynomials above */
u16 dpns_crc16(const void *buf, size_t len, unsigned int poly)
{
	const u8 *p = buf;
	u16 crc = 0;
	int i;

	while (len--) {
		crc ^= *p++ << 8;
		for (i = 0; i < 8; i++)
			crc = crc & 0x8000 ? crc << 1 ^ dpns_crc16_poly[poly] :
					     crc << 1;
	}

	return crc;
}

/*
 * Software slot numbers: 0-2047 are hash table 0, 2048-3071 hash table 1.
 * Returns the slot of @addr in sub-table @sub.
 */
static unsigned int dpns_l2_hash_slot(const u8 *addr, unsigned int sub)
{
	unsigned int i, base = sub < DPNS_L2_HASH1_FIRST ? 0 : 2048;
	u16 crc = dpns_crc16(addr, ETH_ALEN, sub % 2);

	for (i = sub < DPNS_L2_HASH1_FIRST ? 0 : DPNS_L2_HASH1_FIRST; i < sub; i++)
		base += BIT(dpns_l2_hash_bits[i]);

	return base + (crc & (BIT(dpns_l2_hash_bits[sub]) - 1));
}

static int dpns_l2_slot_write(struct dpns_priv *priv, unsigned int slot,
			      u32 index)
{
	if (slot < 2048)
		return dpns_table_write(priv, DPNS_TABLE_L2_HASH0, slot, &index, 1);

	return dpns_table_write(priv, DPNS_TABLE_L2_HASH1, slot - 2048, &index, 1);
}

/* write entry @index from @mac, or clear it with @mac NULL */
static int dpns_mac_write(struct dpns_priv *priv, const struct dpns_mac *mac,
			  unsigned int index)
{
	u32 data[DPNS_MAC_WORDS] = {};

	if (mac) {
		DPNS_SET(data, MAC_AGE_EN, mac->fdb);
		DPNS_SET(data, MAC_DA_CML, DPNS_CML_FORWARD);
		DPNS_SET(data, MAC_SA_CML, DPNS_CML_FORWARD);
		DPNS_SET(data, MAC_L3_EN, mac->host);
		DPNS_SET(data, MAC_PORTS, mac->ports);
		DPNS_SET(data, MAC_ADDR, ether_addr_to_u64(mac->addr));
		DPNS_SET(data, MAC_VID, mac->vid);
		DPNS_SET(data, MAC_VALID, 1);
	}

	return dpns_table_write(priv, DPNS_TABLE_L2_MAC, index, data,
				DPNS_MAC_WORDS);
}

static struct dpns_mac *dpns_mac_find(struct dpns_l2 *l2, const u8 *addr,
				      u16 vid)
{
	u64 key = ether_addr_to_u64(addr);
	struct dpns_mac *mac;

	hash_for_each_possible(l2->macs, mac, node, key)
		if (ether_addr_equal(mac->addr, addr) && mac->vid == vid)
			return mac;

	return NULL;
}

/*
 * Get the MAC table entry of @addr on VLAN @vid, reached through @ports,
 * creating it if needed. @host marks the router's own addresses: such packets
 * go to the host port and through the L3 stage. Returns the entry number.
 */
/* add an entry for @addr on VLAN @vid, with the lock held */
static struct dpns_mac *dpns_mac_new(struct dpns_priv *priv, const u8 *addr,
				     u16 vid, u32 ports, bool host, bool fdb)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;
	unsigned int i, slot;
	int index, ret;

	for (index = 1; index < DPNS_MAC_ENTRIES; index++)
		if (!l2->mac[index])
			break;
	for (i = 0; i < DPNS_L2_SUB_TABLES; i++) {
		slot = dpns_l2_hash_slot(addr, i);
		if (!test_bit(slot, l2->slot_used))
			break;
	}
	if (index == DPNS_MAC_ENTRIES || i == DPNS_L2_SUB_TABLES)
		return ERR_PTR(-ENOSPC);

	mac = kzalloc(sizeof(*mac), GFP_KERNEL);
	if (!mac)
		return ERR_PTR(-ENOMEM);
	ether_addr_copy(mac->addr, addr);
	mac->vid = vid;
	mac->ports = ports;
	mac->host = host;
	mac->fdb = fdb;
	mac->index = index;
	mac->slot = slot;

	/* the entry must be complete before the lookup can find it */
	ret = dpns_mac_write(priv, mac, index);
	if (!ret)
		ret = dpns_l2_slot_write(priv, slot, index);
	if (ret) {
		kfree(mac);
		return ERR_PTR(ret);
	}
	l2->mac[index] = mac;
	set_bit(slot, l2->slot_used);
	hash_add(l2->macs, &mac->node, ether_addr_to_u64(addr));
	return mac;
}

/* remove an entry nothing uses any more, with the lock held */
static void dpns_mac_free(struct dpns_priv *priv, struct dpns_mac *mac)
{
	struct dpns_l2 *l2 = priv->l2;

	/* unreachable first, then the entry */
	dpns_l2_slot_write(priv, mac->slot, 0);
	dpns_mac_write(priv, NULL, mac->index);
	clear_bit(mac->slot, l2->slot_used);
	hash_del(&mac->node);
	l2->mac[mac->index] = NULL;
	kfree(mac);
}

/*
 * Get the MAC table entry of @addr on VLAN @vid, reached through @ports,
 * creating it if needed. @host marks the router's own addresses: such packets
 * go to the host port and through the L3 stage. Returns the entry number.
 */
int dpns_mac_get(struct dpns_priv *priv, const u8 *addr, u16 vid, u32 ports,
		 bool host)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;
	int ret;

	if (!is_valid_ether_addr(addr))
		return -EINVAL;

	mutex_lock(&l2->lock);
	mac = dpns_mac_find(l2, addr, vid);
	if (mac) {
		/* one entry per address: refuse a second, different use */
		if (mac->ports != ports || mac->host != host) {
			ret = -EBUSY;
			goto out;
		}
		mac->refs++;
		ret = mac->index;
		goto out;
	}

	mac = dpns_mac_new(priv, addr, vid, ports, host, false);
	if (IS_ERR(mac)) {
		ret = PTR_ERR(mac);
		goto out;
	}
	mac->refs = 1;
	ret = mac->index;
out:
	mutex_unlock(&l2->lock);
	return ret;
}

void dpns_mac_put(struct dpns_priv *priv, int index)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;

	if (index <= 0 || index >= DPNS_MAC_ENTRIES)
		return;

	mutex_lock(&l2->lock);
	mac = l2->mac[index];
	if (!WARN_ON(!mac || !mac->refs) && !--mac->refs && !mac->fdb)
		dpns_mac_free(priv, mac);
	mutex_unlock(&l2->lock);
}

/*
 * The bridge forwards to @addr (no VLAN) through @port: make that the entry
 * of the address, which other users share. Returns the entry number.
 */
int dpns_mac_fdb_set(struct dpns_priv *priv, const u8 *addr, unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;
	int ret;

	if (!is_valid_ether_addr(addr))
		return -EINVAL;

	mutex_lock(&l2->lock);
	mac = dpns_mac_find(l2, addr, 0);
	if (mac) {
		/* our own addresses stay with the host */
		if (mac->host) {
			ret = -EBUSY;
			goto out;
		}
		/*
		 * the bridge knows where the address is now: offloaded flows
		 * to it (the users of a shared entry) follow it there
		 */
		mac->ports = BIT(port);
		mac->fdb = true;
		ret = dpns_mac_write(priv, mac, mac->index);
		if (!ret)
			ret = mac->index;
		goto out;
	}

	mac = dpns_mac_new(priv, addr, 0, BIT(port), false, true);
	ret = IS_ERR(mac) ? PTR_ERR(mac) : mac->index;
out:
	mutex_unlock(&l2->lock);
	return ret;
}

void dpns_mac_fdb_clear(struct dpns_priv *priv, int index)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;

	if (index <= 0 || index >= DPNS_MAC_ENTRIES)
		return;

	mutex_lock(&l2->lock);
	mac = l2->mac[index];
	if (WARN_ON(!mac || !mac->fdb))
		goto out;
	mac->fdb = false;
	if (mac->refs)
		dpns_mac_write(priv, mac, index);
	else
		dpns_mac_free(priv, mac);
out:
	mutex_unlock(&l2->lock);
}

/*
 * Set the users of the entry of multicast address @addr on VLAN @vid, with
 * the lock held; @mac is the entry, or NULL. Without users it is removed.
 */
static int dpns_mac_mc_update(struct dpns_priv *priv, struct dpns_mac *mac,
			      const u8 *addr, u16 vid, u32 mdb_ports,
			      unsigned int mroutes)
{
	/* the L3 stage knows the ports of a route, like for the own addresses */
	u32 ports = mroutes ? BIT(DPNS_HOST_PORT) : mdb_ports;
	bool host = mroutes;
	int ret = 0;

	if (!ports) {
		if (mac)
			dpns_mac_free(priv, mac);
		return 0;
	}

	if (!mac) {
		mac = dpns_mac_new(priv, addr, vid, ports, host, false);
		if (IS_ERR(mac))
			return PTR_ERR(mac);
	} else if (mac->ports != ports || mac->host != host) {
		mac->ports = ports;
		mac->host = host;
		ret = dpns_mac_write(priv, mac, mac->index);
	}
	mac->mdb_ports = mdb_ports;
	mac->mroutes = mroutes;

	return ret;
}

/*
 * The bridge forwards the multicast address @addr on VLAN @vid to @ports, the
 * host port included when the host needs the packets too. The entry is the
 * address's own: @ports 0 removes it.
 */
int dpns_mac_mdb_set(struct dpns_priv *priv, const u8 *addr, u16 vid,
		     u32 ports)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;
	int ret;

	if (!is_multicast_ether_addr(addr) || is_broadcast_ether_addr(addr))
		return -EINVAL;

	mutex_lock(&l2->lock);
	mac = dpns_mac_find(l2, addr, vid);
	ret = dpns_mac_mc_update(priv, mac, addr, vid, ports,
				 mac ? mac->mroutes : 0);
	mutex_unlock(&l2->lock);

	return ret;
}

/*
 * Send packets to the multicast address @addr, on any VLAN, through the L3
 * stage, for one more route. Packets that match no route there go to the host,
 * as do those the bridge would forward: one entry serves both.
 */
int dpns_mac_mroute_get(struct dpns_priv *priv, const u8 *addr)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;
	int ret;

	mutex_lock(&l2->lock);
	mac = dpns_mac_find(l2, addr, 0);
	ret = dpns_mac_mc_update(priv, mac, addr, 0, mac ? mac->mdb_ports : 0,
				 mac ? mac->mroutes + 1 : 1);
	mutex_unlock(&l2->lock);

	return ret;
}

void dpns_mac_mroute_put(struct dpns_priv *priv, const u8 *addr)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_mac *mac;

	mutex_lock(&l2->lock);
	mac = dpns_mac_find(l2, addr, 0);
	if (!WARN_ON(!mac || !mac->mroutes))
		dpns_mac_mc_update(priv, mac, addr, 0, mac->mdb_ports,
				   mac->mroutes - 1);
	mutex_unlock(&l2->lock);
}

/* has entry @index been used since the last call? */
bool dpns_mac_hit(struct dpns_priv *priv, int index)
{
	u32 bit = BIT(index % 32), word;
	bool hit;

	mutex_lock(&priv->l2->lock);
	word = dpns_r32(priv, SE_MAC_AGE(index / 32));
	hit = word & bit;
	if (hit)
		dpns_rmw(priv, SE_MAC_AGE(index / 32), bit, 0);
	mutex_unlock(&priv->l2->lock);

	return hit;
}

static int dpns_intf_write(struct dpns_priv *priv, unsigned int index,
			   const struct dpns_intf *intf)
{
	u32 data[DPNS_INTF_WORDS] = {};

	u32 hdr[DPNS_MODHDR_WORDS] = {};
	bool pppoe = intf && intf->pppoe_sid != DPNS_NO_PPPOE;
	int ret;

	if (intf) {
		DPNS_SET(data, INTF_OVID, intf->vid);
		DPNS_SET(data, INTF_SMAC, ether_addr_to_u64(intf->smac));
		DPNS_SET(data, INTF_TUNNEL, !pppoe);
		DPNS_SET(data, INTF_PPPOE, 1);
		DPNS_SET(data, INTF_WAN, pppoe);
		DPNS_SET(data, INTF_VALID, 1);
	}
	if (pppoe) {
		/* the NPU fills in the length */
		DPNS_SET(hdr, MODHDR_PPP_PROTO, intf->ppp_proto);
		DPNS_SET(hdr, MODHDR_PPPOE_SID, intf->pppoe_sid);
		DPNS_SET(hdr, MODHDR_PPPOE_VERTYPE, DPNS_PPPOE_VERTYPE);
	}

	/* the header before the entry that uses it */
	ret = dpns_table_write(priv, DPNS_TABLE_MODIFY_HEADER, index, hdr,
			       DPNS_MODHDR_WORDS);
	if (ret)
		return ret;
	return dpns_table_write(priv, DPNS_TABLE_INTF, index, data,
				DPNS_INTF_WORDS);
}

/*
 * Get the interface entry for routed packets sent from @smac on VLAN @vid,
 * in PPPoE session @pppoe_sid (or DPNS_NO_PPPOE) with PPP protocol @ppp_proto.
 */
int dpns_intf_get(struct dpns_priv *priv, const u8 *smac, u16 vid,
		  int pppoe_sid, u16 ppp_proto)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_intf *intf;
	int i, free = -1, ret;

	mutex_lock(&l2->lock);
	for (i = 0; i < DPNS_INTF_ENTRIES; i++) {
		intf = &l2->intf[i];
		if (!intf->refs) {
			if (free < 0)
				free = i;
			continue;
		}
		if (intf->vid == vid && intf->pppoe_sid == pppoe_sid &&
		    (pppoe_sid == DPNS_NO_PPPOE || intf->ppp_proto == ppp_proto) &&
		    ether_addr_equal(intf->smac, smac)) {
			intf->refs++;
			ret = i;
			goto out;
		}
	}

	ret = -ENOSPC;
	if (free < 0)
		goto out;

	intf = &l2->intf[free];
	ether_addr_copy(intf->smac, smac);
	intf->vid = vid;
	intf->pppoe_sid = pppoe_sid;
	intf->ppp_proto = ppp_proto;
	ret = dpns_intf_write(priv, free, intf);
	if (ret)
		goto out;
	intf->refs = 1;
	ret = free;
out:
	mutex_unlock(&l2->lock);
	return ret;
}

void dpns_intf_put(struct dpns_priv *priv, int index)
{
	struct dpns_l2 *l2 = priv->l2;

	if (index < 0 || index >= DPNS_INTF_ENTRIES)
		return;

	mutex_lock(&l2->lock);
	if (!WARN_ON(!l2->intf[index].refs) && !--l2->intf[index].refs)
		dpns_intf_write(priv, index, NULL);
	mutex_unlock(&l2->lock);
}

static u32 dpns_vlan_ports(const struct dpns_vlan *vlan)
{
	u32 ports = 0;
	unsigned int i;

	for (i = 0; i < DPNS_VLAN_PORTS; i++)
		if (vlan->refs[i])
			ports |= BIT(i);

	return ports;
}

/* ports that multicast routed from the VLAN leaves */
static u32 dpns_vlan_mc(const struct dpns_vlan *vlan)
{
	u32 ports = 0;
	unsigned int i;

	for (i = 0; i < DPNS_VLAN_PORTS; i++)
		if (vlan->mc_refs[i])
			ports |= BIT(i);

	return ports;
}

/* the port whose 802.1ad QinQ has the inner VLAN @vid, or -1 */
static int dpns_vlan_ad_port(const struct dpns_l2 *l2, u16 vid)
{
	int p;

	for (p = 0; p < DPNS_VLAN_PORTS; p++)
		if (l2->qinq[p].refs && l2->qinq[p].ad && l2->qinq[p].cvid == vid)
			return p;

	return -1;
}

/* write VLAN entry @index of both lookup tables, cleared without members */
static int dpns_vlan_write(struct dpns_priv *priv, unsigned int index)
{
	const struct dpns_vlan *vlan = &priv->l2->vlan[index];
	u32 ilkp[DPNS_IVLKP_WORDS] = {}, elkp[DPNS_EVLKP_WORDS] = {};
	u32 ports = dpns_vlan_ports(vlan);
	int ret;

	if (ports) {
		DPNS_SET(ilkp, IVLKP_VALID, 1);
		DPNS_SET(ilkp, IVLKP_PFM, 2);
		DPNS_SET(ilkp, IVLKP_IPMC6, 1);
		DPNS_SET(ilkp, IVLKP_IPMC4, 1);
		DPNS_SET(ilkp, IVLKP_MISS_TO_CPU, 1);
		DPNS_SET(ilkp, IVLKP_STP, GENMASK(IVLKP_STP_LEN - 1, 0));
		DPNS_SET(ilkp, IVLKP_PORTS, ports);
		DPNS_SET(ilkp, IVLKP_VID, vlan->vid);

		/* tagged on the member ports, except bridge ports sending untagged */
		DPNS_SET(elkp, EVLKP_VALID, 1);
		/*
		 * the outer TPID is that of the VLAN before the egress
		 * translation: the inner VLAN of QinQ
		 */
		if (dpns_vlan_ad_port(priv->l2, vlan->vid) >= 0)
			DPNS_SET(elkp, EVLKP_TPID_IDX, DPNS_TPID_IDX_8021AD);
		DPNS_SET(elkp, EVLKP_STP, GENMASK(EVLKP_STP_LEN - 1, 0));
		DPNS_SET(elkp, EVLKP_UNTAGGED, vlan->untagged & ports);
		DPNS_SET(elkp, EVLKP_PORTS, ports | dpns_vlan_mc(vlan));
		DPNS_SET(elkp, EVLKP_VID, vlan->vid);
	}

	/* egress before ingress when adding, the reverse when removing */
	if (ports) {
		ret = dpns_table_write(priv, DPNS_TABLE_EVLAN_LKP, index, elkp,
				       DPNS_EVLKP_WORDS);
		if (!ret)
			ret = dpns_table_write(priv, DPNS_TABLE_IVLAN_LKP, index,
					       ilkp, DPNS_IVLKP_WORDS);
	} else {
		ret = dpns_table_write(priv, DPNS_TABLE_IVLAN_LKP, index, ilkp,
				       DPNS_IVLKP_WORDS);
		if (!ret)
			ret = dpns_table_write(priv, DPNS_TABLE_EVLAN_LKP, index,
					       elkp, DPNS_EVLKP_WORDS);
	}

	return ret;
}

/* the egress VLAN translation of @port: QinQ, tagged or untagged */
static int dpns_l2_port_xlt(struct dpns_priv *priv, unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;

	if (l2->qinq[port].refs)
		return dpns_se_port_qinq(priv, port, l2->qinq[port].svid,
					 l2->qinq[port].cvid);

	return dpns_se_port_tagged(priv, port, l2->port_vlans[port]);
}

/* count a user of VLAN entry @index on @port, the first one tags the port */
static int dpns_vlan_port_ref(struct dpns_priv *priv, unsigned int index,
			      unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;
	int ret;

	if (l2->vlan[index].refs[port]++)
		return 0;

	l2->port_vlans[port]++;
	ret = dpns_l2_port_xlt(priv, port);
	if (!ret)
		ret = dpns_vlan_write(priv, index);
	if (!ret)
		return 0;

	l2->port_vlans[port]--;
	l2->vlan[index].refs[port]--;
	dpns_vlan_write(priv, index);
	dpns_l2_port_xlt(priv, port);
	return ret;
}

/*
 * Make VLAN @vid (1-4094) of port @port known to the NPU, so that its tagged
 * packets can be forwarded. Reference counted per port.
 */
int dpns_vlan_get(struct dpns_priv *priv, u16 vid, unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;
	int i, free = 0, ret;

	if (!vid || vid >= VLAN_VID_MASK || port >= DPNS_VLAN_PORTS)
		return -EINVAL;

	mutex_lock(&l2->lock);
	for (i = 1; i < DPNS_VLAN_ENTRIES; i++) {
		if (!dpns_vlan_ports(&l2->vlan[i])) {
			if (!free)
				free = i;
			continue;
		}
		if (l2->vlan[i].vid == vid)
			break;
	}
	if (i == DPNS_VLAN_ENTRIES) {
		ret = -ENOSPC;
		if (!free)
			goto out;
		i = free;
		l2->vlan[i].vid = vid;
	}
	/* other ports would send the tag of the inner VLAN of 802.1ad as 802.1ad */
	ret = dpns_vlan_ad_port(l2, vid);
	if (ret >= 0 && ret != port) {
		ret = -EBUSY;
		goto out;
	}
	ret = dpns_vlan_port_ref(priv, i, port);
out:
	mutex_unlock(&l2->lock);
	return ret;
}

void dpns_vlan_put(struct dpns_priv *priv, u16 vid, unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_vlan *vlan;
	int i;

	if (!vid || port >= DPNS_VLAN_PORTS)
		return;

	mutex_lock(&l2->lock);
	for (i = 1; i < DPNS_VLAN_ENTRIES; i++) {
		vlan = &l2->vlan[i];
		if (vlan->vid != vid || !vlan->refs[port])
			continue;
		if (!--vlan->refs[port]) {
			vlan->untagged &= ~BIT(port);
			dpns_vlan_write(priv, i);
			l2->port_vlans[port]--;
			dpns_l2_port_xlt(priv, port);
		}
		goto out;
	}
	WARN_ON(1);
out:
	mutex_unlock(&l2->lock);
}

/*
 * Packets of VLAN @vid leave @port, which has a reference on it, without the
 * VLAN tag when @untagged is set (the bridge VLAN flag "untagged").
 */
int dpns_vlan_untagged(struct dpns_priv *priv, u16 vid, unsigned int port,
		       bool untagged)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_vlan *vlan;
	int i, ret = -ENOENT;
	u32 old;

	if (!vid || port >= DPNS_VLAN_PORTS)
		return -EINVAL;

	mutex_lock(&l2->lock);
	for (i = 1; i < DPNS_VLAN_ENTRIES; i++) {
		vlan = &l2->vlan[i];
		if (vlan->vid != vid || !vlan->refs[port])
			continue;
		old = vlan->untagged;
		if (untagged)
			vlan->untagged |= BIT(port);
		else
			vlan->untagged &= ~BIT(port);
		ret = old == vlan->untagged ? 0 : dpns_vlan_write(priv, i);
		if (ret)
			vlan->untagged = old;
		break;
	}
	mutex_unlock(&l2->lock);
	return ret;
}

/*
 * Multicast is routed from VLAN @vid to the ports @add, and no longer to @del.
 * The NPU looks up the VLAN these packets came from when they leave, not the
 * one of the output interface: the ports become egress members of it, which
 * does not let them send to the VLAN. The input port has a reference on it.
 */
int dpns_vlan_mc_ports(struct dpns_priv *priv, u16 vid, u32 add, u32 del)
{
	struct dpns_l2 *l2 = priv->l2;
	struct dpns_vlan *vlan;
	int i, p, ret = -ENOENT;
	u32 old;

	/* every port is a member of VID 0 */
	if (!vid)
		return 0;

	mutex_lock(&l2->lock);
	for (i = 1; i < DPNS_VLAN_ENTRIES; i++) {
		vlan = &l2->vlan[i];
		if (vlan->vid != vid || !dpns_vlan_ports(vlan))
			continue;
		old = dpns_vlan_mc(vlan);
		for (p = 0; p < DPNS_VLAN_PORTS; p++) {
			if (add & BIT(p))
				vlan->mc_refs[p]++;
			if (del & BIT(p) && !WARN_ON(!vlan->mc_refs[p]))
				vlan->mc_refs[p]--;
		}
		ret = old == dpns_vlan_mc(vlan) ? 0 : dpns_vlan_write(priv, i);
		break;
	}
	mutex_unlock(&l2->lock);

	return ret;
}

/* rewrite the VLAN entry of @vid, if there is one, with the lock held */
static void dpns_vlan_rewrite(struct dpns_priv *priv, u16 vid)
{
	struct dpns_l2 *l2 = priv->l2;
	int i;

	for (i = 1; i < DPNS_VLAN_ENTRIES; i++)
		if (l2->vlan[i].vid == vid && dpns_vlan_ports(&l2->vlan[i]))
			dpns_vlan_write(priv, i);
}

/*
 * Add the outer tag @svid to routed packets leaving @port with the tag @cvid,
 * an 802.1ad tag with @ad. The translation table has one entry per port: one
 * QinQ pair per port. The TPID of the outer tag comes from the VLAN entry of
 * @cvid, which must then have no other member port.
 */
int dpns_qinq_get(struct dpns_priv *priv, unsigned int port, u16 svid,
		  u16 cvid, bool ad)
{
	struct dpns_l2 *l2 = priv->l2;
	int i, p, ret = 0;

	if (port >= DPNS_VLAN_PORTS)
		return -EINVAL;

	mutex_lock(&l2->lock);
	if (l2->qinq[port].refs) {
		if (l2->qinq[port].svid != svid || l2->qinq[port].cvid != cvid ||
		    l2->qinq[port].ad != ad)
			ret = -EBUSY;
		else
			l2->qinq[port].refs++;
		goto out;
	}
	for (i = 1; ad && i < DPNS_VLAN_ENTRIES; i++) {
		if (l2->vlan[i].vid != cvid)
			continue;
		for (p = 0; p < DPNS_VLAN_PORTS; p++)
			if (p != port && (l2->vlan[i].refs[p] ||
					  l2->vlan[i].mc_refs[p]))
				ret = -EBUSY;
	}
	if (ret)
		goto out;

	l2->qinq[port].svid = svid;
	l2->qinq[port].cvid = cvid;
	l2->qinq[port].ad = ad;
	l2->qinq[port].refs = 1;
	ret = dpns_l2_port_xlt(priv, port);
	if (ret) {
		l2->qinq[port].refs = 0;
		dpns_l2_port_xlt(priv, port);
	} else if (ad) {
		dpns_vlan_rewrite(priv, cvid);
	}
out:
	mutex_unlock(&l2->lock);
	return ret;
}

void dpns_qinq_put(struct dpns_priv *priv, unsigned int port)
{
	struct dpns_l2 *l2 = priv->l2;

	if (port >= DPNS_VLAN_PORTS)
		return;

	mutex_lock(&l2->lock);
	if (!WARN_ON(!l2->qinq[port].refs) && !--l2->qinq[port].refs) {
		dpns_l2_port_xlt(priv, port);
		if (l2->qinq[port].ad)
			dpns_vlan_rewrite(priv, l2->qinq[port].cvid);
	}
	mutex_unlock(&l2->lock);
}

int dpns_l2_init(struct dpns_priv *priv)
{
	BUILD_BUG_ON(DPNS_VLAN_PORTS != DPNS_PHYS_PORTS);

	priv->l2 = devm_kzalloc(priv->dev, sizeof(*priv->l2), GFP_KERNEL);
	if (!priv->l2)
		return -ENOMEM;

	hash_init(priv->l2->macs);
	return devm_mutex_init(priv->dev, &priv->l2->lock);
}

/* all users are gone: free what is left (the hardware is reset anyway) */
void dpns_l2_exit(struct dpns_priv *priv)
{
	struct dpns_l2 *l2 = priv->l2;
	unsigned int i;

	for (i = 0; i < DPNS_MAC_ENTRIES; i++) {
		WARN_ON_ONCE(l2->mac[i]);
		kfree(l2->mac[i]);
		l2->mac[i] = NULL;
	}
}
