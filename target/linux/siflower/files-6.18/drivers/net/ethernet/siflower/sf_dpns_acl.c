// SPDX-License-Identifier: GPL-2.0-only
/*
 * Siflower SF21 DPNS access control lists: tc flower offload.
 *
 * The NPU has an ingress ACL (IACL) before the L2 and NAT lookups and an
 * egress ACL (EACL) after them, each a TCAM block of 16 lines. Every line
 * holds a 576-bit key (MAC and IP addresses, ports, protocol, VLAN,
 * ingress/egress port) with a "don't care" mask, and an action. The first
 * matching line wins, so the rules of a block are kept in tc priority order
 * and the lines that change are rewritten in place.
 *
 * Filters on the clsact ingress of an Ethernet port go to the IACL, filters
 * on its egress to the EACL; both match that port. The filters of a shared tc
 * block are one rule for all ports of the block. Only ports with a block do
 * lookups, so the rule takes one line if no other port has one, and otherwise
 * a line for each aligned range of 1, 2 or 4 ports. The IACL can also match
 * words of the packet itself, used for the EtherType, VLAN tag and DSCP.
 *
 * A passed packet can get a priority (TMU queue), and the NPU can write the
 * same 3-bit value to the class selector (upper 3 bits) of its DSCP, keeping
 * the lower 3 bits and ECN. Like the other actions, this only changes the
 * packets the NPU forwards itself; the software action does the rest.
 *
 * The rate limiters of the TCAM count packets. A filter whose only action is
 * a police by bytes takes no line: it limits the offloaded connections it
 * matches instead, through the byte rate limiters of the NAT entries (see
 * dpns_nat_limits_update()). Such a filter matches the IP version, protocol,
 * addresses and ports; ingress filters see a connection as it arrives at the
 * port, egress filters as it leaves, translated. With the conform action
 * "continue", the filters after it apply as well, in software as in the NPU.
 */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/etherdevice.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <net/flow_offload.h>
#include <net/ipv6.h>
#include <net/pkt_cls.h>
#include <linux/tc_act/tc_csum.h>

#include "dpns.h"
#include "sf_dpns_se.h"
#include "sf_dpns_table.h"

/* period of the ACL rate limiters, in NPU clock cycles minus one */
#define SE_TCAM_SPL_TIMER		0x190010
#define SE_TCAM_CONFIG3			0x190014
#define  SE_TCAM_SPL_ZERO_LIMIT		BIT(0)

#define TCAM_IACL			3
#define TCAM_EACL			4
/* key mode 3 of table 1: the 576-bit key of ACL mode 7 */
#define TCAM_KMD_ACL_MODE7		(3 << 2 | 1)
/*
 * Rate limiters of the ACL rules: they pass a number of packets per period
 * of SE_TCAM_SPL_TIMER, whatever their size, and drop the others.
 */
#define TCAM_SPL_ID			72
#define TCAM_SPLS			32
#define TCAM_SPL_MAX			GENMASK(23, 0)
#define TCAM_SPL_PER_SEC		10	/* periods */

#define NPU_IACL_MPP_CFG0		0x02c000
#define  IACL_IPV6_EN			BIT(26)
#define  IACL_IPV4_EN			BIT(25)
#define  IACL_V6_MODE			GENMASK(24, 22)
#define  IACL_V4_MODE			GENMASK(21, 19)
#define NPU_IACL_MPP_CFG1		0x02c004
#define  IACL_IVPORTS			GENMASK(26, 0)
#define NPU_IACL_MPP_CFG2		0x02c008
#define  IACL_SPL_DROP_EN		BIT(10)
#define NPU_EACL_MPP_CFG0		0x030000
#define  EACL_IPV6_EN			BIT(24)
#define  EACL_IPV4_EN			BIT(23)
#define  EACL_V6_MODE			GENMASK(22, 20)
#define  EACL_V4_MODE			GENMASK(19, 17)
#define NPU_EACL_MPP_CFG1		0x030004
#define  EACL_SPL_DROP_EN		BIT(31)
#define  EACL_IVPORTS			GENMASK(26, 0)
#define NPU_EACL_MPP_CFG2		0x030008
#define  EACL_OVPORTS			GENMASK(26, 0)
#define DPNS_ACL_MODE7			7
/*
 * Eight 16-bit words that the ingress ACL takes from the first 128 bytes of
 * the packet as it came in. The offsets are in bits, counted from the end.
 */
#define NPU_PKT_OFFSET_CFG(n)		(0x080044 + 4 * (n))
#define  PKT_WORDS_EN			BIT(31)		/* in the first one */
#define  PKT_WORD0			GENMASK(9, 0)
#define  PKT_WORD1			GENMASK(19, 10)
#define  PKT_WORD2			GENMASK(29, 20)
#define PKT_WORD_OFS(byte)		(1023 - 8 * (byte))

/* rule (ACL mode 7): bit offset and width of each field */
#define ACL_WORDS			18
#define ACL_POLICY_OFS			0
#define ACL_POLICY_LEN			3
#define ACL_PKT_CTRL_OFS		3
#define ACL_PKT_CTRL_LEN		10
#define ACL_SMAC_OFS			31
#define ACL_SMAC_LEN			48
#define ACL_DMAC_OFS			79
#define ACL_DMAC_LEN			48
#define ACL_IVPORT_OFS			127
#define ACL_IVPORT_LEN			5
#define ACL_OVPORT_OFS			132
#define ACL_OVPORT_LEN			5
/* IPv4: 32 bits, IPv6: low then high 64 bits */
#define ACL_SIP_OFS			137
#define ACL_DIP_OFS			265
#define ACL_SPORT_OFS			393
#define ACL_SPORT_LEN			16
#define ACL_DPORT_OFS			409
#define ACL_DPORT_LEN			16
#define ACL_PROTO_OFS			425
#define ACL_PROTO_LEN			8
#define ACL_TOS_PREC_OFS		433	/* upper 3 bits of the TOS */
#define ACL_TOS_PREC_LEN		3
/* words of the packet, see NPU_PKT_OFFSET_CFG; zero in the egress ACL */
#define ACL_WORD_OFS(n)			(448 + 16 * (n))
#define ACL_WORD_LEN			16

/* the words in use: EtherType and the start of what follows it, two times */
enum {
	ACL_WORD_PROTO,
	ACL_WORD_HDR,			/* IP header or VLAN tag */
	ACL_WORD_VLAN_PROTO,
	ACL_WORD_VLAN_HDR,
};

/* policy */
#define ACL_ACT_PASS			0
#define ACL_ACT_DROP			1
#define ACL_ACT_REDIRECT		3	/* to the port in pkt_ctrl */
#define ACL_ACT_MIRROR			6	/* a copy as it leaves, to the port */
#define ACL_ACT_SPL			7	/* pass within the rate limiter */
/*
 * pkt_ctrl of pass: a priority, used as the TMU queue of the packet and/or
 * as the class selector of its DSCP
 */
#define ACL_CTRL_DSCP_EN		BIT(5)
#define ACL_CTRL_PRIO			GENMASK(8, 6)
#define ACL_CTRL_PRIO_EN		BIT(9)
/* pkt_ctrl of the rate limiter policy: its index */
#define ACL_CTRL_SPL			GENMASK(4, 0)
/* pkt_ctrl of redirect and mirror: the port */
#define ACL_CTRL_PORT			GENMASK(4, 0)

struct dpns_acl_rule {
	struct list_head node;
	unsigned long cookie;
	const struct flow_block *block;
	u32 prio;
	u8 ports;			/* bitmap */
	/* the key and the "don't care" bits of the lines, without the port */
	u32 key[ACL_WORDS];
	u32 mask[ACL_WORDS];
	/* police action: packets per second, and its rate limiter or -1 */
	u64 rate;
	int spl;
	/* police by bytes: a limit of the offloaded connections it matches */
	bool limit;
	bool limit_last;	/* not "conform continue": the later filters do not apply */
	u64 limit_rate;		/* bytes per second */
	u16 n_proto;		/* 0: any */
	u8 ip_proto;
	u8 ip_proto_mask;
	struct dpns_flow_tuple lim_val;
	struct dpns_flow_tuple lim_mask;
};

/* what a TCAM line has to hold: @rule for @size ports from @port on */
struct dpns_acl_slot {
	const struct dpns_acl_rule *rule;
	u8 port;
	u8 size;
};

/* what a TCAM line holds */
struct dpns_acl_line {
	u32 key[ACL_WORDS];
	u32 mask[ACL_WORDS];
	bool valid;
	bool unknown;			/* after a failed write */
};

struct dpns_acl_table {
	unsigned int block;		/* TCAM block */
	/* the tc blocks of the ports, NULL: the port does no lookups */
	const struct flow_block *port_block[DPNS_PHYS_PORTS];
	unsigned int port_ofs;		/* of the port in the key */
	struct list_head rules;		/* in priority order */
	unsigned int synced;		/* lines in use */
	struct dpns_acl_line line[DPNS_TCAM_LINES];
};

struct dpns_acl {
	struct dpns_priv *priv;
	/* protects the tables and the TCAM window */
	struct mutex lock;
	struct dpns_acl_table table[2];	/* ingress, egress */
	struct list_head block_cb_list;
	DECLARE_BITMAP(spl_used, TCAM_SPLS);
};

/* the tc block of a port direction */
struct dpns_acl_block {
	struct dpns_acl *acl;
	const struct flow_block *block;
	unsigned int port;
	bool egress;
};

/* set rate limiter @index to @packets per period */
static int dpns_tcam_spl_write(struct dpns_priv *priv, unsigned int index,
			       u32 packets)
{
	return dpns_tcam_write(priv, TCAM_SPL_ID, index, &packets, 1);
}

/* a rate limiter for @rule, with the lock held */
static int dpns_acl_spl_get(struct dpns_acl *acl, struct dpns_acl_rule *rule,
			    struct netlink_ext_ack *extack)
{
	u64 packets = DIV_ROUND_UP_ULL(rule->rate, TCAM_SPL_PER_SEC);
	int index, ret;

	if (!rule->rate)
		return 0;
	if (packets > TCAM_SPL_MAX) {
		NL_SET_ERR_MSG_MOD(extack, "Police rate too high for the NPU");
		return -EOPNOTSUPP;
	}
	index = find_first_zero_bit(acl->spl_used, TCAM_SPLS);
	if (index == TCAM_SPLS) {
		NL_SET_ERR_MSG_MOD(extack, "No rate limiter left");
		return -ENOSPC;
	}
	ret = dpns_tcam_spl_write(acl->priv, index, packets);
	if (ret)
		return ret;

	__set_bit(index, acl->spl_used);
	rule->spl = index;
	DPNS_SET(rule->key, ACL_PKT_CTRL, FIELD_PREP(ACL_CTRL_SPL, index));
	return 0;
}

static void dpns_acl_spl_put(struct dpns_acl *acl, struct dpns_acl_rule *rule)
{
	if (rule->spl < 0)
		return;
	__clear_bit(rule->spl, acl->spl_used);
	rule->spl = -1;
}

static int dpns_acl_line_mode(struct dpns_priv *priv, unsigned int block,
			      unsigned int line, u32 mode)
{
	return dpns_tcam_write(priv, DPNS_TCAM_MODE_ID(block), line, &mode, 1);
}

/* match @val under @mask: clear the "don't care" bits that matter */
static void dpns_acl_match_key(u32 *key, u32 *dc, unsigned int ofs,
			       unsigned int len, u64 val, u64 mask)
{
	u64 care = len == 64 ? mask : mask & GENMASK_ULL(len - 1, 0);
	u64 dont_care = dpns_field_get(dc, ofs, len) & ~care;

	dpns_field_set(key, ofs, len, val & care);
	dpns_field_set(dc, ofs, len, dont_care);
}

/* make line @index of @t hold @slot, or nothing; invalid while it changes */
static int dpns_acl_line_write(struct dpns_acl *acl, struct dpns_acl_table *t,
			       unsigned int index,
			       const struct dpns_acl_slot *slot)
{
	struct dpns_acl_line *line = &t->line[index];
	const struct dpns_acl_rule *rule = slot->rule;
	struct dpns_priv *priv = acl->priv;
	u32 key[ACL_WORDS], mask[ACL_WORDS];
	int ret;

	if (rule) {
		memcpy(key, rule->key, sizeof(key));
		memcpy(mask, rule->mask, sizeof(mask));
		dpns_acl_match_key(key, mask, t->port_ofs, ACL_IVPORT_LEN,
				   slot->port, ~(u64)(slot->size - 1));
	}
	if (!line->unknown && line->valid == !!rule &&
	    (!rule || (!memcmp(line->key, key, sizeof(key)) &&
		       !memcmp(line->mask, mask, sizeof(mask)))))
		return 0;

	line->unknown = true;
	/* line mode 0: the line takes part in no lookup */
	ret = dpns_acl_line_mode(priv, t->block, index, 0);
	if (ret)
		return ret;
	line->valid = false;
	if (rule) {
		ret = dpns_tcam_slices_write(priv, t->block, 0, DPNS_TCAM_SLICES,
					     DPNS_TCAM_KEY(index), key);
		if (!ret)
			ret = dpns_tcam_slices_write(priv, t->block, 0,
						     DPNS_TCAM_SLICES,
						     DPNS_TCAM_MASK(index), mask);
		if (!ret)
			ret = dpns_acl_line_mode(priv, t->block, index,
						 TCAM_KMD_ACL_MODE7);
		if (ret)
			return ret;
		memcpy(line->key, key, sizeof(key));
		memcpy(line->mask, mask, sizeof(mask));
		line->valid = true;
	}
	line->unknown = false;

	return 0;
}

/* the ports of @t with the tc block @block, or with any block */
static unsigned int dpns_acl_ports(const struct dpns_acl_table *t,
				   const struct flow_block *block)
{
	unsigned int port, ports = 0;

	for (port = 0; port < DPNS_PHYS_PORTS; port++)
		if (t->port_block[port] &&
		    (!block || t->port_block[port] == block))
			ports |= BIT(port);

	return ports;
}

/*
 * Split the ports of @rule into aligned ranges that a line can match. Ports
 * that do no lookups may be in any range. Returns the number of ranges, and
 * stores up to @max of them in @slot.
 */
static unsigned int dpns_acl_slots(const struct dpns_acl_table *t,
				   const struct dpns_acl_rule *rule,
				   struct dpns_acl_slot *slot, unsigned int max)
{
	unsigned int active = dpns_acl_ports(t, NULL);
	unsigned int ports = rule->ports | ~active;
	unsigned int port = 0, size, n = 0;

	active &= rule->ports;
	while (port < DPNS_PHYS_PORTS) {
		if (!(ports & BIT(port))) {
			port++;
			continue;
		}
		size = 1;
		while (size < 8 && !(port & size) &&
		       !(GENMASK(port + 2 * size - 1, port) & ~ports))
			size *= 2;
		if (GENMASK(port + size - 1, port) & active) {
			if (n < max)
				slot[n] = (struct dpns_acl_slot){ rule, port, size };
			n++;
		}
		port += size;
	}

	return n;
}

/*
 * Bring the TCAM block of @t up to date with its rules. When the rules need
 * more lines than before, those after the change move down, otherwise up. The
 * changed lines are rewritten in place, from the last line up in the first
 * case and from the top in the second: a rule reaches its new line before its
 * old line changes, so the other rules stay in force, in order, while the
 * block is updated. Only when a port gets its first block or loses it, a rule
 * may be off for the time it takes to write a line.
 */
static int dpns_acl_sync(struct dpns_acl *acl, struct dpns_acl_table *t,
			 struct netlink_ext_ack *extack)
{
	struct dpns_acl_slot slot[DPNS_TCAM_LINES] = {};
	struct dpns_acl_rule *rule;
	unsigned int n = 0, i;
	bool added;
	int ret;

	list_for_each_entry(rule, &t->rules, node) {
		if (rule->limit)
			continue;
		n += dpns_acl_slots(t, rule, slot + n,
				    DPNS_TCAM_LINES - n);
		if (n > DPNS_TCAM_LINES) {
			NL_SET_ERR_MSG_MOD(extack, "ACL table full");
			return -ENOSPC;
		}
	}
	added = n > t->synced;

	for (i = 0; i < DPNS_TCAM_LINES; i++) {
		unsigned int line = added ? DPNS_TCAM_LINES - 1 - i : i;

		ret = dpns_acl_line_write(acl, t, line, &slot[line]);
		if (ret)
			return ret;
	}
	t->synced = n;

	return 0;
}

static void dpns_acl_match(struct dpns_acl_rule *rule, unsigned int ofs,
			   unsigned int len, u64 val, u64 mask)
{
	dpns_acl_match_key(rule->key, rule->mask, ofs, len, val, mask);
}

static void dpns_acl_match_ip6(struct dpns_acl_rule *rule, unsigned int ofs,
			       const struct in6_addr *val,
			       const struct in6_addr *mask)
{
	dpns_acl_match(rule, ofs, 64, get_unaligned_be64(&val->s6_addr[8]),
		       get_unaligned_be64(&mask->s6_addr[8]));
	dpns_acl_match(rule, ofs + 64, 64, get_unaligned_be64(&val->s6_addr[0]),
		       get_unaligned_be64(&mask->s6_addr[0]));
}

/* does @val under @mask require a non-zero bit in the upper 64 bits? */
static bool dpns_acl_ip6_prefix(const struct in6_addr *val,
				const struct in6_addr *mask)
{
	return get_unaligned_be64(&val->s6_addr[0]) &
	       get_unaligned_be64(&mask->s6_addr[0]);
}

static void dpns_acl_match_word(struct dpns_acl_rule *rule, unsigned int word,
				u16 val, u16 mask)
{
	dpns_acl_match(rule, ACL_WORD_OFS(word), ACL_WORD_LEN, val, mask);
}

static int dpns_acl_match_tos(struct dpns_acl_rule *rule, bool egress,
			      bool vlan, u16 n_proto, u8 tos, u8 mask,
			      struct netlink_ext_ack *extack)
{
	bool v6 = n_proto == ETH_P_IPV6;

	/* the parser of the NPU only provides the IP precedence */
	if (!(mask & ~IPTOS_PREC_MASK)) {
		dpns_acl_match(rule, ACL_TOS_PREC_OFS, ACL_TOS_PREC_LEN,
			       tos >> 5, mask >> 5);
		return 0;
	}
	if (egress) {
		NL_SET_ERR_MSG_MOD(extack, "Egress: only the upper 3 bits of the TOS");
		return -EOPNOTSUPP;
	}

	/* the TOS is in the second byte, the traffic class begins 4 bits earlier */
	dpns_acl_match_word(rule, vlan ? ACL_WORD_VLAN_HDR : ACL_WORD_HDR,
			    v6 ? tos << 4 : tos, v6 ? mask << 4 : mask);
	return 0;
}

static int dpns_acl_parse_match(struct flow_cls_offload *f,
				struct dpns_acl_rule *rule, bool egress,
				struct netlink_ext_ack *extack)
{
	struct flow_rule *fr = flow_cls_offload_flow_rule(f);
	struct flow_dissector *d = fr->match.dissector;
	bool v6_prefix = false, vlan = false;
	u16 n_proto = 0, addr_type = 0;
	int ret;

	if (d->used_keys & ~(BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_ETH_ADDRS) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_VLAN) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_IP) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_PORTS))) {
		NL_SET_ERR_MSG_MOD(extack, "Unsupported match keys");
		return -EOPNOTSUPP;
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_CONTROL)) {
		struct flow_match_control m;

		flow_rule_match_control(fr, &m);
		if (m.mask->flags) {
			NL_SET_ERR_MSG_MOD(extack, "Fragment flags not supported");
			return -EOPNOTSUPP;
		}
		/*
		 * flower keeps both kinds of addresses in one place, so an
		 * IPv6 source address also sets the IPv4 key
		 */
		addr_type = m.key->addr_type;
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_BASIC)) {
		struct flow_match_basic m;

		flow_rule_match_basic(fr, &m);
		n_proto = ntohs(m.key->n_proto) & ntohs(m.mask->n_proto);
		/* the ACL only looks up IP packets */
		if (n_proto && n_proto != ETH_P_IP && n_proto != ETH_P_IPV6) {
			NL_SET_ERR_MSG_MOD(extack, "Only IPv4 and IPv6 rules");
			return -EOPNOTSUPP;
		}
		/*
		 * Lines match IPv4 and IPv6 packets alike. The upper 64 bits of
		 * the address fields of IPv4 packets are zero, which no IPv6
		 * address in use has: IPv4 rules require them to be zero, IPv6
		 * rules need an address prefix (checked below). Ingress rules
		 * also match the EtherType.
		 */
		if (n_proto == ETH_P_IP) {
			dpns_acl_match(rule, ACL_SIP_OFS + 64, 64, 0, ~0ULL);
			dpns_acl_match(rule, ACL_DIP_OFS + 64, 64, 0, ~0ULL);
		}
		if (m.mask->ip_proto)
			dpns_acl_match(rule, ACL_PROTO_OFS, ACL_PROTO_LEN,
				       m.key->ip_proto, m.mask->ip_proto);
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_ETH_ADDRS)) {
		struct flow_match_eth_addrs m;

		flow_rule_match_eth_addrs(fr, &m);
		dpns_acl_match(rule, ACL_SMAC_OFS, ACL_SMAC_LEN,
			       ether_addr_to_u64(m.key->src),
			       ether_addr_to_u64(m.mask->src));
		dpns_acl_match(rule, ACL_DMAC_OFS, ACL_DMAC_LEN,
			       ether_addr_to_u64(m.key->dst),
			       ether_addr_to_u64(m.mask->dst));
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_VLAN)) {
		struct flow_match_vlan m;

		flow_rule_match_vlan(fr, &m);
		if (ntohs(m.mask->vlan_tpid) != 0xffff ||
		    m.key->vlan_tpid != htons(ETH_P_8021Q)) {
			NL_SET_ERR_MSG_MOD(extack, "Only 802.1Q tags");
			return -EOPNOTSUPP;
		}
		if (egress) {
			NL_SET_ERR_MSG_MOD(extack, "Egress: no VLAN rules");
			return -EOPNOTSUPP;
		}
		dpns_acl_match_word(rule, ACL_WORD_PROTO, ETH_P_8021Q, 0xffff);
		dpns_acl_match_word(rule, ACL_WORD_HDR,
				    m.key->vlan_priority << VLAN_PRIO_SHIFT |
				    m.key->vlan_id,
				    m.mask->vlan_priority << VLAN_PRIO_SHIFT |
				    m.mask->vlan_id);
		vlan = true;
	}

	if (n_proto && !egress)
		dpns_acl_match_word(rule, vlan ? ACL_WORD_VLAN_PROTO :
				    ACL_WORD_PROTO, n_proto, 0xffff);

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_IP)) {
		struct flow_match_ip m;

		flow_rule_match_ip(fr, &m);
		if (m.mask->ttl) {
			NL_SET_ERR_MSG_MOD(extack, "TTL not supported");
			return -EOPNOTSUPP;
		}
		ret = dpns_acl_match_tos(rule, egress, vlan, n_proto,
					 m.key->tos, m.mask->tos, extack);
		if (ret)
			return ret;
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS &&
	    flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs m;

		if (n_proto != ETH_P_IP) {
			NL_SET_ERR_MSG_MOD(extack, "IPv4 addresses need protocol ip");
			return -EOPNOTSUPP;
		}
		flow_rule_match_ipv4_addrs(fr, &m);
		dpns_acl_match(rule, ACL_SIP_OFS, 32, ntohl(m.key->src),
			       ntohl(m.mask->src));
		dpns_acl_match(rule, ACL_DIP_OFS, 32, ntohl(m.key->dst),
			       ntohl(m.mask->dst));
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS &&
	    flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs m;

		if (n_proto != ETH_P_IPV6) {
			NL_SET_ERR_MSG_MOD(extack, "IPv6 addresses need protocol ipv6");
			return -EOPNOTSUPP;
		}
		flow_rule_match_ipv6_addrs(fr, &m);
		dpns_acl_match_ip6(rule, ACL_SIP_OFS, &m.key->src, &m.mask->src);
		dpns_acl_match_ip6(rule, ACL_DIP_OFS, &m.key->dst, &m.mask->dst);
		v6_prefix = dpns_acl_ip6_prefix(&m.key->src, &m.mask->src) ||
			    dpns_acl_ip6_prefix(&m.key->dst, &m.mask->dst);
	}
	if (n_proto == ETH_P_IPV6 && !v6_prefix && egress) {
		NL_SET_ERR_MSG_MOD(extack, "Egress IPv6 rules need an address prefix");
		return -EOPNOTSUPP;
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_PORTS)) {
		struct flow_match_ports m;

		flow_rule_match_ports(fr, &m);
		dpns_acl_match(rule, ACL_SPORT_OFS, ACL_SPORT_LEN,
			       ntohs(m.key->src), ntohs(m.mask->src));
		dpns_acl_match(rule, ACL_DPORT_OFS, ACL_DPORT_LEN,
			       ntohs(m.key->dst), ntohs(m.mask->dst));
	}

	return 0;
}

/*
 * The class selector of the DSCP from a pedit of the TOS (IPv4) or traffic
 * class (IPv6) that sets its upper 3 bits and keeps the rest:
 * "pedit ex munge ip dsfield set 0x60 retain 0xe0" sets class 3.
 */
static int dpns_acl_parse_dscp(const struct flow_action_entry *act,
			       u16 n_proto, int *class,
			       struct netlink_ext_ack *extack)
{
	u32 mask = be32_to_cpu((__force __be32)act->mangle.mask);
	u32 val = be32_to_cpu((__force __be32)act->mangle.val);
	unsigned int shift;
	u32 field;

	if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP4 &&
	    n_proto == ETH_P_IP)
		shift = 21;	/* TOS in bits 23:16 of the first word */
	else if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP6 &&
		 n_proto == ETH_P_IPV6)
		shift = 25;	/* traffic class in bits 27:20 */
	else
		goto unsupported;

	field = 7 << shift;
	if (act->mangle.offset || ~mask != field || (val & ~field) ||
	    (*class >= 0 && *class != val >> shift))
		goto unsupported;
	*class = val >> shift;
	return 0;

unsupported:
	NL_SET_ERR_MSG_MOD(extack,
			   "Pedit: only the upper 3 DSCP bits (retain 0xe0) of the protocol of the rule");
	return -EOPNOTSUPP;
}

static int dpns_acl_parse_action(struct flow_cls_offload *f,
				 struct dpns_acl_rule *rule, bool egress,
				 struct netlink_ext_ack *extack)
{
	struct flow_rule *fr = flow_cls_offload_flow_rule(f);
	const struct flow_action_entry *act;
	u32 policy = ACL_ACT_PASS, ctrl = 0;
	int i, ret, prio = -1, class = -1, port = -1;
	u16 n_proto = 0;

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_BASIC)) {
		struct flow_match_basic m;

		flow_rule_match_basic(fr, &m);
		n_proto = ntohs(m.key->n_proto) & ntohs(m.mask->n_proto);
	}

	if (!flow_action_basic_hw_stats_check(&fr->action, extack))
		return -EOPNOTSUPP;

	/*
	 * An ingress filter can redirect packets to another Ethernet port as
	 * they came in, also those that would go to the host, as in tc. Its
	 * mirror copies only the packets the NPU forwards itself, as they
	 * leave (after NAT, for example), and only if they leave through
	 * another port; the host mirrors the packets it gets in software, so
	 * every packet is copied once. Sending packets to the host ("trap")
	 * makes no sense without skip_sw, which these filters can not have.
	 */
	flow_action_for_each(i, act, &fr->action) {
		switch (act->id) {
		case FLOW_ACTION_REDIRECT:
		case FLOW_ACTION_MIRRED:
			port = dpns_port_id(act->dev);
			if (egress || port < 0 || fr->action.num_entries != 1) {
				NL_SET_ERR_MSG_MOD(extack, "Redirect and mirror: only action of an ingress filter, to an Ethernet port of the SoC");
				return -EOPNOTSUPP;
			}
			policy = act->id == FLOW_ACTION_REDIRECT ? ACL_ACT_REDIRECT :
								  ACL_ACT_MIRROR;
			break;
		case FLOW_ACTION_ACCEPT:
			break;
		case FLOW_ACTION_DROP:
			policy = ACL_ACT_DROP;
			break;
		case FLOW_ACTION_PRIORITY:
			if (act->priority > FIELD_MAX(ACL_CTRL_PRIO)) {
				NL_SET_ERR_MSG_MOD(extack, "Priority 0-7 only");
				return -EOPNOTSUPP;
			}
			prio = act->priority;
			break;
		case FLOW_ACTION_MANGLE:
			ret = dpns_acl_parse_dscp(act, n_proto, &class, extack);
			if (ret)
				return ret;
			break;
		case FLOW_ACTION_CSUM:
			/* the NPU updates the IPv4 header checksum itself */
			if (act->csum_flags != TCA_CSUM_UPDATE_FLAG_IPV4HDR) {
				NL_SET_ERR_MSG_MOD(extack, "Csum: IPv4 header only");
				return -EOPNOTSUPP;
			}
			break;
		case FLOW_ACTION_POLICE:
			/* the NPU counts packets, not bytes */
			if (act->police.rate_bytes_ps ||
			    act->police.rate_pkt_ps < TCAM_SPL_PER_SEC ||
			    act->police.exceed.act_id != FLOW_ACTION_DROP ||
			    (act->police.notexceed.act_id != FLOW_ACTION_PIPE &&
			     act->police.notexceed.act_id != FLOW_ACTION_ACCEPT)) {
				NL_SET_ERR_MSG_MOD(extack, "Police: packet rate, drop the excess");
				return -EOPNOTSUPP;
			}
			policy = ACL_ACT_SPL;
			rule->rate = act->police.rate_pkt_ps;
			break;
		default:
			NL_SET_ERR_MSG_MOD(extack, "Action not offloaded");
			return -EOPNOTSUPP;
		}
	}
	if (prio >= 0 && class >= 0 && prio != class) {
		NL_SET_ERR_MSG_MOD(extack, "The priority and the DSCP class must be the same");
		return -EOPNOTSUPP;
	}
	if (prio >= 0)
		ctrl = FIELD_PREP(ACL_CTRL_PRIO, prio) | ACL_CTRL_PRIO_EN;
	if (class >= 0)
		ctrl |= FIELD_PREP(ACL_CTRL_PRIO, class) | ACL_CTRL_DSCP_EN;
	if (ctrl && policy != ACL_ACT_PASS) {
		NL_SET_ERR_MSG_MOD(extack, "Priority and DSCP only for passed packets");
		return -EOPNOTSUPP;
	}
	if (port >= 0)
		ctrl = FIELD_PREP(ACL_CTRL_PORT, port);

	DPNS_SET(rule->key, ACL_POLICY, policy);
	DPNS_SET(rule->key, ACL_PKT_CTRL, ctrl);
	return 0;
}

/* the only action is a police by bytes */
static bool dpns_acl_is_limit(struct flow_cls_offload *f)
{
	struct flow_rule *fr = flow_cls_offload_flow_rule(f);
	const struct flow_action_entry *act = &fr->action.entries[0];

	return fr->action.num_entries == 1 && act->id == FLOW_ACTION_POLICE &&
	       act->police.rate_bytes_ps;
}

/* a filter that limits the offloaded connections it matches */
static int dpns_acl_parse_limit(struct flow_cls_offload *f,
				struct dpns_acl_rule *rule,
				struct netlink_ext_ack *extack)
{
	struct flow_rule *fr = flow_cls_offload_flow_rule(f);
	const struct flow_action_entry *act = &fr->action.entries[0];
	struct flow_dissector *d = fr->match.dissector;
	u16 addr_type = 0;
	int i;

	if (!flow_action_basic_hw_stats_check(&fr->action, extack))
		return -EOPNOTSUPP;
	if (act->police.exceed.act_id != FLOW_ACTION_DROP ||
	    (act->police.notexceed.act_id != FLOW_ACTION_PIPE &&
	     act->police.notexceed.act_id != FLOW_ACTION_ACCEPT &&
	     act->police.notexceed.act_id != FLOW_ACTION_CONTINUE) ||
	    act->police.peakrate_bytes_ps || act->police.avrate ||
	    act->police.overhead) {
		NL_SET_ERR_MSG_MOD(extack, "Police: byte rate, drop the excess");
		return -EOPNOTSUPP;
	}
	if (DIV_ROUND_UP_ULL(act->police.rate_bytes_ps, DPNS_NAT_SPL_UNIT) >=
	    DPNS_NAT_SPL_MAX) {
		NL_SET_ERR_MSG_MOD(extack, "Police: rate too high");
		return -EOPNOTSUPP;
	}
	rule->limit = true;
	/* "pipe" ends the classification as well, after the last action */
	rule->limit_last = act->police.notexceed.act_id != FLOW_ACTION_CONTINUE;
	rule->limit_rate = act->police.rate_bytes_ps;

	if (d->used_keys & ~(BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |
			     BIT_ULL(FLOW_DISSECTOR_KEY_PORTS))) {
		NL_SET_ERR_MSG_MOD(extack, "Police by bytes: only IP addresses, protocol and ports");
		return -EOPNOTSUPP;
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_CONTROL)) {
		struct flow_match_control m;

		flow_rule_match_control(fr, &m);
		if (m.mask->flags) {
			NL_SET_ERR_MSG_MOD(extack, "Fragment flags not supported");
			return -EOPNOTSUPP;
		}
		addr_type = m.key->addr_type;
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_BASIC)) {
		struct flow_match_basic m;

		flow_rule_match_basic(fr, &m);
		rule->n_proto = ntohs(m.key->n_proto) & ntohs(m.mask->n_proto);
		if (rule->n_proto && rule->n_proto != ETH_P_IP &&
		    rule->n_proto != ETH_P_IPV6) {
			NL_SET_ERR_MSG_MOD(extack, "Only IPv4 and IPv6 rules");
			return -EOPNOTSUPP;
		}
		rule->ip_proto = m.key->ip_proto & m.mask->ip_proto;
		rule->ip_proto_mask = m.mask->ip_proto;
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS &&
	    flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs m;

		flow_rule_match_ipv4_addrs(fr, &m);
		rule->lim_mask.src.s6_addr32[3] = m.mask->src;
		rule->lim_val.src.s6_addr32[3] = m.key->src & m.mask->src;
		rule->lim_mask.dst.s6_addr32[3] = m.mask->dst;
		rule->lim_val.dst.s6_addr32[3] = m.key->dst & m.mask->dst;
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS &&
	    flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs m;

		flow_rule_match_ipv6_addrs(fr, &m);
		rule->lim_mask.src = m.mask->src;
		rule->lim_mask.dst = m.mask->dst;
		for (i = 0; i < 4; i++) {
			rule->lim_val.src.s6_addr32[i] = m.key->src.s6_addr32[i] &
						     m.mask->src.s6_addr32[i];
			rule->lim_val.dst.s6_addr32[i] = m.key->dst.s6_addr32[i] &
						     m.mask->dst.s6_addr32[i];
		}
	}

	if (flow_rule_match_key(fr, FLOW_DISSECTOR_KEY_PORTS)) {
		struct flow_match_ports m;

		flow_rule_match_ports(fr, &m);
		rule->lim_mask.sport = m.mask->src;
		rule->lim_val.sport = m.key->src & m.mask->src;
		rule->lim_mask.dport = m.mask->dst;
		rule->lim_val.dport = m.key->dst & m.mask->dst;
	}

	return 0;
}

static bool dpns_acl_addr_match(const struct in6_addr *a,
				const struct in6_addr *val,
				const struct in6_addr *mask)
{
	return !ipv6_masked_addr_cmp(a, mask, val);
}

/* does @rule match the packets of @d as they are at @t? */
static bool dpns_acl_limit_match(const struct dpns_acl_rule *rule,
				 const struct dpns_flow_dir *d,
				 const struct dpns_flow_tuple *t, bool plain)
{
	if (rule->n_proto &&
	    (!plain || rule->n_proto != (d->v6 ? ETH_P_IPV6 : ETH_P_IP)))
		return false;

	return !((d->proto ^ rule->ip_proto) & rule->ip_proto_mask) &&
	       dpns_acl_addr_match(&t->src, &rule->lim_val.src, &rule->lim_mask.src) &&
	       dpns_acl_addr_match(&t->dst, &rule->lim_val.dst, &rule->lim_mask.dst) &&
	       !((t->sport ^ rule->lim_val.sport) & rule->lim_mask.sport) &&
	       !((t->dport ^ rule->lim_val.dport) & rule->lim_mask.dport);
}

/*
 * The byte rate limit the filters put on @d: none, or one filter. As in tc,
 * the first matching filter of a hook ends its classification, unless its
 * conform action is "continue". More than one limit, from either hook, is
 * more than the hardware can do: -EBUSY. Other filters are not taken into
 * account: they are lines of the TCAM, which applies them as well.
 */
int dpns_acl_flow_limit(struct dpns_priv *priv, const struct dpns_flow_dir *d,
			struct dpns_flow_limit *lim)
{
	struct dpns_acl *acl = priv->acl;
	const struct dpns_acl_rule *rule;
	unsigned int n = 0, egress;

	*lim = (struct dpns_flow_limit){};
	if (!acl)
		return 0;

	mutex_lock(&acl->lock);
	for (egress = 0; egress < ARRAY_SIZE(acl->table); egress++) {
		int port = egress ? d->out_port : d->in_port;

		/* the filters of our ports see nothing else */
		if (port < 0 || port >= DPNS_PHYS_PORTS)
			continue;
		list_for_each_entry(rule, &acl->table[egress].rules, node) {
			if (!rule->limit || !(rule->ports & BIT(port)) ||
			    !dpns_acl_limit_match(rule, d,
						  egress ? &d->out : &d->in,
						  egress ? d->out_plain : d->in_plain))
				continue;
			if (!n++) {
				lim->id = rule->cookie;
				lim->rate = rule->limit_rate;
			}
			if (rule->limit_last)
				break;
		}
	}
	mutex_unlock(&acl->lock);

	return n > 1 ? -EBUSY : 0;
}

static struct dpns_acl_rule *dpns_acl_find(struct dpns_acl_table *t,
					   unsigned long cookie)
{
	struct dpns_acl_rule *rule;

	list_for_each_entry(rule, &t->rules, node)
		if (rule->cookie == cookie)
			return rule;

	return NULL;
}

static void dpns_acl_del(struct dpns_acl *acl, struct dpns_acl_rule *rule)
{
	list_del(&rule->node);
	dpns_acl_spl_put(acl, rule);
	kfree(rule);
}

/* tc calls this for every port of a shared block, the first call does it all */
static int dpns_acl_replace(struct dpns_acl_block *ab,
			    struct flow_cls_offload *f)
{
	struct dpns_acl_table *t = &ab->acl->table[ab->egress];
	struct netlink_ext_ack *extack = f->common.extack;
	struct dpns_acl_rule *rule, *pos;
	bool limits = false;
	int ret = 0;

	if (f->common.chain_index) {
		NL_SET_ERR_MSG_MOD(extack, "Only chain 0");
		return -EOPNOTSUPP;
	}

	mutex_lock(&ab->acl->lock);
	if (dpns_acl_find(t, f->cookie))
		goto out;

	rule = kzalloc(sizeof(*rule), GFP_KERNEL);
	if (!rule) {
		ret = -ENOMEM;
		goto out;
	}
	rule->cookie = f->cookie;
	rule->block = ab->block;
	rule->prio = f->common.prio;
	rule->ports = dpns_acl_ports(t, ab->block);
	rule->spl = -1;
	memset(rule->mask, 0xff, sizeof(rule->mask));

	if (dpns_acl_is_limit(f)) {
		ret = dpns_acl_parse_limit(f, rule, extack);
	} else {
		ret = dpns_acl_parse_match(f, rule, ab->egress, extack);
		if (!ret)
			ret = dpns_acl_parse_action(f, rule, ab->egress, extack);
		if (!ret)
			ret = dpns_acl_spl_get(ab->acl, rule, extack);
	}
	if (ret) {
		kfree(rule);
		goto out;
	}

	/* after the rules of the same or a higher priority (lower number) */
	list_for_each_entry(pos, &t->rules, node)
		if (pos->prio > rule->prio)
			break;
	list_add_tail(&rule->node, &pos->node);

	ret = dpns_acl_sync(ab->acl, t, extack);
	if (ret) {
		dpns_acl_del(ab->acl, rule);
		dpns_acl_sync(ab->acl, t, NULL);
	} else {
		limits = rule->limit;
	}
out:
	mutex_unlock(&ab->acl->lock);

	/* the NAT takes our lock: not with it held */
	if (limits)
		dpns_nat_limits_update(ab->acl->priv);

	return ret;
}

/*
 * Remove a filter, or only its port if that leaves the block: then the port
 * does no lookups any more, and the rule needs no more lines than before.
 */
static bool dpns_acl_remove(struct dpns_acl_block *ab, struct dpns_acl_table *t,
			    struct dpns_acl_rule *rule)
{
	bool limit = rule->limit;

	if (t->port_block[ab->port] != ab->block)
		rule->ports &= ~BIT(ab->port);
	else
		rule->ports = 0;
	if (!rule->ports)
		dpns_acl_del(ab->acl, rule);

	return limit;
}

static int dpns_acl_destroy(struct dpns_acl_block *ab,
			    struct flow_cls_offload *f)
{
	struct dpns_acl_table *t = &ab->acl->table[ab->egress];
	struct dpns_acl_rule *rule;
	bool limits = false;

	mutex_lock(&ab->acl->lock);
	rule = dpns_acl_find(t, f->cookie);
	if (rule) {
		limits = dpns_acl_remove(ab, t, rule);
		dpns_acl_sync(ab->acl, t, NULL);
	}
	mutex_unlock(&ab->acl->lock);

	if (limits)
		dpns_nat_limits_update(ab->acl->priv);

	return 0;
}

static int dpns_acl_cb(enum tc_setup_type type, void *type_data, void *cb_priv)
{
	struct dpns_acl_block *ab = cb_priv;
	struct flow_cls_offload *f = type_data;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	switch (f->command) {
	case FLOW_CLS_REPLACE:
		return dpns_acl_replace(ab, f);
	case FLOW_CLS_DESTROY:
		return dpns_acl_destroy(ab, f);
	case FLOW_CLS_STATS:
		/* no counters per line */
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* let the ports with a block do lookups */
static void dpns_acl_lookups(struct dpns_acl *acl, bool egress)
{
	unsigned int ports = dpns_acl_ports(&acl->table[egress], NULL);

	if (egress)
		dpns_w32(acl->priv, NPU_EACL_MPP_CFG2,
			 FIELD_PREP(EACL_OVPORTS, ports));
	else
		dpns_rmw(acl->priv, NPU_IACL_MPP_CFG1, IACL_IVPORTS,
			 FIELD_PREP(IACL_IVPORTS, ports));
}

static int dpns_acl_bind(struct dpns_acl_block *ab,
			 struct netlink_ext_ack *extack)
{
	struct dpns_acl_table *t = &ab->acl->table[ab->egress];
	struct dpns_acl_rule *rule;
	int ret;

	mutex_lock(&ab->acl->lock);
	/* tc refuses to add a port to a block with offloaded filters */
	list_for_each_entry(rule, &t->rules, node) {
		if (rule->block == ab->block) {
			ret = -EOPNOTSUPP;
			goto out;
		}
	}

	/* the rules of other blocks must not match the port */
	t->port_block[ab->port] = ab->block;
	ret = dpns_acl_sync(ab->acl, t, extack);
	if (ret) {
		t->port_block[ab->port] = NULL;
		dpns_acl_sync(ab->acl, t, NULL);
		goto out;
	}
	dpns_acl_lookups(ab->acl, ab->egress);
out:
	mutex_unlock(&ab->acl->lock);

	return ret;
}

static void dpns_acl_unbind(struct dpns_acl_block *ab)
{
	struct dpns_acl_table *t = &ab->acl->table[ab->egress];

	mutex_lock(&ab->acl->lock);
	if (t->port_block[ab->port] == ab->block) {
		t->port_block[ab->port] = NULL;
		dpns_acl_lookups(ab->acl, ab->egress);
	}
	mutex_unlock(&ab->acl->lock);
}

/* the filters of a block that goes away without destroying them */
static void dpns_acl_block_release(void *cb_priv)
{
	struct dpns_acl_block *ab = cb_priv;
	struct dpns_acl_table *t = &ab->acl->table[ab->egress];
	struct dpns_acl_rule *rule, *tmp;
	bool limits = false;

	dpns_acl_unbind(ab);
	mutex_lock(&ab->acl->lock);
	list_for_each_entry_safe(rule, tmp, &t->rules, node)
		if (rule->block == ab->block)
			limits |= dpns_acl_remove(ab, t, rule);
	dpns_acl_sync(ab->acl, t, NULL);
	mutex_unlock(&ab->acl->lock);

	if (limits)
		dpns_nat_limits_update(ab->acl->priv);
	kfree(ab);
}

static int dpns_acl_setup_block(struct dpns_acl *acl, struct net_device *dev,
				struct Qdisc *sch, struct flow_block_offload *f,
				void *data, void (*cleanup)(struct flow_block_cb *))
{
	struct flow_block_cb *block_cb;
	struct dpns_acl_block *ab;
	int port = dpns_port_id(dev);
	bool egress;
	int ret;

	if (port < 0)
		return -EOPNOTSUPP;
	if (f->binder_type == FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		egress = false;
	else if (f->binder_type == FLOW_BLOCK_BINDER_TYPE_CLSACT_EGRESS)
		egress = true;
	else
		return -EOPNOTSUPP;

	f->driver_block_list = &acl->block_cb_list;
	switch (f->command) {
	case FLOW_BLOCK_BIND:
		ab = kzalloc(sizeof(*ab), GFP_KERNEL);
		if (!ab)
			return -ENOMEM;
		ab->acl = acl;
		ab->block = f->block;
		ab->port = port;
		ab->egress = egress;
		ret = dpns_acl_bind(ab, f->extack);
		if (ret) {
			kfree(ab);
			return ret;
		}
		block_cb = flow_indr_block_cb_alloc(dpns_acl_cb, ab, ab,
						    dpns_acl_block_release, f,
						    dev, sch, data, acl, cleanup);
		if (IS_ERR(block_cb)) {
			dpns_acl_unbind(ab);
			kfree(ab);
			return PTR_ERR(block_cb);
		}
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list, &acl->block_cb_list);
		return 0;
	case FLOW_BLOCK_UNBIND:
		list_for_each_entry(block_cb, &acl->block_cb_list, driver_list) {
			ab = block_cb->cb_priv;
			if (block_cb->cb == dpns_acl_cb && ab->port == port &&
			    ab->egress == egress) {
				dpns_acl_unbind(ab);
				flow_indr_block_cb_remove(block_cb, f);
				list_del(&block_cb->driver_list);
				return 0;
			}
		}
		return -ENOENT;
	default:
		return -EOPNOTSUPP;
	}
}

static int dpns_acl_setup_indr(struct net_device *dev, struct Qdisc *sch,
			       void *cb_priv, enum tc_setup_type type,
			       void *type_data, void *data,
			       void (*cleanup)(struct flow_block_cb *))
{
	if (type != TC_SETUP_BLOCK || !dev)
		return -EOPNOTSUPP;

	return dpns_acl_setup_block(cb_priv, dev, sch, type_data, data, cleanup);
}

static void dpns_acl_hw_init(struct dpns_priv *priv)
{
	/* mode 7 keys for both IP versions, no lookups before there is a block */
	dpns_rmw(priv, NPU_IACL_MPP_CFG0, IACL_V6_MODE | IACL_V4_MODE,
		 IACL_IPV6_EN | IACL_IPV4_EN |
		 FIELD_PREP(IACL_V6_MODE, DPNS_ACL_MODE7) |
		 FIELD_PREP(IACL_V4_MODE, DPNS_ACL_MODE7));
	dpns_rmw(priv, NPU_IACL_MPP_CFG1, IACL_IVPORTS, 0);
	dpns_w32(priv, NPU_IACL_MPP_CFG2, IACL_SPL_DROP_EN);
	dpns_rmw(priv, NPU_EACL_MPP_CFG0, EACL_V6_MODE | EACL_V4_MODE,
		 EACL_IPV6_EN | EACL_IPV4_EN |
		 FIELD_PREP(EACL_V6_MODE, DPNS_ACL_MODE7) |
		 FIELD_PREP(EACL_V4_MODE, DPNS_ACL_MODE7));
	dpns_w32(priv, NPU_EACL_MPP_CFG1, EACL_SPL_DROP_EN | EACL_IVPORTS);
	dpns_w32(priv, NPU_EACL_MPP_CFG2, 0);
	/* the words of enum ACL_WORD_*, two bytes each */
	dpns_w32(priv, NPU_PKT_OFFSET_CFG(0), PKT_WORDS_EN |
		 FIELD_PREP(PKT_WORD0, PKT_WORD_OFS(12)) |
		 FIELD_PREP(PKT_WORD1, PKT_WORD_OFS(14)) |
		 FIELD_PREP(PKT_WORD2, PKT_WORD_OFS(16)));
	dpns_w32(priv, NPU_PKT_OFFSET_CFG(1),
		 FIELD_PREP(PKT_WORD0, PKT_WORD_OFS(18)));
	dpns_w32(priv, NPU_PKT_OFFSET_CFG(2), 0);
	dpns_rmw(priv, SE_TCAM_CONFIG3, 0, SE_TCAM_SPL_ZERO_LIMIT);
	dpns_w32(priv, SE_TCAM_SPL_TIMER,
		 clk_get_rate(priv->clk) / TCAM_SPL_PER_SEC - 1);
}

/* debugfs: the valid lines of both TCAM blocks, as the hardware has them */
void dpns_acl_show(struct dpns_priv *priv, struct seq_file *s)
{
	struct dpns_acl *acl = priv->acl;
	u32 key[ACL_WORDS], mask[ACL_WORDS], mode;
	unsigned int t, line, i;

	if (!acl)
		return;

	mutex_lock(&acl->lock);
	for (t = 0; t < ARRAY_SIZE(acl->table); t++) {
		for (line = 0; line < DPNS_TCAM_LINES; line++) {
			if (dpns_tcam_read(priv, DPNS_TCAM_MODE_ID(acl->table[t].block),
					   line, &mode, 1))
				goto out;
			if (!mode)
				continue;
			if (dpns_tcam_slices_read(priv, acl->table[t].block, 0,
						  DPNS_TCAM_SLICES,
						  DPNS_TCAM_KEY(line), key) ||
			    dpns_tcam_slices_read(priv, acl->table[t].block, 0,
						  DPNS_TCAM_SLICES,
						  DPNS_TCAM_MASK(line), mask))
				goto out;
			seq_printf(s, "%s line %u mode %#x\n key ", t ? "eacl" : "iacl",
				   line, mode);
			for (i = 0; i < ACL_WORDS; i++)
				seq_printf(s, "%08x ", key[i]);
			seq_puts(s, "\n mask ");
			for (i = 0; i < ACL_WORDS; i++)
				seq_printf(s, "%08x ", mask[i]);
			seq_puts(s, "\n");
		}
	}
out:
	mutex_unlock(&acl->lock);
}

int dpns_acl_init(struct dpns_priv *priv)
{
	struct dpns_acl *acl;
	unsigned int i;
	int ret;

	acl = devm_kzalloc(priv->dev, sizeof(*acl), GFP_KERNEL);
	if (!acl)
		return -ENOMEM;
	acl->priv = priv;
	ret = devm_mutex_init(priv->dev, &acl->lock);
	if (ret)
		return ret;
	INIT_LIST_HEAD(&acl->block_cb_list);
	for (i = 0; i < ARRAY_SIZE(acl->table); i++)
		INIT_LIST_HEAD(&acl->table[i].rules);
	acl->table[0].block = TCAM_IACL;
	acl->table[1].block = TCAM_EACL;
	acl->table[0].port_ofs = ACL_IVPORT_OFS;
	acl->table[1].port_ofs = ACL_OVPORT_OFS;
	priv->acl = acl;

	dpns_acl_hw_init(priv);

	ret = flow_indr_dev_register(dpns_acl_setup_indr, acl);
	if (ret)
		priv->acl = NULL;
	return ret;
}

void dpns_acl_exit(struct dpns_priv *priv)
{
	struct dpns_acl *acl = priv->acl;

	if (!acl)
		return;

	/* unbinds all blocks, which removes their rules */
	flow_indr_dev_unregister(dpns_acl_setup_indr, acl,
				 dpns_acl_block_release);
	priv->acl = NULL;
}
