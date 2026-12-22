/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Siflower SF21 DPNS (dataplane network subsystem, "NPU") driver.
 */
#ifndef __SF_DPNS_H__
#define __SF_DPNS_H__

#include <linux/atomic.h>
#include <linux/in6.h>
#include <linux/io.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/types.h>

struct clk;
struct dentry;
struct device;
struct dpns_l2;
struct dpns_nat;
struct dpns_br;
struct dpns_acl;
struct dpns_mr;
struct reset_control;
struct seq_file;
struct xgmac_dma_priv;

#define PKT_ERR_STG_CFG2		0x80038
#define  ARP_REPLY_ERR_OP		GENMASK(18, 16)
#define  ARP_REPLY_ERR_DROP		BIT(18)
#define  ARP_REPLY_ERR_UP		BIT(17)
#define  ARP_REPLY_ERR_FWD		BIT(16)
#define  ARP_REQ_ERR_OP			GENMASK(14, 12)
#define  ARP_REQ_ERR_DROP		BIT(14)
#define  ARP_REQ_ERR_UP			BIT(13)
#define  ARP_REQ_ERR_FWD		BIT(12)

/* MIB counters, cleared when read */
#define NPU_MIB_BASE			0x380000
#define NPU_MIB(x)			(NPU_MIB_BASE + (x) * 4)
#define NPU_MIB_NUM			384
#define NPU_MIB_PKT_RCV_PORT(x)		(NPU_MIB_BASE + 0x2000 + (x) * 4)
#define NPU_MIB_NCI_RD_DATA2		(NPU_MIB_BASE + 0x301c)
#define NPU_MIB_NCI_RD_DATA3		(NPU_MIB_BASE + 0x3020)

/* NPU ports: 0-5 Ethernet MACs, 6 the host (CPU/DMA), 7-26 virtual ports */
#define DPNS_PHYS_PORTS			6
#define DPNS_HOST_PORT			6
#define DPNS_PORTS			27

/* largest search engine table entry, in 32-bit words */
#define DPNS_TABLE_WORDS_MAX		16

struct dpns_qinq_map;

/* an Ethernet port of the SoC (NPU ports 0-5) */
struct dpns_port {
	struct dpns_priv *priv;
	struct net_device *dev;
	/* outer/inner VID pairs of stacked VLAN devices, RTNL for writers */
	struct dpns_qinq_map __rcu *qinq;
	bool rx_handler;
	bool rx_busy_warned;
};

struct dpns_port_mib {
	u64 packets;
	u64 bytes;
};

struct dpns_priv {
	void __iomem *ioaddr;
	struct device *dev;
	struct clk *clk;
	struct reset_control *npu_rst;
	struct reset_control *npu2ddr_rst;
	struct xgmac_dma_priv *dma;
	struct dpns_port ports[DPNS_PHYS_PORTS];
	/* handle of the offloaded root qdisc of each port, RTNL */
	u32 tmu_root[DPNS_PHYS_PORTS];
	/* handles of the offloaded PRIO/ETS and RED of a port, 0 for none */
	u32 tmu_sched[DPNS_PHYS_PORTS];
	enum tc_setup_type tmu_sched_type[DPNS_PHYS_PORTS];
	u32 tmu_red[DPNS_PHYS_PORTS];
	/* traffic manager drops of a port when its RED qdisc read them */
	u64 tmu_red_drops[DPNS_PHYS_PORTS][2];
	struct notifier_block netdev_nb;
	struct dpns_l2 *l2;
	struct dpns_nat *nat;
	struct dpns_br *br;
	struct dpns_acl *acl;
	struct dpns_mr *mr;
	/* flowtables with hardware offload */
	atomic_t flowtables;

	/* serializes the search engine table access window */
	spinlock_t table_lock;
	/* serializes the TCAM access window */
	struct mutex tcam_lock;
	/* users of ports that forward packets from unknown source addresses */
	struct mutex src_fwd_lock;
	unsigned int src_fwd_refs[DPNS_PHYS_PORTS];

	/* counters accumulated from the clear-on-read MIB registers */
	struct mutex mib_lock;
	u64 mib[NPU_MIB_NUM];
	struct dpns_port_mib port_mib[DPNS_PORTS];

	struct dentry *debugfs;
	/* state of the raw debugfs "regs" and "table" files */
	struct mutex dbg_lock;
	u32 dbg_reg;
	u8 dbg_table;
	u16 dbg_index;
	u8 dbg_words;
	u32 dbg_data[DPNS_TABLE_WORDS_MAX];
};

static inline u32 dpns_r32(struct dpns_priv *priv, unsigned int reg)
{
	return readl(priv->ioaddr + reg);
}

static inline void dpns_w32(struct dpns_priv *priv, unsigned int reg, u32 val)
{
	writel(val, priv->ioaddr + reg);
}

static inline void dpns_rmw(struct dpns_priv *priv, unsigned int reg, u32 clr,
			    u32 set)
{
	u32 val = dpns_r32(priv, reg);

	val &= ~clr;
	val |= set;
	dpns_w32(priv, reg, val);
}

int dpns_se_init(struct dpns_priv *priv);
int dpns_se_port_tagged(struct dpns_priv *priv, unsigned int port, bool tagged);
int dpns_se_port_l2_allow(struct dpns_priv *priv, unsigned int port, u32 ports);
int dpns_se_port_pvid(struct dpns_priv *priv, unsigned int port, u16 pvid);
int dpns_se_port_qinq(struct dpns_priv *priv, unsigned int port, u16 svid,
		      u16 cvid);
/* egress outer TPID table entry of 802.1ad */
#define DPNS_TPID_IDX_8021AD		7
int dpns_se_port_unknown_src(struct dpns_priv *priv, unsigned int port,
			     bool forward);
int dpns_se_port_src_fwd_get(struct dpns_priv *priv, unsigned int port);
void dpns_se_port_src_fwd_put(struct dpns_priv *priv, unsigned int port);
int dpns_tmu_init(struct dpns_priv *priv);
int dpns_tmu_setup_tc(void *npu, struct net_device *dev,
		      enum tc_setup_type type, void *type_data);
void dpns_mib_update(struct dpns_priv *priv);
const char *dpns_mib_name(unsigned int index);
void dpns_port_get_stats(void *npu, struct net_device *dev, u64 *data);
u64 dpns_port_tx_dropped(struct dpns_priv *priv, unsigned int port);
int dpns_port_id(const struct net_device *dev);
int dpns_ports_init(struct dpns_priv *priv);
void dpns_ports_exit(struct dpns_priv *priv);
int dpns_l2_init(struct dpns_priv *priv);
void dpns_l2_exit(struct dpns_priv *priv);
int dpns_nat_init(struct dpns_priv *priv);
void dpns_nat_exit(struct dpns_priv *priv);
void dpns_nat_show(struct dpns_priv *priv, struct seq_file *s);
int dpns_br_init(struct dpns_priv *priv);
int dpns_acl_init(struct dpns_priv *priv);
void dpns_acl_exit(struct dpns_priv *priv);
void dpns_acl_show(struct dpns_priv *priv, struct seq_file *s);

/* addresses (IPv4 in the last word) and ports of a packet, network order */
struct dpns_flow_tuple {
	struct in6_addr src;
	struct in6_addr dst;
	__be16 sport;
	__be16 dport;
};

/* one direction of an offloaded connection, as the tc filters see it */
struct dpns_flow_dir {
	bool v6;
	u8 proto;
	int in_port;		/* negative: not one of our ports */
	int out_port;
	/* no VLAN tag or PPPoE header: "protocol ip" filters see the packet */
	bool in_plain;
	bool out_plain;
	struct dpns_flow_tuple in;	/* as it arrives */
	struct dpns_flow_tuple out;	/* as it leaves, translated */
};

/*
 * byte rate limiters of the NAT entries: credits of 64 bytes per period
 * (one second); the largest credit means no limit
 */
#define DPNS_NAT_SPL_UNIT		64
#define DPNS_NAT_SPL_MAX		0xffffff

/* the byte rate limit of a tc filter: id 0 is none */
struct dpns_flow_limit {
	unsigned long id;
	u64 rate;		/* bytes per second */
};

int dpns_acl_flow_limit(struct dpns_priv *priv, const struct dpns_flow_dir *d,
			struct dpns_flow_limit *lim);
void dpns_nat_limits_update(struct dpns_priv *priv);
void dpns_br_exit(struct dpns_priv *priv);
int dpns_br_mc_ports(struct dpns_priv *priv, struct net_device *bridge,
		     const u8 *addr, u16 vid, u32 *ports, bool *tagged);
void dpns_br_upper_event(struct dpns_priv *priv, struct net_device *bridge);
void dpns_br_netdev_event(struct dpns_priv *priv, struct net_device *dev,
			  unsigned long event, void *ptr);
int dpns_mr_init(struct dpns_priv *priv);
void dpns_mr_exit(struct dpns_priv *priv);
void dpns_mr_update(struct dpns_priv *priv);
void dpns_mr_reset(struct dpns_priv *priv);
void dpns_mr_show(struct dpns_priv *priv, struct seq_file *s);
void dpns_debugfs_init(struct dpns_priv *priv);
void dpns_debugfs_exit(struct dpns_priv *priv);

#endif /* __SF_DPNS_H__ */
