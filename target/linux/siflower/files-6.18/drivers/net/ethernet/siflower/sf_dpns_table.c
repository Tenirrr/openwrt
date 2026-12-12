// SPDX-License-Identifier: GPL-2.0-only
/*
 * Siflower SF21 DPNS search engine table access.
 *
 * All SE tables are reached through one window: the entry is staged in the
 * WRDATA registers (or read back from RDDATA) and the operation is started
 * by writing the table id, entry index and direction to SE_TB_OP, which
 * stays busy until the engine is done. The TCAM has a window of its own, which
 * works the same way.
 */
#include <linux/bitfield.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/iopoll.h>
#include <linux/unaligned.h>

#include "sf_dpns_se.h"
#include "sf_dpns_table.h"

/* an access normally completes within a few cycles */
#define DPNS_TABLE_TIMEOUT_US	100
#define DPNS_TCAM_TIMEOUT_US	1000

static int dpns_table_op(struct dpns_priv *priv, u32 op)
{
	u32 val;

	dpns_w32(priv, SE_TB_OP, op);
	return readl_poll_timeout_atomic(priv->ioaddr + SE_TB_OP, val,
					 !(val & SE_TB_OP_BUSY), 0,
					 DPNS_TABLE_TIMEOUT_US);
}

static bool dpns_table_args_valid(u8 table, unsigned int words)
{
	return table <= DPNS_TABLE_ID_MAX && words &&
	       words <= DPNS_TABLE_WORDS_MAX;
}

int dpns_table_read(struct dpns_priv *priv, u8 table, u16 index, u32 *data,
		    unsigned int words)
{
	unsigned long flags;
	unsigned int i;
	int ret;

	if (!dpns_table_args_valid(table, words))
		return -EINVAL;

	spin_lock_irqsave(&priv->table_lock, flags);
	ret = dpns_table_op(priv, FIELD_PREP(SE_TB_OP_REQ_ID, table) |
				  FIELD_PREP(SE_TB_OP_REQ_ADDR, index));
	if (!ret)
		for (i = 0; i < words; i++)
			data[i] = dpns_r32(priv, SE_TB_RDDATA(i));
	spin_unlock_irqrestore(&priv->table_lock, flags);

	if (ret)
		dev_err_ratelimited(priv->dev, "table %u entry %u: read timed out\n",
				    table, index);
	return ret;
}

int dpns_table_write(struct dpns_priv *priv, u8 table, u16 index,
		     const u32 *data, unsigned int words)
{
	unsigned long flags;
	unsigned int i;
	int ret;

	if (!dpns_table_args_valid(table, words))
		return -EINVAL;

	spin_lock_irqsave(&priv->table_lock, flags);
	for (i = 0; i < words; i++)
		dpns_w32(priv, SE_TB_WRDATA(i), data[i]);
	ret = dpns_table_op(priv, SE_TB_OP_WR |
				  FIELD_PREP(SE_TB_OP_REQ_ID, table) |
				  FIELD_PREP(SE_TB_OP_REQ_ADDR, index));
	spin_unlock_irqrestore(&priv->table_lock, flags);

	if (ret)
		dev_err_ratelimited(priv->dev, "table %u entry %u: write timed out\n",
				    table, index);
	return ret;
}

static int dpns_tcam_op(struct dpns_priv *priv, u32 op)
{
	u32 val;

	dpns_w32(priv, SE_TCAM_OPT, op);
	return readl_poll_timeout(priv->ioaddr + SE_TCAM_OPT, val,
				  !(val & SE_TCAM_OPT_BUSY), 1,
				  DPNS_TCAM_TIMEOUT_US);
}

int dpns_tcam_read(struct dpns_priv *priv, unsigned int id, unsigned int addr,
		   u32 *data, unsigned int words)
{
	unsigned int i;
	int ret;

	mutex_lock(&priv->tcam_lock);
	ret = dpns_tcam_op(priv, FIELD_PREP(SE_TCAM_OPT_ID, id) |
				 FIELD_PREP(SE_TCAM_OPT_ADDR, addr));
	if (!ret)
		for (i = 0; i < words; i++)
			data[i] = dpns_r32(priv, SE_TCAM_RDATA(i));
	mutex_unlock(&priv->tcam_lock);

	return ret;
}

int dpns_tcam_write(struct dpns_priv *priv, unsigned int id, unsigned int addr,
		    const u32 *data, unsigned int words)
{
	unsigned int i;
	int ret;

	mutex_lock(&priv->tcam_lock);
	for (i = 0; i < words; i++)
		dpns_w32(priv, SE_TCAM_WDATA(i), data[i]);
	ret = dpns_tcam_op(priv, SE_TCAM_OPT_WR |
				 FIELD_PREP(SE_TCAM_OPT_ID, id) |
				 FIELD_PREP(SE_TCAM_OPT_ADDR, addr));
	mutex_unlock(&priv->tcam_lock);

	return ret;
}

/* read @num slices from @slice on at @addr of block @blk, packed in @data */
int dpns_tcam_slices_read(struct dpns_priv *priv, unsigned int blk,
			  unsigned int slice, unsigned int num,
			  unsigned int addr, u32 *data)
{
	u32 val[DPNS_TCAM_SLICE_WORDS];
	u8 *p = (u8 *)data;
	int ret;

	for (; num; num--, slice++, p += DPNS_TCAM_SLICE_BYTES) {
		ret = dpns_tcam_read(priv, DPNS_TCAM_SLICE_ID(blk, slice), addr,
				     val, ARRAY_SIZE(val));
		if (ret)
			return ret;
		put_unaligned_le32(val[0], p);
		put_unaligned_le32(val[1], p + 4);
		p[8] = val[2];
	}

	return 0;
}

/* write @num slices from @slice on at @addr of block @blk, packed in @data */
int dpns_tcam_slices_write(struct dpns_priv *priv, unsigned int blk,
			   unsigned int slice, unsigned int num,
			   unsigned int addr, const u32 *data)
{
	const u8 *p = (const u8 *)data;
	u32 val[DPNS_TCAM_SLICE_WORDS];
	int ret;

	for (; num; num--, slice++, p += DPNS_TCAM_SLICE_BYTES) {
		val[0] = get_unaligned_le32(p);
		val[1] = get_unaligned_le32(p + 4);
		val[2] = p[8];
		ret = dpns_tcam_write(priv, DPNS_TCAM_SLICE_ID(blk, slice),
				      addr, val, ARRAY_SIZE(val));
		if (ret)
			return ret;
	}

	return 0;
}
