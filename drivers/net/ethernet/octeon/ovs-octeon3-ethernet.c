/*
 * Host-facing side of the OCTEON III switch application: card-side
 * eth0/eth1/mgmt0 netdevs, the IF_CFG handshake and carrier announce,
 * POW receive workers, and the mgmt0 plane over PCIe.  Behavior follows
 * the vendor ovs-octeon3-ethernet module.
 *
 * One translation unit, include order matters: internal.h (kernel
 * headers + prototypes) must precede core-defines.h because the ops
 * tables there initialize with function-pointer constants.
 */
#include "compat.h"
#include "internal.h"
#include "globals.h"
#include "core-defines.h"
#include "core.c"
#include "carrier.c"
#include "rpc.c"
#include "ifcfg.c"
#include "rx-worker.c"
#include "xmit.c"

/* /proc/octeon3-ethernet: driver counters.  Printing on the claim path
 * convoys-stalled the rx workers into a watchdog reset, so hot paths
 * stay silent by default and the counters carry the forensics. */
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
extern atomic_long_t w_tot, w_wire, w_msg, w_done, w_aur0, w_fw, w_wseq,
	w_zero, w_deliv, w_ddrop, w_dalloc, w_dinv, w_dnpr, w_dntup, w_dmg,
	w_d129, w_d130, w_dclone, w_didx;
extern atomic_long_t x_pow_db, x_mgmt_db, x_popfail;
extern atomic_long_t x_hint[4], x_hint_taken[4];	/* final W+0x10 hint quad per IP proto class */
extern u8 x_hint_b37[4];
extern struct x_msg_ent x_msg[16];		/* raw switch-app message ring
							   (type in rx-worker.c) */
extern atomic_long_t x_msg_n;
extern atomic_long_t w_grpcnt[64], w_grphigh;	/* POW claim count per group */
extern atomic_long_t w_proto[8];		/* delivered-packet protocol histogram */
extern atomic_long_t w_rep, w_repmax;		/* same-unit repeat detector */
extern atomic_long_t w_repw, w_repwmax;		/* repeat window (1024 deep) */
extern atomic_long_t x_lmt_enter, x_lmt_stored, x_lmt_synced, x_lmt_rtnbad;
extern atomic_long_t x_lmt_waitstuck;
extern atomic_long_t x_lmt_overlap;	/* concurrent LMT-window entries seen */
extern volatile long x_lmt_maxctx;	/* widest observed window concurrency */
extern int lmt_lock;			/* 1 = cross-core lock, 0 = lock-free */
extern volatile long x_lmt_owner;
extern volatile long x_lmt_stage;
extern volatile unsigned long x_lmt_since;
void ovs_census_init(void);			/* liveness census (rx-worker.c) */
void ovs_census_rearm(void);
int ovs_census_state(void);

static int stats_show(struct seq_file *f, void *v)
{
	int g;

	seq_printf(f,
		   "tot=%ld wire=%ld msg=%ld done=%ld aur0=%ld fw=%ld wseq=%ld zero=%ld\n"
		   "deliv=%ld ddrop=%ld dalloc=%ld dinv=%ld dnpr=%ld dntup=%ld\n"
		   "dmg=%ld d129=%ld d130=%ld dclone=%ld didx=%ld\n"
		   "pow_db=%ld mgmt_db=%ld popfail=%ld\n",
		   atomic_long_read(&w_tot), atomic_long_read(&w_wire),
		   atomic_long_read(&w_msg), atomic_long_read(&w_done),
		   atomic_long_read(&w_aur0), atomic_long_read(&w_fw),
		   atomic_long_read(&w_wseq), atomic_long_read(&w_zero),
		   atomic_long_read(&w_deliv), atomic_long_read(&w_ddrop),
		   atomic_long_read(&w_dalloc), atomic_long_read(&w_dinv),
		   atomic_long_read(&w_dnpr), atomic_long_read(&w_dntup),
		   atomic_long_read(&w_dmg), atomic_long_read(&w_d129),
		   atomic_long_read(&w_d130), atomic_long_read(&w_dclone),
		   atomic_long_read(&w_didx),
		   atomic_long_read(&x_pow_db), atomic_long_read(&x_mgmt_db),
		   atomic_long_read(&x_popfail));
	seq_printf(f, "rep=%ld repmax=%ld repw=%ld repwmax=%ld\n",
		   atomic_long_read(&w_rep), atomic_long_read(&w_repmax),
		   atomic_long_read(&w_repw), atomic_long_read(&w_repwmax));
	/* LMT-window black box: enter/stored/synced must be equal on an
	 * idle card.  stored>synced with stage=3 = a core parked in
	 * synciobdma; `owner` names it and `open` says for how long. */
	seq_printf(f, "lmt enter=%ld stored=%ld synced=%ld waitstuck=%ld rtnbad=%ld stage=%ld owner=%ld open=%ums\n",
		   atomic_long_read(&x_lmt_enter), atomic_long_read(&x_lmt_stored),
		   atomic_long_read(&x_lmt_synced),
		   atomic_long_read(&x_lmt_waitstuck),
		   atomic_long_read(&x_lmt_rtnbad),
		   (long)x_lmt_stage, (long)x_lmt_owner,
		   (x_lmt_stage && time_after_eq(jiffies, x_lmt_since)) ?
		   (unsigned)jiffies_to_msecs(jiffies - x_lmt_since) : 0);
	/* `lock=1` is the cross-core serialization, `lock=0` the
	 * lock-free form.  `ovlop` counts window entries that found
	 * another core inside; `maxctx` is the widest concurrency
	 * seen. */
	seq_printf(f, "lmt2 lock=%d ovlop=%ld maxctx=%ld\n", lmt_lock,
		   atomic_long_read(&x_lmt_overlap), (long)x_lmt_maxctx);
	seq_printf(f, "pollskip=%ld\n", atomic_long_read(&x_pollskip));	seq_printf(f, "census=%d (1 s ticks to console when >0; echo 1 > parameters/census)\n",
		   ovs_census_state());
	seq_printf(f, "grp:");
	for (g = 0; g < 64; g++)
		if (atomic_long_read(&w_grpcnt[g]))
			seq_printf(f, " g%d=%ld", g,
				   atomic_long_read(&w_grpcnt[g]));
	seq_printf(f, " high=%ld\n", atomic_long_read(&w_grphigh));
	seq_printf(f, "proto:");
	for (g = 0; g < 8; g++)
		seq_printf(f, " p%d=%ld", g,
			   atomic_long_read(&w_proto[g]));
	seq_putc(f, '\n');
	/* Final W+0x10 hint quad + byte37 per class at the hint-chain
	 * exit: t=0 TCP, 1 UDP, 2 other-IPv4, 3 = the non-IPv4 arm
	 * after the kind[42:38] clear (byte37 is IPv4-only, so 3 is
	 * 00 by definition).  0/00 = not yet captured. */
	seq_printf(f, "hint:");
	for (g = 0; g < 4; g++)
		seq_printf(f, " t%d=%016llx/%02x", g,
			   (unsigned long long)atomic_long_read(&x_hint[g]),
			   atomic_long_read(&x_hint_taken[g]) ? x_hint_b37[g] : 0);
	seq_putc(f, '\n');
	/* Raw switch-app message ring (wire/mgmt class, ifidx<0x83).
	 * Decode: type = stv>>52; gmxport = w2 bits[31:16];
	 * ifidx = w2 bits[15:0]. */
	{
		long mn = atomic_long_read(&x_msg_n);
		seq_printf(f, "ifcfg n=%ld\n", mn);
		for (g = 0; g < 16 && g < mn; g++)
			seq_printf(f, " i%d stv=%llx w=%016llx,%016llx,%016llx,%016llx,%016llx,%016llx\n",
				   g, (unsigned long long)x_msg[g].stv,
				   (unsigned long long)x_msg[g].w[0],
				   (unsigned long long)x_msg[g].w[1],
				   (unsigned long long)x_msg[g].w[2],
				   (unsigned long long)x_msg[g].w[3],
				   (unsigned long long)x_msg[g].w[4],
				   (unsigned long long)x_msg[g].w[5]);
	}
	/* Per-subcode RPC transport capture: request head and first
	 * response, on-wire big-endian.  rc sentinel 7fffffff = no
	 * response yet. */
	seq_puts(f, "rpc:\n");
	for (g = 0; g < 32; g++) {
		int i, n;
		if (!atomic_long_read(&x_rpc_n[g]))
			continue;
		seq_printf(f, " s%02x n=%ld len=%u taken=%ld rc=%x rlen=%u\n",
			   g, atomic_long_read(&x_rpc_n[g]), x_rpc[g].len,
			   atomic_long_read(&x_rpc[g].taken) ? 1L : 0L,
			   atomic_long_read(&x_rpc[g].rsp_taken) ? x_rpc[g].rc
							 : 0x7fffffff,
			   x_rpc[g].rlen);
		if (atomic_long_read(&x_rpc[g].taken)) {
			n = x_rpc[g].len < RPC_CAP_MSG ? (int)x_rpc[g].len
						       : RPC_CAP_MSG;
			for (i = 0; i < n; i += 16)
				seq_printf(f,
					"  %03x: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
					i, x_rpc[g].head[i], x_rpc[g].head[i + 1],
					x_rpc[g].head[i + 2], x_rpc[g].head[i + 3],
					x_rpc[g].head[i + 4], x_rpc[g].head[i + 5],
					x_rpc[g].head[i + 6], x_rpc[g].head[i + 7],
					x_rpc[g].head[i + 8], x_rpc[g].head[i + 9],
					x_rpc[g].head[i + 10], x_rpc[g].head[i + 11],
					x_rpc[g].head[i + 12], x_rpc[g].head[i + 13],
					x_rpc[g].head[i + 14], x_rpc[g].head[i + 15]);
		}
		if (atomic_long_read(&x_rpc[g].rsp_taken) && x_rpc[g].rlen) {
			n = x_rpc[g].rlen < RPC_CAP_RSP ? (int)x_rpc[g].rlen
							: RPC_CAP_RSP;
			for (i = 0; i < n; i += 16)
				seq_printf(f,
					" R%03x: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
					i, x_rpc[g].rhead[i], x_rpc[g].rhead[i + 1],
					x_rpc[g].rhead[i + 2], x_rpc[g].rhead[i + 3],
					x_rpc[g].rhead[i + 4], x_rpc[g].rhead[i + 5],
					x_rpc[g].rhead[i + 6], x_rpc[g].rhead[i + 7],
					x_rpc[g].rhead[i + 8], x_rpc[g].rhead[i + 9],
					x_rpc[g].rhead[i + 10], x_rpc[g].rhead[i + 11],
					x_rpc[g].rhead[i + 12], x_rpc[g].rhead[i + 13],
					x_rpc[g].rhead[i + 14], x_rpc[g].rhead[i + 15]);
		}
	}
	return 0;
}
static int stats_open(struct inode *i, struct file *f)
{
	return single_open(f, stats_show, NULL);
}
/* echo 1 > /proc/octeon3-ethernet re-arms every counter and capture
 * ring.  Run it right before a suspect event so the bounded captures
 * cover that window instead of boot-time traffic. */
static ssize_t stats_write(struct file *f, const char __user *buf,
			     size_t count, loff_t *off)
{
	int g;

	atomic_long_set(&w_tot, 0); atomic_long_set(&w_wire, 0);
	atomic_long_set(&w_msg, 0); atomic_long_set(&w_done, 0);
	atomic_long_set(&w_aur0, 0); atomic_long_set(&w_fw, 0);
	atomic_long_set(&w_wseq, 0); atomic_long_set(&w_zero, 0);
	atomic_long_set(&w_deliv, 0); atomic_long_set(&w_ddrop, 0);
	atomic_long_set(&w_dalloc, 0); atomic_long_set(&w_dinv, 0);
	atomic_long_set(&w_dnpr, 0); atomic_long_set(&w_dntup, 0);
	atomic_long_set(&w_dmg, 0); atomic_long_set(&w_d129, 0);
	atomic_long_set(&w_d130, 0); atomic_long_set(&w_dclone, 0);
	atomic_long_set(&w_didx, 0);
	atomic_long_set(&w_rep, 0); atomic_long_set(&w_repmax, 0);
	atomic_long_set(&x_pow_db, 0); atomic_long_set(&x_mgmt_db, 0);
	atomic_long_set(&x_popfail, 0);
	for (g = 0; g < 4; g++) {
		atomic_long_set(&x_hint[g], 0);
		atomic_long_set(&x_hint_taken[g], 0);
		x_hint_b37[g] = 0;
	}
	atomic_long_set(&x_msg_n, 0);
	atomic_long_set(&x_pollskip, 0);
	for (g = 0; g < 32; g++) {
		atomic_long_set(&x_rpc_n[g], 0);
		atomic_long_set(&x_rpc[g].taken, 0);
		atomic_long_set(&x_rpc[g].rsp_taken, 0);
		x_rpc[g].len = 0;
		x_rpc[g].rlen = 0;
		x_rpc[g].rc = 0x7fffffff;
	}
	for (g = 0; g < 64; g++)
		atomic_long_set(&w_grpcnt[g], 0);
	atomic_long_set(&w_grphigh, 0);
	for (g = 0; g < 8; g++)
		atomic_long_set(&w_proto[g], 0);
	ovs_census_rearm();		/* repeat ring + census baseline */
	return count;
}
/* proc_create wants struct proc_ops from 5.6; map the same fields
 * either way so one source serves both kernels. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops stats_fops = {
	.proc_open = stats_open,
	.proc_read = seq_read,
	.proc_write = stats_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};
#else
static const struct file_operations stats_fops = {
	.owner = THIS_MODULE,
	.open = stats_open,
	.read = seq_read,
	.write = stats_write,
	.llseek = seq_lseek,
	.release = single_release,
};
#endif

/* Module entry; the driver core is vsw_init() in core.c. */
static int __init octeon3_eth_init(void)
{
	int rc = (int)vsw_init();

	if (!rc && !proc_create("octeon3-ethernet", 0444, NULL, &stats_fops))
		rc = -ENOMEM;
	/* This module is boot-essential and cannot be unloaded: the rx
	 * kthreads have no exit path, teardown on the way out would hit
	 * app-owned list-head CSRs, and the self-re-arming poll ladder
	 * would fire into freed text.  Pin the refcount: rmmod answers
	 * "module is in use" and nothing dangerous runs.  Reload =
	 * reboot. */
	if (!rc)
		try_module_get(THIS_MODULE);
	/* census timer: silent until the module parameter is set */
	if (!rc)
		ovs_census_init();
	return rc;
}

static void __exit octeon3_eth_exit(void)
{
	/* Never reached (init pins the refcount).  The body must stay
	 * incapable of touching hardware or freeing app-shared state. */
	remove_proc_entry("octeon3-ethernet", NULL);
}

module_init(octeon3_eth_init);
module_exit(octeon3_eth_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("OCTEON III vswitch host interface driver");

/* Exports: out-of-tree clients resolve these against this module —
 * cvmcs-vsw-sp.ko links cvmcs_vsw_send_mesg_to_fp.
 * p_vsw_ct_refresh is a data export for a conntrack-refresh hook we do
 * not ship, so it stays NULL, matching the vendor default. */
EXPORT_SYMBOL(cvm_ovs_vsw_send_ifcfg);
EXPORT_SYMBOL(cvmcs_vsw_send_mesg_to_fp);
void *p_vsw_ct_refresh;
EXPORT_SYMBOL(p_vsw_ct_refresh);
