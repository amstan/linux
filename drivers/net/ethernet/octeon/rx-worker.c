/* octeon_ovs_rx_work_handler: the POW-claim rx worker.
 *
 * SCOPE: the wire-RX slow path (skb build, WQE clone for bgx
 * bcast/mcast, pkind->ifidx verdicts) is DEFERRED.  Work units whose
 * POW tag says "wire frame" are FREED with their buffers via
 * octeon_ovs_free_work — a documented ABSENCE, not invented
 * behaviour.  The FP-message path carries the control plane:
 *   completion(0) / add-intf(1) / del-intf(2) / mgmt-queue(3,6) /
 *   cfg-gcfg10(5) / CHANGE_MTU(4) / timesync(7), plus POW done + WQE
 * free.  add-intf takes the generic list branch, so eth0/eth1 are
 * created via cvm_ovs_interface_work_handler.
 *
 * Thread-arg layout (see cvm_ovs_enable_worker_threads in core.c):
 *   param = &priv->workers[i]; entry+0x00 task, +0x08 priv
 *   (wait-queue head), +0x10 wake-count int (the interrupt handler
 *   bumps one per entry, then __wake_up(priv)).
 * octeon_feature_map[4] bit0 selects the wire-selector and the
 * done-store form; octeon_feature_map[0] bit1 the legacy side.
 */

#include <linux/completion.h>
#include <linux/time.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/if_ether.h>
#include "cvmx.h"
#include "cvmx-pow.h"
#include "octeon-feature.h"

/* The vendor wait idiom reads `current` and stores
 * TASK_UNINTERRUPTIBLE before the wait; syncw and synciobdma are
 * its barriers. */
#define OCT_RWB()	__asm__ __volatile__("syncw")
#define OCT_RWI()	__asm__ __volatile__("synciobdma")

/* Diagnostics from this path print ONLY with insmod verbose=1:
 * bounded prints from hot POW-claim context during a
 * broadcast/mcast storm create a log convoy that kills the mgmt leg
 * first and can freeze the console.  The vendor module prints
 * NOTHING here (its diagprint compiles out) and survives the same
 * storms.  Counters below are ALWAYS maintained — read them via
 * /proc/octeon3-ethernet. */
static int verbose;
module_param(verbose, int, 0644);
MODULE_PARM_DESC(verbose, "1 = print bounded diagnostics (forensics only; default silent)");
#define dbg_printk(...) do { if (verbose) pr_info(__VA_ARGS__); } while (0)

/* Claim-audit counters — non-static on purpose: debug readers
 * resolve them via kallsyms. */
atomic_long_t w_tot, w_wire, w_msg, w_done, w_aur0, w_fw, w_wseq, w_zero, w_deliv,
	w_ddrop, w_dalloc, w_dinv, w_dnpr, w_dntup, w_dmg, w_d129, w_d130,
	w_dclone, w_didx, w_rep, w_repmax;
/* Delivery-side protocol histogram (index = IPv4 proto, 7 =
 * non-IPv4 or too short to classify): are the extra mgmt-run claims
 * our own frames redelivered, or foreign frames the app steers at
 * the card stack?  Read via /proc/octeon3-ethernet. */
atomic_long_t w_proto[8];
/* Claim attribution: SSO group of EVERY claim, read from
 * SL_PPX_TAG(core) (0x1670060000020 + core*0x10000, grp =
 * bits[45:36]).  Settles whether the POW stack-TX verbs (group 24,
 * the doorbell group proven in xmit.c) get claimed by THIS thread on
 * the Linux cores (self-theft = wire silence) or only by the app's
 * workers: a w_grpcnt[24] climb locked to the doorbell is the
 * smoking gun; zero while claims advance means the app claims. */
atomic_long_t w_grpcnt[64];
atomic_long_t w_grphigh;		/* claims with grp >= 64 */

/* Silent FP-message ring (readout /proc/octeon3-ethernet
 * "ifcfg:"): first 16 messages OUTSIDE the VF/queue chunk
 * (ifidx <0x40 or >=0x80) at the dispatch head, raw quads — prints
 * on this path are forbidden, so this settles "what did the app
 * send" with zero prints.  BE lane decode of w[2] (covers
 * msg+0x10..17): gmxport = bits[31:16]; ifidx = bits[15:0]. */
struct x_msg_ent { u64 stv; u64 w[6]; };
struct x_msg_ent x_msg[16];
atomic_long_t x_msg_n;

u64 w_wire_digest[128];	/* first 24 wire claims x 4 fields.
			 * Audit arrays must bound their WRITES, not just
			 * the loop: an undersized array corrupted the
			 * .bss neighbour. */

/* =====================================================================
 * Census (module param `census`): ONE line per N seconds, printed
 * from timer context on the DIRECT UART (see cen_puts below), off by
 * default (`census=0` is bit-silent).  In-band (ssh) sampling is
 * blind while the mgmt leg is deaf, so this is the only observer
 * that can see a wedge coming.  It never touches CVMSEG/LMT.
 * `echo 1 > /sys/module/ovs_octeon3_ethernet/parameters/census` arms
 * it at any moment; a quiet boot stays untouched.
 *
 * What each field decides:
 *   tot/wire/msg/dl/dd/zero deltas = WHERE claims stop (claim side vs us)
 *   repw  = same physical unit (WQE PA ^ W0 ^ W3) claimed again
 *           within the last 1024 claims; climbing while dl stays
 *           flat = the SSO handing units back.
 *   aq    = SSO grp63 AQ_CNT (units queued for the group)
 *   ws/wa = grp63 WS_PC/WA_PC; wa-ws = claimed-not-completed pile.
 *           The vendor path holds it stable (~18) while draining
 *           ~700k units, so a GROWING wa-ws on our path is the
 *           un-completed-unit signature.  The vendor issues exactly
 *           ONE done store, on the msg branch — do not invent a
 *           wire-done verb to chase it.
 *   taq   = SSO TAQ_CNT (global tag queue)
 *   p1/p30/p31 = FPA pool AVL: app WQE pool, app work pool, the
 *           vendor-stamp pool.  A collapse that does NOT recover =
 *           we are starving the app — exactly the host NETDEV
 *           WATCHDOG signature (no work buffer => no host TX
 *           completion).
 *   i1/i30 = FPA POOLX_INT latches; f_err = FPA_ERR_INT (crcerr
 *           poisoning); s_err = SSO_ERR (bad done/redo class).
 * The line prints even when everything is static: whether it KEEPS
 * printing after a freeze is itself the liveness signal.
 */
#include <linux/timer.h>
#include <linux/version.h>
#include <linux/percpu.h>
#include <linux/smp.h>
/* va_list for cen_printf: newer kernels want <linux/stdarg.h>;
 * the vendor kernel uses the compiler's. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
#include <linux/stdarg.h>
#else
#include <stdarg.h>
#endif

/* NOT static: xmit.c's LMT-WAIT arms on it (declared extern there). */
int census;
module_param(census, int, 0644);
MODULE_PARM_DESC(census,
	"N>0 = print one census line every N s on the boot UART (0 = silent)");

/* Census CSRs (all cached-IO, kernel-reader-safe; addresses
 * SDK-verified).  SSO grp63 window = 0x1670020000000 + 63*0x10000. */
#define CEN_SSO		0x8001670000000000ULL
#define CEN_G63(off)	(CEN_SSO | 0x000000203f0000ULL | (u64)(off))
#define CEN_TAQ		(CEN_SSO | 0x20c0ULL)
#define CEN_SSO_ERR	(CEN_SSO | 0x1038ULL)
#define CEN_FPA		0x8001280000000000ULL
#define CEN_AVL(p)	(CEN_FPA | 0x10300000ULL | (u64)(p) * 8)
#define CEN_POOL_INT(p)	(CEN_FPA | 0x10a00000ULL | (u64)(p) * 8)
#define CEN_FPA_ERR	(CEN_FPA | 0x40ULL)

static inline u64 cen_rd(u64 a)
{
	return *(volatile u64 *)a;
}

/* ---- Direct UART channel -------------------------------------------
 * A census that lands in printk reaches the wire only under
 * console_sem: when the card falls quiet we cannot distinguish "no
 * core is running" from "a core owns the console and everyone
 * else's text is stranded in logbuf".  prom_putchar() writes the
 * boot UART's THR register directly (exported on both kernels), so a
 * census byte emitted here cannot be captured by whatever wedged the
 * console.  The signature differs across kernel versions (int on the
 * vendor build, void on newer) => declare it per version.
 * Cost: ~22 ms of polled UART per line at 115200, once per second,
 * timer context only. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 0, 0)
void prom_putchar(char c);
#else
int prom_putchar(char c);
#endif

void cen_puts(const char *s)
{
	while (*s) {
		if (*s == '\n')
			prom_putchar('\r');
		prom_putchar(*s++);
	}
}

/* Format + emit on the direct channel (used by the census body, the claim-loop
 * RX-WD below, and xmit.c's LMT-WAIT). Stack buffer: never called from a path
 * that cannot afford ~1 ms of polled UART, and only when `census` is armed. */
__printf(1, 2) void cen_printf(const char *fmt, ...)
{
	char buf[240];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	cen_puts(buf);
}

/* Repeat-window detector: identity = WQE PA ^ W0 ^ W3,
 * open-addressed ring of the last 1024 identities.  A hit means the
 * SAME physical unit was served again inside the window. */
#define REPW_SLOTS	1024
#define REPW_MASK	(REPW_SLOTS - 1)
static u64 repw_ring[REPW_SLOTS];
atomic_long_t w_repw, w_repwmax;

static long cen_prev[7];		/* tot wire msg dl dd zero repw */
static unsigned long cen_start;
static unsigned long cen_last;		/* jiffies of the last census line (RX-WD) */
static unsigned long cen_rxwd;		/* rate limit for the RX-WD line */
static struct timer_list cen_timer;	/* setup happens in ovs_census_init
					 * (DEFINE_TIMER cannot forward-ref
					 * the callback) */

/* ---- Per-CPU heartbeat (names the dead core, costs zero prints) ----
 * A census line going silent is ambiguous: that CPU may have stopped
 * while a neighbor stayed healthy (timers re-arm on the CPU that ran
 * them).  So every online CPU bumps its own silent counter at 1 Hz
 * (a timer that never prints) and the census line reports the
 * deltas.  A core parked with interrupts off — the LMT/synciobdma
 * class in xmit.c — shows hb=+0 on that CPU while the others keep
 * ticking.  Deliberately NOT smp_call_function_single: that waits
 * for a stuck core and takes a healthy one down with it. */
static DEFINE_PER_CPU(unsigned long, cen_hb);
static DEFINE_PER_CPU(struct timer_list, cen_hb_timer);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
static void ovs_hb_tick(struct timer_list *t)
#else
static void ovs_hb_tick(unsigned long unused)
#endif
{
	__this_cpu_inc(cen_hb);
	mod_timer(this_cpu_ptr(&cen_hb_timer), jiffies + HZ);
}

/* xmit.c's LMT-window counters: the ONLY place this module blocks
 * with interrupts off.  If a core parks in synciobdma with an
 * unanswered LMT store, `st` stays non-zero and `own` names that CPU
 * forever — counters in memory that any surviving core can read. */
extern atomic_long_t x_lmt_enter, x_lmt_stored, x_lmt_synced, x_lmt_rtnbad;
extern atomic_long_t x_lmt_waitstuck;
extern volatile long x_lmt_owner;
extern volatile long x_lmt_stage;
extern volatile unsigned long x_lmt_since;

static void ovs_census_body(void)
{
	long v[7], d[7];
	u64 aq, ws, wa, taq, p1, p30, p31, i1, i30, ferr, serr;
			/* ---- census extras (plain memory reads: no CSRs, no
		 * locks, no LMT) ----
		 * age = how long the LMT window has been OPEN with a
		 * non-zero stage.  hb = each online CPU's silent 1 Hz
		 * counter.  A core parked with interrupts off freezes its
		 * own hb while the open-window age keeps growing and
		 * `st`/`own` never change.  Both are readable by whichever
		 * core is still alive. */
	char hbs[140];
	char line[300];
	int n = 0, cpu;
	unsigned long age = 0;
	int i;

	v[0] = atomic_long_read(&w_tot);	v[1] = atomic_long_read(&w_wire);
	v[2] = atomic_long_read(&w_msg);	v[3] = atomic_long_read(&w_deliv);
	v[4] = atomic_long_read(&w_ddrop);	v[5] = atomic_long_read(&w_zero);
	v[6] = atomic_long_read(&w_repw);
	for (i = 0; i < 7; i++) {
		d[i] = v[i] - cen_prev[i];
		cen_prev[i] = v[i];
	}
	aq = cen_rd(CEN_G63(0x700));	ws = cen_rd(CEN_G63(0x1000));
	wa = cen_rd(CEN_G63(0x1200));	taq = cen_rd(CEN_TAQ);
	p1 = cen_rd(CEN_AVL(1));	p30 = cen_rd(CEN_AVL(30));
	p31 = cen_rd(CEN_AVL(31));	i1 = cen_rd(CEN_POOL_INT(1));
	i30 = cen_rd(CEN_POOL_INT(30));	ferr = cen_rd(CEN_FPA_ERR);
	serr = cen_rd(CEN_SSO_ERR);

	if (x_lmt_stage && time_after_eq(jiffies, x_lmt_since))
		age = (unsigned long)jiffies_to_msecs(jiffies - x_lmt_since);
	hbs[0] = '\0';
	for_each_online_cpu(cpu) {
		if (n > (int)sizeof(hbs) - 16)
			break;
		n += snprintf(hbs + n, sizeof(hbs) - n, " c%d=%lu",
			      cpu, per_cpu(cen_hb, cpu));
	}

	snprintf(line, sizeof(line),
		 "CEN t=%lu tot=+%ld wire=+%ld msg=+%ld dl=+%ld dd=+%ld z=+%ld repw=+%ld | aq=%llu ws=%llu wa=%llu d=%lld taq=%llu | p1=%llu p30=%llu p31=%llu | i1=%llx i30=%llx fe=%llx se=%llx | lmt e=%ld s=%ld y=%ld w=%ld rb=%ld st=%ld own=%ld age=%lum | hb%s\n",
		 (jiffies - cen_start) / HZ, d[0], d[1], d[2], d[3], d[4], d[5],
		 d[6],
		 (unsigned long long)aq, (unsigned long long)ws,
		 (unsigned long long)wa,
		 (long long)wa - (long long)ws,
		 (unsigned long long)taq,
		 (unsigned long long)p1, (unsigned long long)p30,
		 (unsigned long long)p31,
		 (unsigned long long)i1, (unsigned long long)i30,
		 (unsigned long long)ferr, (unsigned long long)serr,
		 atomic_long_read(&x_lmt_enter), atomic_long_read(&x_lmt_stored),
		 atomic_long_read(&x_lmt_synced),
		 atomic_long_read(&x_lmt_waitstuck),
		 atomic_long_read(&x_lmt_rtnbad),
		 (long)x_lmt_stage, (long)x_lmt_owner, age, hbs);
	cen_puts(line);		/* direct UART, not printk (see above) */
	cen_last = jiffies;		/* the claim-loop RX-WD watches this */
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
static void ovs_census_tick(struct timer_list *t)
#else
static void ovs_census_tick(unsigned long unused)
#endif
{
	if (census > 0)
		ovs_census_body();
	mod_timer(&cen_timer, jiffies + (unsigned long)(census > 0 ? census : 1) * HZ);
}

/* Called from module init: the timer is armed once and cheap; the
 * PARAM decides whether a tick prints, so forensics can be switched
 * on mid-boot. */
void ovs_census_init(void)
{
	int cpu;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
	timer_setup(&cen_timer, ovs_census_tick, 0);
#else
	setup_timer(&cen_timer, ovs_census_tick, 0);
#endif
	cen_start = jiffies;
	cen_timer.expires = jiffies + HZ;
	add_timer(&cen_timer);

			/* One SILENT 1 Hz counter per online CPU (add_timer_on,
		 * never smp_call_function_single — that call waits for a
		 * stuck core). */
	for_each_online_cpu(cpu) {
		struct timer_list *t = per_cpu_ptr(&cen_hb_timer, cpu);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 15, 0)
		timer_setup(t, ovs_hb_tick, 0);
#else
		setup_timer(t, ovs_hb_tick, 0);
#endif
		t->expires = jiffies + HZ;
		add_timer_on(t, cpu);
	}
	pr_info("ovs-octeon3-ethernet: census ladder armed (echo 1 > /sys/module/ovs_octeon3_ethernet/parameters/census)\n");
}

/* /proc write (re-arm) hook: clear the repeat ring + the census
 * baseline so the next line reports deltas from THIS point. */
void ovs_census_rearm(void)
{
	memset(repw_ring, 0, sizeof(repw_ring));
	atomic_long_set(&w_repw, 0);
	atomic_long_set(&w_repwmax, 0);
	memset(cen_prev, 0, sizeof(cen_prev));
	cen_start = jiffies;
}

int ovs_census_state(void)
{
	return census;
}

static inline u64 oct_rd_prd(void)
{
	u64 v;
	__asm__ __volatile__("mfc0 %0, $15" : "=r"(v));
	return v;
}

/*
 * Wire delivery.  The raw offsets named below match the vendor
 * build's struct layouts; typed members serve wherever both builds
 * agree.
 */
extern int cvmx_helper_get_interface_num(int ipd_port);	/* vendor executive helper */

/* p_vsw_ct_refresh is this module's exported BSS hook (NULL unless
 * the CT module has loaded).  The vendor arm loads it
 * through a typed call; mirrored with the same cast at the site. */
extern void *p_vsw_ct_refresh;

/* Wire-entry idx form, identical on the entry, the post-copy
 * re-extract, and the is_bgx side: lo = W0[43:32]; if bit11 is set
 * lo &= 0xff0; then | (W0>>46)&0x3000. */
static inline u64 rxw_idx(u64 w0)
{
	u64 lo = (w0 >> 32) & 0xfff;

	if (lo & 0x800)
		lo &= 0xff0;
	return ((w0 >> 46) & 0x3000ULL) | lo;
}

/* cvm_ovs_is_bgx: PrId bits[23:8] must equal 0xd97 (CN73XX) else 0;
 * the FPA3 side (feature_map[4]&1 — measured 1 on this chip) returns
 * cvmx_helper_get_interface_num(rxw_idx(W0)) < 3.  The
 * feature_map[4]&1==0 side is dead on this chip: documented, not
 * implemented.  (Named rxw_is_bgx here; internal.h keeps the
 * vendor-side `cvm_ovs_is_bgx_pkt` signature for other units.) */
static int rxw_is_bgx(u64 w0)
{
	if ((((oct_rd_prd() >> 8) & 0xffffULL) ^ 0xd97ULL) != 0)
		return 0;
	if ((octeon_feature_map[4] & 1) == 0)
		return 0;	/* dead side */
			/* UNSIGNED compare: iface == -1 (port 0x80/0x40 tag-form
		 * units — every host->card mgmt frame the app pre-tags to
		 * 0x80) is FALSE for the vendor test.  A signed compare
		 * would route mgmt frames into the BGX arm and retag 130
		 * (wire1-mgmt0); unsigned, they are delivered untagged to
		 * priv[0x80] = mgmt0. */
	return (u64)(int)cvmx_helper_get_interface_num((int)rxw_idx(w0)) < 3;
}

/* Wire delivery core.  Segment list head at WQE+0x18 — the same
 * quad the msg side reads as msg_pa; for a wire WQE it is the first
 * buffer descriptor: seglen<<48 | PA.  Each FPA3 buffer carries the
 * NEXT descriptor quad at PA-8 (cached load).  Every exit ends at
 * the caller's free_work(wqe). */
static void rxw_deliver(cvmx_wqe_t *wqe, long n)
{
	u64 *w = (u64 *)wqe;
	u16 len = *(u16 *)((u8 *)wqe + 8);
	u8 segcount = *(u8 *)((u8 *)wqe + 4);
	struct sk_buff *skb;
	struct net_device *dev;
	u64 quad, idx;
	long priv;
	u8 pkind;

	skb = __netdev_alloc_skb(NULL, len, GFP_ATOMIC);
	if (!skb) {
		atomic_long_inc(&w_ddrop);
		atomic_long_inc(&w_dalloc);
		printk("%s: Failed to allocate skbuff, packet dropped\n",
		       "octeon_ovs_rx_work_handler");
		return;
	}
	quad = w[3];
	{
		u16 rem = len;

		while (segcount--) {
			u64 slen = quad >> 48;			/* dsrl32 0x10 */
			u16 cn = (slen < rem) ? (u16)slen : rem;	/* slt+movn */
			u64 pa = quad & 0x3ffffffffffULL;	/* dext 0,0x2a */
			u64 next = *(volatile u64 *)(0x8000000000000000ULL |
					((pa - 8) & 0x3ffffffffffULL));

			memcpy(skb_put(skb, cn),
			       (void *)(0x8000000000000000ULL | pa), cn);
			rem -= cn;
			quad = next;
		}
	}
	idx = rxw_idx(w[0]);
			/* Protocol histogram probe (diagnostic, not vendor
		 * behavior): the mgmt-collapse arm measured ~1.5x more
		 * claims than the host put frames toward the card.  To tell
		 * app-side REDELIVERY apart from FOREIGN frames the app
		 * steers at us, identify the payload: the claim WQE buffer
		 * still carries the 14-byte ethernet header here
		 * (eth_type_trans runs later).  proto 6 + our test port =
		 * the data/ACK frame itself, proto 1 = ICMP, slot 7 =
		 * foreign.  Printed bounded + every 1024th so it survives a
		 * 6k/s storm without rotating the log. */
	{
		const u8 *b = (const u8 *)skb->data;
		unsigned slot = 7;
		long np;

		if (len >= 34 && ((b[12] << 8) | b[13]) == 0x0800 && len >= 38) {
			u8 pr = b[23];

			slot = pr < 7 ? pr : 7;
		}
		np = atomic_long_inc_return(&w_proto[slot]);
		if (np <= 6 || (np & 0x3FF) == 0)
			dbg_printk("DLVP: n=%ld idx=%llx len=%u slot=%u sp=%u dp=%u w2=%llx w3=%llx\n",
				n, (unsigned long long)idx, len, slot,
				len >= 36 ? (unsigned)((b[34] << 8) | b[35]) : 0,
				len >= 38 ? (unsigned)((b[36] << 8) | b[37]) : 0,
				(unsigned long long)w[2],
				(unsigned long long)w[3]);
	}
	if (n <= 40)
		dbg_printk("DLV: n=%ld idx=%llx w0=%llx len=%u sc=%u\n",
			n, (unsigned long long)idx,
			(unsigned long long)w[0], len,
			(unsigned int)*(u8 *)((u8 *)wqe + 4));
	if (idx >= 131) {
		atomic_long_inc(&w_ddrop);
		atomic_long_inc(&w_dinv);
		printk("Received the pkt from invalid port %d, dropping\n",
		       (int)idx);
		dev_kfree_skb_any(skb);
		return;
	}
	priv = (long)cvm_ovs_vsw_priv[idx];
	if (!priv) {
		atomic_long_inc(&w_ddrop);
		atomic_long_inc(&w_dnpr);
		dev_kfree_skb_any(skb);
		return;
	}
	dev = *(struct net_device **)priv;
	if (!(dev->flags & IFF_UP)) {
		atomic_long_inc(&w_ddrop);
		atomic_long_inc(&w_dntup);
		atomic_long_add(1, (atomic_long_t *)&dev->stats.rx_dropped);
		dev_kfree_skb_any(skb);
		return;
	}
	skb->dev = dev;
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	dev->stats.rx_bytes += skb->len;
	dev->stats.rx_packets += 1;
	skb->protocol = eth_type_trans(skb, dev);
	/* pkind LIVE side 0x2b9c lbu 20(s5): the "ERROR: Not supported,
	 * verify" + WQE+0x20 form sits on the dead feature_map[0]&2 island
	 * (0x2bf8-0x2c54) — NOT implemented. */
	pkind = *(u8 *)((u8 *)wqe + 0x14);
	if (pkind == 0xef) {
		*(u8 *)((u8 *)skb + 0x50) = 0xef;
	} else if (pkind == 0xee) {
		if (*(u16 *)((u8 *)wqe + 0x30) == 0xee) {
			*(u8 *)((u8 *)skb + 0x50) = 0xee;
			*(u16 *)((u8 *)skb + 0x51) =
				*(u16 *)((u8 *)wqe + 0x32);
		}
	}
	atomic_long_inc(&w_deliv);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
	/* 7.4 adaptation: netif_rx_ni() removed (6.8 merged its bh-enable
	 * semantics into netif_rx() — commit 6bf4bbcda9 class). Same call,
	 * process-context safe as the 3.10 netif_rx_ni was. */
	netif_rx(skb);
#else
	netif_rx_ni(skb);
#endif
}

void octeon_ovs_rx_work_handler(long param_1)
{
	const u64 priv = *(u64 *)(param_1 + 8);		/* wait-queue head (0x2568) */
	int *const wake = (int *)(param_1 + 0x10);	/* workers[i].flag (0x25a8 s0=param+16) */
	u64 prid, model;
	unsigned long timeout;

	printk("Rx Thread started on core %llu\n", oct_cpunum() & 0xffffffff);

	set_current_state(TASK_UNINTERRUPTIBLE);

			/* Model pre-gate: ((PrId >> 8) & 0xffff) ^ 0xd97 == 0
		 * identifies this chip family; the vendor keeps it as the
		 * WQE-layout pre-gate. */
	prid = oct_rd_prd();
	model = ((prid >> 8) & 0xffffULL) ^ 0xd97ULL;

	for (;;) {
		unsigned long irqflags;

						/* Deadlock guard: the POW hardirq can preempt this
				 * loop between the record lock (param+0x18) and its
				 * raw halfword unlock on the same core; the
				 * handler's disable path then spins on the ticket
				 * forever (it runs with IRQs off, so the holder can
				 * never finish).  The window is a few CSR stores, so
				 * masking it around this call is cheap; handler
				 * paths on OTHER cores spin at most that window —
				 * the holder never blocks inside it. */
		local_irq_save(irqflags);
		cvm_ovs_enable_interrupts(priv);
		local_irq_restore(irqflags);
		OCT_RWI();
		timeout = msecs_to_jiffies(500);

		if (*wake == 0) {
			wait_queue_t wait;

			init_waitqueue_entry(&wait, current);
									/* init_waitqueue_entry() does NOT
						 * initialize task_list; without a self-loop
						 * the list_empty() in prepare_to_wait reads
						 * stack garbage, skips __add_wait_queue,
						 * and finish_wait()'s list_del_init then
						 * stores through it (Oops in __list_del). */
			INIT_LIST_HEAD(VSW_WAIT_TLIST(&wait));
			for (;;) {
				prepare_to_wait((wait_queue_head_t *)priv, &wait,
						TASK_INTERRUPTIBLE);
				if (*wake != 0)
					break;
												/* The vendor loop carries the
								 * standard signal/stop check of the
								 * wait idiom; false for our kernel
								 * threads, and the 500 ms timeout
								 * bounds the drain either
								 * way. */
				timeout = schedule_timeout(timeout);
				if (timeout == 0)
					break;
			}
			finish_wait((wait_queue_head_t *)priv, &wait);
		}
		OCT_RWB();
		if (*wake > 0)
			(*wake)--;

		for (;;) {				/* claim loop 0x2694 */
			u64 __attribute__((unused)) m = model;
			_cond_resched();
			{
			cvmx_wqe_t *wqe;
			volatile u64 *w;
			u64 w2, sel, m1, stv, msg_pa;
			u8 *msg;
			u32 tag;

			wqe = cvmx_pow_work_request_sync(CVMX_POW_NO_WAIT);
			if (!wqe)
				break;			/* no work -> the outer loop join */

			w = (volatile u64 *)wqe;
									/* Repeat probe (diagnostic): is the storm
						 * the SAME physical unit re-served (PA+w0
						 * identical on consecutive claims) or
						 * distinct units that happen to carry one
						 * 5-tuple?  SSO grp63 counters ride the
						 * print (serial input is unreliable during a
						 * storm): ws advancing with wa STATIC while
						 * REP climbs = same queued unit
						 * re-dispatched. */
			{
				static u64 rep_pa, rep_w0;
				u64 pa = __phys_addr((u64)wqe);
				long r;

				if (pa == rep_pa && w[0] == rep_w0) {
					r = atomic_long_inc_return(&w_rep);
					if (r > atomic_long_read(&w_repmax))
						atomic_long_set(&w_repmax, r);
					if (r <= 3 || (r & (r - 1)) == 0) {
						u64 sb = 0x8001670020000000ULL |
							((u64)63 * 0x10000ULL);
						dbg_printk("REP: r=%ld pa=%llx w0=%llx w3=%llx aq=%llx ws=%llx wa=%llx\n",
							r, (unsigned long long)pa,
							(unsigned long long)w[0],
							(unsigned long long)w[3],
							*(volatile u64 *)(unsigned long)(sb | 0x700),
							*(volatile u64 *)(unsigned long)(sb | 0x1000),
							*(volatile u64 *)(unsigned long)(sb | 0x1200));
					}
				} else {
					atomic_long_set(&w_rep, 0);
					rep_pa = pa;
					rep_w0 = w[0];
				}
												/* Repeat-window: identity =
								 * PA ^ W0 ^ W3 — W3 (first buffer
								 * PA) separates a genuine
								 * redelivery from a WQE
								 * legitimately recycled for a NEW
								 * packet.  Gated on `census`: a
								 * silent leg keeps the claim path
								 * identical to the uninstrumented
								 * one (the failure is bistable — do
								 * not perturb it when we are not
								 * measuring).  Two ops per claim
								 * when armed, no prints. */
				if (census) {
					u64 id = pa ^ w[0] ^ w[3];
					unsigned slot = (unsigned)((id >> 7) &
								   REPW_MASK);

															/* RX watchdog: the
										 * heartbeat and the census
										 * are BOTH timers, so "no
										 * lines" cannot tell a
										 * parked core from a core
										 * whose timer softirq is
										 * starved while the claim
										 * kthread still runs.  This
										 * check lives in the
										 * kthread: if it fires,
										 * claims are alive and the
										 * timer is not = starvation
										 * class.  If NOTHING at all
										 * prints, cores are parked
										 * (the LMT class).
										 * Rate-limited to 1 line /
										 * 5 s. */
					if (cen_last &&
					    time_after(jiffies,
						       cen_last + 5 * HZ) &&
					    time_after(jiffies,
						       cen_rxwd + 5 * HZ)) {
						cen_rxwd = jiffies;
						cen_printf("RX-WD me=%d claims=%ld timer-silent=%ums lmt st=%ld own=%ld e=%ld s=%ld y=%ld\n",
							   smp_processor_id(),
							   atomic_long_read(&w_tot),
							   jiffies_to_msecs(jiffies - cen_last),
							   (long)x_lmt_stage,
							   (long)x_lmt_owner,
							   atomic_long_read(&x_lmt_enter),
							   atomic_long_read(&x_lmt_stored),
							   atomic_long_read(&x_lmt_synced));
					}

					if (id && repw_ring[slot] == id) {
						long n2 = atomic_long_inc_return(&w_repw);

						if (n2 > atomic_long_read(&w_repwmax))
							atomic_long_set(&w_repwmax, n2);
					}
					repw_ring[slot] = id;
				}
			}
									/* Dump EVERY claim's raw words before
						 * any branch: a claimed WQE was once
						 * invisible here (interrupts firing, zero
						 * prints). */
			diagprint("<0>CLM: w0=%llx w1=%llx w2=%llx w3=%llx tag=%x\n",
			       (unsigned long long)w[0], (unsigned long long)w[1],
			       (unsigned long long)w[2], (unsigned long long)w[3],
			       *(unsigned int *)((u8 *)wqe + 0xc));
			w2 = w[2];
			sel = w2 >> 63;
			if ((octeon_feature_map[4] & 1) == 0)
				sel = (w2 >> 15) & 1;

									/* Per-claim exit audit (bounded): gate =
						 * done-gate field (w1>>32)&3, fi = free-it
						 * flag w3 bit47, b15 = w3 bit15, tp = POW
						 * tag pool w0[59:48]. */
			{
				long n = atomic_long_inc_return(&w_tot);
				int grp;

												/* claim attribution (see
								 * w_grpcnt above) */
				{
					u64 tagraw = *(volatile u64 *)(unsigned long)
						(0x8001670060000020ULL |
						 ((u64)smp_processor_id() << 16));
					grp = (int)((tagraw >> 36) & 0x3ff);
					if (grp < 64)
						atomic_long_inc(&w_grpcnt[grp]);
					else
						atomic_long_inc(&w_grphigh);
				}
				if (sel == 0)
					atomic_long_inc(&w_wire);
				else
					atomic_long_inc(&w_msg);
				if (n <= 48 || (n & 0xFFFFF) == 0)
					dbg_printk("W1: n=%ld sel=%d gate=%d fi=%d b15=%d tp=%x w1=%llx\n",
						n, (int)sel,
						(int)((w[1] >> 32) & 3),
						(int)((w[3] >> 47) & 1),
						(int)((w[3] >> 15) & 1),
						(unsigned int)((w[0] >> 48) & 0xfff),
						(unsigned long long)w[1]);
			}

			if (sel == 0) {
												/* Wire frame on our POW group.
								 * Geometry: the WQE block and
								 * buffer0 are SEPARATE 128B
								 * blocks, so the free_work list
								 * walk (starts at w[3]) never
								 * frees the WQE itself — a
								 * list-only free leaks exactly one
								 * pool block per real claim.
								 * Phantoms: POW get can deliver
								 * consumed/zeroed units (all-zero
								 * words).  Freeing them is a
								 * no-op; PUSHING them
								 * double-credits the pool.  So:
								 * phantoms are counted and
								 * skipped, never freed.
								 * Net-effect patch (documented
								 * ABSENCE of the real rx path,
								 * handshake surface only): a real
								 * unit goes to free_work (buffers
								 * to the tag aura), and when
								 * free_work's tail gate
								 * (fi&&b15&&feat) is closed the
								 * held WQE block is recycled to
								 * the gcfg pop-aura in the msg-tail
								 * form below. */
				long nw;
				u64 w0 = w[0], w1 = w[1], w3 = w[3];

				if (w0 == 0 && w1 == 0 && w[2] == 0 &&
				    w3 == 0) {
					atomic_long_inc(&w_zero);
					continue;
				}
				nw = atomic_long_inc_return(&w_wseq);
				if (nw <= 24) {
					u64 *d = &w_wire_digest[(nw - 1) * 4];

					d[0] = (w1 >> 32) & 3;
					d[1] = ((w3 >> 47) & 1) |	/* fi = bit47 (the
					 * free-it flag; the digest is
					 * audit-only) */
					       (((w3 >> 15) & 1) << 1);
					d[2] = (w0 >> 48) & 0xfff;
					d[3] = w3 & 0x3ffffffffffULL;
					if (nw <= 12)
						w_wire_digest[96 + (nw - 1)] =
							__phys_addr((u64)wqe);
				}
												/* The vendor module DOES claim
								 * grp63 wire units and its work
								 * pool stays exactly full with no
								 * error latch: the delivery path
								 * above ends at free_work on EVERY
								 * side (incl. the deferred clone
								 * exit), so the pool pinning holds by
								 * construction.  Pool IDs can
								 * shift between stacks with
								 * allocation order; compare
								 * intra-boot drift only. */
				if (model == 0 && (octeon_feature_map[4] & 1)) {
					u64 idx = rxw_idx(w0);
					int iface = cvmx_helper_get_interface_num((int)idx);

					{						/* Decode audit (bounded
					 * n<=60): which interface
					 * a claimed WQE names is
					 * settled by the claimed
					 * W0 content, not by the
					 * decode formula —
					 * w0/idx/iface per claim
					 * is the arbiter. */
						long nd = atomic_long_inc_return(&w_didx);

						if (nd <= 60)
							dbg_printk("DIDX: n=%ld w0=%llx w1=%llx idx=%llx if=%d\n",
								nd, (unsigned long long)w0,
								(unsigned long long)w1,
								(unsigned long long)idx, iface);
					}
					if (iface == 3) {
						long n2 = atomic_long_inc_return(&w_dmg);

						if (n2 <= 20)
							dbg_printk("D128: n=%ld w0=%llx w1=%llx w2=%llx\n",
								n2, (unsigned long long)w0,
								(unsigned long long)w1,
								(unsigned long long)w[2]);
																		/* iface 3 = mgmt
												 * terminator:
												 * is_bgx
												 * re-derives to 0
												 * there; retag
												 * W0[43:32] <-
												 * 128. */
						w[0] = (w[0] & ~(0xfffULL << 32)) |
						       (128ULL << 32);
					} else if (rxw_is_bgx(w0)) {
						/* iface < 3: BGX-cage unit */
						u64 w2 = w[2];

						if (((w2 >> 13) & 1) ||
						    ((w2 >> 12) & 1)) {
																					/* bcast/
														 * mcast
														 * clone
														 * side
														 * (deep
														 * clone +
														 * SE
														 * re-inject)
														 * —
														 * DEFERRED
														 * per
														 * owner
														 * call;
														 * net
														 * effect
														 * = free */
							long nc = atomic_long_inc_return(&w_dclone);

							if (nc <= 20)
								dbg_printk("DCLONE: n=%ld w0=%llx w1=%llx w2=%llx w3=%llx\n",
									nc, (unsigned long long)w0,
									(unsigned long long)w1,
									(unsigned long long)w2,
									(unsigned long long)w3);
							octeon_ovs_free_work((ulong *)wqe);
							continue;
						}
																		/* Unicast: the
												 * vendor does NOT
												 * compare the
												 * entry idx.
												 * Rebuild =
												 * (lo&0xff0 if
												 * bit11 else lo) |
												 * ((W0[51:40] &
												 * 0xffff) >>10
												 * <<12), then
												 * compare vs
												 * gcfg+0x18:
												 * match retags
												 * 129 (plus
												 * W1[47:42] <-
												 * 129&0x3f), else
												 * retags 130.
												 * The rebuild
												 * NORMALIZES the
												 * txq-encoding
												 * bits [51:50] in
												 * the raw idx;
												 * comparing
												 * rxw_idx
												 * directly could
												 * never match
												 * 0x800/0x900.
												 */
						{
							u32 q18 = *(u32 *)((char *)oct_ovs_gcfg + 0x18);
							u64 lo12 = w0 & 0xfffULL << 32;
							u64 lo = lo12 >> 32;
							u64 hi2 = (w0 >> 40) & 0xfffULL;
							u64 rebuilt;

							if (lo & 0x800)
								lo &= 0xff0;	/* 29d4/29d8 movn */
							rebuilt = lo | ((hi2 >> 10) << 12); /* 29e4/29e8/29ec */

							if (q18 == (u32)rebuilt) {
								w[0] = (w[0] & ~(0xfffULL << 32)) |
								       (129ULL << 32);
								w[1] = (w[1] & ~(0x3fULL << 42)) |
								       ((129ULL & 0x3f) << 42);
								if (atomic_long_inc_return(&w_d129) <= 20)
									dbg_printk("D129: rb=%llx w0=%llx w2=%llx\n",
										(unsigned long long)rebuilt,
										(unsigned long long)w0,
										(unsigned long long)w2);
							} else {
								w[0] = (w[0] & ~(0xfffULL << 32)) |
								       (130ULL << 32);
								if (atomic_long_inc_return(&w_d130) <= 20)
									dbg_printk("D130: rb=%llx w0=%llx w2=%llx\n",
										(unsigned long long)rebuilt,
										(unsigned long long)w0,
										(unsigned long long)w2);
							}
						}
					}
															/* iface > 3 && !bgx:
										 * deliver untagged (the
										 * vendor fallthrough) */
					rxw_deliver(wqe, nw);
				}
				octeon_ovs_free_work((ulong *)wqe);
				continue;
			}

									/* FP message: msg = base | (WQE+0x18 &
						 * 0x3ffffffffff), base = -1<<63 =
						 * 0x8000000000000000 = the CACHED physical
						 * view (dsll32 shifts by 32+sa).  An
						 * earlier reading of this as
						 * 0xFFFFFFFF80000000 landed OUTSIDE the
						 * direct map and oopsed the first claim.
						 * The cached form reads app records
						 * byte-exact. */
			msg_pa = w[3] & 0x3ffffffffffULL;
			msg = (u8 *)(msg_pa | 0x8000000000000000ULL);
			m1 = *(u64 *)(msg + 8);
			tag = *(u32 *)((u8 *)wqe + 0xc);

									/* POW done store, gated by the done-gate
						 * field.  Live form when
						 * octeon_feature_map[4]&1 (always, on this
						 * chip). */
			if (((w[1] >> 32) & 3) != 1) {
				cvmx_pow_tag_sw_wait();
				{
				u64 pa = __phys_addr((u64)wqe);
				u64 cpu = oct_cpunum();
				u64 node = (cpu >> 7) & 3;

				if ((octeon_feature_map[4] & 1) == 0) {
															/* alternate form (dead
										 * on this chip but
										 * mirrored): tag in VALUE,
										 * no node/tag in
										 * address. */
					u64 v;
					if ((octeon_feature_map[0] & 2) == 0) {
						v = (1ULL << 44) | tag | (1ULL << 32);
					} else {
						v = (1ULL << 59) | tag | (1ULL << 32);
						v &= ~(0x3fULL << 37);
					}
					*(volatile u64 *)0x8001600000000000ULL = v;
				} else {
															/* live group form */
					u64 nd = node, grp = node << 8;	/* delay slot 0x2788 */
					if (pa != 0x80) {
						u64 g = (w[1] >> 0x22) & 0x3ff;
						nd = g >> 8;
						grp = g & ~0x1f8ULL;	/* clear bits[8:3] (field is msb-pos, not width) */
					}
					*(volatile u64 *)(0x8001600000000000ULL |
							   (nd << 36) |
							   (((u64)tag & 0xffffffffULL) << 4)) =
						(grp << 0x34) | 0x4100000000000ULL |
						(pa & 0x3ffffffffffULL);
				}
				cvmx_pow_tag_sw_wait();
				atomic_long_inc(&w_done);
				}
			}

						/* dispatch: stv = ((m1>>0x34)&0x7f) << 52; compares */
			stv = ((m1 >> 0x34) & 0x7f) << 52;

									/* Message-stream audit (bounded): type
						 * (stv>>52) + ifidx per claim; w_msg counts
						 * the msg class. */
			{
				long n2 = atomic_long_read(&w_msg);
				if (n2 <= 400)
					dbg_printk("MSG: n=%ld stv=%llx ifidx=%u tag=%x\n",
						n2, (unsigned long long)(stv >> 52),
						*(unsigned short *)(msg + 0x16), tag);
			}

									/* Silent raw capture — VF/queue chunk
						 * (ifidx 0x40..0x7f) EXCLUDED: the first
						 * dispatches are always that stream and
						 * would crowd the ring out of the eth/mgmt
						 * classes.  Zero prints. */
			{
				u16 ii = *(u16 *)(msg + 0x16);
				if (ii < 0x40 || ii >= 0x80) {
					long i = atomic_long_inc_return(&x_msg_n);
					if (i <= 16) {
						x_msg[i - 1].stv = stv;
						x_msg[i - 1].w[0] = *(u64 *)(msg + 0x00);
						x_msg[i - 1].w[1] = *(u64 *)(msg + 0x08);
						x_msg[i - 1].w[2] = *(u64 *)(msg + 0x10);
						x_msg[i - 1].w[3] = *(u64 *)(msg + 0x18);
						x_msg[i - 1].w[4] = *(u64 *)(msg + 0x20);
						x_msg[i - 1].w[5] = *(u64 *)(msg + 0x28);
					}
				}
			}

									/* Arrival diagnostic: the vendor branch
						 * tree is silent here, so "never sent" and
						 * "claimed and mis-routed" look identical
						 * without it. */
			diagprint("rxmsg tag=%x stv=%x hi=%x ifidx=%u\n", tag,
			       (unsigned int)(stv >> 52),
			       (unsigned int)((m1 >> 32) & 0xf),
			       *(unsigned short *)(msg + 0x16));

			if (stv == 0) {
												/* Completion of a wait=1 RPC:
								 * msg+0x28 carries the PHYSICAL
								 * address of a slot our sender
								 * stamped (resp[0] = &completion);
								 * load from it (cached view) and
								 * complete the LOADED pointer.
								 * Completing the raw address feeds
								 * garbage to complete().  Guard =
								 * cheap oops insurance; it only
								 * ever trips on a contract
								 * violation. */
				u64 c = *(u64 *)(msg + 0x28);
												/* wait=0 sends stamp resp-PA = 0
								 * (see prepare_cmd); a response to
								 * one must not deref PA 0. */
				if (c != 0 && c < (1ULL << 34)) {
					struct completion *cmpl =
						*(struct completion **)
							(unsigned long)__va(c);
					if (cmpl)
						complete(cmpl);
				} else {
					diagprint("rxmsg: bogus resp PA %llx\n",
						  (unsigned long long)c);
				}
			} else if (stv == ((u64)1 << 52) || stv == ((u64)2 << 52)) {
												/* Add/del interface: the compiled
								 * allocation is a kmalloc-64 entry
								 * (object 40 B); the raw-offset
								 * stores mirror the vendor. */
				u64 *e = kmalloc(40, GFP_ATOMIC);

				if (!e) {
					printk(" Add/Del interface, memory alloc failed\n");
				} else {
					e[0] = (u64)e;
					e[1] = (u64)e;
					*(u16 *)((char *)e + 0x20) = *(u16 *)(msg + 0x16);
					*(u16 *)((char *)e + 0x22) = *(u16 *)(msg + 0x14);
					if (stv == ((u64)2 << 52)) {
																		/* Serialization
												 * ALL THREE
												 * vendor
												 * enqueues are
												 * list_add_TAIL
												 * (FIFO).  A LIFO
												 * list_add
												 * reverses the
												 * app's add-intf
												 * provisioning
												 * order (wire0
												 * first): the
												 * drain would
												 * allocate
												 * wire1 and arm
												 * its poll BEFORE
												 * eth0's priv[0]
												 * store — the
												 * link_poll
												 * null-walk
												 * chip-killer.
												 * FIFO restores
												 * the invariant
												 * that priv[0]
												 * is stored
												 * before any
												 * later-ifidx
												 * poll arms; the
												 * null guard in
												 * link_poll
												 * survives as a
												 * belt. */
						list_add_tail((struct list_head *)e,
							 &ovs_del_intf_list);
					} else {
						*(u64 *)((char *)e + 0x10) =
						*(u64 *)((char *)e + 0x10) =
							*(u16 *)(msg + 0x12);	/* The vendor
							 * does a 16-BIT load here.
							 * Big-endian: bits[15:8] =
							 * msg[0x12] = PCI bus,
							 * bits[7:0] = msg[0x13] =
							 * devfn, and alloc_dev reads
							 * bits[15:8] as the bus.
							 * Narrowing to a byte load
							 * puts the bus byte into the
							 * DEVFN field: every device
							 * then names the same
							 * interface and all but one
							 * die at -EEXIST. */
						{
						u16 ifidx = *(u16 *)(msg + 0x16);
						u32 v = *(u16 *)(msg + 0x14);
						if (ifidx == 0x80)
							*(u32 *)((char *)oct_ovs_gcfg + 4) = v;
						else if (ifidx == 0x81)
							*(u32 *)((char *)oct_ovs_gcfg + 0x18) = v;
						else if (ifidx == 0x82)
							*(u32 *)((char *)oct_ovs_gcfg + 0x1c) = v;
						}
						*(u64 *)((char *)e + 0x18) = *(u64 *)(msg + 0x18);
						*(s8 *)((char *)e + 0x24) = (s8)*(u32 *)(msg + 0xc);
																		/* raw wire item:
												 * the gmxport
												 * question can
												 * only be settled
												 * on the
												 * bytes. */
						if (*(u16 *)(msg + 0x16) < 0x83)
							diagprint("<0>ADQ: %llx %llx %llx %llx %llx %llx\n",
							       *(u64 *)(msg + 0x00),
							       *(u64 *)(msg + 0x08),
							       *(u64 *)(msg + 0x10),
							       *(u64 *)(msg + 0x18),
							       *(u64 *)(msg + 0x20),
							       *(u64 *)(msg + 0x28));
						list_add_tail((struct list_head *)e,	/* list_add_tail: FIFO, exactly as the vendor module (above) */
							 &ovs_add_intf_list);
					}
				}
			} else if (stv == ((u64)1 << 54)) {
								/* CHANGE_MTU */
				u16 ifidx = *(u16 *)(msg + 0x16);
				u64 v = *(u64 *)(msg + 0x18);
				u32 pf_mtu = (u32)(v >> 32), vf_mtu = (u32)v;
				long priv = (long)cvm_ovs_vsw_priv[ifidx];
												/* cvm_ovs_vsw_priv[ifidx] is the
								 * PRIV (netdev + private area);
								 * priv[0] is the netdev
								 * back-pointer.  The max-mtu field
								 * lives in the priv, dev_set_mtu
								 * gets the NETDEV, and priv == 0
								 * (dev not created yet) must
								 * skip. */
				long dev = priv ? *(long *)priv : 0;
				long *slot;
				int i;

				if (priv != 0) {
				*(short *)(priv + 0x8e) = (short)pf_mtu;		/* 1558 */
				printk("received CHANGE_MTU on ifidx-%d, pf_max_mtu=%d vf_max_mtu=%d\n",
				       (int)ifidx, pf_mtu, vf_mtu);
				if (dev && pf_mtu < ((struct net_device *)dev)->mtu) {	/* 1563 */
					rtnl_lock();
					dev_set_mtu((struct net_device *)dev, pf_mtu);
					rtnl_unlock();
				}
				slot = (long *)&cvm_ovs_vsw_priv[0];		/* 1569-1585 */
				for (i = 0; i != 0x83; i++) {
					long sdev = (*slot != 0) ? *(long *)*slot : 0;
					if (*slot != 0 && (i & 0x3f) != 0) {
						*(short *)(*slot + 0x8e) = (short)v;
						if (sdev && vf_mtu < ((struct net_device *)sdev)->mtu) {
							rtnl_lock();
							dev_set_mtu((struct net_device *)sdev,
								    vf_mtu);
							rtnl_unlock();
						}
					}
					slot++;
				}
				}
			} else if (((m1 >> 32) & 0xf) == 2 || ((m1 >> 32) & 0xf) == 4) {
												/* mgmt echo arms: free the RAW
								 * kernel-VA echo at msg+0x28 and
								 * join the WQE tail below — NOT
								 * the wire buffer-walk free. */
				atomic_long_inc(&w_fw);
				dev_kfree_skb_any((void *)(unsigned long)
						  *(u64 *)(msg + 0x28));
			} else if (stv == ((u64)3 << 52)) {
								/* mgmt-queue update */
				u16 ifidx = *(u16 *)(msg + 0x16);
				if (ifidx == 128) {
					u64 w10 = *(u64 *)(msg + 0x10);
					u32 pf1 = (u32)((w10 >> 16) & 0xffff);
					*(u32 *)((char *)oct_ovs_gcfg + 8) = pf1;
					printk("pf0 q %d, pf1 q %d, ossp %llx\n",
					       *(u32 *)((char *)oct_ovs_gcfg + 4), pf1, w10);
				} else {
					void *e = kmalloc(56, GFP_ATOMIC);	/* kmalloc-64 */
					if (e) {
						INIT_LIST_HEAD((struct list_head *)e);
						memcpy((char *)e + 0x10, msg + 0x30, 0x28);
						list_add_tail((struct list_head *)e,	/* list_add_tail: FIFO, exactly as the vendor module (above) */
							 &ovs_mod_intf_list);
					}
										/* alloc-fail joins the free path silently (no vendor print) */
				}
			} else if (stv == ((u64)6 << 52)) {
												/* ct-refresh handler: a vendor
								 * arm SEPARATE from the 3<<52 mgmt
								 * one (this driver had merged
								 * them).  Payload len = WQE u16@+8
								 * minus 0x30 (POW counts the 0x30 header); slab
								 * copy; hand to p_vsw_ct_refresh
								 * (NULL unless the CT module is
								 * CT module => copy+free); the
								 * vendor frees on BOTH arms then
								 * joins the WQE tail.  Call args
								 * are delay-slot-visible: a1 = low
								 * byte of the msg+0x18 quad, a2 =
								 * the msg+0x10 quad's high byte. */
				u32 clen = (u32)(*(u16 *)((u8 *)wqe + 8) - 48);
				void *e = kmalloc(clen, GFP_ATOMIC);

				if (e) {
					void (*ct)(void *, u8, u8) =
						(void (*)(void *, u8, u8))p_vsw_ct_refresh;

					memcpy(e, msg + 0x30, clen);
					if (ct)
						ct(e,
							(u8)(*(u64 *)(msg + 0x18) & 0xff),
							((u8 *)(msg + 0x10))[7]);
					kfree(e);
				}
			} else if (stv == ((u64)5 << 52)) {
								/* cfg msg: ifidx==0 -> gcfg+0x10 = u16@msg+0x1e */
				u16 ifidx = *(u16 *)(msg + 0x16);
				if (ifidx == 0)
					*(u32 *)((char *)oct_ovs_gcfg + 0x10) =
						*(u16 *)(msg + 0x1e);
				else
															/* the jump-tail DELAY
										 * SLOT stores gcfg+0x14 =
										 * u16@msg+0x1e on the
										 * ifidx!=0 path; skipping
										 * it is a delay-slot
										 * miss. */
					*(u32 *)((char *)oct_ovs_gcfg + 0x14) =
						*(u16 *)(msg + 0x1e);
			} else if (stv == ((u64)7 << 52)) {
												/* timesync: tv = {sec @
								 * msg+0x10, usec @ msg+0x18};
								 * |now.sec - sec| >= 3 -> set */
												/* timeval was removed in the 6.5
								 * y2038 purge; the helpers below
								 * preserve the semantics
								 * (second-only compare,
								 * {sec,usec} -> settimeofday). */
				long long diff;
				long long sec = (long long)*(u64 *)(msg + 0x10);

				diff = vsw_wallclock_sec() - sec;
				if (diff < 0)
					diff = -diff;
				if (diff >= 3)
					vsw_set_wallclock(sec,
							  *(u64 *)(msg + 0x18));
			}
			/* default: no handler, fall to the free below */

									/* WQE free to the gcfg+0x24 pool: FPA
						 * push, node = q[49:48], aura =
						 * q[49:40]. */
			{
				u64 q = *(u64 *)((char *)oct_ovs_gcfg + 0x24);
				u64 wpa = __phys_addr((u64)wqe);

				OCT_RWB();
				*(volatile u64 *)(0x8001290000000000ULL |
						   (((q >> 48) & 3) << 36) |
						   (((q >> 40) & 0x3ff) << 16)) = wpa;
				atomic_long_inc(&w_aur0);
			}
			}
		}
	}
}
