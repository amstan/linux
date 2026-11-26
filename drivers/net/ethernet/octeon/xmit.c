/*
 * xmit.c — cvm_ovs_vsw_xmit: the TX path for this device family.
 *
 * WQE-LAYOUT GATE: octeon_feature_map[4] & 1 (byte 4 bit 0 =
 * OCTEON_FEATURE_CN78XX_WQE, the WQE-layout selector; set for
 * CN78XX/CNF75XX/CN73XX).  The FPA2-legacy islands (legacy header
 * fields, segcount at WQE+0x10) are DEAD on CN73XX: labelled, not
 * invented.
 *
 * MGMT family (ifidx 0x80/0x81/0x82 = mgmt0 / wire0-mgmt0 /
 * wire1-mgmt0): direct PKO3 L1SQ LMT send.  Wire contract:
 *   WQE+0    interface u12 at bits[43:32] | pool term
 *            ((gcfg+0x20>>8)&0x3ff)<<48.  (An early reading had a
 *            0x7FF ones-fill here — the app would see interface
 *            2047; corrected by runtime truth.)
 *   WQE+4    segment count, FPA3 layout (+0x10 is the legacy field)
 *   WQE+8    [43:34] = node<<8|0xc0|old-grp&7 (the group is read
 *            from the RECYCLED buffer, kept as-is); [33:32] = 2;
 *            total size u16 at bits[15:0]
 *   WQE+0xc  u32 zero
 *   WQE+0x10 zeroed up front (legacy fields live elsewhere — dead)
 *   WQE+0x18 first segdesc x_pa(dst-extra8)|(len+extra8)<<48
 *   WQE+0x80 continuation link quad; initial linkp = dst-extra8-8
 *   WQE+0x88 mgmt0 marker quad 0x1020000000000000 = 129<<53; rides
 *            inside the sent size (extra8 = 8)
 *   mgmt0 hdr 0x90 / pair hdr 0x88; extra8 8 / 0
 *   CVMSEG scratch quad0 = rtn slot / quad1; rtn = quad0
 *            bits[63:60] == 0
 *   doorbell → LMTDMA ordered +8: 0x2001510000000000 |
 *            ((base>>10)&0xf)<<36 | (base&0x3ff)<<16 — BOTH fields
 *            from the get_queue_base return; the queue number
 *            itself does NOT ride the doorbell.
 *   __phys_addr note: the vendor path masks FPA/XKPHYS-view
 *   pointers with 0x3ffffffffff — under its direct map (PAGE_OFFSET
 *   = 0x8|PA) that is exactly __phys_addr().  x_pa() below is the
 *   mask form: result-identical on the vendor kernel and
 *   independent of the kernel's own page-offset map, which is what
 *   keeps one source serving both builds (our PAGE_OFFSET differs;
 *   feeding the mask form an XKPHYS view would wrap).
 *
 * LMT and locking: CVMSEG-LM is dcache-backed, so line 2 is PER-CORE
 * storage, and the SDK frames the hazard as same-CORE preemption
 * (cvmx-pko3.h cvmx_lmtline_save/restore: "on the same processor
 * core"), never cross-core.  The vendor module takes no lock
 * anywhere in xmit; its only spinlock sites are in the
 * enable/disable_interrupts and init paths.  Measured with the
 * cross-core lock released: ~3 % of mgmt window entries ran WHILE
 * ANOTHER CORE WAS INSIDE — and every one completed (enter ==
 * stored == synced, rtnbad=0, no stuck waits, no deaths, legs 0 %
 * loss, interval floors identical to the locked arm).  ⇒ SHIPPED
 * DEFAULT IS THE LOCK-FREE ARM (lmt_lock=0).  preempt_disable()
 * stays: it is the same-core half the SDK names — a no-op under the
 * vendor kernel's PREEMPT_NONE, load-bearing under our PREEMPT=y
 * (a porting delta, not a fidelity deviation).  The locked arm
 * remains as a runtime diagnostic: flip lmt_lock=1.
 *
 * POW arm (ifidx outside 0x80..0x82): the FP app's vsw "send
 * packet" verb via an XAQ work-add.  Feature-gate truth: byte4
 * bit0 = CN78XX_WQE, bit5 = PKI; both set for CN73XX ⇒ the PKI==0
 * branch does NOT fire and the LIVE doorbell is grp10 =
 * iflink-bit0<<8 | 0x18 (XGRP decode {qus:3, group:5} ⇒ GROUP 3;
 * base node nibble = dev->iflink & 0xf at [39:36]; NO [47:44]
 * clear, single-seg marker SURVIVES).  The alternate doorbell
 * (grp 0xc0 = group 24, CPUNUM node, clears [47:44]) is the PKI==0
 * island: the SSO rejects every work-add there (CVMX_SSO_ERR2
 * prints from the app's error handler, zero wire).  Doorbell
 * grammar: plain SYNC+sd work-add to the POW tag-op target
 * 0x8001660000000000|node<<36 (the Linux-native CVMX_IO_SEG=XKPHYS
 * form per cvmx_pow_work_submit; the executive's SEGCTL region-3
 * view of the same target OOPSes Linux), slot [35:4] = 0,
 * value = 33<<46 | PA(W)[41:0] | grp10<<52.  Structure = the
 * shared copy loop with hdr = 248 (data @W+0xF8, cap = pool-248) /
 * extra8 = 0; continuation desc quad x_pa(popped+8)|chunk<<48
 * written at *linkp, linkp advances to the popped buffer's +0 (the
 * link quad lives at DATA-8 — what the rx-worker expects, seen
 * from the producer side).  Then verbatim order: segcount(W+4) → segdesc
 * head W+0x18 = x_pa(W+0x80)|(first+0x30)<<48 → marker
 * W[1][47:46]=1 (the LIVE arm KEEPS it — only the dead island
 * clears [47:44]) → cvm_ovs_prepare_cmd(W, 1, mode, 0, 0) with
 * mode = skb->cb[41]==0xAB ? 5 : 3 (also sets W+0x10 |= bit63) →
 * W+8 u16 = total len+0x30 → stats on the ndo parameter dev (NOT
 * skb->dev) → consume_skb → doorbell.  Error legs verbatim: claim
 * pop 0 = dropped + free-less consume; mid-loop pop 0 = "FPA3
 * alloc failure" print + segcount + W+0x18 = x_pa(dst)|cap<<48 +
 * free FIRST W only — chained buffers are orphaned by the vendor
 * itself: transcribed, not "fixed".  W = the shared aura-claim
 * buffer (x_wqe_pop = atomic HW pop, per-claim buffer, no CVMSEG
 * involved ⇒ no LMT-class lock needed).  The IPv4 hint sub-arm is
 * transcribed below; the legacy !WQE island is dead on this chip
 * (same feature_map[4] bit0 selector) — its UDP "MSB byte 1 ⇒
 * bit63 cleared" store lives there.
 */

#include "cvmx-pko3-queue.h"	/* cvmx_pko3_get_queue_base
				 * (present in both kernels, vmlinux-exported) */

#define XMIT_FPA3_LM	0x8001290000000000ULL	/* FPA DID-9 pop base */

/* Tx counters (always on; /proc/octeon3-ethernet).  dbg_printk comes
 * from rx-worker.c: hot-path prints are OFF unless insmod verbose=1
 * (hot-path silence: a busy-poll xmit must not drive the console). */
extern int verbose;
atomic_long_t x_pow_db, x_mgmt_db, x_popfail;

/* Offload-hint capture ring (SILENT — no prints, zero fast-path
 * behavior change; readout via /proc/octeon3-ethernet "hint:").
 * Slots: 0=TCP 1=UDP 2=other IPv4; 3=non-IPv4 post-clear quad.
 * Value = the FINAL W+0x10 quad (+ W byte37) stored at the
 * hint-chain exit — the program-order seat of the last writer.  One
 * shot per class until `echo 1 > /proc/octeon3-ethernet` re-arms.
 * Reference values (vendor-kernel measurement):
 * other=0x8000020000000000 b37=0x0e. */
atomic_long_t x_hint[4], x_hint_taken[4];	/* slot 3 = non-IPv4 clear */
u8 x_hint_b37[4];

/* ---- SEND-WINDOW TELEMETRY -------------------------------------
 * A known lethal failure mode: within ~2 s the card prints NOTHING
 * at all — no census, no shell, no oops — while the host keeps
 * running (its timer softirq fires NETDEV WATCHDOG for minutes).
 * The only place this module blocks for an unbounded time with
 * INTERRUPTS OFF is the LMT window below: acquire -> build quads in
 * the CVMSEG LM line -> LMT doorbell store -> `synciobdma` (waits
 * for ALL outstanding IOBDMA of this core) -> rtn readback.  An LMT
 * store that is never answered parks that core forever, and every
 * other core entering the window spins with IRQs off too = both
 * Linux CPUs silent, mgmt dead both ways, chip and PCIe alive,
 * host TX completions frozen.  That is the whole observed symptom
 * set, so this window gets a black box: enter / stored / synced
 * counters plus a stage+owner+timestamp stamp.  Plain volatile
 * stores only — the send path's behavior is untouched.
 * Stage codes: 0 idle, 1 building quads, 2 doorbell stored, 3 in
 * synciobdma, 4 synced (reading rtn). */
atomic_long_t x_lmt_enter, x_lmt_stored, x_lmt_synced, x_lmt_rtnbad;
atomic_long_t x_lmt_waitstuck;		/* waited > 200 ms for this window */
/* `census` is the module param (rx-worker.c); cen_printf emits on
 * the DIRECT UART channel (prom_putchar), bypassing logbuf and
 * console_sem — a diagnostic that travels through the console layer
 * cannot report a console-layer wedge. */
extern int census;
__printf(1, 2) void cen_printf(const char *fmt, ...);
volatile long x_lmt_owner = -1;		/* CPU inside the window (-1 = none) */
volatile long x_lmt_stage;
volatile unsigned long x_lmt_since;	/* jiffies of the CURRENT window entry */

/* EXPERIMENT KNOBS (NOT vendor behavior — bring-up kit): force the
 * POW work-add XGRP / clear the iflink node nibble.  Default -1/0 =
 * the faithful transcription.  insmod pow_grp=NN [pow_base=1]. */
static int pow_grp_override = -1;
module_param(pow_grp_override, int, 0644);
MODULE_PARM_DESC(pow_grp_override, "force POW doorbell grp10 (XGRP raw), -1 = default form");
static int pow_base_force;
module_param(pow_base_force, int, 0644);
MODULE_PARM_DESC(pow_base_force, "1 = pin doorbell base to node 0 (ignore iflink nibble)");
#define XMIT_SKEW	0x8000000000000000ULL	/* cached physical view */
/* The header field is a 32-bit insert-ONES into [10:0] -> 0x7FF (the
 * byte load zero-extends; the interface id is COVERED by the ones,
 * upper 32 stay 0).  The old "sign-ext ones above bit10" model is
 * the COMPLEMENT — it hands the completion path a garbage tag0 free
 * descriptor (0xF880 vs 0x080-class) = one FPA pool crcerr per mgmt
 * send and the frame dropped (A/B on the vendor kernel: the ones
 * model lost 100 %, the correct field 0 %). */
#define XMIT_S0		0xffffffffffff8100ULL	/* scratch quad0 = rtn slot */
#define XMIT_S1		0xffffffffffff8108ULL	/* scratch quad1 */
#define XMIT_LMTD8	0xffffffffffffa408ULL	/* PKO LMTDMA ordered-IO +8 */

/* The diagnostic arm's lock (see LMT and locking in the file
 * header). */
static DEFINE_SPINLOCK(vsw_xmit_lmt_lock);

/* ---- PARITY ARM -------------------------------------------------
 * The spinlock above is OUR historical deviation: the vendor module
 * has no lock inside xmit (its only spinlock sites are in the
 * enable/disable_interrupts and init paths).  Its premise ("the
 * scratch line is GLOBAL per chip") is unsupported: CVMSEG LM is
 * dcache-backed ⇒ line 2 is CORE-LOCAL, and the SDK frames the
 * hazard as same-CORE preemption (cvmx-pko3.h
 * cvmx_lmtline_save/restore: "on the same processor core").
 *
 * `lmt_lock` (default 0 = the vendor form) lets ONE boot measure
 * both arms on identical bits.  With lmt_lock=0 the window runs
 * lock-free — safe on the same-core reasoning, because xmit reaches
 * us BH-disabled under the qdisc queue lock and no
 * interrupt-context sender exists.
 *
 * The overlap counters below record whether a SECOND core is ever
 * inside the window concurrently.  Overlaps occur and the legs
 * still close 0 % with rtnbad == 0 ⇒ the per-core premise is
 * directly confirmed and a cross-core lock buys nothing.  If
 * overlap were ever 0, the lock would be unobservable in the first
 * place and removing it would be behavior-identical by
 * construction. */
int lmt_lock;				/* not static: /proc/octeon3-ethernet prints the arm */
module_param(lmt_lock, int, 0644);
MODULE_PARM_DESC(lmt_lock, "0 (default) = vendor-identical lock-free mgmt LMT window; 1 = cross-core spin_lock, kept only as a runtime diagnostic arm");

static unsigned long x_lmt_mask;	/* bit per CPU currently inside the window */
atomic_long_t x_lmt_overlap;		/* entries that found another core inside */
volatile long x_lmt_maxctx;		/* widest observed concurrency */

/* Primitives both kernels have (this file compiles against the
 * vendor 3.10 kernel AND ours): plain bitops + hweight_long; READ_ONCE/WRITE_ONCE
 * exist only on newer kernels, so the counters use ordinary
 * accesses.  They are allowed to be approximate: hweight reads the
 * mask after our own bit is set, so a partner that already left can
 * be missed, and the volatile maxctx store may race with another
 * core's — it can never INVENT an overlap that did not happen,
 * which is the only direction that matters.  16 cnMIPS cores fit one
 * unsigned long on n64. */
static inline void lmt_note_enter(void)
{
	unsigned int cpu = raw_smp_processor_id();
	long n;

	test_and_set_bit(cpu, &x_lmt_mask);
	n = hweight_long(x_lmt_mask);
	if (n > 1) {
		atomic_long_inc(&x_lmt_overlap);
		if (n > x_lmt_maxctx)
			x_lmt_maxctx = n;
	}
}

static inline void lmt_note_exit(void)
{
	clear_bit(raw_smp_processor_id(), &x_lmt_mask);
}

/* Release for the lock-free arm: the exact inverse of its acquire
 * (note_exit + preempt_enable), never a spin_unlock with an uninitialized
 * `flags`. Kept as one helper so the two release sites cannot drift apart. */
static inline void lmt_leave(void)
{
	lmt_note_exit();
	preempt_enable();
}

/* __phys_addr form for FPA-view addresses — see header note */
static inline u64 x_pa(u64 x)
{
	return x & 0x3ffffffffffULL;
}

/* The gcfg block is read as word pairs (its offsets are
 * 4-mod-8, so a quad load never appears). */
static inline u32 x_gcfg_w(int off)
{
	return *(volatile u32 *)((char *)oct_ovs_gcfg + off);
}

static inline u64 x_gcfg_lq(int off)
{
	return ((u64)x_gcfg_w(off) << 32) | x_gcfg_w(off + 4);
}

/* POP a work buffer from the gcfg+0x24 aura.  node = bits[57:56]
 * (2-bit dext into 4-bit dins), aura = bits[49:40].  Same contract
 * as the rx-worker free push (rx-worker.c).
 */
static inline u64 x_wqe_pop(void)
{
	u64 q = x_gcfg_lq(0x24);

	return *(volatile u64 *)(XMIT_FPA3_LM |
				 (((q >> 56) & 3ULL) << 36) |
				 (((q >> 40) & 0x3ffULL) << 16));
}

undefined8 cvm_ovs_vsw_xmit(long param_1, long param_2)
{
	struct sk_buff *skb = (struct sk_buff *)param_1;
	struct net_device *dev = (struct net_device *)param_2;
	const struct skb_shared_info *sh;
	struct net_device *sdev;
	u64 fp, W, v, d0, d1, doorbell;
	unsigned long flags = 0;	/* =0 to satisfy the -Wmaybe-uninitialized pairing: the lock-free
					 * arm never assigns or uses it; both
					 * locked arms set it at acquire. */
	int len, cap, hdr, extra8, chunk, seg;
	int armed;			/* which LMT acquire arm this window used
					 * (latched from lmt_lock, see the send block) */
	s32 q, base;
	bool pair;
	u16 lif;

		/* Linearize when the skb carries a frag_list or page frags. */
	sh = skb_shinfo(skb);
	if (sh->frag_list || sh->nr_frags) {
		if (!__pskb_pull_tail(skb, skb->data_len)) {
			dev->stats.tx_errors++;
			goto consume_ok;
		}
	}

		/* POP the work buffer (the FP's group-completion frees buffers into
		 * real FPA — a foreign pointer poisons the pool). */
	fp = x_wqe_pop();
	if (!fp) {
		atomic_long_inc(&x_popfail);
		dev->stats.tx_dropped++;
		goto consume_ok;
	}
	W = fp + XMIT_SKEW;				/* b50-b58 cached view */
	if (!W) {					/* b5c wrap guard */
		dev->stats.tx_dropped++;
		goto consume_ok;
	}

	*(volatile u64 *)(unsigned long)W = 0;
	*(volatile u64 *)(unsigned long)(W + 0x10) = 0;

	lif = *(volatile u16 *)((char *)dev + VSWO(0x708));

	if (octeon_feature_map[4] & 1) {
				/* FPA3 spine.  dins-in-place ≡ mask-and-set here. */
		u32 cpun = gh_get_hw_cpunum();

		v = *(volatile u64 *)(unsigned long)(W + 8);
				/* node<<8 | 0xc0 | old-grp&7 (10 bits) into bits[43:34];
					 * old-grp = bits[36:34] of the RECYCLED buffer. */
		v &= ~(0x3ffULL << 34);
		v |= (u64)((((cpun >> 7) & 3) << 8) | 0xc0 |
			   (u32)((v >> 34) & 7)) << 34;
		v &= ~(3ULL << 32);
		v |= 2ULL << 32;
		*(volatile u64 *)(unsigned long)(W + 8) = v;
		*(volatile u32 *)(unsigned long)(W + 0xc) = 0;
				/* W+0 field truth (runtime: the vendor kernel's own ARP verb,
					 * byte-exact): W+0 = (lif<<32) | pool<<48 —
					 * interface u12 at bits[43:32], pool term at
					 * 48+ = (gcfg+0x20>>8), runtime 0.  The old
					 * "0x7FF ones-fill" put 0x7ff where lif goes
					 * (the app saw interface 2047).  The mgmt leg
					 * is untouched by this: its consumed field is
					 * [59:48], and it does not run this POW
					 * spine. */
		*(volatile u64 *)(unsigned long)W =
			(u64)(lif & 0xfff) << 32 |
			(((x_gcfg_lq(0x20) >> 8) & 0x3ff) << 48);
	} else {
		/* FPA2-legacy spine: DEAD on CN73XX (layout gate above);
		 * deliberately not transcribed. */
	}

		/* The range test here is UNSIGNED (addiu -128 + SLTIU).  A
		 * signed compare sends eth1 (lif=64 → -64) into the MGMT arm
		 * — and the mgmt stats leg counts on skb->dev, so TX looks
		 * alive with zero POW activity. */
	if ((u16)(lif - 0x80) > 2) {
				/* ================= POW arm ==============================
				 * card-stack devices (eth0/eth1/VF reps): XAQ work-add to the
				 * FP app's vsw "send packet" verb.  Full contract in the
				 * header. */
		void *dst = (void *)(unsigned long)(W + 248);		/* BOTH copy legs use 248; the
						 * 240 value is the FIRST
						 * link-descriptor slot, not the
						 * payload.  The W+0x18 quad
						 * PA(W+0x80)|(first+48)<<48 reads
						 * as the FREE/COMPLETION manifest
						 * (group completion frees via
						 * W+4/W+0x18), NOT a payload
						 * gather list — the app's POW
						 * verb consumes the in-place WQE
						 * (cmd quad @W+0x88 like every
						 * vsw mesg + payload at the fixed
						 * 248). */
		int rem, first;
		void *linkp = NULL;
		u64 s3, node;
		u8 nb;

		len = skb->len;
		cap = fpa_packet_pool_size - 248;
		seg = 1;
		rem = len;
		first = rem < cap ? rem : cap;	/* first chunk = min(rem, cap) */
		if (cap < len) {
			memcpy(dst, skb->data, cap);
			rem = len - cap;
			linkp = (void *)(unsigned long)(W + 0xf0);
			while (rem) {
				u64 np = x_wqe_pop();

				if (!np) {
					printk(" %s : FPA3 alloc failure\n",
					       "cvm_ovs_prep_wqe_for_pko_send");
					*(u8 *)(unsigned long)(W + 4) =
						(u8)seg;
					*(u64 *)(unsigned long)(W + 0x18) =
						x_pa((u64)(char *)dst) |
						((u64)cap << 48);
					octeon_ovs_free_work((ulong *)W);
					goto consume_ok;
				}
				seg++;
				{
					void *ndst = (void *)(np +
							      XMIT_SKEW + 8);
					int c = fpa_packet_pool_size - 8;

					if (c > rem)
						c = rem;
					memcpy(ndst, skb->data + (len - rem),
					       c);
					*(u64 *)(unsigned long)linkp =
						x_pa(np + XMIT_SKEW + 8) |
						((u64)c << 48);
					linkp = (void *)(np + XMIT_SKEW);
																/* next desc rides THIS
																 * buffer's +0
																 * (the link quad
																 * lives at
																 * DATA-8) */
					rem -= c;
				}
			}
		} else if (rem) {
			memcpy(dst, skb->data, rem);
						/* len==0 → no copy, cmd-only WQE */
		}

		*(u8 *)(unsigned long)(W + 4) = (u8)seg;

				/* segdesc head quad = PA(cmd region) | (first chunk + 0x30)<<48. */
		*(volatile u64 *)(unsigned long)(W + 0x18) =
			x_pa(W + 0x80) | ((u64)(first + 0x30) << 48);

				/* marker [47:46] = 1 (the [47:44] clear belongs to
			 * the dead island — on the live path the marker survives
			 * on 73xx). */
		*(volatile u64 *)(unsigned long)(W + 8) |= 1ULL << 46;

				/* cmd quad: sub 1, mode 5 for FP-origin skbs
			 * (cb[41] == 0xAB), else 3; sets W+0x88 =
			 * 2<<60 | 1<<52 | mode<<32 and W+0x10 |= bit63. */
		cvm_ovs_prepare_cmd((long)W, 1,
				    skb->cb[41] == 0xab ? 5 : 3, 0, 0);

		*(volatile u16 *)(unsigned long)(W + 8) =
			(u16)(len + 0x30);

				/* IPv4 offload-hint sub-arm.  The echo-request verb =
				 * W+0x10 bit63|(8<<38), W byte37 = 14, pkt HOST ⇒
				 * bits 13/12 clear (measured on the vendor kernel).
				 * Field identities pinned by compile-time offsetof:
				 * the guard load is skb->protocol; the `dext 23:21`
				 * of the qword at +120 is pkt_type (NOT ip_summed).
				 * Vendor detours transcribed by net effect: one
				 * compare is always taken so byte37=14 lands on every
				 * IPv4 packet; UDP stamps kind 17 but the merge
				 * zeroes [52:48] ⇒ TCP=16, everything else 0.  Dead
				 * NOT transcribed: the legacy !WQE island
				 * (feature_map[4] bit0 selector — set on cn73xx, same
				 * as the FPA3 spine). */
		if (skb->protocol == htons(ETH_P_IP)) {
			u64 v = *(volatile u64 *)(unsigned long)(W + 0x10);
			const u8 *iph = skb_network_header(skb);
			u16 fo = (__force u16)*(const __be16 *)(iph + 6);
			int slot;

			v &= ~(0x1fULL << 38);
			v |= 8ULL << 38;
			*(u8 *)(unsigned long)(W + 37) = 14;
			v &= ~(0x1fULL << 48);
			if (iph[9] == 6)
				v |= 16ULL << 48;
			v &= ~(1ULL << 16);
			if (fo & 0xbfff)					/* frag_off + flags, DF masked */
				v |= 1ULL << 16;
			if (skb->pkt_type == PACKET_BROADCAST)
				v |= 1ULL << 13;
			if (skb->pkt_type == PACKET_MULTICAST)
				v |= 1ULL << 12;
			*(volatile u64 *)(unsigned long)(W + 0x10) = v;

						/* Hint capture (silent, one shot per class): the
						 * FINAL quad at the join point — the
						 * program-order seat of the last writer. */
			slot = iph[9] == 6 ? 0 : (iph[9] == 17 ? 1 : 2);
			if (!atomic_long_read(&x_hint_taken[slot])) {
				atomic_long_set(&x_hint[slot], (long)v);
				x_hint_b37[slot] = *(u8 *)(unsigned long)(W + 37);
				atomic_long_set(&x_hint_taken[slot], 1);
			}
		} else {
						/* Non-IPv4: clear kind[42:38] of W+0x10 on EVERY
						 * send.  WQEs are recycled FPA buffers, so
						 * without this a frame carries the PREVIOUS
						 * user's kind (e.g. IPv4 kind=8 on an
						 * ARP). */
			u64 v = *(volatile u64 *)(unsigned long)(W + 0x10);

			v &= ~(0x1fULL << 38);
			*(volatile u64 *)(unsigned long)(W + 0x10) = v;
			if (!atomic_long_read(&x_hint_taken[3])) {	/* slot 3 capture */
				atomic_long_set(&x_hint[3], (long)v);
				atomic_long_set(&x_hint_taken[3], 1);
			}
		}

		dev->stats.tx_packets++;
		dev->stats.tx_bytes += skb->len;
		consume_skb(skb);

				/* ── POW ADDWQ tag-op (did 0x66 = TAG6) ─────────────────────
			 * Gate: octeon_feature_map[4] bit5 = OCTEON_FEATURE_PKI, bit0 =
			 * CN78XX_WQE; both set for CN73XX ⇒ the PKI==0 branch does NOT
			 * fire and the LIVE arm is the one below.  The "0xc0-group"
			 * doorbell is the PKI==0 island: shipping it live gets every
			 * work-add rejected by the SSO (CVMX_SSO_ERR2 prints from the
			 * app's error handler, zero wire output, yet TX stats climb —
			 * the island even clears the W1 single-seg marker at [47:44]
			 * which the LIVE arm KEEPS).
			 *
			 * Live arm:
			 *   the iflink byte (dev+0x70c = struct net_device iflink, the
			 *   int immediately after ifindex; kernel-registered default =
			 *   ifindex)
			 *   grp10: the vendor CINS is DESTRUCTIVE: (iflink & 3) << 8,
			 *   and iflink enters as a BYTE load ⇒ bits[9:8] are always 0
			 *   ⇒ grp10 = 0x18 CONSTANT (xgrp {node[9:8], group[7:3],
			 *   qos[2:0]} = GROUP 3 qos 0, node 0).  If wire silence ever
			 *   persists with everything else pinned, the group question
			 *   goes to the runtime knob sweep (pow_grp_override), not to
			 *   counters.
			 *   addr[39:36] = iflink & 0xf  (node nibble — same iflink
			 *   byte; single-node card ⇒ 0..f harmless)
			 * NO [47:44] clear on this arm (marker survives).
			 */
		nb = *(volatile u8 *)((char *)dev + VSWO(0x70c));
		if (pow_grp_override >= 0) {	/* EXPERIMENT KNOB: grp10
						 * sweep, runtime via
						 * /sys/module/ovs_octeon3_ethernet/
						 * parameters — no reload
						 * needed. */
			s3 = (u64)pow_grp_override & 0x3ff;
		} else {
						/* literal vendor form: 0x18 constant (see the CINS note above). */
			s3 = 0x18;
		}
		*(volatile u32 *)(unsigned long)(W + 0xc) = 0;
				/* Do not "fix" [43:34]: grp10 = 0x18 is what the app accepts
				 * (measured: full ping legs at 0 % loss with this
				 * value).  An apparent delta between stacks was an
				 * INTERMEDIATE value sampled before this last writer
				 * — final-value comparisons must sit at or after the
				 * LAST writer. */
		v = *(volatile u64 *)(unsigned long)(W + 8);
		v &= ~(0x3ffULL << 34);
		v |= (s3 & 0x3ff) << 34;
		v &= ~(3ULL << 32);
		v |= 2ULL << 32;
		*(volatile u64 *)(unsigned long)(W + 8) = v;
		asm volatile("syncw");
		{
			u64 val = 33ULL << 46;

						/* PA[41:0] inserted RAW (cross-check: the
						 * run-proven RPC doorbell value carries raw
						 * PA in [41:0]).  The brief ~PA variant
						 * correlated with the send-verb-window death
						 * class — do not retry.  grp10 goes at
						 * bits[61:52], node at bits[39:36]. */
			val |= x_pa(W) & 0x3ffffffffffULL;
			val |= (s3 & 0x3ff) << 52;
			node = 0x8001660000000000ULL |
			       ((u64)(nb & 0xf) << 36);			/* The executive SEGCTL region-3 view of
						 * this target (0xff9966...) OOPSes
						 * any Linux kernel — region 3 is
						 * unmapped from Linux.  The
						 * Linux-native form is
						 * CVMX_IO_SEG = XKPHYS (see
						 * cvmx_pow_work_submit():
						 * mem_region = CVMX_IO_SEG):
						 * 0x8001660000000000|node<<36
						 * (is_io@48 did=0x66 node@[39:36],
						 * PA 0x166000000000 = POW block).
						 * Run-proven: RPC ADDWQs on this
						 * base complete into the app. */
			if (pow_base_force)
				node = 0x8001660000000000ULL;
			{
				static int w_db_n;

				atomic_long_inc(&x_pow_db);
				if (verbose && ++w_db_n <= 8) {
					volatile u64 *wq = (volatile u64 *)W;

					dbg_printk("DB POW pre addr=%#llx val=%#llx\n",
						   node, val);
					dbg_printk("WQE q0=%llx q1=%llx q2=%llx q3=%llx\n",
						   wq[0], wq[1], wq[2], wq[3]);
					dbg_printk("WQE c0=%llx c1=%llx cmd=%llx\n",
						   wq[0x10], wq[0x11],
						   *(volatile u64 *)(W + 0x88));
										/* Field probe: byte-exact reads of the
										 * contract fields, decimal.
										 * u16@8 = len+48; u8@4 =
										 * segcount; u8@0x11 bit0 =
										 * W1[45] pair of marker;
										 * u32@248 = first payload
										 * word (dst mac hi). */
					dbg_printk("WQF l=%u s=%u p=%#x f0=%u\n",
						   *(volatile u16 *)(W + 8) & 0xffff,
						   *(volatile u8 *)(W + 4) & 0xff,
						   *(volatile u32 *)(W + 248),
						   (unsigned)((wq[0] >> 24) & 1));
				}
								/* FULL-VERB dump: OWN counter (nesting
								 * inside the w_db_n<=8 cap would be
								 * dead-on-arrival: boot ARP/BPDU
								 * sends burn those slots).  Slot
								 * consumed only by IPv4
								 * (short-circuit order); arm `echo
								 * 2 > /sys/module/
								 * ovs_octeon3_ethernet/parameters/verbose`
								 * right before the measurement
								 * ping. */
				{
					static int w_full_n;
					volatile u64 *wq2 = (volatile u64 *)W;

										/* UNICAST gate — IGMP/multicast
										 * IPv4 verbs eat the capture
										 * cap before a measurement
										 * burst.  dst[0] is the top
										 * byte of the payload quad
										 * @W+0xF8; bit0 = group bit.
										 * ARP (0x0806) IS a live
										 * verb class on this stack
										 * (the card's own pings can
										 * sit on unresolved
										 * neighours): let ARP dump
										 * too (broadcast dst
										 * accepted), own cap 2. */
					if (verbose >= 2 &&
					    ((skb->protocol ==
					      (__force __be16)0x0806 &&
					      ++w_full_n <= 2) ||
					     (skb->protocol ==
					      (__force __be16)0x0800 &&
					      !((wq2[0xf8 / 8] >> 56) & 1) &&
					      ++w_full_n <= 6))) {
						int qi;
						static const int qoff[] = {
							0x00,0x08,0x10,0x18,0x20,0x28,0x30,0x38,
							0x40,0x48,0x50,0x58,0x60,0x68,0x70,0x78,
							0x80,0x88,0x90,0x98,0xf0,0xf8};

						dbg_printk("WD PA=%llx\n",
							   x_pa((u64)(char *)W));
						for (qi = 0; qi < 22; qi++)
							dbg_printk("WD %02x=%016llx\n",
								qoff[qi],
								wq2[qoff[qi] / 8]);
					}
				}
			}
			asm volatile("syncw");
			*(volatile u64 *)node = val;
						/* Diagnostic (not vendor behavior): bounded POW-ring trail. */
			{
				static int w_pow_n;

				if (verbose && ++w_pow_n <= 40)
					dbg_printk("W POW seg=%d len=%d grp10=%#llx nb=%x f4=%x addr=%#llx\n",
						   seg, len, s3 & 0x3ff, nb,
						   (unsigned int)octeon_feature_map[4],
						   node);
			}
		}
		return 0;	/* NETDEV_TX_OK */
	}

	/* ---- mgmt family bf8-1968 ---- */

	sdev = skb->dev;		/* the stats
					 * leg uses skb->dev, NOT the ndo
					 * parameter dev */

		/* Queue select: 0x81 → gcfg+0x18, 0x82 → gcfg+0x1c (pair);
	 * 0x80 → sel = gcfg+0xc, q0 = gcfg+4, q1 = gcfg+8: keep q0 but
	 * take sel whenever it equals either.  link_poll rotates gcfg+0xc
	 * between the two wire txqs (carrier.c). */
	if (lif == 0x81) {
		q = (s32)x_gcfg_w(0x18);
		pair = true;
	} else if (lif == 0x82) {
		q = (s32)x_gcfg_w(0x1c);
		pair = true;
	} else {
		s32 sel = (s32)x_gcfg_w(0xc), q0 = (s32)x_gcfg_w(4);
		s32 q1 = (s32)x_gcfg_w(8);

		pair = false;
		q = (sel == q0 || sel == q1) ? sel : q0;
	}

	base = cvmx_pko3_get_queue_base(q);
	if (q == -1 || base == -1) {
		printk("Invalud queue or port number\n");
		goto free_wqe;
	}

		/* hdr 0x88(pair)/0x90(mgmt0); extra8 0/8 — mgmt0
	 * reports 8 bytes MORE (the marker quad rides in the packet). */
	hdr = pair ? 0x88 : 0x90;
	extra8 = pair ? 0 : 8;
	len = skb->len;
	cap = fpa_packet_pool_size - hdr;

	{
		void *dst = (void *)(unsigned long)(W + hdr);

		seg = 1;
		if (cap < len) {
						/* Multi-chunk:
						 * first chunk fills WQE+hdr..pool with cap bytes;
						 * every continuation buffer carries its link quad
						 * at +0 and data at +8, chunk = min(pool-8, rem). */
			void *linkp = (char *)dst - extra8 - 8;
			int rem = len;

			chunk = cap;
			memcpy(dst, skb->data, chunk);
			rem -= chunk;
			while (rem) {
				u64 np = x_wqe_pop();

				if (!np) {
										/* Vendor failure leg:
										 * printk; segcount → WQE+4;
										 * segdesc =
										 * pa(dst-extra8)|(cap+extra8)<<48;
										 * free FIRST WQE only — the
										 * chained buffers are
										 * orphaned by the vendor
										 * itself: transcribed, not
										 * "fixed". */
					printk("%s : FPA3 alloc failure\n",
					       "cvm_ovs_prep_wqe_for_pko_send");
					*(u8 *)(unsigned long)(W + 4) =
						(u8)seg;
					*(u64 *)(unsigned long)(W + 0x18) =
						x_pa((u64)((char *)dst -
							   extra8)) |
						((u64)(cap + extra8) << 48);
					goto free_wqe;
				}
				seg++;
				{
					void *ndst = (void *)(np + XMIT_SKEW + 8);

					chunk = fpa_packet_pool_size - 8;
					if (chunk > rem)
						chunk = rem;
					*(u64 *)(unsigned long)(u64)linkp =
						x_pa(np + XMIT_SKEW + 8) |
						((u64)chunk << 48);
					linkp = (void *)(np + XMIT_SKEW);
					memcpy(ndst, skb->data + (len - rem),
					       chunk);
					rem -= chunk;
				}
			}
		} else {
			memcpy(dst, skb->data, (u32)len);
		}

				/* Post-copy common block. */
		if (octeon_feature_map[4] & 1)
			*(u8 *)(unsigned long)(W + 4) = (u8)seg;
		else
			*(u8 *)(unsigned long)(W + 0x10) = (u8)seg;	/* dead legacy arm */

		if (octeon_feature_map[4] & 1)
						/* pa starts at the first SENT byte (mgmt0: the
						 * marker at +0x88; pair: data at +0x88) */
			*(u64 *)(unsigned long)(W + 0x18) =
				x_pa((u64)((char *)dst - extra8)) |
				((u64)(len + extra8) << 48);

		*(volatile u16 *)(unsigned long)(W + 8) =
			(u16)(len + extra8);

		if (!pair)
						/* pair-flag skips this; 129<<53 */
			*(volatile u64 *)(unsigned long)((u64)dst - 8) =
				0x1020000000000000ULL;

				/* LMT send — lock note in the header.  Black box: stamp the
				 * window so a parked core is identifiable AFTER it stops
				 * printing (plain volatile stores, no prints, no CSRs).
				 *
				 * WAITER DIAGNOSTIC (armed only when `census` is on, so a
				 * silent leg keeps the plain spin_lock_irqsave): the per-CPU
				 * heartbeat cannot see a convoy — a core spinning here has
				 * interrupts off, so its own heartbeat stops and NOTHING
				 * prints, which is exactly the failure symptom (total
				 * silence).  So the waiter diagnoses itself: after 200 ms of
				 * waiting it reports who owns the window, then keeps
				 * waiting.  Semantics preserved (a tryloop is the same
				 * lock); the print fires only on an already-dead card, and
				 * this chip's console is polled, so it escapes an IRQs-off
				 * context. */
		armed = lmt_lock;	/* LATCHED: a flip between acquire and
					 * release must never pair spin_lock with
					 * a skipped unlock (or vice versa). */

		if (!armed) {
						/* PARITY ARM — the vendor's form: NO cross-core lock.
						 * preempt_disable is the same-core half only
						 * (load-bearing under PREEMPT=y: a preemption
						 * between the quad stores and the doorbell
						 * would let the next task on THIS core
						 * clobber line 2).  What this arm removes is
						 * precisely the cross-core serialization the
						 * header questions — nothing else. */
			preempt_disable();
			lmt_note_enter();
		} else if (census) {
			unsigned long t0 = jiffies;
			int spoke = 0;

			while (!spin_trylock_irqsave(&vsw_xmit_lmt_lock, flags)) {
				cpu_relax();
				if (!spoke && time_after(jiffies, t0 + HZ / 5)) {
					spoke = 1;
					atomic_long_inc(&x_lmt_waitstuck);
					cen_printf("LMT-WAIT me=%d own=%ld st=%ld age=%ums e=%ld s=%ld y=%ld\n",
						   smp_processor_id(),
						   (long)x_lmt_owner,
						   (long)x_lmt_stage,
						   (unsigned)jiffies_to_msecs(
							   jiffies - x_lmt_since),
						   atomic_long_read(&x_lmt_enter),
						   atomic_long_read(&x_lmt_stored),
						   atomic_long_read(&x_lmt_synced));
				}
			}
		} else {
			spin_lock_irqsave(&vsw_xmit_lmt_lock, flags);
		}
		atomic_long_inc(&x_lmt_enter);
		x_lmt_owner = smp_processor_id();
		x_lmt_since = jiffies;
		x_lmt_stage = 1;

		d0 = 0;
		d0 |= (u64)*(volatile u16 *)(unsigned long)(W + 8);
		d0 |= ((u64)(*(volatile u16 *)(unsigned long)W & 0xfff))
		      << 48;
				/* (EBase ^ 0x080d9500) & 0x00ffff38 — model-
				 * constant match CLEARS bit42 (every other model
				 * SETS it; EBase via mfc0). */
		if ((((u32)oct_ebase() ^ 0x080d9500u) & 0x00ffff38u) != 0)
			d0 |= 1ULL << 42;
		*(volatile u64 *)XMIT_S0 = d0;

		d1 = *(volatile u64 *)(unsigned long)(W + 0x18) &
		     0x3ffffffffffULL;
		d1 |= ((u64)(*(volatile u16 *)(unsigned long)(W + 0x18)))
		      << 48;
		{
			u8 sc = (octeon_feature_map[4] & 1) ?
				*(volatile u8 *)(unsigned long)(W + 4) :
				*(volatile u8 *)(unsigned long)(W + 0x10);

						/* seg<2 → 1 into [47:45] (=1<<45); seg>=2 → field 0 */
			if (sc < 2)
				d1 |= 1ULL << 45;
		}
		*(volatile u64 *)XMIT_S1 = d1;

		asm volatile("syncw");
		doorbell = 0x2001510000000000ULL |
			   ((((u64)base >> 10) & 0xfULL) << 36) |
			   (((u64)base & 0x3ffULL) << 16);
		*(volatile u64 *)XMIT_LMTD8 = doorbell;
		x_lmt_stage = 2;			/* store issued */
		atomic_long_inc(&x_lmt_stored);

		if (((doorbell >> 48) & 0xffULL) != 0) {
						/* rtnlen byte [55:48] — always 1 here: wait and read
						 * rtn quad0, success = bits[63:60]==0 */
			u64 rtn;

			x_lmt_stage = 3;		/* in synciobdma */
			asm volatile("synciobdma");
			x_lmt_stage = 4;		/* synced, read rtn */
			atomic_long_inc(&x_lmt_synced);
			rtn = *(volatile u64 *)XMIT_S0;
			if ((rtn >> 60) != 0) {
				atomic_long_inc(&x_lmt_rtnbad);
				x_lmt_stage = 0;
				x_lmt_owner = -1;
				if (armed)
					spin_unlock_irqrestore(&vsw_xmit_lmt_lock,
							       flags);
				else
					lmt_leave();
				printk("PKO enqueue failed\n");
				goto free_wqe;
			}
		}
		atomic_long_inc(&x_mgmt_db);
		x_lmt_stage = 0;
		x_lmt_owner = -1;
		if (armed)
			spin_unlock_irqrestore(&vsw_xmit_lmt_lock, flags);
		else
			lmt_leave();
	}

		/* stats via skb->dev, then consume.  The reference path
	 * returns OK on every path (never BUSY). */
	sdev->stats.tx_packets++;					/* +200 */
	sdev->stats.tx_bytes += skb->len;				/* +216 */
	consume_skb(skb);
	return 0;	/* NETDEV_TX_OK */

free_wqe:
	octeon_ovs_free_work((ulong *)W);
consume_ok:
	consume_skb(skb);
	return 0;	/* NETDEV_TX_OK */
}
