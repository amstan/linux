#ifndef _OVS_OCTEON3_ETH_COMPAT_H
#define _OVS_OCTEON3_ETH_COMPAT_H

/* Printing on the rx/attach paths parked core 0 in the synchronous
 * 115200 console until the chip watchdog reset the card, and the
 * vendor driver is silent here: silence is part of the behavior.
 * Flip DIAG=1 only for a deliberate debug boot. */
#define DIAG 0
#if DIAG
#define diagprint(...)	printk(__VA_ARGS__)
#else
static inline void diagprint(const char *fmt, ...)
{
}
#endif

/* Compatibility shim for the transcribed sources of this directory
 * (MIPS64 n64 big-endian): local types, kernel api guards, and the
 * net_device layout rebase.
 *
 * The transcription renders some Cavium instructions WRONG: e.g. the
 * bbit0 branch arrives as a getCopReg() call, silently losing
 * control flow.  setCopReg/getCopReg therefore ABORT THE BUILD; any
 * site that trips one must be re-derived from the instruction. */

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>

typedef u8  undefined1;
typedef u16 undefined2;
typedef u32 undefined4;
typedef u64 undefined8;
typedef u8  undefined;		/* bare "undefined" appears in signatures */
typedef u8  byte;
/* Jump-target type: a function returning long, so that
 * `(*(code *)(addr))(args)` compiles as the indirect call it is.
 * The type is intentionally prototype-less; 7.4 builds with
 * -Werror=strict-prototypes, so localize the waiver. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstrict-prototypes"
typedef long code();
#pragma GCC diagnostic pop

#include <linux/version.h>

/* MIPS removed __phys_addr; __virt_to_phys is the same VA->PA
 * translation.  Guarded by version so older kernels keep the native
 * function. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
#define __phys_addr(x)	__virt_to_phys((const void *)(unsigned long)(x))

/* alloc_workqueue() for the old lockdep-keyed allocator import.
 * The WQ_* flag bits are unchanged, so the flags value passes
 * through; only the lockdep arguments are dropped.  The name is a
 * symbol, not a format string, so it travels as "%s". */
#define __alloc_workqueue_key(fmt, flags, max_active, key, key_name, lk) \
	alloc_workqueue("%s", (flags), (max_active), (const char *)(fmt))

/* The code indexes kmalloc_caches with the flat 3.10 convention:
 * slot [i] = the 1<<i cache for i>=3, plus non-power-of-two specials
 * [1] = 96 B and [2] = 192 B.  Newer kernels use
 * kmalloc_caches[TYPE][IDX] with different bucket boundaries, so map
 * by OBJECT SIZE — copying the raw index would pick wrong caches. */
#define VSW_KMALLOC_CACHE(old_idx)					\
({									\
	static const int vsw_sz_[] = { 0, 96, 192, 8, 16, 32, 64,	\
		128, 256, 512, 1024, 2048, 4096, 8192 };		\
	int vsw_s_ = vsw_sz_[(old_idx)];				\
	int vsw_i_ = vsw_s_ <= 8 ? 3 : vsw_s_ <= 16 ? 4 :	\
		vsw_s_ <= 32 ? 5 : vsw_s_ <= 64 ? 6 :		\
		vsw_s_ <= 96 ? 7 : vsw_s_ <= 128 ? 8 :		\
		vsw_s_ <= 192 ? 9 : vsw_s_ <= 256 ? 10 :		\
		vsw_s_ <= 512 ? 11 : vsw_s_ <= 1024 ? 12 :		\
		vsw_s_ <= 2048 ? 13 : vsw_s_ <= 4096 ? 14 : 15;	\
	kmalloc_caches[KMALLOC_NORMAL][vsw_i_];			\
})

/* __kmalloc() disappeared into the allocator internals; kmalloc()
 * is the same size-resolved path. */
#define __kmalloc(size, flags)	kmalloc((size), (flags))

/* __init_swait_head() became __init_swait_queue_head() with the 5.x
 * lockdep work.  The name argument is lockdep cosmetics; the static
 * key carries the semantics and passes through. */
#define __init_swait_head(q, key)						\
	__init_swait_queue_head((q), "&cmpl->wait", (struct lock_class_key *)(key))

/* wait_queue_t was renamed wait_queue_entry_t; same struct.  Its
 * task_list member became entry (accessor below); the
 * self-initialized wait loop this serves needs entry to remain a
 * plain list_head, which it is. */
#define wait_queue_t		wait_queue_entry_t
#define VSW_WAIT_TLIST(wp)	(&(wp)->entry)

/* The interrupt-bank lock at priv+0x18 is the 3.10 ticket lock:
 * { next_ticket bits31:16, serving_now bits15:0 }, acquired by adding
 * 0x10000 and RELEASED by the transcribed raw u16 increment at
 * priv+0x1a.  A native qspinlock cannot live in that slot — the u16
 * store would never clear `locked`.  Emulate the matching acquire;
 * the transcribed stores stay the release, untouched. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
static inline void vsw_ticket_lock(volatile void *lock)
{
	volatile unsigned int *l = lock;
	unsigned int ticket, my;

	do {
		ticket = READ_ONCE(*l);
		my = ticket + 0x10000;		/* next_ticket += 1 */
	} while (cmpxchg((unsigned int *)l, ticket, my) != ticket);

	my = ticket >> 16;			/* our ticket issued */
	ticket &= 0xffff;			/* serving_now at that time */
	while (ticket != my) {
		cpu_relax();
		ticket = READ_ONCE(*(volatile u16 *)((char *)l + 2));
	}
	smp_mb();
}
/* Route the call sites' _raw_spin_lock to the ticket emulation above. */
#undef _raw_spin_lock
#define _raw_spin_lock(l)	vsw_ticket_lock(l)
#endif

/* The vendor registers the SSO rx-group POW waterline irq with
 * flags=0, which worked under the 3.10 level-style CIU3 ack.  Here
 * octeon_irq_ciu3_ack clears the raw latch ONLY for edge-flagged
 * irqs: a level request livelocks handle_edge_irq into a chip
 * watchdog reset.  Request RISING.  The handler is threaded, and
 * __setup_irq rejects a NULL primary handler without IRQF_ONESHOT;
 * ONESHOT also keeps the line masked until the handler body
 * completes, which is the old level-style semantics. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
#define VSW_POW_IRQ_FLAGS	(IRQF_TRIGGER_RISING | IRQF_ONESHOT)
#else
#define VSW_POW_IRQ_FLAGS	0
#endif

/* The vendor passes cpu=48 (a nonexistent cpu) to
 * queue_delayed_work_on at every poll-arm site.  The workqueue is
 * WQ_UNBOUND, so the argument only pins a timer; newer kernels
 * dereference that cpu's timer base and oops.  WORK_CPU_UNBOUND
 * keeps the observed behavior — one poll tick per second per device. */
#define VSW_POLL_CPU(c)		WORK_CPU_UNBOUND
#else
#define VSW_KMALLOC_CACHE(old_idx)	(kmalloc_caches[(old_idx)])
#define VSW_WAIT_TLIST(wp)		(&(wp)->task_list)
#define VSW_POLL_CPU(c)			(c)	/* pre-4.0: the raw cpu arg works */
#define VSW_POW_IRQ_FLAGS		0	/* pre-4.0: level-style ack */
#endif

/* Decompiler concat/split pseudo-ops: CONCAThi_lo(hi,lo), SUBmn(x) = field of x */
#define CONCAT11(a,b)	((u16)(((u8)(b)) | ((u16)((u8)(a)) << 8)))
#define CONCAT12(a,b)	((u32)(((u16)(b)) | ((u32)((u8)(a)) << 16)))
#define CONCAT13(a,b)	((u64)(((u32)(b)) | ((u64)((u8)(a)) << 32)))
#define CONCAT14(a,b)	((u64)(((u32)(b)) | ((u64)((u8)(a)) << 32))) /* hi 1 byte into upper: see note */
#define CONCAT22(a,b)	((u32)(((u16)(b)) | ((u32)((u16)(a)) << 16)))
#define CONCAT44(a,b)	((u64)(((u32)(b)) | ((u64)((u32)(a)) << 32)))
#define SUB41(x,n)	((u8)((x) >> ((n) * 8)))
#define SUB42(x,n)	((u16)((x) >> ((n) * 8)))
#define SUB43(x,n)	((u32)((x) >> ((n) * 8))) /* width-4 source, 3-byte take */
#define SUB81(x,n)	((u8)((x) >> ((n) * 8)))
#define SUB82(x,n)	((u16)((x) >> ((n) * 8)))
#define SUB84(x,n)	((u32)((x) >> ((n) * 8)))
#define SUB85(x,n)	((u64)((x) >> ((n) * 8)) & 0xffULL) /* single-byte take */

/* Hardware-register pseudo-variables for rdhwr reads on Octeon: in_HW_CPUNUM -> CPUNum, in_HW_RESIM30 -> CoreID
 * on cn73xx.  Model them as call results.  Note: Octeon's CPUNUM is
 * register $0, not $2 — reading $2 yields junk that corrupts the
 * node selection downstream. */
static inline u32 gh_get_hw_cpunum(void)
{
	u32 v;
	__asm__ __volatile__("rdhwr %0, $0" : "=r"(v));	/* CPUNUM */
	return v;
}
static inline u32 gh_get_hw_coreid(void)
{
	u32 v;
	__asm__ __volatile__("rdhwr %0, $9" : "=r"(v));
	return v;
}
/* The "undefined8 in_HW_CPUNUM;" locals: the transcription rewrites
 * those declarations to initializations: */
#define IN_HW_VARS
static inline u64 getHWRegister(u64 r) { /* rdhwr return-value pattern */
	u64 v;
	/* The pair (in_HW_x; getHWRegister(in_HW_x)) is the rdhwr
	 * result: identity over the already-read value. */
	return r;
}
static inline void setHWRegister(u64 v, u64 r) { (void)v; (void)r; }

/* Bad-render blockers: compile error until re-derived from the
 * instruction. */
#define setCopReg(p, v, r) BUILD_BUG()
#define getCopReg(p, r)    BUILD_BUG()

/* trap(n) = the MIPS `break` instruction (division guards and
 * explicit trap sites): emit the instruction itself. */
#define trap(n)		asm volatile("break " #n)

/* SYNC(n) = the Octeon syncw instruction. */
#define SYNC(m)		asm volatile("syncw")

/* PRId is the COP0 EBase read (mfc0 $15); the driver reads the model
 * number from bits[23:8].  The macro
 * must stay usable both as `PRId >> 8 & 0xffff` and as
 * `(long)(int)PRId ^ ...`. */
static inline u64 oct_ebase(void)
{
	u64 v;

	__asm__ __volatile__("mfc0 %0, $15, 0" : "=r"(v));
	return v;
}
#define PRId		(oct_ebase())

/* net_device layout rebase.  The per-device private area follows
 * struct net_device, and the transcribed offsets were written against
 * the 3.10 layout, where the priv base sits at dev + 0x680.  Compute
 * this build's priv base and rebind the raw offsets with VSWO(); on a
 * kernel whose priv base really is 0x680 it evaluates to the
 * identity.
 *
 * These constants appear ONLY with a netdev base (the init/open/
 * alloc_dev and link+mtu paths).  The POW priv struct
 * (0x18/0x1a/0x1a0..0x1b4), the add-intf entry object (0x10..0x28)
 * and priv-base accesses are layout-stable and deliberately are NOT
 * wrapped. */
#define VSW_PRIV_OFF	ALIGN(sizeof(struct net_device), NETDEV_ALIGN)
#define VSWO(off)	((off) - 0x680 + VSW_PRIV_OFF)

#endif /* _OVS_OCTEON3_ETH_COMPAT_H */
