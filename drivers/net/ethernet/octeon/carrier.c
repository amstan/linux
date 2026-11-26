/* Carrier / link state and device stop: link-info decoding, carrier
 * notes, MTU change, SSO interrupt enable/disable.
 *
 * Bit layouts (matching the vendor executive headers):
 *  - cvmx_helper_link_info: speed = bits[17:0], full_duplex = bit18,
 *    link_up = bit19.
 *  - the private area behind each netdev carries, at priv offsets:
 *    +0x78 cached link quad, +0x88 ifidx, +0x8a gmxport, +0x8d device
 *    type (2 = mgmt), +0x8e max mtu, +0x90 flags (bit2 =
 *    "host-facing"), +0x1a9/+0x1ab CIU3 interrupt indices, +0x1b4 SSO
 *    interrupt handle, +0x200 companion pointer.  VSWO() expresses
 *    these in netdev terms for both the 3.10 and current struct
 *    layouts.
 */
#include <linux/ratelimit.h>

/* raw u64 -> cvmx_helper_link_info_t (union passed as scalar in a1) */
static inline cvmx_helper_link_info_t u64_to_link_info(u64 v)
{
	cvmx_helper_link_info_t li;

	li.u64 = v;
	return li;
}

/* dext/extrs operand order is (lsb, width), matching the
 * cvmx_helper_link_info field layout. */
#define OCT_DEXT(v, lsb, w)	(((v) >> (lsb)) & ((1ULL << (w)) - 1))

/* EXTS semantics (sign-extended field extract), same operand order.
 * Used with (19,31) and (6,31) sites; arithmetic verified by hand. */
static inline long oct_exts(u64 v, int lsb, int w)
{
	return ((long)(v << (64 - lsb - w))) >> (64 - w);
}

/* set bit 4 of a u32 with the instruction the vendor module emits */
static inline u64 oct_cins32(u64 v)
{
	__asm__ __volatile__("cins32 %0, %1, 0x4, 0x1" : "=r"(v) : "r"(v));
	return v;
}

/* rate-limit state for the two carrier notes: 5 s window,
 * burst 10. */
static struct ratelimit_state rs_note_up = {
	.interval = 5 * HZ,
	.burst = 10,
};
static struct ratelimit_state rs_note_down = {
	.interval = 5 * HZ,
	.burst = 10,
};

/* ---- cvm_ovs_prepare_cmd ---- */
void cvm_ovs_prepare_cmd(long param_1, ulong param_2, ulong param_3,
			 undefined8 param_4, undefined8 param_5)
{
	memset((void *)(param_1 + 0x80), 0, 0x30);
	*(u64 *)(param_1 + 0xa8) = (u64)param_4;
	*(u64 *)(param_1 + 0xa0) = (u64)param_5;
	{
		u64 v = *(u64 *)(param_1 + 0x88);
		v &= ~(0xfULL << 60);  v |= 2ULL << 60;
		v &= ~(0x7fULL << 52); v |= (param_2 & 0x7f) << 52;
		v &= ~(0xfULL << 32);  v |= (param_3 & 0xf) << 32;
		*(u64 *)(param_1 + 0x88) = v;
	}
	/* feature probe: map[4] bit0 selects between bit63 and bit15
	 * of the response-word template. */
	if (octeon_feature_map[4] & 1)
		*(u64 *)(param_1 + 0x10) |= 1ULL << 63;
	else
		*(u64 *)(param_1 + 0x10) |= 1ULL << 15;
}

/* ---- oct_ovs_get_settings ---- */
undefined8 oct_ovs_get_settings(char *param_1, long param_2)
{
	u64 link;
	u16 speed = 0;

	if (strncmp(param_1, "eth", 3) != 0)
		return 0;
	link = LI2U64(cvmx_helper_link_get(*(u16 *)(param_1 + VSWO(0x70a))));
	if (link & (1ULL << 19))
		speed = link & 0xffff;
	*(u16 *)(param_2 + 12) = speed;
	*(u8  *)(param_2 + 14) = (u8)OCT_DEXT(link, 18, 1);
	return 0;
}

/* ---- cvm_ovs_is_bgx_pkt ---- */
bool cvm_ovs_is_bgx_pkt(ulong *param_1)
{
	u64 x;

	if (OCT_DEXT(oct_ebase(), 8, 16) != 0xd97 /* OCTEON_MODEL_CN73XX */)
		return false;
	if ((octeon_feature_map[4] & 1) == 0) {
		if (octeon_feature_map[0] & 2)
			x = OCT_DEXT(param_1[2], 20, 12);
		else
			x = OCT_DEXT(param_1[1], 42, 6);
		return (u64)(int)cvmx_helper_get_interface_num((int)x) < 3;
	}
	x = OCT_DEXT(param_1[0], 32, 12);
	if (x & 0x800)
		x &= 0xff0;
	x |= (param_1[0] >> 46) & 0x3000;
	return (u64)(int)cvmx_helper_get_interface_num((int)x) < 3;
}

/* ---- cvm_ovs_vsw_note_carrier ---- */
void cvm_ovs_vsw_note_carrier(long *param_1, ulong param_2)
{
	struct net_device *dev = (struct net_device *)*param_1;
	const char *name = (dev->reg_state == NETREG_REGISTERED) ?
			   dev->name : "(unregistered net_device)";
	/* the vendor print names the netdev only once it is
	 * registered; before that it prints a fixed string. */

	if ((param_2 & (1ULL << 19)) == 0) {
		if (___ratelimit(&rs_note_down, "cvm_ovs_vsw_note_carrier"))
			printk("\0015%s: Link down\n", name);
		return;
	}
	if (___ratelimit(&rs_note_up, "cvm_ovs_vsw_note_carrier"))
		printk("\0015%s: %u Mbps %s duplex, port %d\n",
		       name,
		       (u32)param_2 & 0x3ffff,
		       OCT_DEXT(param_2, 18, 1) ? "Full" : "Half",
		       *(u16 *)((char *)param_1 + 0x8a));
}

/* ---- cvm_ovs_vsw_set_carrier ---- */
void cvm_ovs_vsw_set_carrier(long *param_1, long param_2)
{
	struct net_device *dev = (struct net_device *)*param_1;

	cvm_ovs_vsw_note_carrier(param_1, (ulong)param_2);
	if ((param_2 & (1ULL << 19)) == 0) {
		if (!test_bit(__LINK_STATE_NOCARRIER, &dev->state))
			netif_carrier_off(dev);
	} else {
		if (test_bit(__LINK_STATE_NOCARRIER, &dev->state))
			netif_carrier_on(dev);
	}
}

/* ---- cvm_ovs_vsw_link_poll ---- */
void cvm_ovs_vsw_link_poll(long param_1)
{
	/* gmxport 0 = a device that never got a real port bound
	 * to it.  Unlike the vendor module, which leaves the poll
	 * pointer NULL for those, we arm the poll timer for every
	 * device; link_autoconf(0) on a live BGX port is
	 * destructive, so this mirror returns early.  Removing
	 * this guard requires mirroring the vendor arm-selection
	 * first. */
	if (*(u16 *)(param_1 + VSWO(0x70a)) == 0)
		return;
	long link = LI2U64(cvmx_helper_link_autoconf(*(u16 *)(param_1 + VSWO(0x70a))));
	u32 ifidx;
	u64 *p0, *peer;
	u64 quad;

	/* 1) own interface edge */
	if (*(u64 *)(param_1 + VSWO(0x6f8)) != (u64)link) {
		*(u64 *)(param_1 + VSWO(0x6f8)) = (u64)link;
		cvm_ovs_vsw_set_carrier((long *)(param_1 + VSWO(0x680)), link);
	}

	/* 2) txq active select.  oct_ovs_gcfg is a u32 array:
	 *    [+4]=txqA [+8]=txqB [+0xc]=active [+0x10]/[+0x14]=port gates.
	 *    Gate test = (int)gcfg_word != 0 AND the sign-extended
	 *    link-quad test EXTS(quad@+0x78,19,31) != 0, on priv
	 *    slot [0] (else on its +0x200 companion). */
	{
		u32 *gcfg = (u32 *)oct_ovs_gcfg;

		p0 = (u64 *)cvm_ovs_vsw_priv[0];
		if (!p0) {
			/* Null guard (deviation: the vendor module
			 * dereferences priv[0] here; its serial one-device
			 * at a time alloc order guarantees it is set before
			 * any poll arms).  Our interface-config driven alloc
			 * can arm a second device poll before the first
			 * device private data is stored, and a watchdog
			 * poll must never oops.  In that window the peer
			 * slots are empty anyway, so skipping one cycle
			 * loses nothing. */
			return;
		}
		quad = p0 ? *(u64 *)((char *)p0 + 0x78) : 0;
		if (((int)gcfg[4] != 0) && oct_exts(quad, 19, 31)) {
			gcfg[3] = gcfg[1];
		} else {
			u64 *p2 = *(u64 **)((char *)p0 + 0x200);
			quad = p2 ? *(u64 *)((char *)p2 + 0x78) : 0;
			if (((int)gcfg[5] != 0) && oct_exts(quad, 19, 31)) {
				gcfg[3] = gcfg[2];
			}
		}
	}

	/* 3) mgmt-peer announce: peer slot [ifidx>>6 + 129] */
	ifidx = *(u16 *)(param_1 + VSWO(0x708));
	if ((ifidx >> 6) >= 2)
		return;
	peer = (u64 *)cvm_ovs_vsw_priv[(ifidx >> 6) + 129];
	if (!peer || !*peer)
		return;
	if (*(u64 *)((char *)peer + 0x78) == (u64)link)
		return;
	*(u64 *)((char *)peer + 0x78) = (u64)link;
	cvm_ovs_vsw_set_carrier((long *)peer, link);
}

/* ---- cvm_ovs_vsw_change_mtu ---------------------------------------
 * The ifcfg command for an MTU change is 10, not 5. */
long cvm_ovs_vsw_change_mtu(long param_1, int param_2)
{
	int old = ((struct net_device *)param_1)->mtu;
	int payload;
	long ret;

	if (old == param_2)
		return 0;
	if (param_2 < 68 ||
	    (int)(u16)*(u16 *)(param_1 + VSWO(0x70e)) < param_2) {
		if ((*(u32 *)(param_1 + VSWO(0x710)) & 4) == 0)
			return 0;
		netdev_err((void *)param_1,
			   "Invalid mtu size %d, valid range (%d, %d)\n",
			   param_2, 68, (int)*(u16 *)(param_1 + VSWO(0x70e)));
		return -22;
	}
	if (*(char *)(param_1 + VSWO(0x70d)) != 2) {
		if (*(u32 *)(param_1 + VSWO(0x710)) & 4) {
			netdev_info((void *)param_1,
				    "Changing MTU from %d to %d\n", old, param_2);
		}
		payload = param_2;
		ret = (long)cvm_ovs_vsw_send_ifcfg(*(u16 *)(param_1 + VSWO(0x708)),
						   10, &payload, 4, 0);
		if (ret)
			return ret;
	}
	((struct net_device *)param_1)->mtu = param_2;
	return 0;
}

/* ---- cvm_ovs_enable_interrupts --------------------------------------
 * Feature gate = octeon_feature_map[4] bit5 (CIU3).
 * param+0x18 is an open-coded big-endian arch_spinlock:
 * ticket at +0x18, serving at +0x1a.  The halfword bump
 * of +0x1a bracketed by the two syncw instructions IS the
 * unlock (release barrier). */
undefined8 cvm_ovs_enable_interrupts(long param_1)
{
	if (octeon_feature_map[4] & (1 << 5)) {
		const u64 base = ((((0xfffc000bULL << 16) | 0x3801ULL) << 29) | 0x500ULL);
		/* interrupt threshold: all three SSO_GRP_INT counters
		 * at 1 — fire when any pending count reaches one. */
		const u64 en   = 0x100010001ULL;
		u64 s = oct_cins32(*(u32 *)(param_1 + 0x1b4));

		_raw_spin_lock((void *)(param_1 + 0x18));
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1a9) << 16) + base | s) = en;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1ab) << 16) + base | s) = en;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1a9) << 16) + (base - 256) | s) = 2;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1ab) << 16) + (base - 256) | s) = 2;
	} else {
		const u64 base2 = ((0xff800167ULL << 40) | 0x80ULL);

		_raw_spin_lock((void *)(param_1 + 0x18));
		*(u64 *)((u64)(*(u16 *)(param_1 + 0x1a8) | 0x38) + base2) = 0x1001;
		*(u64 *)((long)(*(int *)(param_1 + 0x1a8) | 0x38) + base2) = 0x1001;
	}
	__asm__ volatile("syncw");
	*(u16 *)(param_1 + 0x1a) = *(u16 *)(param_1 + 0x1a) + 1;
	__asm__ volatile("syncw");
	return 0;
}

/* ---- cvm_ovs_disable_interrupts ---- */
undefined8 cvm_ovs_disable_interrupts(long param_1)
{
	if (octeon_feature_map[4] & (1 << 5)) {
		const u64 base = ((((0xfffc000bULL << 16) | 0x3801ULL) << 29) | 0x500ULL);
		u64 s = oct_cins32(*(u32 *)(param_1 + 0x1b4));

		_raw_spin_lock((void *)(param_1 + 0x18));
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1a9) << 16) + base | s) = 0;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1ab) << 16) + base | s) = 0;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1a9) << 16) + (base - 256) | s) = 2;
		*(u64 *)(((u64)*(u8 *)(param_1 + 0x1ab) << 16) + (base - 256) | s) = 2;
	} else {
		const u64 base2 = ((0xff800167ULL << 40) | 0x80ULL);

		_raw_spin_lock((void *)(param_1 + 0x18));
		*(u64 *)((u64)(*(u16 *)(param_1 + 0x1a8) | 0x38) + base2) = 0;
		*(u64 *)((long)(*(int *)(param_1 + 0x1a8) | 0x38) + base2) = 0;
	}
	__asm__ volatile("syncw");
	*(u16 *)(param_1 + 0x1a) = *(u16 *)(param_1 + 0x1a) + 1;
	__asm__ volatile("syncw");
	return 0;
}

/* ---- cvm_ovs_vsw_stop ---------------------------------------------
 * Returns 0, or -1 when the ifcfg-stop RPC fails. */
undefined8 cvm_ovs_vsw_stop(char *param_1)
{
	struct net_device *dev = (struct net_device *)param_1;
	int ret = 0;
	u16 ifidx;

	if (*(char *)(param_1 + VSWO(0x70d)) == 2) {
		if (!test_bit(__LINK_STATE_NOCARRIER, &dev->state))
			netif_carrier_off(dev);
		/* tail (0x3df8-0x3e5c): mgmt0 (ifidx==129) removes its dmac
		 * filter; eth / non-eth paths return at 0x3d5c/0x3d60 first
		 * (j-relocs 3e60/3ecc -> 0x3d60), so this block is exclusive. */
		/* mgmt0 (ifidx 129) removes its dmac filter on stop */
		if (*(u16 *)(param_1 + VSWO(0x708)) == 129) {
			char msg[16];

			msg[0] = 2;
			*(u32 *)(msg + 4) = ~0U;
			memcpy(msg + 8, (void *)*(u64 *)(param_1 + 0x278), 6);
			*(u64 *)(msg + 8) >>= 16;
			cvmcs_vsw_send_mesg_to_fp(13, msg, 16, 0, 0, 0);
		}
		return ret;
	}

	ifidx = *(u16 *)(param_1 + VSWO(0x708));
	if (strncmp(param_1, "eth", 3) == 0) {
		if (*(u64 *)(param_1 + VSWO(0x6f8)) != 0) {
			*(u64 *)(param_1 + VSWO(0x6f8)) = 0;
			cvmx_helper_link_set(*(u16 *)(param_1 + VSWO(0x70a)),
					     u64_to_link_info(0));
			cvm_ovs_vsw_note_carrier((long *)(param_1 + VSWO(0x680)), 0);
		}
		*(u64 *)(param_1 + VSWO(0x688)) = 0;
		ifidx = *(u16 *)(param_1 + VSWO(0x708));
		if (oct_exts((u64)ifidx, 6, 31) < 2) {
			u64 *peer = (u64 *)cvm_ovs_vsw_priv[oct_exts((u64)ifidx, 6, 31) + 129];
			if (peer && *peer) {
				*(u64 *)((char *)peer + 0x78) = 0;
				cvm_ovs_vsw_set_carrier((long *)peer, 0);
			}
		}
		ifidx = *(u16 *)(param_1 + VSWO(0x708));
	}

	/* shared ifcfg-stop send: payload 1 byte {0}; wait=1 only
	 * for eth devs (the vendor module calls strncmp a second
	 * time right here and feeds the test into the wait flag). */
	{
		char payload[1];
		long rc;

		payload[0] = 0;
		rc = cvm_ovs_vsw_send_ifcfg(ifidx, 7, payload, 1,
					    strncmp(param_1, "eth", 3) == 0);
		if (rc) {
			printk("%s : Setting link DOWN failed for dev %s\n",
			       "cvm_ovs_vsw_stop", param_1);
			return -1;
		}
	}
	return ret;
}
