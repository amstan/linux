/* RPC / datapath transport: octeon_ovs_free_work and
 * cvmcs_vsw_send_mesg_to_fp.
 *
 * Work-entry (WQE) layout seen by both functions — raw u64 words in the
 * FPA buffer:
 *   +0x00 word0: pool/port field; on wire claims ipd_port sits at
 *                bits[43:32] and send_mesg's aura handle at bits[59:48],
 *                the same field free_work's tail reads back
 *   +0x04 byte   seg/swap counter (free_work) / "PKND pass" stamp (send_mesg)
 *   +0x08 word1: grp field bits[33:32], sso3 fields bits[43:34],
 *                bits[47:46] = "already on swap list", len u16 at +0x8
 *   +0x0c u32    doorbell index (param_6[1])
 *   +0x10 word2  zeroed pre-send; byte+16 stamped 1 on the non-PKND pass
 *   +0x18 word3  buffer pointer: low 42 bits = phys(W+0x80);
 *                bit47 = "free the WQE" flag; bit15 gates the tail;
 *                non-PKND pass stamps bits[58:56]
 *   +0x80..      message payload area (the copy destination is W+0xb0)
 *
 * The FPA3 release primitive used by both: write the buffer PA to
 *   0x8001290000000000 | (aura & 0x3ff) << 16 | (aura >> 10) << 36.
 */

/* Model compares in the raw compiled form: read COP0 EBase and test
 * the model field.  Keeping them raw means this module decides
 * exactly as the vendor module does on any EBase. */
static inline int oct_model_m(u64 tmpl, u64 mask)
{
	return ((oct_ebase() ^ tmpl) & mask) == 0;
}

static inline int oct_model_field(u32 tmpl)	/* ext(x,8,0x10)==0 form */
{
	return (((oct_ebase() ^ tmpl) >> 8) & 0xffff) == 0;
}

/* dins semantics: insert f (masked to w bits) at lsb. */
static inline u64 oct_ins(u64 v, u64 f, int lsb, int w)
{
	u64 m = (w >= 64) ? ~0ULL : ((1ULL << w) - 1);

	return (v & ~(m << lsb)) | ((f & m) << lsb);
}

/* Hardware CPUNUM read (rdhwr $0); node = (cpunum >> 7) & 3. */
static inline u64 oct_cpunum(void)
{
	u64 v;

	__asm__ __volatile__("rdhwr %0, $0" : "=r"(v));
	return v;
}

#define OCT_KSEGX	0x8000000000000000ULL

/* octeon_ovs_free_work: frees the segment list behind a work entry and
 * then, when the word3 flag says so, the work entry itself.  The
 * free-list link lives at buffer PA - 8 (KSEGX view); the buffer freed
 * is the 128-byte-aligned PA, released via the FPA3 aura-head store.
 */
undefined8 octeon_ovs_free_work(ulong *param_1)
{
	u64 *w = param_1;
	u64 w3 = w[3];
	int free_it = (w3 >> 47) & 1;		/* BIT 47, not bit 59.  This flag
	 * gates freeing the WQE block into its return aura — the step
	 * that COMPLETES the SSO unit.  A unit whose block is never
	 * freed is re-delivered endlessly: tens of thousands of
	 * redeliveries of a single unit, mgmt-plane death. */
	u64 a0;
	long s7;

	if ((octeon_feature_map[4] & 1) == 0)
		goto tail;
	if (!oct_model_m(0x080d9500ULL, 0xff00ff38ULL))
		goto entry;
	if ((w[1] >> 46) & 3)
		goto entry;
	{
		u8 n = *(u8 *)((char *)w + 4);

		if (n >= 2) {
			u64 cur = w3;

			do {
				u64 *lnk = (u64 *)(OCT_KSEGX |
					((cur - 8) & 0x3ffffffffffULL));
				u64 v;

				memcpy(&v, lnk, 8);
				v = __swab64(v);
				memcpy(lnk, &v, 8);
				cur = v;
				n--;
			} while (n != 1);
		}
	}
	/* Set the word1 "swap-list" field to 1.  In the vendor binary
	 * this store is the DELAY SLOT of the branch above, so it runs
	 * on both legs. */
	w[1] = oct_ins(w[1], 1, 46, 2);
entry:
	a0 = w[3];
	s7 = *(u8 *)((char *)w + 4);	/* segment count */
	if (s7 == 0)
		goto tail;
	s7 -= 2;
	do {
		u16 pool;
		u64 pa, next, freed;

		if (octeon_feature_map[4] & 1)	/* PKND pool (0x1d8 lhu) */
			pool = (w[0] >> 48) & 0xfff;	/* bits[59:48], the
			 * tag's return aura: the vendor's lhu+andi pair
			 * reads the UPPER 16 bits of the quad on
			 * big-endian.  A (u16) cast of the quad reads
			 * the wrong end. */
		else
			pool = *(u8 *)((char *)w + 24) & 7;
		pa = a0 & 0x3ffffffffffULL;
		next = *(u64 *)(OCT_KSEGX |
				((pa - 8) & 0x3ffffffffffULL));
		freed = __phys_addr(OCT_KSEGX | (pa & ~0x7fULL));
		SYNC(4);
		*(u64 *)(0x8001290000000000ULL |
			 ((u64)(pool >> 10) << 36) |
			 ((u64)(pool & 0x3ff) << 16)) = freed;
		if (s7 == -1)
			goto tail;
		if (octeon_feature_map[4] & 1) {
			s7--;
			a0 = next;
		} else {
			a0 = next;
		}
	} while (1);

tail:
	/* If the "free WQE" flag (word3 bit47) is set, and PKND, and
	 * word3 bit15: release the work buffer itself into the aura
	 * named by word0 bits[59:48]. */
	if (!free_it)
		return 0;
	if ((octeon_feature_map[4] & 1) == 0)
		return 0;
	w3 = w[3];
	if ((w3 & (1ULL << 15)) == 0)
		return 0;
	{
		u64 phys = __phys_addr((u64)w);
		u64 pool = (w[0] >> 48) & 0xfff;

		SYNC(4);
		*(u64 *)(0x8001290000000000ULL |
			 ((pool >> 10) << 36) | ((pool & 0x3ff) << 16)) = phys;
	}
	return 0;
}

/* ---- RPC capture ring ---------------------------------------------------
 * Silent per-subcode capture of the sp->FP RPC stream: memcpy and
 * atomics only, output happens ONLY at /proc/octeon3-ethernet read.
 * The transport runs in process context (OVS offload clients) and in
 * work-queue context (dmac-filter messages) — never print from here.
 * Per class: one-shot message head, one-shot response head,
 * unbounded counter.  Subcodes: 2 flow  3 vport  4 dp  6 vport-stats
 * 8 int-route  9 ct-info  0xc fp-cmd  0xd dmac-filter  0x1f flush. */
#define RPC_CAP_MSG 0x400
#define RPC_CAP_RSP 0x100
struct rpc_cap {
	atomic_long_t taken;	/* msg head captured once */
	atomic_long_t rsp_taken;/* response (or timeout) recorded once */
	u32 len;		/* msg len as passed */
	u32 rlen;		/* actual response len */
	int rc;			/* transport rc; sentinel 0x7fffffff = pending */
	u8 head[RPC_CAP_MSG];
	u8 rhead[RPC_CAP_RSP];
};
struct rpc_cap x_rpc[32];
atomic_long_t x_rpc_n[32];

static inline void rpc_cap_entry(u64 sub, const void *msg, u64 len)
{
	u32 s = (u32)sub & 0x1f;
	struct rpc_cap *c = &x_rpc[s];

	atomic_long_inc(&x_rpc_n[s]);
	if (!atomic_long_read(&c->taken) && msg && len) {
		u32 n = len < RPC_CAP_MSG ? (u32)len : RPC_CAP_MSG;
		memcpy(c->head, msg, n);
		c->len = (u32)len;
		atomic_long_set(&c->taken, 1);
	}
}

/* ---- cvmcs_vsw_send_mesg_to_fp ------------------------------------------
 * (undefined8 subcode, void *msg, u64 len, void *resp, u32 *resp_len,
 *  int *grp)
 * Send one RPC to the switch app: a WQE slot, the CIU doorbell, and
 * for responses a completion with 10 x 500 ms of patience.  The aura
 * handle at oct_ovs_gcfg+0x24 is read as TWO u32s because it is
 * unaligned; +0x20 is an aligned u64.
 */
undefined4 cvmcs_vsw_send_mesg_to_fp(undefined8 param_1, void *param_2,
		ulong param_3, void *param_4, u32 *param_5, int *param_6)
{
	u32 *g32 = (u32 *)oct_ovs_gcfg;
	u64 aura, aura_csr, slot, v, node, addr, door;
	u64 *W;
	struct completion *cmpl = NULL;
	void *rbuf = NULL;
	u32 maxlen = 0;
	u32 w12;
	int rc;

	if ((u64)((long)fpa_packet_pool_size + 0xb0) < param_3) {
		printk(" %s : can't allocate enough memory\n",
		       "cvmcs_vsw_send_mesg_to_fp");
		return -1;
	}
	rpc_cap_entry(param_1, param_2, param_3);
	aura = ((u64)g32[0x24 / 4] << 32) | g32[0x28 / 4];
	aura_csr = 0x8001290000000000ULL |
		   (((aura >> 40) & 0x3ff) << 16) | (((aura >> 56) & 3) << 36);
	slot = *(u64 *)aura_csr;
	if (!slot)
		goto wqe_fail;
	W = (u64 *)(slot | OCT_KSEGX);
	if (!W)
		goto wqe_fail;

	if (param_4) {
		rbuf = __kmalloc((int)*param_5 + 0x10, 0x20);
		if (!rbuf)
			goto release_wqe_12;
		cmpl = kmem_cache_alloc(VSW_KMALLOC_CACHE(0x28 / 8), 0x20);
		if (!cmpl)
			goto icmsg_fail;
		memcpy((char *)W + 0xb0, param_2, param_3);
		maxlen = *param_5 & 0xfff;
		*(u32 *)((char *)rbuf + 12) = 0;
		*(u32 *)((char *)rbuf + 8) = ~0U;
	} else {
		memcpy((char *)W + 0xb0, param_2, param_3);
		maxlen = 0;
	}
	W[0] = 0;
	W[2] = 0;
	if (param_6) {
		if (octeon_feature_map[4] & 1) {
			W[1] = oct_ins(W[1], *param_6 & 3, 32, 2);
		} else if (octeon_feature_map[0] & 2) {
			W[1] = oct_ins(W[1], *param_6 & 3, 32, 2);
			W[1] &= ~(7ULL << 34);
		} else {
			W[1] = oct_ins(W[1], *param_6 & 3, 32, 2);
			W[1] &= ~(1ULL << 34);
		}
		*(u32 *)((char *)W + 12) = param_6[1];
	} else {
		if (octeon_feature_map[4] & 1) {
			W[1] = oct_ins(W[1], 2, 32, 2);
		} else if (octeon_feature_map[0] & 2) {
			W[1] = oct_ins(W[1], 2, 32, 2);
			W[1] &= ~(7ULL << 34);
		} else {
			W[1] = oct_ins(W[1], 2, 32, 2);
			W[1] &= ~(1ULL << 34);
		}
		*(u32 *)((char *)W + 12) = 0;
	}

	/* node/group stamp (0x580-0x5c8, non-PKND via 0x7e8/0x850->0x800) */
	if (octeon_feature_map[4] & 1) {
		v = W[1];
		node = (oct_cpunum() >> 7) & 3;
		v = oct_ins(v, (node << 8) | ((v >> 34) & 7) | 0xc0, 34, 10);
		W[1] = v;
		W[0] = oct_ins(W[0],
			(*(u64 *)((char *)oct_ovs_gcfg + 0x20) >> 8) & 0x3ff,
			48, 12);		/* bits[59:48], pairing with the
						 * free_work tail read.  Nothing consumes the
						 * value on an RPC WQE, but mirror it. */
	} else if (octeon_feature_map[0] & 2) {
		W[1] &= ~(0x3fULL << 37);
		W[3] = oct_ins(W[3],
			(*(u64 *)((char *)oct_ovs_gcfg + 0x20) >> 8) & 0x3ff,
			56, 3);
	} else {
		W[1] &= ~(0xfULL << 35);
		W[3] = oct_ins(W[3],
			(*(u64 *)((char *)oct_ovs_gcfg + 0x20) >> 8) & 0x3ff,
			56, 3);
	}

	/* Model gate: CN73xx stamps the buffer-pointer field
	 * word3 = phys(W+0x80), the WQE's own gather area, and the
	 * per-pass byte stamp. */
	if (oct_model_field(0x010d9508U) || oct_model_field(0x010d9700U)) {
		u64 pa = __phys_addr((u64)W + 0x80);

		W[3] = oct_ins(W[3], pa, 0, 42);
		if (octeon_feature_map[4] & 1)
			*(u8 *)((char *)W + 4) = 1;
		else
			*(u8 *)((char *)W + 16) = 1;
	}

	/* cvm_ovs_prepare_cmd (0x62c-0x654 / no-resp 0x82c-0x848) */
	if (param_4)
		cvm_ovs_prepare_cmd((long)W, param_1, 0,
				    __phys_addr((u64)rbuf), maxlen);
	else
		cvm_ovs_prepare_cmd((long)W, param_1, 0, 0, maxlen);

	*(u16 *)((char *)W + 8) = (u16)(param_3 + 0x30);

	if (param_4) {
		cmpl->done = 0;
		{
			static struct lock_class_key key;	/* .sbss */

			__init_swait_head(&cmpl->wait, &key);
		}
		*(void **)rbuf = cmpl;
	}

	/* doorbell (0x698-0x714) — PKND only */
	w12 = *(u32 *)((char *)W + 12);
	if (octeon_feature_map[4] & 1) {
		u64 grp2 = (W[1] >> 32) & 3;
		u64 s6;

		node = (oct_cpunum() >> 7) & 3;
		s6 = ((node << 8) | (((W[1] >> 34) & 0xff) >> 3)) & 0xffff;
		W[1] = oct_ins(W[1], s6, 34, 10);
		SYNC(4);
		door = 1ULL << 46;
		door |= (grp2 & 3) << 50;
		v = __phys_addr((u64)W);
		door = oct_ins(door, v, 0, 42);
		addr = ((u64)(long)0xffc000b3U) << 41;	/* = 0x8001660000000000:
					 * cached physical view of the CIU
					 * doorbell page */
		addr |= node << 36;
		door |= (s6 & 0x3ff) << 52;
		addr |= (u64)w12 << 4;
		{
			static int w_rpc_db;

			if (++w_rpc_db <= 4)
				diagprint("DB RPC pre addr=%#llx val=%#llx\n",
					addr, door);
			SYNC(4);
			*(u64 *)addr = door;
			if (w_rpc_db <= 4)
				diagprint("DB RPC post\n");
		}
	}
	SYNC(4);
	if (!param_4)
		return 0;

	/* response wait (0x724-0x75c): 10 tries × 500 ms */
	{
		unsigned long t = 0;
		int i = 10;

		do {
			i--;
			t = wait_for_completion_timeout(cmpl,
					msecs_to_jiffies(500));
		} while (t < 1 && i > 0);

		if (t == 0) {
			printk("Timeout in waiting for FP response for subcode %d\n",
			       (int)(unsigned int)param_1);
			rc = -62;
			{	/* record the timeout once */
				struct rpc_cap *c = &x_rpc[(u32)param_1 & 0x1f];
				if (!atomic_long_read(&c->rsp_taken)) {
					c->rc = -62;
					c->rlen = 0;
					atomic_long_set(&c->rsp_taken, 1);
				}
			}
		} else {
			{	/* one-shot response head */
				struct rpc_cap *c = &x_rpc[(u32)param_1 & 0x1f];
				if (!atomic_long_read(&c->rsp_taken)) {
					u32 rl = *(u32 *)((char *)rbuf + 12);
					c->rc = (int)*(u32 *)((char *)rbuf + 8);
					c->rlen = rl;
					memcpy(c->rhead, (char *)rbuf + 16,
					       rl < RPC_CAP_RSP ? rl : RPC_CAP_RSP);
					atomic_long_set(&c->rsp_taken, 1);
				}
			}
			memcpy(param_4, (char *)rbuf + 16,
			       *(u32 *)((char *)rbuf + 12));
			*param_5 = *(u32 *)((char *)rbuf + 12);
			rc = (int)*(u32 *)((char *)rbuf + 8);
		}
		kfree(rbuf);
		kfree(cmpl);
		return rc;
	}

wqe_fail:
	printk("WQE memory alloc failed\n");
	return -12;
release_wqe_12:
	SYNC(4);
	*(u64 *)aura_csr = __phys_addr((u64)W);
	return -12;
icmsg_fail:
	printk("cannot allocate mem for icmsg\n");
	SYNC(4);
	*(u64 *)aura_csr = __phys_addr((u64)W);
	kfree(rbuf);
	return -12;
}
