/* cvm_ovs_vsw_send_ifcfg: self-contained WQE sender for the interface
 * config RPC to the switch app (it does not call cvmcs_vsw_send_mesg_to_fp).
 * It shares the slot FPA read (gcfg+0x24 aura), the group=1 word1 stamp
 * and the CIU doorbell form with that function, and differs in:
 *   - W[0] carries the PKND pool/port quad (pool from gcfg+0x20,
 *     ifidx in bits[43:32]) that free_work reads back via (W[0]>>48)&0xfff;
 *   - W+12 (doorbell index) is the ifidx directly;
 *   - the word3 buffer-pointer stamp is unconditional (no model gate);
 *   - wait=1 allocates two response objects, waits on completion with
 *     NO timeout, PRINTS a nonzero FP rc without propagating it, frees
 *     both and returns 0.  Failure returns: -1 on length/first alloc,
 *     -12 on second alloc or WQE slot.
 */
undefined8 cvm_ovs_vsw_send_ifcfg(ulong param_1, undefined8 param_2,
				  void *param_3, size_t param_4, long param_5)
{
	u32 *g32 = (u32 *)oct_ovs_gcfg;
	void *resp = NULL;
	struct completion *cmpl = NULL;
	u64 aura, aura_csr, slot, v, node, grp2, s6, addr, door, x;
	u64 *W;
	u32 w12;

	if ((long)param_4 > 0x750) {
		printk("Cannot send more than %d bytes in ifcfg command \n",
		       0x750);
		return (undefined8)-1;
	}
	if (param_5) {
		resp = kmem_cache_alloc(VSW_KMALLOC_CACHE(0x28 / 8), 0xd0);
		if (!resp)
			return (undefined8)-1;
		cmpl = kmem_cache_alloc(VSW_KMALLOC_CACHE(0x28 / 8), 0xd0);
		if (!cmpl) {
			printk("cannot allocate mem for icmsg\n");
			kfree(resp);
			return (undefined8)-12;
		}
		memset(resp, 0, 4);
		*(u32 *)((char *)resp + 8) = ~0U;
		*(u32 *)((char *)resp + 12) = 0;
	}

	aura = ((u64)g32[0x24 / 4] << 32) | g32[0x28 / 4];
	aura_csr = 0x8001290000000000ULL |
		   (((aura >> 40) & 0x3ff) << 16) | (((aura >> 56) & 3) << 36);
	slot = *(u64 *)aura_csr;
	if (!slot)
		goto wqe_fail;
	W = (u64 *)(slot | 0x8000000000000000ULL);
	if (!W)
		goto wqe_fail;

	memset(W, 0, 128);
	W[0] = 0;
	W[2] = 0;

	if (octeon_feature_map[4] & 1) {
		node = (oct_cpunum() >> 7) & 3;
		W[1] = oct_ins(W[1], 1, 32, 2);
		*(u32 *)((char *)W + 12) = (u32)param_1;
		v = W[1];
		W[1] = oct_ins(v,
			       (node << 8) | ((v >> 34) & 7) | 0xc0, 34, 10);
		W[0] = ((*(u64 *)((char *)oct_ovs_gcfg + 0x20) >> 8) & 0x3ff)
		       << 48;
		/* 0x1a98 bbit0 -> 0x1cc8 (never: PKND set); fall-through: */
		W[0] = oct_ins(W[0], param_1 & 0xfff, 32, 12);
	} else {
		/* --- non-PKND legs: DEAD on this chip (the PKND feature is
		 * set), reconstructed structurally: group=1 @32,2; clear
		 * bits[36:34] (sso3-style, map0 bit1) or clear bit34;
		 * doorbell idx; clear the legacy "port" field and re-set
		 * it from ifidx. */
		if (octeon_feature_map[4] & 2) {	/* map[4] bit1, not map[0] */
			W[1] = oct_ins(W[1], 1, 32, 2);
			W[1] &= ~(7ULL << 34);
		} else {
			W[1] = oct_ins(W[1], 1, 32, 2);
			W[1] &= ~(1ULL << 34);
		}
		*(u32 *)((char *)W + 12) = (u32)param_1;
		if (octeon_feature_map[0] & 2) {
			W[1] &= ~(0x3fULL << 37);
		} else {
			W[1] &= ~(0xfULL << 35);
		}
		W[3] = oct_ins(W[3],
			(*(u64 *)((char *)oct_ovs_gcfg + 0x20) >> 8) & 0x3ff,
			56, 3);
		if (octeon_feature_map[0] & 2) {
			W[2] = oct_ins(W[2], param_1, 20, 12);
		} else {
			/* legacy 6-bit port field at word1 bits[47:42] */
			W[1] = oct_ins(W[1], param_1 & 0x3f, 42, 6);
		}
	}

	/* buffer-pointer stamp: __phys_addr(W+0x80) into word3 bits[41:0] */
	W[3] = oct_ins(W[3], __phys_addr((u64)W + 0x80), 0, 42);

	if (octeon_feature_map[4] & 1)
		*(u8 *)((char *)W + 4) = 1;
	else
		*(u8 *)((char *)W + 16) = 1;

	if (!param_5) {
		cvm_ovs_prepare_cmd((long)W, param_2, 0, 0, 0);
	} else {
		cvm_ovs_prepare_cmd((long)W, param_2, 0,
				    __phys_addr((u64)resp), 1);
	}
	memcpy((char *)W + 0xb0, param_3, param_4);
	*(u16 *)((char *)W + 8) = (u16)(param_4 + 0x30);

	if (param_5) {
		cmpl->done = 0;
		{
			static struct lock_class_key key;	/* .sbss */

			__init_swait_head(&cmpl->wait, &key);
		}
		*(void **)resp = cmpl;
	}

	/* CIU doorbell (0x1b34-0x1bac), identical form to send_mesg */
	w12 = *(u32 *)((char *)W + 12);
	if (octeon_feature_map[4] & 1) {
		v = W[1];
		grp2 = (v >> 32) & 3;
		node = (oct_cpunum() >> 7) & 3;
		s6 = ((node << 8) | (((v >> 34) & 0xff) >> 3)) & 0xffff;
		W[1] = oct_ins(v, s6, 34, 10);
		SYNC(4);
		door = 1ULL << 46;
		door |= (grp2 & 3) << 50;
		x = __phys_addr((u64)W);
		door = oct_ins(door, x, 0, 42);
		addr = ((u64)(long)0xffc000b3U) << 41;
		addr = oct_ins(addr, node, 36, 4);
		door = oct_ins(door, s6, 52, 10);
		addr = oct_ins(addr, w12, 4, 32);
		SYNC(4);
		*(u64 *)addr = door;
	}
	SYNC(4);
	if (!param_5)
		return 0;

	wait_for_completion(cmpl);
	if (*(u32 *)((char *)resp + 8) != 0)
		printk("Error: ifidx:%d cmd: %d\n",
		       (int)param_1, (int)param_2);
	kfree(resp);
	kfree(cmpl);
	return 0;

wqe_fail:
	printk("%s WQE alloc failed\n", "cvm_ovs_vsw_send_ifcfg");
	return (undefined8)-12;
}
