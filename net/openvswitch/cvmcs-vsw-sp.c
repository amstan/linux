// SPDX-License-Identifier: GPL-2.0
/*
 * cvmcs-vsw-sp.c - offload the OVS datapath lifecycle to the
 * Octeon III FP application (the slow-path half of the vendor
 * design: SP installs flows, the FP application executes them).
 *
 * Binds the four hooks of cvm_offload.h, builds the RPC records the
 * vendor switch application parses, and ships them over the vswitch
 * driver's transport (cvmcs_vsw_send_mesg_to_fp, exported by
 * ovs-octeon3-ethernet.ko).
 *
 * Record grammar, mirrored from the application:
 *  - class 2  flow new(op 1)/del(op 2): 1000 B, resp 512 B (FP handle
 *    at resp+0x1f8, kept for observability).
 *  - class 3  vport new/del: 0x5a8 B, resp 0xe0; identity quad at
 *    +0x20.
 *  - class 4  dp new/del: 0x5a8 B, resp 0x38 (+0 = FP dp index).
 *  - class 1f flow flush: 1000 B, {0x1f, dp_ifindex}.
 * Key/mask travel in the cvm key layout at 0x1d0.  Live bridge
 * installs are empty-action (learn path): flows with actions or
 * tunnels return not-supported and the software datapath keeps them.
 */

#define pr_fmt(fmt) "cvmcs-vsw-sp: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/openvswitch.h>
#include <net/netlink.h>
#include <net/ip_tunnels.h>

#include "datapath.h"
#include "vport.h"
#include "flow.h"
#include "cvm_offload.h"

/* Transport: the vswitch driver's RPC client.
 * grp = int[2]: grp[0] & 3 -> W1 bits[33:32] (SSO group), grp[1] ->
 * W+12 (doorbell index).  Default {n, 0}.
 */
extern int cvmcs_vsw_send_mesg_to_fp(u64 subcode, void *msg, u64 len,
				     void *resp, u32 *resp_len, int *grp);

#define CVM_MSG_FLOW		2
#define CVM_MSG_VPORT		3
#define CVM_MSG_DP		4
#define CVM_MSG_FLUSH		0x1f

#define CVM_FLOW_MSG_LEN	1000
#define CVM_LIFE_MSG_LEN	0x5a8
#define CVM_FLOW_RESP_LEN	0x200
#define CVM_VPORT_RESP_LEN	0xe0
#define CVM_DP_RESP_LEN		0x38

/* The FP app indexes its attribute slots by the attr NUMBER of its
 * own (pre-6.12) uapi era, and cvm_life_attr uses the value as the
 * slot index directly.  The vport numbers survived the renumber
 * unchanged (TYPE=2, NAME=3, UPCALL_PID=5); the DP class moved
 * OVS_DP_ATTR_IFINDEX 2 -> 9 while the FP's DP-new handler still
 * reads slot 2, where an empty slot answers rc=1 and fails every
 * later vport and flow op.  Pass the FP-era number.
 */
#define CVM_DP_ATTR_IFINDEX_FP		2
#define CVM_KEY_LEN		0x1d0

/* cvm key field offsets, matching the application's key layout. */
#define CVMK_PHY	0x138	/* packed {prio u32, mark u32, in_port u16} */
#define CVMK_MAC_PROTO	0x142
#define CVMK_TUN_PROTO	0x143
#define CVMK_HASH	0x144
#define CVMK_RECIRC	0x148
#define CVMK_ETH_SRC	0x14c
#define CVMK_ETH_DST	0x152
#define CVMK_VLAN	0x158	/* {tpid, tci} */
#define CVMK_CVLAN	0x15c
#define CVMK_ETH_TYPE	0x160
#define CVMK_CT_STATE	0x162
#define CVMK_CT_OPROTO	0x163
#define CVMK_IP_PROTO	0x164
#define CVMK_IP_TOS	0x165
#define CVMK_IP_TTL	0x166
#define CVMK_IP_FRAG	0x167
#define CVMK_CT_ZONE	0x168
#define CVMK_TP_SRC	0x16a
#define CVMK_TP_DST	0x16c
#define CVMK_TP_FLAGS	0x16e
#define CVMK_L3		0x170	/* v4 src|v6 src[16]; v6 dst at +0x180 */
#define CVMK_ARP_SHA	0x178
#define CVMK_ARP_THA	0x17e

/* flow message tail */
#define CVMF_ACT_LEN	0x1d8
#define CVMF_ACT_PTR	0x1e0
#define CVMF_MASK_START	0x1ec	/* u16 pair: [start, end) significant bytes */
#define CVMF_MASK_KEY	0x1f0	/* mask in cvm key layout */
#define CVMF_STATS	0x3c8	/* flow-stats backlinks; unused, zero */
#define CVMF_HANDLE	0x1f8	/* response: FP flow handle */

static int trace;
module_param(trace, int, 0644);
MODULE_PARM_DESC(trace, "0 off, 1 log RPC outcomes, 2 + full message hex");

/* --- datapath registry -------------------------------------------------
 * Mainline struct datapath exposes no ifindex/name to modules, and the
 * vport/flow/flush arms need both. create arms add here (identity threaded
 * through the widened dp hook); lookups by datapath pointer.
 */
struct cvm_dp_entry {
	struct list_head node;
	struct datapath *dp;
	char name[IFNAMSIZ];
	u32 dp_ifindex;
	u32 fp_idx;		/* FP dp index from the class-4 response */
};

static LIST_HEAD(dp_registry);
static DEFINE_MUTEX(dp_registry_lock);

static struct cvm_dp_entry *cvm_dp_lookup(struct datapath *dp)
{
	struct cvm_dp_entry *e;

	list_for_each_entry(e, &dp_registry, node)
		if (e->dp == dp)
			return e;
	return NULL;
}

/* --- rpc counters -------------------------------------------------------- */
static atomic64_t rpc_ok[5], rpc_err[5];	/* index by class (2,3,4,0x1f->4) */
static u64 last_flow_handle;

static int cvm_class_slot(u64 cls)
{
	return cls == CVM_MSG_FLUSH ? 4 : (int)cls - 2;
}

/* --- key/mask translation ------------------------------------------------
 * Big-endian kernel on both eras: every put below is a raw store, exactly
 * what the vendor's memcpy of its sw_flow_key produced in the RPC bytes.
 */
static void cvm_put16(u8 *d, int off, u16 v) { memcpy(d + off, &v, 2); }
static void cvm_put32(u8 *d, int off, u32 v) { memcpy(d + off, &v, 4); }

static void cvm_fill_key(u8 *d, const struct sw_flow_key *k)
{
	memset(d, 0, CVM_KEY_LEN);
	memcpy(d + CVMK_PHY, &k->phy, 10);	/* packed prio/mark/in_port */
	d[CVMK_MAC_PROTO] = k->mac_proto;
	d[CVMK_TUN_PROTO] = k->tun_proto;
	cvm_put32(d, CVMK_HASH, k->ovs_flow_hash);
	cvm_put32(d, CVMK_RECIRC, k->recirc_id);
	memcpy(d + CVMK_ETH_SRC, k->eth.src, ETH_ALEN);
	memcpy(d + CVMK_ETH_DST, k->eth.dst, ETH_ALEN);
	memcpy(d + CVMK_VLAN, &k->eth.vlan, 4);
	memcpy(d + CVMK_CVLAN, &k->eth.cvlan, 4);
	cvm_put16(d, CVMK_ETH_TYPE, k->eth.type);
	d[CVMK_CT_STATE] = k->ct_state;
	d[CVMK_CT_OPROTO] = k->ct_orig_proto;
	d[CVMK_IP_PROTO] = k->ip.proto;
	d[CVMK_IP_TOS] = k->ip.tos;
	d[CVMK_IP_TTL] = k->ip.ttl;
	d[CVMK_IP_FRAG] = k->ip.frag;
	cvm_put16(d, CVMK_CT_ZONE, k->ct_zone);
	cvm_put16(d, CVMK_TP_SRC, k->tp.src);
	cvm_put16(d, CVMK_TP_DST, k->tp.dst);
	cvm_put16(d, CVMK_TP_FLAGS, k->tp.flags);

	switch (k->eth.type) {
	case htons(ETH_P_IP):
		cvm_put32(d, CVMK_L3, k->ipv4.addr.src);
		cvm_put32(d, CVMK_L3 + 4, k->ipv4.addr.dst);
		break;
	case htons(ETH_P_IPV6):
		memcpy(d + CVMK_L3, &k->ipv6.addr.src, 16);
		memcpy(d + 0x180, &k->ipv6.addr.dst, 16);
		break;
	case htons(ETH_P_ARP):
		cvm_put32(d, CVMK_L3, k->ipv4.addr.src);
		cvm_put32(d, CVMK_L3 + 4, k->ipv4.addr.dst);
		memcpy(d + CVMK_ARP_SHA, k->ipv4.arp.sha, ETH_ALEN);
		memcpy(d + CVMK_ARP_THA, k->ipv4.arp.tha, ETH_ALEN);
		break;
	}
	/* Tunnel fields (0x104..0x12b) stay zero: the 7.4 ip_tunnel_key
	 * layout differs from the vendor-era cvm layout, and the product
	 * bridge carries no tunnel ports, so tunnel flows stay in software.
	 */
}

/* Mask range the application expects at +0x1ec: span of
 * significant mask bytes, rounded out to 8.
 */
static void cvm_mask_range(const u8 *mask, u8 *msg)
{
	int first = -1, last = -1, i;

	for (i = 0; i < CVM_KEY_LEN; i++)
		if (mask[i]) {
			if (first < 0)
				first = i;
			last = i;
		}
	if (first < 0)
		return;
	cvm_put16(msg, CVMF_MASK_START, round_down(first, 8));
	cvm_put16(msg, CVMF_MASK_START + 2, round_up(last + 1, 8));
}

/* --- lifecycle message head (synthesized netlink snapshot) ---------------
 * The vendor relayed vswitchd's genl request bytes verbatim (nlh@8,
 * genl hdr@0x18, ovs_header@0x1c); this module has no genl_info at
 * the hook, so it rebuilds the same skeleton with its own seq.  The
 * FP parses the attributes and the identity quad; the session bytes
 * are placeholders.
 */
static atomic_t cvm_seq = ATOMIC_INIT(0);

static void cvm_life_head(u8 *m, u16 nl_type, u8 genl_cmd, u8 genl_ver,
			  u32 dp_ifindex)
{
	u32 seq = (u32)atomic_inc_return(&cvm_seq);
	u32 zero = 0;
	u16 flags;

	memcpy(m + 0, &seq, 4);
	memcpy(m + 4, &zero, 4);			/* seq, pid */
	cvm_put32(m, 8, 0x38);			/* nlmsg_len (synthetic) */
	cvm_put16(m, 8 + 4, nl_type);
	flags = 0x0009;				/* REQUEST|ACK */
	cvm_put16(m, 8 + 6, flags);
	memcpy(m + 8 + 8, &seq, 4);
	memcpy(m + 8 + 12, &zero, 4);
	m[0x18] = genl_cmd;				/* genlmsghdr */
	m[0x19] = genl_ver;
	cvm_put32(m, 0x1c, dp_ifindex);		/* ovs_header */
}

/* Attribute slots start at 0x28, stride 0x80, indexed by netlink
 * attr enum value.
 */
static void cvm_life_attr(u8 *m, u16 type, const void *data, u16 dlen)
{
	u8 *slot = m + 0x28 + (size_t)type * 0x80;

	cvm_put16(slot, 0, NLA_HDRLEN + dlen);
	cvm_put16(slot, 2, type);
	memcpy(slot + NLA_HDRLEN, data, dlen);
}

/* trace=2 dumps the exact bytes sent, for byte-by-byte
 * comparison against a reference capture.  Off by default.
 */
static void cvm_dump(const char *tag, const void *buf, size_t len)
{
	if (trace >= 2)
		print_hex_dump_bytes(tag, DUMP_PREFIX_OFFSET, buf, len);
}

/* --- class 4: datapath new/del ------------------------------------------- */
static int cvm_dp_offload(struct datapath *dp, const char *name,
			  u32 dp_ifindex, bool create)
{
	struct cvm_dp_entry *e, *dup;
	u8 *msg, resp[CVM_DP_RESP_LEN] = {};
	int grp[2] = { 2, 0 };
	u32 rlen = CVM_DP_RESP_LEN;
	int rc;

	/* Registry first: class-4 del must find the entry, and a duplicate
	 * create must not shadow the live identity.
	 */
	mutex_lock(&dp_registry_lock);
	dup = cvm_dp_lookup(dp);
	mutex_unlock(&dp_registry_lock);
	if (create) {
		if (dup)
			return -EEXIST;
		e = kzalloc_obj(*e);
		if (!e)
			return -ENOMEM;
		e->dp = dp;
		strscpy(e->name, name ? name : "", sizeof(e->name));
		e->dp_ifindex = dp_ifindex;
		mutex_lock(&dp_registry_lock);
		list_add(&e->node, &dp_registry);
		mutex_unlock(&dp_registry_lock);
	} else {
		if (!dup)
			return -ENOENT;
		e = dup;
		dp_ifindex = e->dp_ifindex;
	}

	msg = kzalloc(CVM_LIFE_MSG_LEN, GFP_KERNEL);
	if (!msg) {
		rc = -ENOMEM;
		goto out_reg;
	}
	/* ovs_header (+0x1c): DEL uses it as the identity key; CREATE
	 * carries 0 (a new dp has no ifindex yet, and its identity comes
	 * from the msg+0x20 quad below).
	 */
	cvm_life_head(msg, 0x13, create ? 1 : 2, 2, create ? 0 : dp_ifindex);
	/* Identity quad is a BE u64: as the vendor sends it
	 * carries the value in the LOW word (msg+0x24); the app's vport
	 * create() consumes exactly that word (param_1[9]).
	 */
	cvm_put32(msg, 0x20, 0);
	cvm_put32(msg, 0x24, dp_ifindex);
	if (create) {
		int nlen = strlen(e->name) + 1;
		u32 feats, zero = 0;

		cvm_life_attr(msg, OVS_DP_ATTR_NAME, e->name, nlen);
		feats = dp->user_features;
		cvm_life_attr(msg, OVS_DP_ATTR_USER_FEATURES, &feats, 4);
		/* Slot 2 in the FP's attr numbering == OVS_DP_ATTR_IFINDEX
		 * of the app-era uapi (6.12 moved it to 9).  Pass the FP-era
		 * number: with slot 2 empty the DP-new answers rc=1 and every
		 * later vport and flow op fails.  The attr only has to be
		 * present; the datapath identity rides in the msg+0x24 quad
		 * (set above).
		 */
		cvm_life_attr(msg, CVM_DP_ATTR_IFINDEX_FP, &zero, 4);
	}
	rc = cvmcs_vsw_send_mesg_to_fp(CVM_MSG_DP, msg, CVM_LIFE_MSG_LEN,
				       resp, &rlen, grp);
	cvm_dump("cvm-dp ", msg, CVM_LIFE_MSG_LEN);
	atomic64_inc(rc ? &rpc_err[cvm_class_slot(CVM_MSG_DP)]
			: &rpc_ok[cvm_class_slot(CVM_MSG_DP)]);
	if (!rc) {
		memcpy(&e->fp_idx, resp, 4);	/* FP dp index (vendor mirror) */
		if (trace)
			pr_info("dp %s ifindex=%u -> fp_idx=%u\n",
				create ? "new" : "del", dp_ifindex,
				e->fp_idx);
	} else if (trace) {
		pr_info("dp %s ifindex=%u rc=%d\n",
			create ? "new" : "del", dp_ifindex, rc);
	}
	kfree(msg);

out_reg:
	if (!create) {
		mutex_lock(&dp_registry_lock);
		list_del(&e->node);
		mutex_unlock(&dp_registry_lock);
		kfree(e);
	}
	return rc;
}

/* --- class 3: vport new/del ---------------------------------------------- */
static int cvm_vport_offload(struct vport *vport, bool create)
{
	struct cvm_dp_entry *e;
	u8 *msg;
	void *resp;
	int grp[2] = { 2, 0 };
	u32 rlen = CVM_VPORT_RESP_LEN;
	u32 ifindex, type;
	int rc;

	mutex_lock(&dp_registry_lock);
	e = cvm_dp_lookup(vport->dp);
	mutex_unlock(&dp_registry_lock);
	if (!e)
		return -ENOENT;		/* dp created before we were loaded */

	msg = kzalloc(CVM_LIFE_MSG_LEN, GFP_KERNEL);
	resp = kzalloc(CVM_VPORT_RESP_LEN, GFP_KERNEL);
	if (!msg || !resp) {
		rc = -ENOMEM;
		goto out;
	}
	cvm_life_head(msg, 0x14, create ? 1 : 2, 1, e->dp_ifindex);
	/* BE u64 identity quad: value in the LOW word (compare the dp arm). */
	cvm_put32(msg, 0x20, 0);
	cvm_put32(msg, 0x24, vport->port_no);
	if (create) {
		int nlen = strlen(vport->dev->name) + 1;
		u32 upid;

		type = vport->ops->type;
		ifindex = vport->dev->ifindex;
		upid = task_tgid_vnr(current);	/* vswitchd == the caller */
		cvm_life_attr(msg, OVS_VPORT_ATTR_TYPE, &type, 4);
		cvm_life_attr(msg, OVS_VPORT_ATTR_NAME, vport->dev->name,
			      nlen);
		cvm_life_attr(msg, OVS_VPORT_ATTR_IFINDEX, &ifindex, 4);
		/* App's vport_cmd_new validates slots 2, 3 AND 5 non-empty
		 * (FUN_1003d000: else "GENL Info attributes validation
		 * failed"); slot 5 = UPCALL_PID and cmd_set copies it to
		 * record+0x4. Vendor sp relayed vswitchd's pid — under our
		 * hook (process ctx, ovs_mutex) current IS vswitchd.
		 */
		cvm_life_attr(msg, OVS_VPORT_ATTR_UPCALL_PID, &upid, 4);
	} else {
		/* vport_cmd_del (FUN_1003d158): by-port reads slot 1
		 * (PORT_NO), by-name slot 3; with BOTH empty it sets
		 * piVar6=NULL and then reads *piVar6 — a NULL deref INSIDE
		 * the FP app. Empty-attrs-on-del is only lawful for the dp
		 * class (W4 exemplar); vport del must carry PORT_NO.
		 */
		cvm_life_attr(msg, OVS_VPORT_ATTR_PORT_NO, &vport->port_no, 4);
		cvm_life_attr(msg, OVS_VPORT_ATTR_NAME, vport->dev->name,
			      strlen(vport->dev->name) + 1);
	}
	rc = cvmcs_vsw_send_mesg_to_fp(CVM_MSG_VPORT, msg, CVM_LIFE_MSG_LEN,
				       resp, &rlen, grp);
	cvm_dump("cvm-vp ", msg, CVM_LIFE_MSG_LEN);
	atomic64_inc(rc ? &rpc_err[cvm_class_slot(CVM_MSG_VPORT)]
			: &rpc_ok[cvm_class_slot(CVM_MSG_VPORT)]);
	if (trace)
		pr_info("vport %s %s dp=%s rc=%d\n",
			create ? "new" : "del", vport->dev->name, e->name, rc);
out:
	kfree(resp);
	kfree(msg);
	return rc;
}

/* --- actions relay: OUTPUT TLVs on an FPA laura-10 block -------------------
 * Grammar authority:
 *  - vendor SP cvm_genl_build_flow_req/copy_actions: memcpy the raw kernel
 *    NLA stream into a block popped from FPA LAURA 10, stamp __phys_addr at
 *    msg+0x1e0, len at msg+0x1d8; after the RPC push the block back.
 *  - pop/push primitive = LD/SD of the FPA3 DID-9 linked-list address
 *    (SP objdump 0x96c-0x9ac; the twin's WQE free is the same form on this
 *    chip, tainted-rpc.c:151 — exec cvmx_fpa3_store_addr: XKPHYS|io|did 0x29
 *    |node<<36|aura<<16 = 0x8001290000000000|node<<36|aura<<16).
 *  - FP consumes SYNCHRONOUSLY during flow-new: bind 0x10045db0 walks the
 *    TLVs and copies into its own flow arena (jal 0x10037ae0, 1024 B), so
 *    the block never outlives the RPC — mirror the vendor's free-after-send.
 *  - FP executor dispatch: idx1 OUTPUT = lw u32 port at TLV+4, vport lookup
 *    0x10031680 — the kernel's OUTPUT u32 (odp port number) rides VERBATIM,
 *    the same number space our vport-new RPCs registered.
 * v1 scope: a stream is relayed only if EVERY TLV is OUTPUT(nla_len==8) and
 * the total fits the 128 B pool-31 block; everything else stays in software
 * exactly as before (EOPNOTSUPP).
 */
#define VSW_ACTS_LAURA		10	/* blob-contract laura; twin reserves
					 * it at init (AURAX_POOL(10)=31) */
#define VSW_ACTS_BLOCK		128	/* pool-31 block size (blob init CSR) */
#define VSW_KSEGX		0x8000000000000000ULL

static atomic64_t acts_relay_ok, acts_relay_rej;

static inline u64 vsw_acts_csr(void)
{
	u64 v, node;

	__asm__ __volatile__("rdhwr %0, $0" : "=r"(v));	/* twin oct_cpunum() */
	node = (v >> 7) & 3;
	return 0x8001290000000000ULL | (node << 36) |
	       ((u64)VSW_ACTS_LAURA << 16);
}

/* OUTPUT-only? Returns relay byte count (0 = reject, leave in sw). */
static u32 vsw_actions_relay_len(const struct sw_flow_actions *acts)
{
	const struct nlattr *a;
	int rem, n = 0;

	if (!acts || !acts->actions_len || acts->actions_len > VSW_ACTS_BLOCK)
		return 0;
	for (a = (const struct nlattr *)acts->actions, rem = acts->actions_len;
	     rem >= NLA_HDRLEN; a = nla_next(a, &rem)) {
		if (a->nla_type != OVS_ACTION_ATTR_OUTPUT ||
		    a->nla_len != NLA_HDRLEN + sizeof(u32))
			return 0;	/* SET/SAMPLE/CT/... or malformed: sw */
		n++;
	}
	if (rem || !n)
		return 0;
	return acts->actions_len;
}

/* --- class 2: flow new/del ------------------------------------------------ */
static int cvm_flow_offload(struct datapath *dp, struct sw_flow *flow,
			    bool create)
{
	struct cvm_dp_entry *e;
	struct sw_flow_actions *acts;
	u8 *msg, resp[CVM_FLOW_RESP_LEN] = {};
	int grp[2] = { 0, 0 };
	u32 rlen = CVM_FLOW_RESP_LEN, alen = 0;
	u64 handle, act_pa = 0;
	void *act_va = NULL;
	int rc;

	acts = rcu_access_pointer(flow->sf_acts);
	if (flow->key.tun_proto || !flow->mask)
		return -EOPNOTSUPP;	/* never offloaded, symmetric del */
	if (create && acts && acts->actions_len) {
		alen = vsw_actions_relay_len(acts);
		if (!alen) {
			atomic64_inc(&acts_relay_rej);
			return -EOPNOTSUPP;	/* non-OUTPUT stream: software keeps it */
		}
	}

	mutex_lock(&dp_registry_lock);
	e = cvm_dp_lookup(dp);
	mutex_unlock(&dp_registry_lock);
	if (!e)
		return -ENOENT;

	msg = kzalloc(CVM_FLOW_MSG_LEN, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;
	msg[0] = create ? 1 : 2;		/* genl cmd rides as op byte */
	cvm_put32(msg, 4, e->dp_ifindex);
	cvm_fill_key(msg + 8, &flow->key);
	cvm_fill_key(msg + CVMF_MASK_KEY, &flow->mask->key);
	cvm_mask_range(msg + CVMF_MASK_KEY, msg);
	/* +0x3c8 stats backlinks zero - as verified on live installs.
	 * Actions stamp (SP objdump 0x9a8-0xc44, 0xd64):
	 *   +0x1d8 = u32 len   +0x1e0 = block XKPHYS VA (pa + (-1<<63)).
	 * Empty pool pops 0: SP prints and the flow stays in sw => -EOPNOTSUPP.
	 */
	if (alen) {
		u64 csr = vsw_acts_csr();
		u64 pa = *(volatile u64 *)csr;	/* FPA3 linked-list pop */

		if (!pa) {
			atomic64_inc(&acts_relay_rej);
			kfree(msg);
			return -EOPNOTSUPP;	/* pool empty: sw keeps it */
		}
		act_va = (void *)(pa | VSW_KSEGX);
		memcpy(act_va, acts->actions, alen);	/* raw NLA stream */
		cvm_put32(msg, CVMF_ACT_LEN, alen);
		*(u64 *)(msg + CVMF_ACT_PTR) = pa | VSW_KSEGX;
		act_pa = pa;
	}

	rc = cvmcs_vsw_send_mesg_to_fp(CVM_MSG_FLOW, msg, CVM_FLOW_MSG_LEN,
				       resp, &rlen, grp);
	cvm_dump("cvm-fl ", msg, CVM_FLOW_MSG_LEN);
	if (act_va) {
		/* FP bound (copied into its own arena) during the RPC: push the
		 * block back exactly as the SP release does (SYNC then write
		 * phys to the same linked-list address).
		 */
		if (!rc)
			atomic64_inc(&acts_relay_ok);
		wmb();				/* SP: SYNC(4)/syncw */
		*(volatile u64 *)vsw_acts_csr() = act_pa;
	}
	atomic64_inc(rc ? &rpc_err[cvm_class_slot(CVM_MSG_FLOW)]
			: &rpc_ok[cvm_class_slot(CVM_MSG_FLOW)]);
	if (!rc && create) {
		memcpy(&handle, resp + CVMF_HANDLE, 8);
		last_flow_handle = handle;
	}
	if (trace)
		pr_info("flow %s dp=%s rc=%d handle=%llu\n",
			create ? "new" : "del", e->name, rc, create ? last_flow_handle : 0ULL);
	kfree(msg);
	return rc;
}

/* --- class 1f: flow flush -------------------------------------------------- */
static int cvm_flow_flush_offload(struct datapath *dp)
{
	struct cvm_dp_entry *e;
	u8 *msg;
	void *resp;
	int grp[2] = { 2, 0 };
	u32 rlen = CVM_FLOW_RESP_LEN;
	int rc;

	mutex_lock(&dp_registry_lock);
	e = cvm_dp_lookup(dp);
	mutex_unlock(&dp_registry_lock);
	if (!e)
		return -ENOENT;

	msg = kzalloc(CVM_FLOW_MSG_LEN, GFP_KERNEL);
	resp = kzalloc(CVM_FLOW_RESP_LEN, GFP_KERNEL);
	if (!msg || !resp) {
		rc = -ENOMEM;
		goto out;
	}
	msg[0] = CVM_MSG_FLUSH;
	cvm_put32(msg, 4, e->dp_ifindex);
	rc = cvmcs_vsw_send_mesg_to_fp(CVM_MSG_FLUSH, msg, CVM_FLOW_MSG_LEN,
				       resp, &rlen, grp);
	cvm_dump("cvm-fs ", msg, CVM_FLOW_MSG_LEN);
	atomic64_inc(rc ? &rpc_err[cvm_class_slot(CVM_MSG_FLUSH)]
			: &rpc_ok[cvm_class_slot(CVM_MSG_FLUSH)]);
	if (trace)
		pr_info("flush dp=%s rc=%d\n", e->name, rc);
out:
	kfree(resp);
	kfree(msg);
	return rc;
}

/* --- /proc/ovs_offload ----------------------------------------------------- */
static int cvm_offload_show(struct seq_file *m, void *p)
{
	struct cvm_dp_entry *e;

	seq_printf(m, "rpc flow: ok=%lld err=%lld\n",
		   (long long)atomic64_read(&rpc_ok[0]),
		   (long long)atomic64_read(&rpc_err[0]));
	seq_printf(m, "rpc vport: ok=%lld err=%lld\n",
		   (long long)atomic64_read(&rpc_ok[1]),
		   (long long)atomic64_read(&rpc_err[1]));
	seq_printf(m, "rpc dp: ok=%lld err=%lld\n",
		   (long long)atomic64_read(&rpc_ok[2]),
		   (long long)atomic64_read(&rpc_err[2]));
	seq_printf(m, "rpc flush: ok=%lld err=%lld\n",
		   (long long)atomic64_read(&rpc_ok[4]),
		   (long long)atomic64_read(&rpc_err[4]));
	seq_printf(m, "acts: relayed=%lld rejected=%lld\n",
		   (long long)atomic64_read(&acts_relay_ok),
		   (long long)atomic64_read(&acts_relay_rej));
	seq_printf(m, "core: dp_new=%lld dp_del=%lld vp_new=%lld vp_del=%lld flow_new=%lld flow_del=%lld flush=%lld\n",
		   (long long)atomic64_read(&cvm_ovs_offload_counters.dp_new),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.dp_del),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.vport_new),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.vport_del),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.flow_new),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.flow_del),
		   (long long)atomic64_read(&cvm_ovs_offload_counters.flow_flush));
	seq_printf(m, "last_flow_handle=%llu\n", last_flow_handle);
	mutex_lock(&dp_registry_lock);
	list_for_each_entry(e, &dp_registry, node)
		seq_printf(m, "dp %s ifindex=%u fp_idx=%u\n",
			   e->name, e->dp_ifindex, e->fp_idx);
	mutex_unlock(&dp_registry_lock);
	return 0;
}

static int cvm_offload_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, cvm_offload_show, NULL);
}

static const struct proc_ops cvm_offload_pops = {
	.proc_open	= cvm_offload_proc_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

/* --- module lifecycle ------------------------------------------------------
 * Pin by design (twin law, ledger D9): hooks point into us while the FP
 * app is resident; an exit would leave dangling pointers the vendor
 * surface has no RCU against.
 */
static int __init cvm_offload_init(void)
{
	cvm_ovs_dp_offload_hook = cvm_dp_offload;
	cvm_ovs_vport_offload_hook = cvm_vport_offload;
	cvm_ovs_flow_offload_hook = cvm_flow_offload;
	cvm_ovs_flow_flush_offload_hook = cvm_flow_flush_offload;
	proc_create("ovs_offload", 0444, NULL, &cvm_offload_pops);
	if (!try_module_get(THIS_MODULE))
		return -ENODEV;
	return 0;
}

static void __exit cvm_offload_exit(void)
{
	/* unreachable while pinned */
}

module_init(cvm_offload_init);
module_exit(cvm_offload_exit);
MODULE_DESCRIPTION("OVS datapath slow-path offload (cvmcs-vsw-sp) for the Octeon III FP application");
MODULE_LICENSE("GPL");
