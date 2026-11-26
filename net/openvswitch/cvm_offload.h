/* SPDX-License-Identifier: GPL-2.0 */
/*
 * cvm_offload.h - offload hook surface for the Octeon III FP offload client.
 *
 * Pattern witness: the vendor openvswitch.ko (OVS 2.8.1 backport,
 * work/cn2360/reimpl/openvswitch.ko, md5 e6889b9e) exports plain
 * function-pointer variables "cvm_ovs_*_offload_hook" from its genl doit
 * handlers (ovs_dp_cmd_new/del, ovs_vport_cmd_new/del, ovs_flow_cmd_new/
 * del) and the vendor cvmcs-vsw-sp.ko writes its handlers into them
 * at init (re/decomp-cvmcs-vsw-sp.ko.c lines 83-88; wire grammar in
 * re/ovs-sp-rpc-grammar.md, RPC bytes witnessed live b259 boot #137).
 *
 * Differences from the vendor surface, both deliberate:
 *  - typed hooks instead of untyped pointer pairs (our client and this tree
 *    are built together; no netlink-ABI archaeology needed downstream);
 *  - called UNDER ovs_mutex, in process context (the client may sleep; the
 *    objects passed are guaranteed alive for the duration - the vendor
 *    called some sites post-unlock and raced).
 *
 * Return values are advisory: an offload failure must never fail the genl
 * operation - the software datapath stays authoritative (vendor parity:
 * sp's return was ignored at its call sites too).
 *
 * v1 scope is the lifecycle arms only: create/destroy for dp, vport and
 * flow, plus table flush. The vendor additionally hooks the get/set and
 * stats-fill arms (dp/vport/flow fill_info, do_execute_actions JSCRIPT
 * hash, gen_ct/int_route); those are deliberately NOT hooked here - see
 * Frontier #5 in AGENTS.md.
 *
 * Registration contract (client side): write the pointer to register, NULL
 * to unregister, and stay resident while registered (the twin's
 * pin-by-design law, ledger D9 - deinit while the FP app is resident
 * frees app-owned state).
 */
#ifndef _OVS_CVM_OFFLOAD_H
#define _OVS_CVM_OFFLOAD_H

#include <linux/atomic.h>
#include <linux/types.h>

struct datapath;
struct vport;
struct sw_flow;

/* create: name/dp_ifindex carry the new datapath's identity (mainline
 * struct datapath exposes neither to modules - ovs_dp_name() is unexported
 * - but the ovs_dp_cmd_new site holds both). destroy: pass NULL/0; the
 * the client keeps its own dp-registry from the create arm.
 */
typedef int (*cvm_ovs_dp_offload_fn)(struct datapath *dp, const char *name,
				     u32 dp_ifindex, bool create);
typedef int (*cvm_ovs_vport_offload_fn)(struct vport *vport, bool create);
typedef int (*cvm_ovs_flow_offload_fn)(struct datapath *dp,
				       struct sw_flow *flow, bool create);
typedef int (*cvm_ovs_flow_flush_offload_fn)(struct datapath *dp);

extern cvm_ovs_dp_offload_fn cvm_ovs_dp_offload_hook;
extern cvm_ovs_vport_offload_fn cvm_ovs_vport_offload_hook;
extern cvm_ovs_flow_offload_fn cvm_ovs_flow_offload_hook;
extern cvm_ovs_flow_flush_offload_fn cvm_ovs_flow_flush_offload_hook;

/* Call counters, one per hook event, for shim-side and shell observability
 * (cat through a debugger or the shim's /proc file).
 */
struct cvm_ovs_offload_counters {
	atomic64_t dp_new;
	atomic64_t dp_del;
	atomic64_t vport_new;
	atomic64_t vport_del;
	atomic64_t flow_new;
	atomic64_t flow_del;
	atomic64_t flow_flush;
};

extern struct cvm_ovs_offload_counters cvm_ovs_offload_counters;

#endif /* _OVS_CVM_OFFLOAD_H */
