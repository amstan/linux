/* Module-global storage shared across the files of this driver: the
 * named .data/.bss variables plus aliases for the unnamed slots.
 * Every entry corresponds to a symbol-table entry or a relocation
 * record of the vendor module; none of it is invented. */
#ifndef _OCTEON3_ETH_GLOBALS_H
#define _OCTEON3_ETH_GLOBALS_H

#include <linux/slab.h>

/* Named .data/.bss globals, with the roles their users give them. */
u64 cvm_ovs_vsw_priv[0x418 / 8];	/* priv slots per interface index:
					 * [0]/[1] host PFs, [129]/[130] their
					 * mgmt peers — read in link_poll/stop */
struct kmem_cache *act_cache;			/* OVS action-cache slab */
undefined4 *oct_ovs_gcfg;			/* global config block */
struct workqueue_struct *cvm_ovs_vsw_poll_workqueue;	/* per-device poll wq */
int cvm_ovs_vsw_poll_workqueue_stopping;	/* poll wq shutdown flag */
int fpa_packet_pool_size;			/* packet pool block size */
int fpa_packet_pool;				/* packet pool number */
int fpa_wqe_pool;				/* WQE pool number */
LIST_HEAD(ovs_add_intf_list);			/* pending interface adds */
LIST_HEAD(ovs_del_intf_list);			/* pending interface deletes */
LIST_HEAD(ovs_mod_intf_list);			/* pending interface changes */
static int num_workers;				/* rx threads created */
/* TX-stats lock: zero init = unlocked.  6.11 made the raw irqsave
 * helpers take raw_spinlock_t; older kernels want spinlock_t.  Same
 * word, same semantics. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
raw_spinlock_t cvm_ovs_vsw_tx_stat_lock;
#else
spinlock_t cvm_ovs_vsw_tx_stat_lock;
#endif
/* ---- unnamed .bss slots: */
/* scratch in octeon_ovs_rx_work_handler */
u64 _DAT_001082c0;
/* scratch in cvm_ovs_interface_work_handler */
u64 _DAT_001082e0;
/* The CSR-window absolute used by init and deinit-common-hw:
 * (1<<48)|(15<<44)|0x27fc with the runtime node OR-ed in by the
 * caller; volatile because it is a CSR. */
#define _DAT_8001f000000027fc					\
	(*(volatile u64 *)0x8001f000000027fcULL)

/* Relocation-as-variable aliases: a load like
 * `ld a0,0(kmalloc_caches+8)` gets named after the nearest exported
 * symbol; each alias is annotated at its use site. */
#define _kmem_cache_alloc_node	(VSW_KMALLOC_CACHE(1))	/* kmalloc-96 */
#define _kmalloc_caches		(kmalloc_caches)

/* The DAT_xxx (single underscore) rodata pseudo-refs are replaced by
 * str_* names in the transcription; an unrewritten DAT_ does not
 * compile. */

#endif /* _OCTEON3_ETH_GLOBALS_H */
