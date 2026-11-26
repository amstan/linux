#ifndef _OCTEON3_ETH_INTERNAL_H
#define _OCTEON3_ETH_INTERNAL_H

#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/workqueue.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/timer.h>
#include <linux/of.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/wait.h>
#include <linux/kmod.h>
#include <linux/random.h>
#include <linux/completion.h>
/* swait lived in <linux/wait-simple.h> before 4.6 and in
 * <linux/swait.h> after; the compat shim maps the backend. */
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,6,0)
#include <linux/swait.h>
#else
#include <linux/wait-simple.h>
#endif
#include <linux/time.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/rtnetlink.h>
#include <linux/io.h>
/* irq_create_mapping is declared here; without the include the
 * implicit declaration would assume int and truncate the vnode
 * number on n64. */
#include <linux/irqdomain.h>
/* call_usermodehelper (the /etc/lio_ifcfg.sh hotplug) moved to
 * linux/umh.h in 5.13. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,13,0)
#include <linux/umh.h>
#endif
#include <linux/of.h>
#include "cvmx.h"
#include "cvmx-app-config.h"
#include "cvmx-bootmem.h"
#include "cvmx-fpa3.h"
#include "cvmx-helper.h"
#include "cvmx-helper-pki.h"
#include "cvmx-helper-pko3.h"
#include "cvmx-pko3.h"
#include "cvmx-pko3-queue.h"
#include "cvmx-pki.h"
#include "cvmx-pki-resources.h"
#include "octeon.h"

/* The timesync RPC compares WALL SECONDS only and hands
 * {sec,usec} to settimeofday.  These helpers preserve both
 * semantics (nsec = usec*1000) across the timeval removal. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
#include <linux/timekeeping.h>
#endif
static inline long long vsw_wallclock_sec(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
	struct timespec64 ts;

	ktime_get_real_ts64(&ts);
	return (long long)ts.tv_sec;
#else
	struct timeval tv;

	do_gettimeofday(&tv);
	return (long long)tv.tv_sec;
#endif
}

static inline void vsw_set_wallclock(u64 sec, u64 usec)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
	struct timespec64 ts = { .tv_sec = (time64_t)sec,
				 .tv_nsec = (long)(usec * 1000) };

	do_settimeofday64(&ts);
#else
	struct timeval tv = { .tv_sec = (long)sec, .tv_usec = (suseconds_t)usec };

	do_settimeofday(&tv);
#endif
}

/* Driver-internal prototypes; signatures are the ones the code
 * carries across files. */
void vsw_cleanup(void);
undefined8 vsw_init(void);
void cvm_oct_ovs_poll_port(long param_1);
void cvm_ovs_deinit_common_hw(int node);
undefined8 cvm_ovs_disable_interrupts(long param_1);
void cvm_ovs_dmac_filter_add(void *param_1,undefined4 param_2);
undefined8 cvm_ovs_enable_interrupts(long param_1);
undefined8 cvm_ovs_enable_worker_threads(long param_1);
undefined8 cvm_ovs_init_interrupts(long param_1);
void cvm_ovs_interface_work_handler(void);
bool cvm_ovs_is_bgx_pkt(ulong *param_1);
void cvm_ovs_prepare_cmd(long param_1,ulong param_2,ulong param_3,undefined8 param_4, undefined8 param_5);
undefined8 cvm_ovs_vsw_alloc_dev(long param_1);
long cvm_ovs_vsw_change_mtu(long param_1,int param_2);
undefined4 cvm_ovs_vsw_get_msglevel(long param_1);
long cvm_ovs_vsw_get_stats(long param_1);
undefined8 cvm_ovs_vsw_init(long param_1);
undefined8 cvm_ovs_vsw_ioctl(void);
void cvm_ovs_vsw_link_poll(long param_1);
void cvm_ovs_vsw_note_carrier(long *param_1,ulong param_2);
undefined8 cvm_ovs_vsw_open(char *param_1);
undefined8 cvm_ovs_vsw_send_ifcfg(ulong param_1,undefined8 param_2,void *param_3,size_t param_4,long param_5);
void cvm_ovs_vsw_set_carrier(long *param_1,long param_2);
void cvm_ovs_vsw_set_msglevel(long param_1,undefined4 param_2);
undefined8 cvm_ovs_vsw_stop(char *param_1);
undefined8 cvm_ovs_vsw_xmit(long param_1,long param_2);
undefined4 cvmcs_vsw_send_mesg_to_fp(undefined8 param_1,void *param_2,ulong param_3,void *param_4,uint *param_5,int *param_6);
void oct_ovs_get_drvinfo(undefined8 param_1,long param_2);
undefined8 oct_ovs_get_settings(char *param_1,long param_2);
void octeon3_ovs_free_rx_bufs(void);
undefined8 octeon_ovs_free_work(ulong *param_1);
undefined8 octeon_ovs_interrupt_handler(undefined8 param_1,long param_2);
void octeon_ovs_rx_work_handler(long param_1);

#endif
