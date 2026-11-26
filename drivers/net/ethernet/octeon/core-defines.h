/* Shared defines for the core sources: storage aliases for the
 * vendor module's unnamed statics, calling-convention helpers, and
 * the ops tables. */
#ifndef _OCTEON3_ETH_CORE_DEFINES_H
#define _OCTEON3_ETH_CORE_DEFINES_H

/* octeon_feature_map is a byte array and the code reads single
 * bytes from it: map[4] bit5 selects the CIU3 domain irq path,
 * map[4] bit0 the SSO group set.  A wider read on big-endian tests
 * the wrong bits and takes the legacy irq branch, so alias byte 4
 * as u8. */
extern uint8_t octeon_feature_map[];
#define DAT_0010811c	(*(u8  *)((u64)&octeon_feature_map[0] + 4))

/* Storage for the vendor module's unnamed .bss statics, addressed
 * through the DAT_* aliases below. */
static u64 vendor_statics[0x100 / 8] __attribute__((aligned(64)));
#define DAT_00107068	(*(u64 *)&vendor_statics[13])
#define DAT_00107070	(*(u64 *)&vendor_statics[14])
#define _DAT_00107078	(*(u64 *)&vendor_statics[15])
#define DAT_00107080	(*(u64 *)&vendor_statics[16])
#define DAT_001070a0	(*(u64 *)&vendor_statics[20])
#define DAT_001070a8	(*(u64 *)&vendor_statics[21])
/* Must stay a real struct delayed_work: the store pattern that looks
 * like raw slot writes is INIT_DELAYED_WORK() expansion.  A hand-cut
 * u64 slot pins wrong offsets and the poller never arms. */
static struct delayed_work interface_work;

/* fpa3 handles are 4-byte bitfield structs moved as packed register
 * values.  On this big-endian n64 build small structs pass
 * left-justified, so extracting from a raw register value is >>32. */
typedef union { cvmx_fpa3_pool_t p; u32 u; } fpa3_pool_u;
typedef union { cvmx_fpa3_gaura_t g; u32 u; } fpa3_gaura_u;
#define FPA3_G(raw)	(((fpa3_gaura_u){ .u = (u32)(raw) }).g)
#define FPA3_G_HI(raw)	(((fpa3_gaura_u){ .u = (u32)(((u64)(raw)) >> 32) }).g)
#define FPA3_P(raw)	(((fpa3_pool_u){ .u = (u32)(raw) }).p)
#define FPA3_RAW_P(expr)	((u64)(((fpa3_pool_u){ .p = (expr) }).u))
#define FPA3_RAW_G(expr)	((u64)(((fpa3_gaura_u){ .g = (expr) }).u))
/* link_get/autoconf return the cvmx_helper_link_info union */
#define LI2U64(expr)	((({ cvmx_helper_link_info_t _li = (expr); _li.u64; })))

/* The environment for the /etc/lio_ifcfg.sh hotplug call. */
static char *envp_88255[4] = {
	"HOME=/",
	"TERM=linux",
	"PATH=/sbin:/bin:/usr/sbin:/usr/bin",
	NULL,
};

/* _DAT_001082d8 is act_cache. */
#define _DAT_001082d8	act_cache

/* One-shot flag in the module's .data. */
static int first_88036 __attribute__((aligned(8)));

/* Imported kernel variables (underscore-prefixed where the
 * disassembly referenced the relocation): cpu_online_mask is a
 * pointer on 3.10, nr_cpu_ids an int. */
#define _nr_cpu_ids		nr_cpu_ids
#define _cpu_online_mask	((unsigned long *)cpu_online_mask)

/* Ops tables, bound BY NAME.  The vendor module's .rodata tables are
 * slot-exact for the 3.10 layouts of net_device_ops and ethtool_ops;
 * newer kernels inserted fields early in both structs, so a raw
 * positional table calls the WRONG handler (open ended up running
 * change_mtu, xmit paths ran get_stats).  The wrappers adapt
 * signatures; designated initializers bind the right field in every
 * build.
 *
 * The vendor surface: ethtool get_settings/get_drvinfo/
 * get_msglevel/set_msglevel/get_link; netdev init/open/stop/xmit/
 * set_mac_address/ioctl(-EOPNOTSUPP)/change_mtu/get_stats.  No
 * multicast or rx-mode handler exists in the vendor module (that CAM
 * machinery lives in octeon_common, which is not linked). */
static int oct_ovs_ndo_init(struct net_device *dev)
{ return (int)cvm_ovs_vsw_init((long)dev); }
static int oct_ovs_ndo_open(struct net_device *dev)
{ return (int)cvm_ovs_vsw_open((char *)dev); }
static int oct_ovs_ndo_stop(struct net_device *dev)
{ return (int)cvm_ovs_vsw_stop((char *)dev); }
static netdev_tx_t oct_ovs_ndo_xmit(struct sk_buff *skb, struct net_device *dev)
{ return (netdev_tx_t)cvm_ovs_vsw_xmit((long)skb, (long)dev); }
static int oct_ovs_ndo_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{ return (int)cvm_ovs_vsw_ioctl(); }	/* always -EOPNOTSUPP */
static int oct_ovs_ndo_change_mtu(struct net_device *dev, int new_mtu)
{ return (int)cvm_ovs_vsw_change_mtu((long)dev, new_mtu); }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
/* The legacy ndo_get_stats returned &dev->stats;
 * netdev_stats_to_stats64 copies that same state. */
static void oct_ovs_get_stats64(struct net_device *dev,
				struct rtnl_link_stats64 *storage)
{
	netdev_stats_to_stats64(storage,
		(const struct net_device_stats *)
		cvm_ovs_vsw_get_stats((long)dev));
}
/* Vendor get_settings: gate on the "eth" prefix, speed = link quad
 * low 16 bits when bit19 (link up), duplex from bit18.  Down reports
 * SPEED_UNKNOWN/DUPLEX_UNKNOWN: the vendor's raw 0 would literally
 * mean 0 Mb/s in the modern encoding.  Speed and duplex are the only
 * fields ever written; the core zeroes the rest. */
static int oct_ovs_get_ksettings(struct net_device *dev,
				 struct ethtool_link_ksettings *cmd)
{
	u64 link;

	if (strncmp(dev->name, "eth", 3) != 0)
		return 0;
	link = LI2U64(cvmx_helper_link_get(
		*(u16 *)((char *)dev + VSWO(0x70a))));
	if (link & (1ULL << 19)) {
		cmd->base.speed = link & 0xffff;
		cmd->base.duplex = ((link >> 18) & 1) ?
				   DUPLEX_FULL : DUPLEX_HALF;
	} else {
		cmd->base.speed = SPEED_UNKNOWN;
		cmd->base.duplex = DUPLEX_UNKNOWN;
	}
	return 0;
}
static void oct_ovs_set_msglevel(struct net_device *dev, u32 msglevel)
{ cvm_ovs_vsw_set_msglevel((long)dev, msglevel); }
#else
static struct net_device_stats *oct_ovs_get_stats(struct net_device *dev)
{
	return (struct net_device_stats *)
	       (unsigned long)cvm_ovs_vsw_get_stats((long)dev);
}
static int oct_ovs_get_settings_legacy(struct net_device *dev,
				       struct ethtool_cmd *cmd)
{ return (int)oct_ovs_get_settings((char *)dev, (long)cmd); }
static void oct_ovs_set_msglevel(struct net_device *dev, u32 msglevel)
{ cvm_ovs_vsw_set_msglevel((long)dev, msglevel); }
#endif

static void oct_ovs_ethtool_drvinfo(struct net_device *dev,
				    struct ethtool_drvinfo *info)
{ oct_ovs_get_drvinfo((undefined8)(uintptr_t)dev, (long)info); }

/* msglevel is a plain u32 in the private area — the same word
 * set_msglevel stores. */
static u32 oct_ovs_ethtool_get_msglevel(struct net_device *dev)
{ return cvm_ovs_vsw_get_msglevel((long)dev); }

static const struct ethtool_ops oct_ovs_ethtool_ops = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
	.get_link_ksettings = oct_ovs_get_ksettings,
#else
	.get_settings = oct_ovs_get_settings_legacy,
#endif
	.get_drvinfo = oct_ovs_ethtool_drvinfo,
	.get_msglevel = oct_ovs_ethtool_get_msglevel,
	.set_msglevel = oct_ovs_set_msglevel,
	.get_link = ethtool_op_get_link,
};
static const struct net_device_ops cvm_ovs_vsw_ops = {
	.ndo_init = oct_ovs_ndo_init,
	.ndo_open = oct_ovs_ndo_open,
	.ndo_stop = oct_ovs_ndo_stop,
	.ndo_start_xmit = oct_ovs_ndo_xmit,
	.ndo_set_mac_address = eth_mac_addr,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
	.ndo_eth_ioctl = oct_ovs_ndo_ioctl,
	.ndo_get_stats64 = oct_ovs_get_stats64,
#else
	.ndo_do_ioctl = oct_ovs_ndo_ioctl,
	.ndo_get_stats = oct_ovs_get_stats,
#endif
	.ndo_change_mtu = oct_ovs_ndo_change_mtu,
};

/* Print strings exactly as the vendor module carries them (the
 * leading control character is part of the original .rodata). */
static const char str_001062c0[] = "3Registered IRQ (%d) for POW interrupts from rx grp %d\n";
static const char str_00106370[] = "3Failed to allocate ethernet device for port %s\n";
static const char str_001063f8[] = "3Failed to register ethernet device for name %s\n";
static const char str_001064d0[] = "%s";
static const char str_00106558[] = "3Global configuration allocation failed \n";
static const char str_00106588[] = "3%s:PKI:pool %d: aura %d \n";
static const char str_001065a8[] = "3%s:ACT:pool %d: aura %d \n";
static const char str_001065d8[] = "3OVS action cache allocation failed \n";
static const char str_00106600[] = "3OVS action buffers allocation failed \n";
static const char str_00106678[] = "6Octeon3 OVS only POW ethernet driver\n";
static const char str_001066a0[] = "3OVS action pool reservation failed \n";
static const char str_001066c8[] = "3OVS action pool (%d) reservation success \n";
static const char str_001066f8[] = "3OVS action buffer allocation failed \n";

#endif
