undefined4 cvm_ovs_vsw_get_msglevel(long param_1)

{
  return *(undefined4 *)(param_1 + VSWO(0x710));
}

void cvm_ovs_vsw_set_msglevel(long param_1,undefined4 param_2)

{
  *(undefined4 *)(param_1 + VSWO(0x710)) = param_2;
  return;
}

undefined8 cvm_ovs_vsw_ioctl(void)

{
  return 0xffffffffffffff86;
}

/* The legacy ndo_get_stats returned &dev->stats; the member address
 * is the faithful expression in both builds. */
long cvm_ovs_vsw_get_stats(long param_1)

{
  return (long)&((struct net_device *)param_1)->stats;
}

void oct_ovs_get_drvinfo(undefined8 param_1,long param_2)

{
  strcpy((char *)(param_2 + 4),"ovs-octeon-ethernet");
  strcpy((char *)(param_2 + 0x24),"3.1");
  strcpy((char *)(param_2 + 100),"Builtin");
  return;
}

void cvm_ovs_dmac_filter_add(void *param_1,undefined4 param_2)

{
  undefined1 local_20 [4];
  undefined4 local_1c;
  ulong local_18;
  diagprint("<0>DMACF: enter arg2=%d\n", (int)param_2);
  local_20[0] = 1;
  memcpy(&local_18,param_1,6);
  local_18 = local_18 >> 0x10;
  local_1c = param_2;
  cvmcs_vsw_send_mesg_to_fp(0xd,local_20,0x10,0,0,0);
  return;
}

undefined8 cvm_ovs_vsw_init(long param_1)

{
  byte *pbVar1;
  undefined2 *puVar2;
  long lVar3;
  undefined8 uVar4;
  ulong uVar5;
  ulong uVar6;
  long lVar7;
  ulong local_30;
  undefined2 local_28;
  undefined2 local_26;
  undefined2 local_24;
  byte abStack_22 [2];

  /* "6 random bytes -> locally-administered MAC + 48-bit big-endian
   * value" must not be reproduced as pointer arithmetic across
   * separate stack slots: the loop bound then depends on our build's
   * stack layout (one build never terminated, ending in a watchdog
   * chip reset).  Vendor intent, byte-faithful: mac[0] = (rnd & 0xfc)
   * | 2, value = the random bytes big-endian in the low 48 bits. */
  u16 macw[3];
  u8 *mb = (u8 *)macw;
  ((struct net_device *)param_1)->ethtool_ops = &oct_ovs_ethtool_ops;
  ((struct net_device *)param_1)->features |= 0x1000;
  netif_carrier_on((struct net_device *)param_1);
  get_random_bytes(macw, 6);
  mb[0] = (mb[0] & 0xfc) | 2;
  uVar5 = ((u64)mb[0] << 40) | ((u64)mb[1] << 32) | ((u64)mb[2] << 24) |
          ((u64)mb[3] << 16) | ((u64)mb[4] << 8) | (u64)mb[5];
  *(ulong *)(param_1 + VSWO(0x700)) = uVar5;
  if (*(char *)(param_1 + VSWO(0x70d)) == '\x02') {
    local_30 = uVar5;
    diagprint("<0>NI: 0x1e send ifidx=%d mac=%llx\n",
           (int)*(ushort *)(param_1 + VSWO(0x708)), uVar5);
    lVar3 = cvm_ovs_vsw_send_ifcfg(*(undefined2 *)(param_1 + VSWO(0x708)),0x1e,&local_30,8,0);
    lVar7 = 0;
    if (lVar3 != 0) {
      lVar3 = 0;
      goto LAB_00101fe0;
    }
  }
  /* Since 5.15 dev_addr must be set via eth_hw_addr_set() or the
   * dev_addr_lists bookkeeping desyncs (WARNING + "Incorrect
   * netdev->dev_addr" on every open).  The raw store through the
   * 3.10 pointer slot is faithful only on 3.10; eth_hw_addr_set is
   * its semantic equivalent here. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,15,0)
  eth_hw_addr_set((struct net_device *)param_1, (const u8 *)macw);
#else
  puVar2 = (undefined2 *)((struct net_device *)param_1)->dev_addr;
  puVar2[0] = macw[0];
  puVar2[1] = macw[1];
  puVar2[2] = macw[2];
#endif
  lVar7 = 0x100000;
  lVar3 = 0x110000;
LAB_00101fe0:
  uVar4 = _raw_spin_lock_irqsave(&cvm_ovs_vsw_tx_stat_lock);
  /* Per-open stats reset; express it through the member (the vendor
   * build carried a widened stats struct). */
  memset(&((struct net_device *)param_1)->stats, 0,
	 sizeof(((struct net_device *)param_1)->stats));
  _raw_spin_unlock_irqrestore(&cvm_ovs_vsw_tx_stat_lock,uVar4);
  return 0;
}

atomic_long_t x_pollskip;	/* poll_guard belt skip counter, reported at /proc/octeon3-ethernet */

void cvm_oct_ovs_poll_port(long param_1)

{
  /* The poll fn is called with the NETDEV BACK-POINTER stored at
   * priv+0, NOT the work pointer: read the pair at -0x10/-8 the way
   * the vendor does.  Calling with &work instead points the poller
   * at garbage past the netdev slab — an intermittent oops class
   * and a silent memory-corruption source. */
  if ((param_1 != 0x10) && (*(long *)(param_1 + -0x10) != 0)) {
    if (*(code **)(param_1 + -8) != (code *)0x0) {
      /* poll_guard belt (deviation: a watchdog poll must NEVER die
       * the chip).  Our superset poll arm lets the 1-Hz tick race
       * the open/priv provisioning chain; the vendor never armed a
       * poller whose call slot could predate its store.  Validate
       * the pair (netdev back-pointer = valid direct-map VA; poll fn
       * == our cvm_ovs_vsw_link_poll, the only value open stores
       * here) BEFORE calling; skip the cycle but KEEP re-queuing,
       * never kill the carrier producer.  The /proc skip counter
       * detects the race: it must stay 0. */
      long bp = *(long *)(param_1 + -0x10);
      code *fn = *(code **)(param_1 + -8);
      if (virt_addr_valid((void *)bp) && fn == cvm_ovs_vsw_link_poll)
        (*(void (*)(long))fn)(bp);
      else
        atomic_long_inc(&x_pollskip);
    }
    if (cvm_ovs_vsw_poll_workqueue_stopping == 0) {
      queue_delayed_work_on(VSW_POLL_CPU(0x30),cvm_ovs_vsw_poll_workqueue,param_1,100);
      return;
    }
  }
  return;
}

undefined8 octeon_ovs_interrupt_handler(undefined8 param_1,long param_2)

{
  long lVar1;
  uint uVar2;

  cvm_ovs_disable_interrupts(param_2);
  uVar2 = num_workers - 1;
  if (0 < num_workers) {
    lVar1 = param_2;
    do {
      *(undefined4 *)(lVar1 + 0x30) = 1;
      lVar1 = lVar1 + 0x18;
    } while (lVar1 != param_2 + (ulong)uVar2 * 0x18 + 0x18);
  }
  __wake_up(param_2,3,0,0);
  return 1;
}

/* The vendor registers the handler as the PRIMARY (hardirq) handler,
 * and that body takes the POW-record ticket lock — the same lock the
 * rx kthread takes on every loop pass.  On 3.10 the collision window
 * was tiny; on newer kernels the CIU3 edge delivery re-arms while
 * the rx thread re-enables, so the hardirq can land on the core that
 * already HOLDS the ticket and spin forever into the chip watchdog.
 * The Linux-native shape with an identical body: run it as a THREAD
 * handler (IRQF_ONESHOT, required for a primary=NULL registration,
 * keeps the line masked until the body completes — exactly the
 * vendor level-style semantics). */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
static irqreturn_t vsw_pow_thread_fn(int irq, void *dev_id)
{
	octeon_ovs_interrupt_handler((undefined8)(unsigned int)irq, (long)dev_id);
	return IRQ_HANDLED;
}
#define VSW_POW_PRIMARY	NULL
#define VSW_POW_THREAD	vsw_pow_thread_fn
#else
#define VSW_POW_PRIMARY	octeon_ovs_interrupt_handler
#define VSW_POW_THREAD	((void *)0)
#endif

undefined8 cvm_ovs_enable_worker_threads(long param_1)

{
  undefined8 uVar1;
  uint uVar4;
  long lVar2;
  undefined8 uVar3;
  ulong uVar5;
  long lVar6;

  uVar1 = _cpu_online_mask;
  uVar4 = 0xffffffff;
  while( true ) {
    uVar4 = find_next_bit(uVar1,0x30,uVar4 + 1);
    if (_nr_cpu_ids <= uVar4) {
      return 0;
    }
    while (first_88036 != 0) {
      first_88036 = 0;
      uVar4 = find_next_bit(uVar1,0x30,uVar4 + 1);
      if (_nr_cpu_ids <= uVar4) {
        return 0;
      }
    }
    lVar2 = (long)num_workers;
    uVar3 = kthread_create_on_node
                      (octeon_ovs_rx_work_handler,param_1 + lVar2 * 0x18 + 0x20,0xffffffffffffffff,
                       "ovs-pow-thread%d",uVar4);
    lVar6 = (long)num_workers;
    *(undefined8 *)(param_1 + lVar2 * 0x18 + 0x20) = uVar3;
    lVar2 = param_1 + lVar6 * 0x18;
    uVar5 = *(ulong *)(lVar2 + 0x20);
    if (0xfffffffffffff000 < uVar5) break;
    *(long *)(lVar2 + 0x28) = param_1;
    kthread_bind(uVar5,uVar4);
    lVar2 = param_1 + (long)num_workers * 0x18;
    *(undefined4 *)(lVar2 + 0x30) = 1;
    wake_up_process(*(undefined8 *)(lVar2 + 0x20));
    num_workers = num_workers + 1;
  }
  printk("Unable to start kernel thread.\n",uVar4);
  *(undefined8 *)(param_1 + (long)num_workers * 0x18 + 0x20) = 0;
  return 1;
}

undefined8 cvm_ovs_init_interrupts(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;

  uVar3 = *(uint *)(param_1 + 0x1a8) >> 0x10;
  if ((DAT_0010811c >> 5 & 1) == 0) {
    iVar4 = uVar3 + 9;
    *(int *)(param_1 + 0x1ac) = iVar4;
    *(uint *)(param_1 + 0x1b0) = (*(uint *)(param_1 + 0x1a8) & 0xff) + 9;
  }
  else {
    uVar2 = octeon_irq_get_block_domain(*(undefined4 *)(param_1 + 0x1b4),uVar3 & 0xff);
    iVar4 = irq_create_mapping(uVar2,uVar3 | 0x61000);
    *(int *)(param_1 + 0x1ac) = iVar4;
    if (iVar4 == 0) {
      printk("ERROR: Couldn\'t map hwirq: %x\n",uVar3 | 0x61000);
      return 1;
    }
    uVar5 = (ulong)*(byte *)(param_1 + 0x1ab) | 0x61000;
    uVar2 = octeon_irq_get_block_domain
                      (*(undefined4 *)(param_1 + 0x1b4),(ulong)*(byte *)(param_1 + 0x1ab));
    iVar4 = irq_create_mapping(uVar2,uVar5);
    *(int *)(param_1 + 0x1b0) = iVar4;
    if (iVar4 == 0) {
      printk("ERROR: Couldn\'t map hwirq: %x\n",uVar5);
      return 1;
    }
    iVar4 = *(int *)(param_1 + 0x1ac);
  }
  lVar1 = request_threaded_irq(iVar4,VSW_POW_PRIMARY,VSW_POW_THREAD,
			       VSW_POW_IRQ_FLAGS,"ovs-pow",param_1);
  if (lVar1 != 0) {
    printk("POW: Request_irq failed for %d\n",*(undefined2 *)(param_1 + 0x1a8));
    return 1;
  }
  printk(&str_001062c0,*(undefined4 *)(param_1 + 0x1ac),*(undefined2 *)(param_1 + 0x1a8));
  lVar1 = request_threaded_irq
                    (*(undefined4 *)(param_1 + 0x1b0),VSW_POW_PRIMARY,VSW_POW_THREAD,
                     VSW_POW_IRQ_FLAGS,"ovs-pow",param_1);
  if (lVar1 == 0) {
    printk(&str_001062c0,*(undefined4 *)(param_1 + 0x1b0),*(undefined1 *)(param_1 + 0x1ab));
    __init_waitqueue_head(param_1,"&priv->wait_queue",0x100000);
    *(undefined4 *)(param_1 + 0x18) = 0;
    return 0;
  }
  printk("POW: Request_irq failed for %d\n",*(undefined1 *)(param_1 + 0x1ab));
  return 1;
}

undefined8 cvm_ovs_vsw_open(char *param_1)

{
  undefined2 uVar1;
  short sVar2;
  undefined4 extraout_v0_hi;
  undefined4 extraout_v0_hi_00;
  int iVar4;
  long lVar3;
  long *plVar5;
  undefined1 local_40 [24];


  diagprint("<0>OP0: name=%s ifidx=%d type=%d\n",
	    ((struct net_device *)param_1)->name,
         (int)*(short *)(param_1 + VSWO(0x708)), (int)param_1[VSWO(0x70d)]);
  if (param_1[VSWO(0x70d)] == '\x02') {
    if (!test_bit(__LINK_STATE_NOCARRIER,
		  &((struct net_device *)*(long *)(param_1 + VSWO(0x680)))->state)) {
      sVar2 = *(short *)(param_1 + VSWO(0x708));
    }
    else {
      netif_carrier_on(*(long *)(param_1 + VSWO(0x680)));
      sVar2 = *(short *)(param_1 + VSWO(0x708));
    }
    if (sVar2 == 0x81) {
      cvm_ovs_dmac_filter_add((undefined8)((struct net_device *)param_1)->dev_addr,*(undefined4 *)((char *)oct_ovs_gcfg + 0x18))
      ;
      return 0;
    }
    if (sVar2 == 0x82) {
      cvm_ovs_dmac_filter_add((undefined8)((struct net_device *)param_1)->dev_addr,*(undefined4 *)((char *)oct_ovs_gcfg + 0x1c))
      ;
      return 0;
    }
  }
  else {
    /* cmd=7 link-UP RPC: wait = (device name starts with "eth"); a
     * nonzero rc prints and returns -1.  Only "eth*" names continue
     * into the autoconf/carrier/peer/poll-arm segment; VF
     * representors end at the send.  That send is the carrier
     * producer for the HOST: the app turns it into the NIC_INFO
     * announce that raises the host PF carrier in seconds. */
    iVar4 = strncmp(param_1,"eth",3);
    local_40[0] = 1;
    lVar3 = cvm_ovs_vsw_send_ifcfg(*(undefined2 *)(param_1 + VSWO(0x708)),7,local_40,
                                   1,iVar4 == 0);
    diagprint("<0>OP2: cmd=7 send ifidx=%d rc=%ld\n",
              (int)*(ushort *)(param_1 + VSWO(0x708)), lVar3);
    if (lVar3 != 0) {
      diagprint("<0>OP3: open cmd=7 FAILED %s\n", param_1);
      return 0xffffffffffffffff;
    }
    if (strncmp(param_1,"eth",3) != 0)
      return 0;
    {
      /* open runs link_autoconf on the device gmxport exactly as
       * the vendor does.  (The link_poll `gmxport == 0` belt
       * stays: it guards our superset poll arm for the zero-id
       * devices whose vendor equivalent never armed a poller; see
       * carrier.c.) */
      lVar3 = LI2U64(cvmx_helper_link_autoconf(*(undefined2 *)(param_1 + VSWO(0x70a))));
      *(long *)(param_1 + VSWO(0x6f8)) = lVar3;
      cvm_ovs_vsw_set_carrier(param_1 + VSWO(0x680),lVar3);
      if (((*(ushort *)(param_1 + VSWO(0x708)) >> 6 < 2) &&
          (plVar5 = (long *)cvm_ovs_vsw_priv[(int)((*(ushort *)(param_1 + VSWO(0x708)) >> 6) + 0x81)],
          plVar5 != (long *)0x0)) && (*plVar5 != 0)) {
        plVar5[0xf] = lVar3;
        cvm_ovs_vsw_set_carrier(plVar5,lVar3);
      }
      *(code **)(param_1 + VSWO(0x688)) = cvm_ovs_vsw_link_poll;
      return 0;
    }
  }
  return 0;
}

undefined8 cvm_ovs_vsw_alloc_dev(long param_1)

{
  char cVar1;
  undefined2 uVar2;
  ushort uVar3;
  char *__dest;
  long lVar4;
  ulong uVar5;
  undefined8 uVar6;
  char acStack_40 [16];

  uVar5 = *(ulong *)(param_1 + 0x10);
  diagprint("<0>AD0: ifidx=%d type=%d name_tag=%d\n",
         (int)*(ushort *)(param_1 + 0x20), (int)*(char *)(param_1 + 0x24),
         (int)(uVar5 & 7));
  __dest = (char *)alloc_etherdev_mqs(0x98,1,1);
  if (__dest == (char *)0x0) {
    printk(&str_00106370,acStack_40);
    return 0xffffffffffffffff;
  }
  ((struct net_device *)__dest)->tx_queue_len = 0;
  memset(__dest + VSWO(0x680),0,0x98);
  *(char **)(__dest + VSWO(0x680)) = __dest;
  cVar1 = *(char *)(param_1 + 0x24);
  if (cVar1 == '\0') {
    uVar3 = *(ushort *)(param_1 + 0x20);
    /* Descriptor quad entry+0x10: slot bits15:8, func bits7:3, tag
     * bits2:0; the eth name arg = ifidx >> 6. */
    if ((uVar5 & 7) == 0) {
      snprintf(acStack_40,0x10,"enp%ds%d",
               (int)((uVar5 >> 8) & 0xff), (int)((uVar5 >> 3) & 0x1f));
    }
    else {
      snprintf(acStack_40,0x10,"enp%ds%df%d",
               (int)((uVar5 >> 8) & 0xff), (int)((uVar5 >> 3) & 0x1f),
               (int)(uVar5 & 7));
    }
    if ((long *)cvm_ovs_vsw_priv[(ulong)uVar3 & 0xffc0] != (long *)0x0) {
      *(short *)(__dest + VSWO(0x70e)) =
           (short)((struct net_device *)*(long *)cvm_ovs_vsw_priv[(ulong)uVar3 & 0xffc0])->mtu;
      goto LAB_00104388;
    }
  }
  else {
    if (cVar1 != '\x01') {
      if (cVar1 == '\x02') {
        if (*(short *)(param_1 + 0x20) == 0x81) {
          snprintf(acStack_40,0x10,"wire0-mgmt0");
          __dest[VSWO(0x70e)] = '\x05';
          __dest[VSWO(0x70f)] = -0x24;
        }
        else if (*(short *)(param_1 + 0x20) == 0x82) {
          snprintf(acStack_40,0x10,"wire1-mgmt0");
          __dest[VSWO(0x70e)] = '\x05';
          __dest[VSWO(0x70f)] = -0x24;
        }
        else {
          snprintf(acStack_40,0x10,"mgmt0");
          __dest[VSWO(0x70e)] = '\x05';
          __dest[VSWO(0x70f)] = -0x24;
        }
      }
      goto LAB_00104388;
    }
    snprintf(acStack_40,0x10,"eth%d",
             (int)(*(ushort *)(param_1 + 0x20) >> 6));
  }
  __dest[VSWO(0x70e)] = '>';
  __dest[VSWO(0x70f)] = -0x80;
LAB_00104388:
  diagprint("<0>AD1: tmpl=%s dest=%lx\n", acStack_40, (unsigned long)__dest);
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,0,0)
  /* Raw name store at dev+0, the vendor landing: faithful on 3.10
   * where name[IFNAMSIZ] sits at dev+0.  On newer kernels the dev+0
   * word IS the priv_flags bit-field, and the store poisons it (an
   * IFF_NO_RX_HANDLER bit lands on every device here and
   * netdev_rx_handler_register() starts returning -EINVAL, which
   * rejects OVS vport-add and bridge enslavement).  The typed
   * dev->name store below runs before register_netdev() in both
   * kernels, so newer kernels drop this store; the vendor
   * kernel keeps the byte-faithful path. */
  strcpy(__dest,acStack_40);
#endif
  *(undefined2 *)(__dest + VSWO(0x708)) = *(undefined2 *)(param_1 + 0x20);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,0,0)
  /* 7.4 PORTING DELTA: the vendor driver has no core MTU pre-gate —
   * its per-device max (the u16 set per type just above: enp = peer
   * mtu, mgmt/wire = 1500, eth = 16000) is the sole arbiter inside
   * cvm_ovs_vsw_change_mtu.  Newer kernels added dev_validate_mtu(),
   * which rejects new_mtu > dev->max_mtu BEFORE the ndo runs, and
   * ether_setup() leaves max_mtu at 1500: without this mirror a
   * 9000-byte MTU is refused with no print, making us MORE
   * restrictive than the vendor.  Mirror the per-device verdict
   * into max_mtu.  min_mtu already matches (68). */
  ((struct net_device *)__dest)->max_mtu =
      (unsigned int)*(u16 *)(__dest + VSWO(0x70e));
#endif
  *(undefined8 *)(__dest + VSWO(0x700)) = *(undefined8 *)(param_1 + 0x18);
  __dest[VSWO(0x70d)] = *(char *)(param_1 + 0x24);
  uVar2 = *(undefined2 *)(param_1 + 0x22);
  __dest[VSWO(0x710)] = '\0';
  __dest[VSWO(0x711)] = '\0';
  __dest[VSWO(0x712)] = '\0';
  __dest[VSWO(0x713)] = '\a';
  *(undefined2 *)(__dest + VSWO(0x70a)) = uVar2;
  if (*(char *)(param_1 + 0x24) == '\x01') {
    /* Write the vendor source line: the macro resolves offsets
     * against the kernel we compile against.  Reproducing the
     * flattened macro-expansion stores by hand pins the build to
     * an assumed struct layout and the poll work never runs. */
    INIT_DELAYED_WORK((struct delayed_work *)(__dest + VSWO(0x690)),
		      (void (*)(struct work_struct *))cvm_oct_ovs_poll_port);
  }
  else {
    /* Vendor priv_flags mirror: the vendor ORs 0x20000000 into
     * priv_flags for every type != 1 device.  In the vendor build
     * that bit is nameless AND inert (that kernel's private-flag
     * list ends at 0x100000, nothing tests it).  On newer kernels
     * the same bit IS IFF_L3MDEV_RX_HANDLER, a live semantic the
     * vendor never asked for, so the faithful landing of a nameless
     * bit is NO bit: the vendor kernel writes the raw bit, newer
     * kernels write nothing. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,0,0)
    ((struct net_device *)__dest)->priv_flags |= 0x20000000;
#endif
  }
  ((struct net_device *)__dest)->netdev_ops = &cvm_ovs_vsw_ops;
  /* Store the computed name through the typed member: the vendor
   * strcpy lands at dev+0, which on newer kernels scribbles core
   * fields (register_netdev oopses).  register_netdev() consumes
   * the explicit name and still expands the "eth%d" template. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 0, 0)
  strscpy(((struct net_device *)__dest)->name, acStack_40, IFNAMSIZ);
#else
  strcpy((char *)__dest, acStack_40);
#endif
  diagprint("<0>AD2: pre-register name=%s\n",
	    ((struct net_device *)__dest)->name);
  lVar4 = register_netdev(__dest);
  diagprint("<0>AD2b: register=%ld name=%s\n", lVar4,
	    ((struct net_device *)__dest)->name);
  if (lVar4 < 0) {
    uVar6 = 0xffffffffffffffff;
    printk(&str_001063f8,acStack_40);
    free_netdev(__dest);
  }
  else {
    cvm_ovs_vsw_priv[*(ushort *)(__dest + VSWO(0x708))] = __dest + VSWO(0x680);
    uVar6 = 0;
    netif_carrier_on(__dest);
    diagprint("<0>AD3: registered %s, carrier_on done\n",
	      ((struct net_device *)__dest)->name);
    rtnl_lock();
    /* dev_change_flags() gained struct netlink_ext_ack * in v5.13;
     * this path is not a netlink op, so NULL is the identical
     * semantic. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,13,0)
    dev_change_flags(__dest,
		     ((struct net_device *)__dest)->flags | IFF_UP, NULL);
#else
    dev_change_flags(__dest,
		     ((struct net_device *)__dest)->flags | IFF_UP);
#endif
    rtnl_unlock();
    diagprint("<0>AD4: flags set %s\n",
	      ((struct net_device *)__dest)->name);
    if (*(char *)(param_1 + 0x24) == '\x01') {
      queue_delayed_work_on(VSW_POLL_CPU(0x30),cvm_ovs_vsw_poll_workqueue,__dest + VSWO(0x690),100);
      diagprint("<0>AD5: poll queued %s\n", __dest);
      return 0;
    }
  }
  return uVar6;
}

void cvm_ovs_interface_work_handler(void)

{

  {
	struct list_head *p;
	int n = 0;
	list_for_each(p, &ovs_add_intf_list) n++;
	if (n)
		diagprint("ifc-poll: add_list=%d\n", n);
  }
  bool bVar1;
  char cVar2;
  undefined4 extraout_v0_hi;
  undefined4 extraout_v0_hi_00;
  undefined4 extraout_v0_hi_01;
  undefined4 extraout_v0_hi_02;
  undefined4 extraout_v0_hi_03;
  undefined4 extraout_v0_hi_04;
  long lVar3;
  undefined8 *puVar4;
  char *__s;
  int iVar5;
  undefined *puVar6;
  undefined **ppuVar7;
  undefined **ppuVar8;
  undefined **ppuVar9;
  char *pcVar10;
  char *local_b0;
  char *local_a8;
  char *local_a0;
  char *local_98;
  char *local_90;
  undefined8 local_88;
  char *local_60;

  /* Drain the three pending lists with the vendor's own
   * list_for_each_safe + list_del + kfree.  Entry layouts: add/del
   * carry ifidx u16 at +0x20; mod carries type at +0x10, ifidx byte
   * at +0x11, and the value quad at +0x18 (a rename carries the
   * new name inline at +0x18). */
  {
	struct list_head *pos, *nxt;

	list_for_each_safe(pos, nxt, &ovs_add_intf_list) {
		u16 ifidx = *(u16 *)((char *)pos + 0x20);
		diagprint("<0>IFC: add-drain ifidx=%d\n", (int)ifidx);
		if (ifidx < 0x84) {
			if (cvm_ovs_vsw_priv[ifidx] == 0) {
				if (cvm_ovs_vsw_alloc_dev((long)pos) != 0)
					printk("%s: Interface creation failed for %d\n",
					       "cvm_ovs_interface_work_handler",
					       (int)ifidx);
			} else {
				printk("Interface with %d, already EXISTS\n",
				       (int)ifidx);
			}
		}
		list_del(pos);
		kfree(pos);
	}

	diagprint("<0>IFC: del-drain start\n");
	list_for_each_safe(pos, nxt, &ovs_del_intf_list) {
		u16 ifidx = *(u16 *)((char *)pos + 0x20);
		diagprint("<0>DELQ: ifidx=%d\n", (int)ifidx);
		if (ifidx < 0x84) {
			long *priv = (long *)cvm_ovs_vsw_priv[ifidx];
			if (priv != 0) {
				cvm_ovs_vsw_priv[ifidx] = 0;
				unregister_netdev((struct net_device *)priv[0]);
				free_netdev((struct net_device *)priv[0]);
			} else {
				printk("Interface with %d, doesn\'t EXISTS\n",
				       (int)ifidx);
			}
		}
		list_del(pos);
		kfree(pos);
	}

	/* mod list = the /etc/lio_ifcfg.sh hotplug hook (the vendor
	 * merges its interface-config request processing into this
	 * handler).  argv chain {sh, script, type, dev->name, value,
	 * NULL}; the allocation is the vendor 1024 B slab class.  The
	 * value formatting below mirrors the vendor prints. */
	list_for_each_safe(pos, nxt, &ovs_mod_intf_list) {
		u8 ifidx = *(u8 *)((char *)pos + 0x11);
		char type = *(char *)((char *)pos + 0x10);
		u64 val = *(u64 *)((char *)pos + 0x18);
		long *priv = (ifidx < 0x84) ?
			     (long *)cvm_ovs_vsw_priv[ifidx] : (long *)0;
		if (priv != 0) {
			/* the "doesn't EXISTS" print is ONLY the priv-slot-NULL
			 * arm; a priv with a NULL dev skips the body silently. */
			if (priv[0] != 0) {
				char *buf = (char *)kmalloc(1024, GFP_KERNEL);
				/* GFP_KERNEL, NOT GFP_ATOMIC: this is work-queue
				 * context, which may sleep, and the vendor does.
				 * The 208 riding into the call is that flag word
				 * (0xd0), not a size: the size rides the cache
				 * index, = the 1024 B class on both kernels
				 * (GFP_ATOMIC=0x20, GFP_KERNEL=0xd0 here). */
				if (buf != 0) {
					char *p = buf;
					char *s1, *s2;
					char *argv[6];
					int rc;
					switch (type) {
					case 2:
						p += sprintf(p, "mtu") + 1;
						p += sprintf(p, "%s",
							     ((struct net_device *)priv[0])->name) + 1;
						/* the BE upper word of the value quad,
						 * printed as SIGNED int. */
						sprintf(p, "%d", (int)(u32)(val >> 32));
						break;
					case 4:
						p += sprintf(p, "name") + 1;
						p += sprintf(p, "%s",
							     ((struct net_device *)priv[0])->name) + 1;
						/* the new name travels INLINE at
						 * entry+0x18 (the producer copied it
						 * there); casting the value quad to
						 * char* would chase a bogus pointer. */
						sprintf(p, "%s", (char *)((char *)pos + 0x18));
						break;
					case 1:
						p += sprintf(p, "state") + 1;
						p += sprintf(p, "%s",
							     ((struct net_device *)priv[0])->name) + 1;
						/* up/down rides ONLY the top byte of
						 * the BE value quad. */
						sprintf(p, "%s",
							((val >> 56) & 0xff) ? "up" : "down");
						break;
					default:
						printk("%s: Unknown request type %d\n",
						       "cvm_ovs_process_if_cfg_req",
						       (int)type);
					}
					s1 = strchr(buf, '\0') + 1;
					s2 = strchr(s1, '\0') + 1;
					argv[0] = "/bin/sh";
					argv[1] = "/etc/lio_ifcfg.sh";
					argv[2] = buf;
					argv[3] = s1;
					argv[4] = s2;
					argv[5] = 0;
					rc = call_usermodehelper(argv[0], argv,
								 envp_88255, 2);
					if (rc != 0)
						printk("/etc/lio_ifcfg.sh invokation failed\n");
				kfree(buf);
				}
			}
		} else {
			printk("Interface with %d, doesn\'t EXISTS\n", (int)ifidx);
		}
		list_del(pos);
		kfree(pos);
	}
  }
  queue_delayed_work_on(VSW_POLL_CPU(0x30),cvm_ovs_vsw_poll_workqueue,&interface_work,100);
  return;
}

void octeon3_ovs_free_rx_bufs(void)

{
  long lVar1;

  while( true ) {
    lVar1 = *(long *)(((*(ulong *)((char *)oct_ovs_gcfg + 0x24) & 0x300000000000000) >> 0x38) << 0x24 |
                      0x8001290000000000 |
                     ((*(ulong *)((char *)oct_ovs_gcfg + 0x24) & 0x3ff0000000000) >> 0x28) << 0x10);
    if ((lVar1 == 0) || (lVar1 == -0x8000000000000000)) break;
    consume_skb(*(undefined8 *)(lVar1 + 0x800000000000087fU & 0xffffffffffffff80));
  }
  return;
}

void cvm_ovs_deinit_common_hw(int node)

{
  long lVar1;
  long lVar2;

  cvmx_helper_pki_shutdown(node);
  while( true ) {
    lVar1 = *(long *)(((*(ulong *)((char *)oct_ovs_gcfg + 0x3c) & 0x300000000000000) >> 0x38) << 0x24 |
                      0x8001290000000000 |
                     ((*(ulong *)((char *)oct_ovs_gcfg + 0x3c) & 0x3ff0000000000) >> 0x28) << 0x10);
    lVar2 = lVar1 + -0x8000000000000000;
    if (lVar1 == 0) {
      lVar2 = 0;
    }
    if (lVar2 == 0) break;
    kmem_cache_free(act_cache,lVar2);
  }
  if (act_cache != 0) {
    kmem_cache_destroy(act_cache);
  }
  octeon3_ovs_free_rx_bufs();
  cvmx_fpa3_release_aura(FPA3_G_HI(*(undefined8 *)((char *)oct_ovs_gcfg + 0x3c)));
  cvmx_fpa3_release_pool(FPA3_P(*(int *)((char *)oct_ovs_gcfg + 0x38)));
  kfree(*(undefined8 *)((char *)oct_ovs_gcfg + 0x48));
  cvmx_fpa3_release_aura(FPA3_G_HI(*(undefined8 *)((char *)oct_ovs_gcfg + 0x24)));
  cvmx_fpa3_release_pool(FPA3_P(*(int *)((char *)oct_ovs_gcfg + 0x20)));
  kfree(*(undefined8 *)((char *)oct_ovs_gcfg + 0x30));
  if (oct_ovs_gcfg != 0) {
    kfree(oct_ovs_gcfg);
  }
  _DAT_8001f000000027fc = 0;
  __cvmx_export_app_config_cleanup();
  return;
}

undefined8 vsw_init(void)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  long lVar4;
  undefined8 uVar5;
  long lVar6;
  ulong uVar7;
  uint uVar10;
  ulong uVar8;
  long lVar9;
  ulong uVar11;
  undefined2 uVar12;
  ulong uVar13;
  int iVar14;
  int iVar15;
  undefined8 *puVar16;
  undefined8 in_HW_CPUNUM = gh_get_hw_cpunum();
  undefined8 local_48;

  __cvmx_export_app_config_to_named_block("cvmx-app-config");
  uVar13 = getHWRegister(in_HW_CPUNUM);
  uVar13 = uVar13 >> 7 & 3;
  oct_ovs_gcfg = (undefined4 *)kmem_cache_alloc_node(VSW_KMALLOC_CACHE(1),0x80d0,uVar13);
  if (oct_ovs_gcfg == (undefined4 *)0x0) {
    printk(&str_00106558);
    lVar4 = 0x110000;
  }
  else {
    *oct_ovs_gcfg = (int)uVar13;
    oct_ovs_gcfg[1] = 0xffffffff;
    puVar1 = oct_ovs_gcfg;
    uVar11 = 0x8001280020200000;
    uVar7 = uVar13 << 0x24;
    oct_ovs_gcfg[2] = 0xffffffff;
    puVar1[6] = 0xffffffff;
    puVar1[7] = 0xffffffff;
    puVar1[3] = 0xffffffff;
    puVar1[4] = 0;
    puVar1[5] = 0;
    do {
      *(undefined8 *)(uVar11 | uVar7) = 0x100000000;
      *(undefined8 *)(uVar11 + 0x200000 | uVar7) = 0xfffffffff;
      *(undefined8 *)(uVar11 + 0x300000 | uVar7) = 0xffffffffe;
      uVar11 = uVar11 + 8;
    } while (uVar11 != 0x8001280020202000);
    *(ulong *)(uVar7 | 0x8001280000000050) =
         *(ulong *)(uVar7 | 0x8001280000000050) & 0xfffffffffffffc0f | 0x30;
    puVar1 = oct_ovs_gcfg;
    diagprint("init A pre-reserve_pool\n");
    uVar3 = FPA3_RAW_P(cvmx_fpa3_reserve_pool(uVar13,0xffffffffffffffff));
    diagprint("init B poolraw=%llx\n", uVar3);
    puVar2 = oct_ovs_gcfg;
    puVar1[0xe] = uVar3;
    diagprint("init C magic=%x\n", *(short *)((long)puVar2 + 0x3a));
    if (*(short *)((long)puVar2 + 0x3a) == -0x65d) {
      printk(&str_001066c8,*(ushort *)(puVar2 + 0xe) & 0x3f);
      puVar1 = oct_ovs_gcfg;
      uVar12 = 0;
      uVar11 = 0;
      {
        uVar11 = getHWRegister(in_HW_CPUNUM);
        uVar12 = 0xf9a3;
        uVar11 = uVar11 >> 7 & 3;
      }
      uVar7 = local_48 & 0xffffffffff;
      (*( u32 *)((char *)&local_48 + 0)) = (uint)(uVar7 >> 0x20) | (uint)((uVar11 << 0x38) >> 0x20);
      (*( u32 *)((char *)&local_48 + 4)) = CONCAT22(uVar12,(short)uVar7);
      oct_ovs_gcfg[9] = (*( u32 *)((char *)&local_48 + 0));
      puVar1[10] = (*( u32 *)((char *)&local_48 + 4));
      /* AURA 255, node 0, as the vendor runtime carries it: the
       * pop/push quad names aura 255, which the app binds at
       * VNIC-add.  Until then send_ifcfg fails CLEANLY with -12,
       * exactly like the vendor module does pre-attach.  The
       * second store names the same aura + node. */
      *(u32 *)((char *)oct_ovs_gcfg + 0x24) = 0xFF;
      *(u32 *)((char *)oct_ovs_gcfg + 0x28) = 0xF9A3FFFEU;
      *(u32 *)((char *)oct_ovs_gcfg + 0x40) = 0xF9A31EA8U;
      uVar5 = FPA3_RAW_G(cvmx_fpa3_reserve_aura(uVar13,10));
      puVar2 = oct_ovs_gcfg;
      /* Store the aura handle in BOTH words, as the vendor does:
       * the gcfg+0x3C quad must carry laura@49:40 and node@57:56.
       * Storing only the low word leaves the real aura unbound,
       * every later bind/push targets aura 0, and WQE pops hand out
       * garbage that poisons foreign pools. */
      puVar1[0xf] = (int)uVar5;
      puVar1[0x10] = (int)uVar5;
      printk(&str_00106588,"cvm_ovs_init_common_hw",*(ulong *)(puVar2 + 8) >> 0x30 & 0x3f,
             *(ulong *)(puVar2 + 8) >> 8 & 0x3ff);
      puVar1 = oct_ovs_gcfg;
      uVar10 = PRId >> 8 & 0xffff;
      uVar11 = (ulong)(long)(int)oct_ovs_gcfg[0xe] >> 0x10 & 0x3f;
      lVar4 = (long)((int)uVar11 << 3);
      uVar7 = ((ulong)(long)(int)oct_ovs_gcfg[0xe] >> 0x18 & 3) << 0x24;
      puVar16 = (undefined8 *)(lVar4 + 0x8001280010000000U | uVar7);
      *puVar16 = 0;
      if (uVar10 == 0xd94) {
LAB_00105084:
        uVar8 = uVar11 * 8 + 0x8001180028000258;
      }
      else {
        if (uVar10 << 8 < 0xd9401) {
          if (((uVar10 != 0xd92) && (uVar10 != 0xd93)) && (uVar10 != 0xd91)) goto LAB_001050c8;
          goto LAB_00105084;
        }
        if (uVar10 == 0xd96) goto LAB_00105084;
        if (uVar10 << 8 < 0xd9601) {
          if ((uVar10 == 0xd95) &&
             (((((long)(int)PRId ^ 0x80d9500U) & 0xffff38) == 0 ||
              (((ulong)(long)(int)PRId >> 8 & 0xffff) == 0xd95)))) {
LAB_0010588c:
            uVar8 = uVar11 * 8 + 0x8001280010500000;
          }
          else {
LAB_001050c8:
            uVar8 = uVar11 * 8 + 0x8001280010500000;
          }
        }
        else {
          if (uVar10 == 0xd97) goto LAB_0010588c;
          if (uVar10 != 0xd98) goto LAB_001050c8;
          uVar8 = uVar11 * 8 + 0x8001280010500000;
        }
      }
      *(undefined8 *)(uVar8 | uVar7) = 0x80;
      uVar10 = PRId >> 8 & 0xffff;
      if (uVar10 == 0xd94) {
LAB_001051cc:
        uVar11 = uVar11 * 8 + 0x8001180028000358;
      }
      else {
        if (uVar10 << 8 < 0xd9401) {
          if (((uVar10 != 0xd92) && (uVar10 != 0xd93)) && (uVar10 != 0xd91)) goto LAB_00105210;
          goto LAB_001051cc;
        }
        if (uVar10 == 0xd96) goto LAB_001051cc;
        if (uVar10 << 8 < 0xd9601) {
          if ((uVar10 != 0xd95) ||
             (((((long)(int)PRId ^ 0x80d9500U) & 0xffff38) != 0 &&
              (((ulong)(long)(int)PRId >> 8 & 0xffff) != 0xd95)))) goto LAB_00105210;
LAB_001058a4:
          uVar11 = uVar11 * 8 + 0x8001280010600000;
        }
        else {
          if ((uVar10 == 0xd97) || (uVar10 == 0xd98)) goto LAB_001058a4;
LAB_00105210:
          uVar11 = uVar11 * 8 + 0x8001280010600000;
        }
      }
      *(undefined8 *)(uVar11 | uVar7) = 0x3ffffffff80;
      lVar6 = kmem_cache_alloc_node(VSW_KMALLOC_CACHE(9),0xd0,*(int *)oct_ovs_gcfg);
      *(long *)(puVar1 + 0x12) = lVar6;
      if (lVar6 != 0) {
        lVar6 = __phys_addr(lVar6);
        lVar9 = (lVar6 - 1U | 0x7f) + 1;
        *(long *)(lVar4 + 0x8001280010700000U | uVar7) = lVar9;
        *(long *)(lVar4 + 0x8001280010900000U | uVar7) = lVar9;
        *(ulong *)(lVar4 + 0x8001280010800000U | uVar7) = lVar6 + 0x200U & 0xffffffffffffff80;
        *puVar16 = 0x10000000012;
        *puVar16 = 0x10000000013;
      }
      uVar10 = oct_ovs_gcfg[0xe];
      uVar11 = *(ulong *)(oct_ovs_gcfg + 0xf);
      if (((long)(int)(uVar10 ^ oct_ovs_gcfg[0xf]) & 0x3ffffffU) >> 0x18 != 0) {
        trap(0xc);
      }
      lVar4 = ((uVar11 & 0x3ff0000000000) >> 0x28) * 8;
      diagprint("aura raw=%llx idx=%lx\n", uVar11, lVar4);
      uVar11 = ((uVar11 & 0x300000000000000) >> 0x38) << 0x24;
      *(undefined8 *)(lVar4 + 0x8001280020100000U | uVar11) = 0;
      *(undefined8 *)(lVar4 + 0x8001280020400000U | uVar11) = 8;
      /* the vendor writes 8 to the levels register pre-push; */
      *(undefined8 *)(lVar4 + 0x8001280020200000U | uVar11) = 8; /* the vendor pre-push value */
      *(ulong *)(lVar4 + 0x8001280020000000U | uVar11) = (ulong)(long)(int)uVar10 >> 0x10 & 0x3f;
      *(undefined8 *)(lVar4 + 0x8001280020700000U | uVar11) = 8;
      *(undefined8 *)(lVar4 + 0x8001280020800000U | uVar11) = 0x4000080700;
      iVar14 = 0;
      printk(&str_001065a8,"cvm_ovs_init_common_hw",*(ulong *)(oct_ovs_gcfg + 0xe) >> 0x30 & 0x3f,
             *(ulong *)(oct_ovs_gcfg + 0xe) >> 8 & 0x3ff);
      act_cache = kmem_cache_create("action_cache",0x8000,0x80,0,0);
      if (act_cache != 0) {
LAB_00105494:
        lVar4 = kmem_cache_alloc_node(act_cache,0xd0,*oct_ovs_gcfg);
        if (lVar4 != 0) goto LAB_001054e4;
        printk(&str_00106600);
        iVar15 = 0;
        while (iVar15 < iVar14) {
          iVar15 = iVar15 + 1;
          lVar4 = *(long *)(((*(ulong *)(oct_ovs_gcfg + 0xf) & 0x300000000000000) >> 0x38) << 0x24 |
                            0x8001290000000000 |
                           ((*(ulong *)(oct_ovs_gcfg + 0xf) & 0x3ff0000000000) >> 0x28) << 0x10);
          lVar6 = lVar4 + -0x8000000000000000;
          if (lVar4 == 0) {
            lVar6 = 0;
          }
          kmem_cache_free(act_cache,lVar6);
        }
        if (act_cache != 0) {
          kmem_cache_destroy(act_cache);
        }
        goto LAB_001058b4;
      }
      printk(&str_001065d8);
LAB_001058b4:
      cvmx_fpa3_release_aura(FPA3_G_HI(*(undefined8 *)(oct_ovs_gcfg + 0xf)));
      cvmx_fpa3_release_pool(FPA3_P((int)oct_ovs_gcfg[0xe]));
      kfree(*(undefined8 *)(oct_ovs_gcfg + 0x12));
      octeon3_ovs_free_rx_bufs();
      cvmx_fpa3_release_aura(FPA3_G_HI(*(undefined8 *)(oct_ovs_gcfg + 9)));
      cvmx_fpa3_release_pool(FPA3_P((int)oct_ovs_gcfg[8]));
      kfree(*(undefined8 *)(oct_ovs_gcfg + 0xc));
      printk(&str_001066f8);
      lVar4 = 0;
    }
    else {
      printk(&str_001066a0);
      cvmx_fpa3_release_pool(FPA3_P((int)oct_ovs_gcfg[8]));
      lVar4 = 0;
    }
  }
  octeon3_ovs_free_rx_bufs();
  if (oct_ovs_gcfg != (undefined4 *)0x0) {
    kfree(oct_ovs_gcfg);
  }
  lVar4 = 0x100000;
LAB_001055e8:
  diagprint("init T tail\n");
  fpa_packet_pool_size = 0x800;
  fpa_packet_pool = *(ushort *)((char *)oct_ovs_gcfg + 0x20) & 0x3f;
  fpa_wqe_pool = fpa_packet_pool;
  cvm_ovs_vsw_poll_workqueue =
       __alloc_workqueue_key(&str_001064d0,0x2000a,1,0,0,"octeon3-ovs-pow-ethernet");
  if (cvm_ovs_vsw_poll_workqueue != 0) {
    lVar4 = kmem_cache_alloc(_DAT_001082d8,0xd0);
    if (lVar4 != 0) {
      uVar3 = 0xe003e;
      if ((DAT_0010811c & 1) != 0) {
        uVar3 = 0x3f003e;
      }
      uVar5 = 1;
      if ((DAT_0010811c & 1) != 0) {
        uVar5 = 0x1000000;
      }
      *(undefined4 *)(lVar4 + 0x1a8) = uVar3;
      *(undefined8 *)(lVar4 + 0x1a0) = uVar5;
      uVar11 = getHWRegister(in_HW_CPUNUM);
      *(uint *)(lVar4 + 0x1b4) = (uint)(uVar11 >> 7) & 3;
      /* INIT_DELAYED_WORK, not flattened stores (see alloc_dev). */
      INIT_DELAYED_WORK(&interface_work, cvm_ovs_interface_work_handler);
      queue_delayed_work_on(VSW_POLL_CPU(0x30),cvm_ovs_vsw_poll_workqueue,&interface_work,100);
      lVar6 = cvm_ovs_init_interrupts(lVar4);
      if (lVar6 != 0) {
        return 1;
      }
      lVar4 = cvm_ovs_enable_worker_threads(lVar4);
      if (lVar4 != 0) {
        return 1;
      }
      octeon_ciu3_errbits_disable_intsn(uVar13,0xc0008);
      /* Five disables, not six: the delay slots of the vendor call
       * sequence complete before the callee reads a1, so the
       * callee-visible args are {8,53,42,50,4f}.  Reading the
       * register writes pre-delay-slot creates a phantom sixth
       * call (an extra CIU clear+disable per boot). */
      octeon_ciu3_errbits_disable_intsn(uVar13,0xc0053);
      octeon_ciu3_errbits_disable_intsn(uVar13,0xc0042);
      octeon_ciu3_errbits_disable_intsn(uVar13,0xc0050);
      octeon_ciu3_errbits_disable_intsn(uVar13,0xc004f);
      printk(&str_00106678);
      return 0;
    }
    printk("%s: Cannot allocate memory for ovs dev\n","octeon_ovs_mod_init");
  }
  cvm_ovs_deinit_common_hw(uVar13);
  return 0xfffffffffffffff4;
LAB_001054e4:
  uVar11 = *(ulong *)(oct_ovs_gcfg + 0xf);
  uVar5 = __phys_addr(lVar4);
  SYNC(4);
  iVar14 = iVar14 + 1;
  *(undefined8 *)
   (((uVar11 & 0x300000000000000) >> 0x38) << 0x24 | 0x8001290000000000 |
   ((uVar11 & 0x3ff0000000000) >> 0x28) << 0x10) = uVar5;
  if (iVar14 == 8) goto LAB_0010594c;
  goto LAB_00105494;
LAB_0010594c:
  __cvmx_export_config();
  cvmx_pki_enable(uVar13);
  _DAT_8001f000000027fc = 0;
  lVar4 = 0;
  goto LAB_001055e8;
}

void vsw_cleanup(void)

{
  SYNC(4);
  destroy_workqueue(cvm_ovs_vsw_poll_workqueue);
  cvm_ovs_deinit_common_hw(*oct_ovs_gcfg);
  return;
}

