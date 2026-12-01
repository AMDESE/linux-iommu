// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Advanced Micro Devices, Inc.
 */

#define pr_fmt(fmt)     "AMD-Vi: " fmt
#define dev_fmt(fmt)    pr_fmt(fmt)

#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/iommu.h>
#include <linux/iommufd.h>
#include <linux/amd-iommu.h>
#include <uapi/linux/iommufd.h>

#include <asm/iommu.h>
#include <asm/irq_remapping.h>
#include <asm/set_memory.h>

#include "iommufd.h"
#include "amd_iommu.h"
#include "amd_iommu_types.h"
#include "amd_viommu.h"
#include "../iommu-pages.h"

bool amd_viommu_attach_ext_ir_kvm(struct amd_iommu_viommu *aviommu,
				  struct kvm *kvm,
				  void (*put_kvm)(struct kvm *kvm))
{
	lockdep_assert_held(&aviommu->vfctrl_lock);

	if (aviommu->ext_ir_kvm)
		return false;

	aviommu->ext_ir_kvm = kvm;
	aviommu->ext_ir_put_kvm = put_kvm;
	return true;
}

static void amd_viommu_put_kvm(struct kvm *kvm, void (*put_kvm)(struct kvm *kvm))
{
	if (!kvm)
		return;

	if (WARN_ON_ONCE(!put_kvm))
		return;

	put_kvm(kvm);
}

void amd_viommu_detach_ext_ir_kvm(struct amd_iommu_viommu *aviommu)
{
	void (*put_kvm)(struct kvm *kvm);
	struct kvm *kvm;

	mutex_lock(&aviommu->vfctrl_lock);
	kvm = aviommu->ext_ir_kvm;
	put_kvm = aviommu->ext_ir_put_kvm;
	aviommu->ext_ir_kvm = NULL;
	aviommu->ext_ir_put_kvm = NULL;
	mutex_unlock(&aviommu->vfctrl_lock);

	amd_viommu_put_kvm(kvm, put_kvm);
}

/*
 * Per-vIOMMU DevID / DomID tables share iommu->viommu_pdom:
 *   IOVA = base + gid * entry_size, gid in [1, VIOMMU_MAX_GID].
 * The 64GB gap between these bases is 0x10000 1MB DevID slots.
 * VIOMMU_MAX_GID is 0x7FFF, so a max-gid DevID window ends at
 * 0x1800000000 and cannot meet VIOMMU_DOMID_MAPPING_BASE.
 *
 * VIOMMU_MAX_GDEVID / VIOMMU_MAX_GDOMID are 16-bit guest DevID
 * and DomID table indices (hardware mapping-table width), not GID.
 */
#define VIOMMU_DEVID_MAPPING_BASE	0x1000000000ULL
#define VIOMMU_DEVID_MAPPING_ENTRY_SIZE	(1 << 20)

#define VIOMMU_MAX_GDOMID		0xFFFF
#define VIOMMU_DOMID_MAPPING_BASE	0x2000000000ULL
#define VIOMMU_DOMID_MAPPING_ENTRY_SIZE	(1 << 19)

static_assert(VIOMMU_DEVID_MAPPING_BASE +
	      (VIOMMU_MAX_GID + 1ULL) * VIOMMU_DEVID_MAPPING_ENTRY_SIZE <=
	      VIOMMU_DOMID_MAPPING_BASE);
static_assert(VIOMMU_DEVID_MAPPING_ENTRY_SIZE >=
	      (VIOMMU_MAX_GDEVID + 1ULL) * sizeof(u64));
static_assert(VIOMMU_DOMID_MAPPING_ENTRY_SIZE >=
	      (VIOMMU_MAX_GDOMID + 1ULL) * sizeof(u64));

#define VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL0_OFFSET	0x00
#define VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL1_OFFSET	0x08

#define EXT_INT_REMAP_TBL_L1_SIZE (PAGE_SIZE * 2)

static int viommu_enable(struct amd_iommu *iommu)
{
	/* The GstBufferTRPMode feature is checked by set and test */
	if (!iommu_feature_enable_and_check(iommu, CONTROL_GSTBUFFERTRPMODE))
		return -EINVAL;

	iommu_feature_enable(iommu, CONTROL_VCMD_EN);
	iommu_feature_enable(iommu, CONTROL_VIOMMU_EN);

	return 0;
}

static void viommu_disable(struct amd_iommu *iommu)
{
	if (!iommu->mmio_base)
		return;

	iommu_feature_disable(iommu, CONTROL_VIOMMU_EN);
	iommu_feature_disable(iommu, CONTROL_VCMD_EN);
	iommu_feature_disable(iommu, CONTROL_GSTBUFFERTRPMODE);
}

static void __init amd_viommu_vf_vfcntl_unmap(struct amd_iommu *iommu)
{
	if (iommu->vfctrl_base) {
		iounmap(iommu->vfctrl_base);
		iommu->vfctrl_base = NULL;
	}
	if (iommu->vf_cntl_phys) {
		release_mem_region(iommu->vf_cntl_phys, VIOMMU_VF_CNTL_MMIO_MAP_SIZE);
		iommu->vf_cntl_phys = 0;
	}

	if (iommu->vf_base) {
		iounmap(iommu->vf_base);
		iommu->vf_base = NULL;
	}
	if (iommu->vf_base_phys) {
		release_mem_region(iommu->vf_base_phys, VIOMMU_VF_MMIO_MAP_SIZE);
		iommu->vf_base_phys = 0;
	}
}


static bool viommu_cmdbuf_enabled(struct amd_iommu *iommu);
static void viommu_stuck_reclaim(struct amd_iommu *iommu, bool resched);

static void viommu_free_self_dev_data(struct amd_iommu *iommu)
{
	struct iommu_dev_data *dev_data = iommu->viommu_dev_data;
	struct dev_table_entry new = {};

	if (!dev_data)
		return;

	/*
	 * INV_DTE needs the command buffer. Skip it after
	 * disable_iommus() clears CONTROL_CMDBUF_EN. The init
	 * unwind still flushes while the buffer is enabled.
	 */
	if (viommu_cmdbuf_enabled(iommu)) {
		amd_iommu_make_clear_dte(iommu, dev_data->devid, &new);
		amd_iommu_update_dte(iommu, dev_data, &new);
	}
	amd_iommu_free_dev_data(iommu, dev_data);
	iommu->viommu_dev_data = NULL;
}

static int viommu_alloc_self_dev_data(struct amd_iommu *iommu)
{
	struct protection_domain *pdom = iommu->viommu_pdom;
	struct pt_iommu_amdv1_hw_info pt_info;
	struct iommu_dev_data *dev_data;
	struct dev_table_entry new = {};

	dev_data = amd_iommu_alloc_dev_data(iommu->devid);
	if (!dev_data) {
		pr_err("%s: Failed to allocate dev_data\n", __func__);
		return -ENOMEM;
	}
	/*
	 * Synthetic DTE for iommu->devid only: no struct device, so
	 * amd_iommu_update_dte() skips clone_aliases(), and not on
	 * pdom->dev_list (not an IOMMU-API attach).
	 *
	 * init_iommu_one_late() reserves this devid. rlookup is NULL, so
	 * probe never runs, and alloc must not reuse the self DTE slot.
	 */
	dev_data->dev = NULL;
	dev_data->domain = pdom;
	iommu->viommu_dev_data = dev_data;

	amd_iommu_make_clear_dte(iommu, iommu->devid, &new);
	pt_iommu_amdv1_hw_info(&pdom->amdv1, &pt_info);
	amd_iommu_set_dte_v1(dev_data, pdom, pdom->id, &pt_info, &new);
	amd_iommu_update_dte(iommu, dev_data, &new);
	return 0;
}

static void viommu_private_space_uninit(struct amd_iommu *iommu);
static void free_ext_int_remap_tbl(struct amd_iommu *iommu);

void __init amd_viommu_uninit(struct amd_iommu *iommu)
{
	if (iommu->viommu_stuck_ready) {
		cancel_delayed_work_sync(&iommu->viommu_stuck_work);
		viommu_stuck_reclaim(iommu, false);
		iommu->viommu_stuck_ready = false;
		cancel_delayed_work_sync(&iommu->viommu_stuck_work);
	}

	viommu_disable(iommu);
	iommu->flags &= ~AMD_IOMMU_FLAG_VIOMMU_EN;
	viommu_free_self_dev_data(iommu);
	free_ext_int_remap_tbl(iommu);
	viommu_private_space_uninit(iommu);
	amd_viommu_vf_vfcntl_unmap(iommu);
}

static int __init viommu_vf_vfcntl_init(struct amd_iommu *iommu)
{
	u32 lo, hi;
	u16 vsc;
	u64 vf_phys, vf_cntl_phys;

	vsc = pci_find_capability(iommu->dev, PCI_CAP_ID_VNDR);
	if (!vsc)
		return -ENODEV;

	pr_debug("device:%s, vsc offset:%04x\n",
		 pci_name(iommu->dev), vsc);

	/* Setting up VF and VF_CNTL MMIOs */
	pci_read_config_dword(iommu->dev, vsc + MMIO_VSC_VF_BAR_LO_OFFSET, &lo);
	pci_read_config_dword(iommu->dev, vsc + MMIO_VSC_VF_BAR_HI_OFFSET, &hi);
	vf_phys = hi;
	vf_phys = (vf_phys << 32) | lo;
	if (!(vf_phys & 1)) {
		pr_err(FW_BUG "vf_phys disabled\n");
		return -EINVAL;
	}
	vf_phys &= ~1ULL;
	if (!vf_phys) {
		pr_err(FW_BUG "vf_phys address is zero\n");
		return -EINVAL;
	}

	pci_read_config_dword(iommu->dev, vsc + MMIO_VSC_VF_CNTL_BAR_LO_OFFSET, &lo);
	pci_read_config_dword(iommu->dev, vsc + MMIO_VSC_VF_CNTL_BAR_HI_OFFSET, &hi);
	vf_cntl_phys = hi;
	vf_cntl_phys = (vf_cntl_phys << 32) | lo;
	if (!(vf_cntl_phys & 1)) {
		pr_err(FW_BUG "vf_cntl_phys disabled\n");
		return -EINVAL;
	}
	vf_cntl_phys &= ~1ULL;
	if (!vf_cntl_phys) {
		pr_err(FW_BUG "vf_cntl_phys address is zero\n");
		return -EINVAL;
	}

	/* Mapping 256MB of VF and 4MB of VF_CNTL BARs */
	iommu->vf_base = iommu_map_mmio_space(vf_phys, VIOMMU_VF_MMIO_MAP_SIZE);
	if (!iommu->vf_base) {
		pr_err("Can't reserve vf_base\n");
		goto err_out;
	}
	iommu->vf_base_phys = vf_phys;

	iommu->vfctrl_base = iommu_map_mmio_space(vf_cntl_phys, VIOMMU_VF_CNTL_MMIO_MAP_SIZE);
	if (!iommu->vfctrl_base) {
		pr_err("Can't reserve vfctrl_base\n");
		goto err_out;
	}
	iommu->vf_cntl_phys = vf_cntl_phys;

	pr_debug("%s: IOMMU device:%s, vf_base:%#llx, vfctrl_base:%#llx\n",
		 __func__, pci_name(iommu->dev), vf_phys, vf_cntl_phys);
	return 0;
err_out:
	amd_viommu_vf_vfcntl_unmap(iommu);
	return -ENOMEM;
}

/*
 * Restore WB and free @va. If WB restore fails, leak the pages so
 * UC-MINUS direct-map PTEs and the PAT memtype reservation are not
 * returned to the buddy allocator.
 */
static void viommu_priv_wb_free(void *va, size_t size)
{
	if (WARN_ON_ONCE(set_memory_wb((unsigned long)va,
				       size >> PAGE_SHIFT)))
		return;
	iommu_free_pages(va);
}

/*
 * Allocate backing pages, mark UC, and map at @iova in viommu_pdom.
 * *@out_va is NULL on any failure. @gfp is used for the backing
 * folio and iommu_map() page tables.
 */
static int viommu_priv_alloc_map(struct amd_iommu *iommu, u64 iova, size_t size,
				 gfp_t gfp, void **out_va)
{
	int ret;
	void *va;
	int nid = iommu && iommu->dev ? dev_to_node(&iommu->dev->dev) : NUMA_NO_NODE;

	*out_va = NULL;

	if (!iommu || !iommu->viommu_pdom)
		return -EINVAL;

	va = iommu_alloc_pages_node_sz(nid, gfp, size);
	if (!va)
		return -ENOMEM;

	/*
	 * IOMMU spec: backing storage must be UC. set_memory_uc()
	 * splits covering 2MB direct-map pages to 4K; set_memory_wb()
	 * does not re-coalesce them.
	 */
	ret = set_memory_uc((unsigned long)va, size >> PAGE_SHIFT);
	if (ret)
		goto err_uc;

	ret = iommu_map(&iommu->viommu_pdom->domain, iova,
			iommu_virt_to_phys(va), size,
			IOMMU_READ | IOMMU_WRITE, gfp);
	if (ret)
		goto err_uc;

	*out_va = va;
	return 0;

err_uc:
	viommu_priv_wb_free(va, size);
	return ret;
}

static bool viommu_cmdbuf_enabled(struct amd_iommu *iommu)
{
	if (!iommu->mmio_base)
		return false;
	return readq(iommu->mmio_base + MMIO_CONTROL_OFFSET) &
	       BIT_ULL(CONTROL_CMDBUF_EN);
}

/*
 * Unmap @iova if the command buffer is still enabled, restore WB, and
 * free @cpu_va. Skip IOTLB invalidation after disable_iommus().
 */
static void viommu_priv_unmap_free(struct amd_iommu *iommu, u64 iova, size_t size,
				   void *cpu_va)
{
	size_t unmapped;

	if (!cpu_va)
		return;
	if (!iommu || !iommu->viommu_pdom)
		return;

	if (viommu_cmdbuf_enabled(iommu)) {
		unmapped = iommu_unmap(&iommu->viommu_pdom->domain, iova, size);
		WARN_ON(unmapped != size);
	}

	viommu_priv_wb_free(cpu_va, size);
}

static void *alloc_private_subregion(struct amd_iommu *iommu, u64 base, size_t size)
{
	void *region = NULL;
	int ret;

	ret = viommu_priv_alloc_map(iommu, base, size, GFP_KERNEL, &region);
	if (ret)
		return NULL;

	pr_debug("%s: base=%#llx, size=%#lx, subregion=%#llx(%#llx)\n",
		 __func__, base, size, (unsigned long long)region, iommu_virt_to_phys(region));

	return region;
}

static void viommu_private_space_uninit(struct amd_iommu *iommu)
{
	int i;
	u64 base;
	struct protection_domain *pdom;
	struct iommu_domain *dom;

	pdom = iommu->viommu_pdom;
	if (!pdom)
		return;

	for (i = 0; i < VIOMMU_PRIV_SUBREGION_CNT; i++) {
		if (!iommu->viommu_priv_region[i])
			continue;
		base = VIOMMU_PRIV_REGION_BASE + (i * VIOMMU_PRIV_SUBREGION_SIZE);
		viommu_priv_unmap_free(iommu, base, VIOMMU_PRIV_SUBREGION_SIZE,
					     iommu->viommu_priv_region[i]);
		iommu->viommu_priv_region[i] = NULL;
	}

	dom = &pdom->domain;
	amd_iommu_pdom_unbind_iommu(iommu, pdom);
	amd_iommu_domain_free(dom);
	iommu->viommu_pdom = NULL;
}

static int viommu_private_space_init(struct amd_iommu *iommu)
{
	int i, ret;
	u64 base;
	struct iommu_domain *dom;
	struct protection_domain *pdom;
	struct pt_iommu_amdv1_hw_info pt_info;

	dom = amd_iommu_domain_alloc_paging_v1(&iommu->dev->dev, 0);
	if (IS_ERR(dom)) {
		pr_err("%s: Failed to initialize private space\n", __func__);
		return PTR_ERR(dom);
	}

	/*
	 * Skipped iommu_domain_init(). set_dte_entry() only programs
	 * v1 when type has __IOMMU_DOMAIN_PAGING.
	 */
	dom->type = IOMMU_DOMAIN_UNMANAGED;

	pdom = to_pdomain(dom);
	iommu->viommu_pdom = pdom;

	ret = amd_iommu_pdom_bind_iommu(iommu, pdom);
	if (ret) {
		amd_iommu_domain_free(dom);
		iommu->viommu_pdom = NULL;
		return ret;
	}

	/*
	 * Each private region requires to 8MB of memory to be allocated
	 * and mapped. Split the region into 4 x 2MB-subregion.
	 */
	for (i = 0; i < VIOMMU_PRIV_SUBREGION_CNT; i++) {
		base = VIOMMU_PRIV_REGION_BASE + (i * VIOMMU_PRIV_SUBREGION_SIZE);
		iommu->viommu_priv_region[i] = alloc_private_subregion(iommu, base,
								       VIOMMU_PRIV_SUBREGION_SIZE);
		if (!iommu->viommu_priv_region[i]) {
			pr_err("%s: Failed to allocate vIOMMU private subregion %d\n", __func__, i);
			viommu_private_space_uninit(iommu);
			return -ENOMEM;
		}
	}

	pt_iommu_amdv1_hw_info(&pdom->amdv1, &pt_info);
	pr_debug("%s: devid=%#x, pte_root=%#llx\n",
		 __func__, iommu->devid,
		 (unsigned long long)pt_info.host_pt_root);

	return 0;
}

/*
 * Returns VF MMIO BAR offset for the given guest ID which will be
 * mapped to guest vIOMMU 3rd 4K MMIO address
 */
u64 amd_viommu_get_vfmmio_addr(struct amd_iommu *iommu, u16 gid)
{
	if (WARN_ON(!iommu->vf_base_phys || gid > VIOMMU_MAX_GID))
		return 0;

	return iommu->vf_base_phys + gid * VIOMMU_VF_MMIO_ENTRY_SIZE;
}

/*
 * L1 IRT is indexed by 10-bit value (1024 entries),
 * each entry is 8 bytes (64-bit). So, the L1 table is 8K bytes.
 */
static int alloc_ext_int_remap_tbl(struct amd_iommu *iommu)
{
	iommu->ext_ir_table = (void *) __get_free_pages(GFP_KERNEL | __GFP_ZERO,
							get_order(EXT_INT_REMAP_TBL_L1_SIZE));

	return iommu->ext_ir_table ? 0 : -ENOMEM;
}

static void free_ext_int_remap_tbl(struct amd_iommu *iommu)
{
	unsigned long flags;
	struct ext_irte *eirte;
	struct hlist_node *tmp;
	int bkt, i;

	if (!iommu->ext_ir_table)
		return;

	spin_lock_irqsave(&iommu->ext_irte_hlist_lock, flags);
	hash_for_each_safe(iommu->ext_irte_hlist, bkt, tmp, eirte, hnode) {
		hash_del(&eirte->hnode);
		kfree(eirte);
	}
	spin_unlock_irqrestore(&iommu->ext_irte_hlist_lock, flags);

	for (i = 0; i < EXT_INT_REMAP_TBL_L1_SIZE / sizeof(u64); i++) {
		u64 l1 = iommu->ext_ir_table[i];

		if (l1 & 1ULL)
			iommu_free_pages(iommu_phys_to_virt(
				l1 & 0x000FFFFFFFFFFFC0));
	}

	free_pages((unsigned long)iommu->ext_ir_table,
		   get_order(EXT_INT_REMAP_TBL_L1_SIZE));
	iommu->ext_ir_table = NULL;
}

static void viommu_stuck_workfn(struct work_struct *work);

int __init amd_viommu_init(struct amd_iommu *iommu)
{
	int ret;

	INIT_LIST_HEAD(&iommu->viommu_stuck);
	mutex_init(&iommu->viommu_stuck_lock);
	INIT_DELAYED_WORK(&iommu->viommu_stuck_work, viommu_stuck_workfn);
	iommu->viommu_stuck_ready = true;

	ret = viommu_vf_vfcntl_init(iommu);
	if (ret)
		return ret;

	ret = viommu_private_space_init(iommu);
	if (ret)
		goto err;

	hash_init(iommu->ext_irte_hlist);
	spin_lock_init(&iommu->ext_irte_hlist_lock);

	ret = alloc_ext_int_remap_tbl(iommu);
	if (ret)
		goto err;

	ret = viommu_alloc_self_dev_data(iommu);
	if (ret)
		goto err;

	/*
	 * Program the ExtIRT into the DTE.
	 *  - DTE[IntTabBase] = 8K-aligned address
	 *  - DTE[IntTabLen] = 1024 entries (value b'1010)
	 */
	amd_iommu_update_dte_ir(iommu, iommu->viommu_dev_data,
				iommu_virt_to_phys(iommu->ext_ir_table),
				DTE_EXT_INTTABLEN_L1);

	ret = viommu_enable(iommu);
	if (ret)
		goto err;
	iommu->flags |= AMD_IOMMU_FLAG_VIOMMU_EN;
	return 0;
err:
	amd_viommu_uninit(iommu);
	return ret;
}

static int __maybe_unused alloc_private_vm_region(struct amd_iommu *iommu, u64 **entry,
						 u64 base, size_t size, u16 gid)
{
	int ret;
	void *va = NULL;
	u64 addr = base + (gid * size);

	/* Charge the caller; boot IPA stays GFP_KERNEL. */
	ret = viommu_priv_alloc_map(iommu, addr, size, GFP_KERNEL_ACCOUNT, &va);
	if (ret) {
		*entry = NULL;
		return ret;
	}

	*entry = (u64 *)va;

	pr_debug("%s: entry=%#llx(%#llx), addr=%#llx, size=%#lx\n", __func__,
		 (unsigned long long)*entry, iommu_virt_to_phys(*entry), addr, size);

	return 0;
}

static void __maybe_unused free_private_vm_region(struct amd_iommu *iommu, u64 **entry,
						  u64 base, size_t size, u16 gid)
{
	u64 addr = base + (gid * size);

	if (!iommu || !iommu->viommu_pdom || !*entry)
		return;

	pr_debug("%s: entry=%#llx(%#llx), base=%#llx, addr=%#llx, size=%#lx\n",
		 __func__, (unsigned long long)*entry,
		 iommu_virt_to_phys(*entry), base, addr, size);

	viommu_priv_unmap_free(iommu, addr, size, *entry);

	*entry = NULL;
}

#define DEVID_ENTRY_GDEVID_MASK		GENMASK_ULL(61, 46)
#define DEVID_ENTRY_QUEUEID_MASK	GENMASK_ULL(45, 30)
#define DEVID_ENTRY_HDEVID_MASK		GENMASK_ULL(29, 14)
#define DEVID_ENTRY_WRITE		BIT_ULL(63)
#define DEVID_ENTRY_VALID		BIT_ULL(0)

#define VIOMMU_VFCTRL_PREFILL_RESCHED	256

/*
 * CONTROL0/CONTROL1 bit 63 (WRITE) is a doorbell: hardware copies one
 * entry into the IPA-backed table and clears WRITE when that DMA write
 * retires. This is not a command-buffer operation;
 * iommu_completion_wait() does not drain it. A readq() of CONTROL_EN
 * is also unrelated. Poll WRITE=0 before ringing a new doorbell and
 * after each write so the table update is retired before the caller
 * unmaps the window.
 *
 * Returns 0, or -ETIMEDOUT if the bit is still set after 100 ms.
 */
static int vfctrl_wait_write_clear(struct amd_iommu *iommu, u16 gid,
				   unsigned int offset)
{
	u8 __iomem *reg = VIOMMU_VFCTRL_MMIO_BASE(iommu, gid) + offset;
	int i;

	for (i = 0; i < LOOP_TIMEOUT; i++) {
		if (!(readq(reg) & DEVID_ENTRY_WRITE))
			return 0;
		udelay(1);
	}
	pr_err("%s: WRITE timeout gid=%#x offset=%#x val=%#llx\n",
	       __func__, gid, offset, readq(reg));
	return -ETIMEDOUT;
}

/*
 * Ring one doorbell. -EBUSY: the previous WRITE is still set and @val
 * was not written. -ETIMEDOUT: @val was written and WRITE did not clear.
 */
static int vfctrl_ring_write(struct amd_iommu *iommu, u16 gid,
			     unsigned int offset, u64 val)
{
	if (vfctrl_wait_write_clear(iommu, gid, offset))
		return -EBUSY;

	writeq(val, VIOMMU_VFCTRL_MMIO_BASE(iommu, gid) + offset);
	if (vfctrl_wait_write_clear(iommu, gid, offset))
		return -ETIMEDOUT;
	return 0;
}

/*
 * Guest DevID table update via VFCTRL CONTROL0.
 *
 * TODO: The driver does not support QueueID yet,
 *       so current callers pass 0. This will be
 *       enhanced in the future.
 */
static int set_device_mapping_unlocked(struct amd_iommu *iommu, u16 gid,
				       u16 hdev_id, u16 gdev_id, u16 queue_id)
{
	u64 val;

	val = FIELD_PREP(DEVID_ENTRY_GDEVID_MASK, gdev_id) |
	      FIELD_PREP(DEVID_ENTRY_QUEUEID_MASK, queue_id) |
	      FIELD_PREP(DEVID_ENTRY_HDEVID_MASK, hdev_id) |
	      DEVID_ENTRY_WRITE | DEVID_ENTRY_VALID;

	return vfctrl_ring_write(iommu, gid,
				 VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL0_OFFSET,
				 val);
}

/*
 * Program the DevID via VFCTRL CONTROL0. Waits for WRITE to clear so
 * the IPA table DMA has retired before return. Serialized by
 * aviommu->vfctrl_lock: CONTROL0 is shared by all vDevices on this gid.
 */
int amd_viommu_set_device_mapping(struct amd_iommu_viommu *aviommu,
				  u16 hdev_id, u16 gdev_id)
{
	struct amd_iommu *iommu = container_of(aviommu->core.iommu_dev,
					       struct amd_iommu, iommu);
	int ret;

	pr_debug("%s: iommu_devid=%#x, gid=%#x, hdev_id=%#x, gdev_id=%#x\n",
		 __func__, pci_dev_id(iommu->dev), aviommu->gid, hdev_id,
		 gdev_id);

	mutex_lock(&aviommu->vfctrl_lock);
	ret = set_device_mapping_unlocked(iommu, aviommu->gid, hdev_id,
					  gdev_id, 0);
	mutex_unlock(&aviommu->vfctrl_lock);
	return ret;
}

#define DOMID_ENTRY_GDOMID_MASK	GENMASK_ULL(61, 46)
#define DOMID_ENTRY_HDOMID_MASK	GENMASK_ULL(29, 14)
#define DOMID_ENTRY_VALID		BIT_ULL(0)
#define DOMID_ENTRY_WRITE		BIT_ULL(63)

/*
 * Guest DomID table update via VFCTRL CONTROL1. Same WRITE-bit
 * doorbell as CONTROL0.
 */
static int domain_id_update_unlocked(struct amd_iommu *iommu, u16 gid,
				     u16 hdom_id, u16 gdom_id)
{
	u64 val;

	val = FIELD_PREP(DOMID_ENTRY_GDOMID_MASK, gdom_id) |
	      FIELD_PREP(DOMID_ENTRY_HDOMID_MASK, hdom_id) |
	      DOMID_ENTRY_WRITE | DOMID_ENTRY_VALID;

	return vfctrl_ring_write(iommu, gid,
				 VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL1_OFFSET,
				 val);
}

/*
 * Program a gdom_id -> hdom_id entry through VFCTRL CONTROL1.
 * Caller must hold aviommu->vfctrl_lock.
 *
 * -EBUSY: the doorbell was not written; the previous map is unchanged.
 * -ETIMEDOUT: the new map was written and WRITE is still set.
 */
int amd_viommu_domain_id_update_locked(struct amd_iommu_viommu *aviommu,
				       u16 hdom_id, u16 gdom_id)
{
	struct amd_iommu *iommu =
		container_of(aviommu->core.iommu_dev, struct amd_iommu, iommu);

	lockdep_assert_held(&aviommu->vfctrl_lock);
	return domain_id_update_unlocked(iommu, aviommu->gid, hdom_id, gdom_id);
}

static bool viommu_vfctrl_ready(struct amd_iommu *iommu)
{
	return iommu->vfctrl_base && viommu_cmdbuf_enabled(iommu);
}

/*
 * Poll CONTROL0 and CONTROL1 whenever VFCTRL MMIO is mapped. The
 * doorbell is an MMIO store into the IPA-backed tables, so a disabled
 * command buffer does not mean WRITE has retired. Do not rewrite
 * 0..0xFFFF: vDevice destroy and nested_domain_free already restored
 * idle entries.
 *
 * Returns 0 when CONTROL0's WRITE bit is clear. *@ctrl1_ret is the
 * CONTROL1 result. A negative errno means that bit is still set.
 * If MMIO is gone there is nothing to poll.
 */
static int viommu_drain_mapping(struct amd_iommu *iommu,
				struct amd_iommu_viommu *aviommu,
				int *ctrl1_ret)
{
	u16 gid = aviommu->gid;
	int ret0 = 0, ret1 = 0;

	*ctrl1_ret = 0;
	if (!iommu->vfctrl_base)
		return 0;

	mutex_lock(&aviommu->vfctrl_lock);
	ret0 = vfctrl_wait_write_clear(iommu, gid,
			VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL0_OFFSET);
	ret1 = vfctrl_wait_write_clear(iommu, gid,
			VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL1_OFFSET);
	mutex_unlock(&aviommu->vfctrl_lock);
	*ctrl1_ret = ret1;
	return ret0;
}

static void viommu_prefill_resched(struct amd_iommu_viommu *aviommu, int i)
{
	lockdep_assert_held(&aviommu->vfctrl_lock);

	if ((i & (VIOMMU_VFCTRL_PREFILL_RESCHED - 1)) !=
	    VIOMMU_VFCTRL_PREFILL_RESCHED - 1)
		return;

	mutex_unlock(&aviommu->vfctrl_lock);
	cond_resched();
	mutex_lock(&aviommu->vfctrl_lock);
}

/*
 * Prefill every guest ID so hardware never sees an unknown mapping.
 * Map all gdom_id to the nest parent domain ID, and all gdev_id with
 * hdev_id 0 and QueueID 0. Cannot be scoped to IDs in use: none exist
 * yet, and INVALIDATE_IOMMU_ALL walks the HW table.
 *
 * Drop vfctrl_lock every VIOMMU_VFCTRL_PREFILL_RESCHED doorbells so
 * the 128K MMIO loop can yield. Safe on init: vDevice/nested attach
 * cannot run until viommu->ops is published after init_one().
 */
static int viommu_prefill_mapping(struct amd_iommu *iommu,
				  struct amd_iommu_viommu *aviommu)
{
	int i, ret = 0;
	u16 gid = aviommu->gid;

	if (!viommu_vfctrl_ready(iommu))
		return 0;

	mutex_lock(&aviommu->vfctrl_lock);
	if (aviommu->domid_table) {
		for (i = 0; i <= VIOMMU_MAX_GDOMID; i++) {
			ret = domain_id_update_unlocked(iommu, gid,
							aviommu->parent->id, i);
			if (ret)
				break;
			viommu_prefill_resched(aviommu, i);
		}
	}

	if (!ret && aviommu->devid_table) {
		for (i = 0; i <= VIOMMU_MAX_GDEVID; i++) {
			ret = set_device_mapping_unlocked(iommu, gid, 0, i, 0);
			if (ret)
				break;
			viommu_prefill_resched(aviommu, i);
		}
	}
	mutex_unlock(&aviommu->vfctrl_lock);
	return ret;
}

/*
 * One gid whose CONTROL WRITE bit did not clear. The amd_iommu_viommu
 * is gone when destroy returns, so the record lives on the IOMMU.
 * Pages stay mapped until the bit reads zero.
 */
struct viommu_stuck_gid {
	struct list_head list;
	u16 gid;
	bool ctrl0;
	bool ctrl1;
	u64 *devid;
	u64 *domid;
	u64 devid_iova;
	u64 domid_iova;
	size_t devid_size;
	size_t domid_size;
};

/* Bit 63 is WRITE on both CONTROL0 and CONTROL1. */
static bool vfctrl_write_pending(struct amd_iommu *iommu, u16 gid,
				 unsigned int offset)
{
	u8 __iomem *reg = VIOMMU_VFCTRL_MMIO_BASE(iommu, gid) + offset;

	return !!(readq(reg) & DEVID_ENTRY_WRITE);
}

static struct viommu_stuck_gid *viommu_stuck_find(struct amd_iommu *iommu,
						  u16 gid)
{
	struct viommu_stuck_gid *s;

	lockdep_assert_held(&iommu->viommu_stuck_lock);
	list_for_each_entry(s, &iommu->viommu_stuck, list) {
		if (s->gid == gid)
			return s;
	}
	return NULL;
}

static void viommu_stuck_workfn(struct work_struct *work)
{
	struct amd_iommu *iommu = container_of(to_delayed_work(work),
					       struct amd_iommu,
					       viommu_stuck_work);

	viommu_stuck_reclaim(iommu, true);
}

static void viommu_stuck_reclaim(struct amd_iommu *iommu, bool resched)
{
	struct viommu_stuck_gid *s, *tmp;
	LIST_HEAD(done);
	bool pending = false;

	if (!iommu->vfctrl_base)
		return;

	mutex_lock(&iommu->viommu_stuck_lock);
	list_for_each_entry_safe(s, tmp, &iommu->viommu_stuck, list) {
		if (s->ctrl0 &&
		    !vfctrl_write_pending(iommu, s->gid,
				VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL0_OFFSET))
			s->ctrl0 = false;
		if (s->ctrl1 &&
		    !vfctrl_write_pending(iommu, s->gid,
				VIOMMU_VFCTRL_GUEST_DID_MAP_CONTROL1_OFFSET))
			s->ctrl1 = false;
		if (!s->ctrl0 && !s->ctrl1)
			list_move(&s->list, &done);
	}
	pending = !list_empty(&iommu->viommu_stuck);
	mutex_unlock(&iommu->viommu_stuck_lock);

	list_for_each_entry_safe(s, tmp, &done, list) {
		if (s->devid)
			viommu_priv_unmap_free(iommu, s->devid_iova,
					       s->devid_size, s->devid);
		if (s->domid)
			viommu_priv_unmap_free(iommu, s->domid_iova,
					       s->domid_size, s->domid);
		ida_free(&iommu->gid_ida, s->gid);
		list_del(&s->list);
		kfree(s);
	}

	if (resched && pending && iommu->viommu_stuck_ready)
		schedule_delayed_work(&iommu->viommu_stuck_work, HZ);
}

static void viommu_stuck_adopt(struct viommu_stuck_gid *s, bool ctrl0,
			       bool stuck, u64 *cpu, u64 iova, size_t size)
{
	if (!stuck)
		return;

	if (ctrl0) {
		s->ctrl0 = true;
		if (!cpu)
			return;
		if (s->devid) {
			pr_err("vIOMMU stuck DevID window already parked\n");
			return;
		}
		s->devid = cpu;
		s->devid_iova = iova;
		s->devid_size = size;
	} else {
		s->ctrl1 = true;
		if (!cpu)
			return;
		if (s->domid) {
			pr_err("vIOMMU stuck DomID window already parked\n");
			return;
		}
		s->domid = cpu;
		s->domid_iova = iova;
		s->domid_size = size;
	}
}

/*
 * Keep @gid allocated and the stuck window mapped. Returns -EBUSY.
 * On allocation failure the pages and the gid are leaked on purpose:
 * freeing either would let a later map reuse an in-flight DMA target.
 */
static int viommu_park_gid(struct amd_iommu *iommu, u16 gid,
			   bool ctrl0, u64 *devid,
			   bool ctrl1, u64 *domid)
{
	struct viommu_stuck_gid *s, *old;
	u64 devid_iova, domid_iova;

	if (!ctrl0 && !ctrl1)
		return 0;

	devid_iova = VIOMMU_DEVID_MAPPING_BASE +
		     (u64)gid * VIOMMU_DEVID_MAPPING_ENTRY_SIZE;
	domid_iova = VIOMMU_DOMID_MAPPING_BASE +
		     (u64)gid * VIOMMU_DOMID_MAPPING_ENTRY_SIZE;

	if (!iommu->viommu_stuck_ready) {
		pr_err("vIOMMU gid %#x WRITE stuck during init unwind\n", gid);
		return -EBUSY;
	}

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s) {
		pr_err("vIOMMU gid %#x WRITE stuck; leaking map pages\n", gid);
		return -EBUSY;
	}

	s->gid = gid;
	viommu_stuck_adopt(s, true, ctrl0, devid,
			   devid_iova, VIOMMU_DEVID_MAPPING_ENTRY_SIZE);
	viommu_stuck_adopt(s, false, ctrl1, domid,
			   domid_iova, VIOMMU_DOMID_MAPPING_ENTRY_SIZE);

	mutex_lock(&iommu->viommu_stuck_lock);
	old = viommu_stuck_find(iommu, gid);
	if (old) {
		viommu_stuck_adopt(old, true, s->ctrl0, s->devid,
				   devid_iova, VIOMMU_DEVID_MAPPING_ENTRY_SIZE);
		viommu_stuck_adopt(old, false, s->ctrl1, s->domid,
				   domid_iova, VIOMMU_DOMID_MAPPING_ENTRY_SIZE);
		mutex_unlock(&iommu->viommu_stuck_lock);
		kfree(s);
	} else {
		list_add(&s->list, &iommu->viommu_stuck);
		mutex_unlock(&iommu->viommu_stuck_lock);
	}
	schedule_delayed_work(&iommu->viommu_stuck_work, HZ);
	return -EBUSY;
}

int amd_viommu_uninit_one(struct amd_iommu *iommu,
			  struct amd_iommu_viommu *aviommu)
{
	u64 *devid, *domid;
	int ret0, ret1 = 0;

	pr_debug("%s: gid=%u\n", __func__, aviommu->gid);

	/*
	 * Free a window only after its WRITE bit reads zero. A stuck
	 * bit keeps the pages and the gid until reclaim sees it clear.
	 */
	ret0 = viommu_drain_mapping(iommu, aviommu, &ret1);
	devid = aviommu->devid_table;
	domid = aviommu->domid_table;

	if (!ret0) {
		free_private_vm_region(iommu, &aviommu->devid_table,
				       VIOMMU_DEVID_MAPPING_BASE,
				       VIOMMU_DEVID_MAPPING_ENTRY_SIZE,
				       aviommu->gid);
	} else {
		aviommu->devid_table = NULL;
	}

	if (!ret1) {
		free_private_vm_region(iommu, &aviommu->domid_table,
				       VIOMMU_DOMID_MAPPING_BASE,
				       VIOMMU_DOMID_MAPPING_ENTRY_SIZE,
				       aviommu->gid);
	} else {
		aviommu->domid_table = NULL;
	}

	if (ret0 || ret1)
		return viommu_park_gid(iommu, aviommu->gid,
				       ret0, devid, ret1, domid);
	return 0;
}

int amd_viommu_init_one(struct amd_iommu *iommu, struct amd_iommu_viommu *viommu)
{
	int ret;

	if (iommu->viommu_stuck_ready)
		viommu_stuck_reclaim(iommu, true);

	ret = alloc_private_vm_region(iommu, &viommu->devid_table,
				      VIOMMU_DEVID_MAPPING_BASE,
				      VIOMMU_DEVID_MAPPING_ENTRY_SIZE,
				      viommu->gid);
	if (ret)
		goto err_out;

	ret = alloc_private_vm_region(iommu, &viommu->domid_table,
				      VIOMMU_DOMID_MAPPING_BASE,
				      VIOMMU_DOMID_MAPPING_ENTRY_SIZE,
				      viommu->gid);
	if (ret)
		goto err_out;

	ret = viommu_prefill_mapping(iommu, viommu);
	if (ret)
		goto err_out;

	return 0;
err_out:
	/*
	 * -EBUSY from uninit means the gid is parked. A prefill -EBUSY
	 * whose WRITE bit then cleared is a finished timeout, so report
	 * -ETIMEDOUT and let the caller free the gid.
	 */
	if (amd_viommu_uninit_one(iommu, viommu) == -EBUSY)
		return -EBUSY;
	if (ret == -EBUSY)
		return -ETIMEDOUT;
	return ret;
}

static const struct amd_viommu_reg_flag amd_viommu_cmd_flags[] = {
	{ VIOMMU_VFCTRL_CMD_EN, IOMMU_HW_QUEUE_FLAG_AMD_CMDBUF_EN },
	{ VIOMMU_VFCTRL_CMD_COMWAIT_EN, IOMMU_HW_QUEUE_FLAG_AMD_COMWAIT_EN },
};

static const struct amd_viommu_reg_flag amd_viommu_evt_flags[] = {
	{ VIOMMU_VFCTRL_EVT_LOG_EN, IOMMU_HW_QUEUE_FLAG_AMD_EVT_LOG_EN },
	{ VIOMMU_VFCTRL_EVT_INT_EN, IOMMU_HW_QUEUE_FLAG_AMD_EVT_INT_EN },
};

static const struct amd_viommu_reg_flag amd_viommu_ppr_flags[] = {
	{ VIOMMU_VFCTRL_PPRLOG_EN, IOMMU_HW_QUEUE_FLAG_AMD_PPRLOG_EN },
	{ VIOMMU_VFCTRL_PPRINT_EN, IOMMU_HW_QUEUE_FLAG_AMD_PPRINT_EN },
	{ VIOMMU_VFCTRL_PPR_EN, IOMMU_HW_QUEUE_FLAG_AMD_PPR_EN },
	{ VIOMMU_VFCTRL_PPR_AUTO_RSP_EN, IOMMU_HW_QUEUE_FLAG_AMD_PPR_AUTO_RSP_EN },
	{ VIOMMU_VFCTRL_PPR_BLKSTOPMRK_EN, IOMMU_HW_QUEUE_FLAG_AMD_BLKSTOPMRK_EN },
	{ VIOMMU_VFCTRL_PPR_AUTO_RSP_AON, IOMMU_HW_QUEUE_FLAG_AMD_PPR_AUTO_RSP_AON },
};

/*
 * The one table describing the three guest ring control registers. The queue
 * allocation path programs them from it and migration saves, checks and arms
 * them from it.
 */
const struct amd_viommu_ring_desc amd_viommu_rings[AMD_VIOMMU_GUEST_RINGS] = {
	[AMD_VIOMMU_RING_CMD] = {
		.type = IOMMU_HW_QUEUE_TYPE_AMD_CMD,
		.ctrl_off = VIOMMU_VFCTRL_MMIO_GUEST_COMMAND_CONTROL_OFFSET,
		.head_off = VIOMMU_VF_MMIO_OFF(MMIO_CMD_HEAD_OFFSET),
		.tail_off = VIOMMU_VF_MMIO_OFF(MMIO_CMD_TAIL_OFFSET),
		.len_mask = VIOMMU_VFCTRL_CMD_LEN,
		.base_mask = VIOMMU_VFCTRL_CMD_BASE,
		.flags = amd_viommu_cmd_flags,
		.nr_flags = ARRAY_SIZE(amd_viommu_cmd_flags),
	},
	[AMD_VIOMMU_RING_EVT] = {
		.type = IOMMU_HW_QUEUE_TYPE_AMD_EVT,
		.ctrl_off = VIOMMU_VFCTRL_MMIO_GUEST_EVENT_CONTROL_OFFSET,
		.head_off = VIOMMU_VF_MMIO_OFF(MMIO_EVT_HEAD_OFFSET),
		.tail_off = VIOMMU_VF_MMIO_OFF(MMIO_EVT_TAIL_OFFSET),
		.len_mask = VIOMMU_VFCTRL_EVT_LEN,
		.base_mask = VIOMMU_VFCTRL_EVT_BASE,
		.flags = amd_viommu_evt_flags,
		.nr_flags = ARRAY_SIZE(amd_viommu_evt_flags),
	},
	[AMD_VIOMMU_RING_PPR] = {
		.type = IOMMU_HW_QUEUE_TYPE_AMD_PPR,
		.ctrl_off = VIOMMU_VFCTRL_MMIO_GUEST_PPR_CONTROL_OFFSET,
		.head_off = VIOMMU_VF_MMIO_OFF(MMIO_PPR_HEAD_OFFSET),
		.tail_off = VIOMMU_VF_MMIO_OFF(MMIO_PPR_TAIL_OFFSET),
		.len_mask = VIOMMU_VFCTRL_PPR_LEN,
		.base_mask = VIOMMU_VFCTRL_PPR_BASE,
		.flags = amd_viommu_ppr_flags,
		.nr_flags = ARRAY_SIZE(amd_viommu_ppr_flags),
	},
};

const struct amd_viommu_ring_desc *amd_viommu_ring_for_type(u32 type)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(amd_viommu_rings); i++)
		if (amd_viommu_rings[i].type == type)
			return &amd_viommu_rings[i];

	return NULL;
}

static void amd_viommu_hw_queue_disable_wait(struct amd_iommu_viommu *aviommu,
					     const struct amd_viommu_ring_desc *desc,
					     u8 __iomem *vfctrl)
{
	u64 enable_mask = amd_viommu_ring_enable_mask(desc);
	u64 val;
	int i;

	lockdep_assert_held(&aviommu->vfctrl_lock);

	val = readq(vfctrl + desc->ctrl_off);
	val &= ~enable_mask;
	writeq(val, vfctrl + desc->ctrl_off);

	for (i = 0; i < LOOP_TIMEOUT; i++) {
		val = readq(vfctrl + desc->ctrl_off);
		if (!(val & enable_mask))
			return;
		udelay(1);
	}
	pr_debug("%s: disable timeout gid=%#x offset=%#x val=%#llx\n",
	       __func__, aviommu->gid, desc->ctrl_off, val);
}

static void amd_viommu_hw_queue_destroy(struct iommufd_hw_queue *hw_queue)
{
	struct iommufd_viommu *viommu = hw_queue->viommu;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	struct amd_iommu *iommu = container_of(viommu->iommu_dev, struct amd_iommu, iommu);
	const struct amd_viommu_ring_desc *desc;
	u8 __iomem *vfctrl;
	u64 val;

	desc = amd_viommu_ring_for_type(hw_queue->type);
	if (WARN_ON_ONCE(!desc))
		return;

	vfctrl = VIOMMU_VFCTRL_MMIO_BASE(iommu, aviommu->gid);

	mutex_lock(&aviommu->vfctrl_lock);
	if (aviommu->hw_queues[desc - amd_viommu_rings] == hw_queue) {
		amd_viommu_hw_queue_disable_wait(aviommu, desc, vfctrl);
		val = readq(vfctrl + desc->ctrl_off);
		val &= ~(desc->base_mask | desc->len_mask |
			 amd_viommu_ring_enable_mask(desc));
		writeq(val, vfctrl + desc->ctrl_off);
		aviommu->hw_queues[desc - amd_viommu_rings] = NULL;
	}
	mutex_unlock(&aviommu->vfctrl_lock);
}

/*
 * The enable bits come from hw_queue->flags and may be zero. During migration,
 * restore allocates the ring with its enables masked off and COMMIT_RESTORE
 * arms it afterwards.
 */
int amd_viommu_set_hw_queue_flags(struct iommufd_hw_queue *hw_queue)
{
	struct iommufd_viommu *viommu = hw_queue->viommu;
	struct amd_iommu_viommu *aviommu =
		container_of(viommu, struct amd_iommu_viommu, core);
	struct amd_iommu *iommu =
		container_of(viommu->iommu_dev, struct amd_iommu, iommu);
	const struct amd_viommu_ring_desc *desc;
	u8 __iomem *vfctrl;
	unsigned int slot;
	u64 val;
	int ret = 0;

	desc = amd_viommu_ring_for_type(hw_queue->type);
	if (!desc)
		return -EINVAL;
	slot = desc - amd_viommu_rings;

	if (hw_queue->flags & ~amd_viommu_ring_queue_flags(desc))
		return -EINVAL;
	if (!IS_ALIGNED(hw_queue->base_addr, SZ_4K))
		return -EINVAL;
	if (hw_queue->base_addr & ~VIOMMU_HWQ_GPA_MASK)
		return -EINVAL;
	if (!is_power_of_2(hw_queue->length) ||
	    hw_queue->length < SZ_4K || hw_queue->length > SZ_512K)
		return -EINVAL;

	vfctrl = VIOMMU_VFCTRL_MMIO_BASE(iommu, aviommu->gid);

	mutex_lock(&aviommu->vfctrl_lock);
	if (aviommu->hw_queues[slot]) {
		ret = -EEXIST;
		goto out_unlock;
	}

	val = readq(vfctrl + desc->ctrl_off);
	val &= ~(desc->base_mask | desc->len_mask |
		 amd_viommu_ring_enable_mask(desc));
	val |= field_prep(desc->len_mask, ilog2(hw_queue->length) - 4);
	/* The base field holds GPA bit 12 up, wherever the ring puts it */
	val |= field_prep(desc->base_mask, hw_queue->base_addr >> PAGE_SHIFT);
	val |= amd_viommu_ring_reg_bits(desc, hw_queue->flags);
	writeq(val, vfctrl + desc->ctrl_off);

	aviommu->hw_queues[slot] = hw_queue;
	hw_queue->destroy = amd_viommu_hw_queue_destroy;
out_unlock:
	mutex_unlock(&aviommu->vfctrl_lock);

	if (!ret)
		pr_debug("%s: iommu_devid=%#x, gid=%#x, type=%#x, addr=%#llx, len=%#lx, flags=%#x, val=%#llx\n",
			 __func__, iommu->devid, aviommu->gid, hw_queue->type,
			 hw_queue->base_addr, hw_queue->length,
			 hw_queue->flags, val);

	return ret;
}

/*****************************************************
 * Extended interrupt remapping support
 */
#define EXT_IR_ID(x, y)		(((x & 0x3) << 16) | (y & 0xFFFF))
#define EXT_IR_ID_2_TYPE(x)	((x >> 16) & 0x3)
#define EXT_IR_ID_2_L1(x)	((x >> 8) & 0x3FF)
#define EXT_IR_ID_2_L2(x)	(x & 0xFF)

static struct ext_irte *lookup_ext_irte(struct amd_iommu *iommu, u32 ext_id)
{
	struct ext_irte *tmp;

	hash_for_each_possible(iommu->ext_irte_hlist, tmp, hnode, ext_id) {
		if (tmp->ext_id == ext_id)
			return tmp;
	}
	return NULL;
}

static struct irte_ga *ext_ir_l2_table(struct amd_iommu *iommu, u32 l1_index)
{
	u64 l1 = iommu->ext_ir_table[l1_index];

	if (!(l1 & 1ULL))
		return NULL;

	return iommu_phys_to_virt(l1 & 0x000FFFFFFFFFFFC0);
}

/*
 * This information needs to be programmed into the L1 table.
 *  - L1 table[L1_index] = 2K-aligned address
 *  - L1 table[L1_index] = 256 entries (value b'1000)
 */
static void ext_ir_install_l2(struct amd_iommu *iommu, u32 l1_index,
			      struct irte_ga *l2_table)
{
	u64 *l1_entry = &iommu->ext_ir_table[l1_index];

	*l1_entry = iommu_virt_to_phys(l2_table) & 0x000FFFFFFFFFFFC0;
	*l1_entry |= (EXT_INTTABLEN_L2_VALUE << 2);
	*l1_entry |= 1ULL;
}

/*
 * L2 IRT is indexed by 8-bit value (256 entries),
 * each entry is 16 bytes (128-bit). So, the L2 table is 4K bytes.
 */
static struct irte_ga *alloc_ext_ir_l2(struct amd_iommu *iommu)
{
	return iommu_alloc_pages_node_sz(dev_to_node(&iommu->dev->dev),
					 GFP_KERNEL,
					 get_irq_table_size(MAX_EXT_IRQS_PER_L2));
}

static struct ext_irte *__maybe_unused get_ext_intremap_entry(struct amd_iommu *iommu, u32 ext_id)
{
	unsigned long flags;
	struct ext_irte *eirte, *new_eirte = NULL;
	struct irte_ga *l2_table, *new_l2 = NULL;
	u32 l1_index = EXT_IR_ID_2_L1(ext_id);
	u32 l2_index = EXT_IR_ID_2_L2(ext_id);
	u64 *l1_entry, *l2_entry;

	spin_lock_irqsave(&iommu->ext_irte_hlist_lock, flags);
	eirte = lookup_ext_irte(iommu, ext_id);
	if (eirte)
		goto out;
	l2_table = ext_ir_l2_table(iommu, l1_index);
	spin_unlock_irqrestore(&iommu->ext_irte_hlist_lock, flags);

	new_eirte = kzalloc(sizeof(*new_eirte), GFP_KERNEL);
	if (!new_eirte)
		return NULL;

	if (!l2_table) {
		new_l2 = alloc_ext_ir_l2(iommu);
		if (!new_l2) {
			kfree(new_eirte);
			return NULL;
		}
	}

	spin_lock_irqsave(&iommu->ext_irte_hlist_lock, flags);
	eirte = lookup_ext_irte(iommu, ext_id);
	if (eirte)
		goto out;

	l2_table = ext_ir_l2_table(iommu, l1_index);
	if (!l2_table) {
		if (!new_l2) {
			eirte = NULL;
			goto out;
		}
		ext_ir_install_l2(iommu, l1_index, new_l2);
		l2_table = new_l2;
		new_l2 = NULL;
	}

	new_eirte->entry_ptr = &l2_table[l2_index];
	new_eirte->ext_id = ext_id;
	hash_add(iommu->ext_irte_hlist, &new_eirte->hnode, ext_id);
	eirte = new_eirte;
	new_eirte = NULL;

	l1_entry = &iommu->ext_ir_table[l1_index];
	l2_entry = (u64 *)&l2_table[l2_index];
	pr_debug("%s: type=%#x, ext_intremap_tbl=%#llx, l1_entry=%#llx(%#llx, %u), l2_entry=%#llx(%#llx, %u)\n",
		 __func__, EXT_IR_ID_2_TYPE(ext_id),
		 iommu_virt_to_phys(iommu->ext_ir_table),
		 iommu_virt_to_phys(l1_entry), *l1_entry, l1_index,
		 iommu_virt_to_phys(l2_entry), *l2_entry, l2_index);

out:
	spin_unlock_irqrestore(&iommu->ext_irte_hlist_lock, flags);
	kfree(new_eirte);
	if (new_l2)
		iommu_free_pages(new_l2);
	return eirte;
}

int amd_viommu_set_ext_int_remap_entry(struct iommufd_viommu *viommu,
				       const struct amd_iommu_svm_ops *ops,
				       struct kvm *kvm,
				       enum ext_intremap_type type, u32 vcpu_id,
				       u8 vector)
{
	struct ext_irte *eirte;
	struct amd_ir_data *ir_data;
	struct amd_iommu_pi_data pi = {};
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	struct amd_iommu *iommu = container_of(viommu->iommu_dev, struct amd_iommu, iommu);
	u64 pa;
	u32 ga_tag;
	u32 ext_id = EXT_IR_ID(type, aviommu->gid);
	int ret;

	lockdep_assert_held(&aviommu->vfctrl_lock);

	if (!ops || !ops->get_ga_tag || !ops->get_apic_backing_page ||
	    !ops->set_ext_ir_affinity)
		return -ENODEV;

	ga_tag = ops->get_ga_tag(kvm, vcpu_id);
	pa = ops->get_apic_backing_page(kvm, vcpu_id);
	if (!ga_tag || !pa)
		return -EINVAL;

	if (ops->prepare_ext_ir_rebind)
		ops->prepare_ext_ir_rebind(kvm);

	eirte = get_ext_intremap_entry(iommu, ext_id);
	if (!eirte)
		return -ENOMEM;

	ir_data = &eirte->ir_data;
	ir_data->iommu = iommu;
	ir_data->is_ext = true;
	ir_data->ext_id = ext_id;
	ir_data->entry = &eirte->entry;

	/*
	 * Drop leftover hardware programming (e.g. after a prior QEMU
	 * session) before installing the new GA entry.
	 */
	ret = amd_iommu_reset_ext_irte(iommu, eirte);
	if (ret)
		return ret;

	pr_debug("%s: type=%#x, vcpu_id=%#x, vector=%#x, backing_page=%#llx, ga_tag=%#x\n",
		 __func__, type, vcpu_id, vector, pa, ga_tag);

	/* This is normally setup during prepare */
	eirte->entry.lo.fields_vapic.valid = 1;

	/*
	 * Initialize ir_data, which will be used in
	 * amd_iommu_activate_guest_mode()
	 */
	ir_data->ga_root_ptr = (pa & 0xFFFFFFFFFFFFFULL) >> 12;
	ir_data->ga_tag = ga_tag;
	ir_data->ga_vector = vector;

	pi.ir_data = ir_data;
	pi.ga_tag = ga_tag;

	ret = ops->set_ext_ir_affinity(kvm, vcpu_id, &pi);
	if (ret) {
		int reset_ret;

		eirte->entry.lo.fields_vapic.valid = 0;
		reset_ret = amd_iommu_reset_ext_irte(iommu, eirte);
		return reset_ret ? reset_ret : ret;
	}

	return 0;
}

static struct ext_irte *find_ext_irte(struct amd_iommu *iommu, u32 ext_id)
{
	unsigned long flags;
	struct ext_irte *eirte;

	spin_lock_irqsave(&iommu->ext_irte_hlist_lock, flags);
	eirte = lookup_ext_irte(iommu, ext_id);
	spin_unlock_irqrestore(&iommu->ext_irte_hlist_lock, flags);

	return eirte;
}

static void remove_ext_irte(struct amd_iommu *iommu,
				       struct ext_irte *eirte)
{
	unsigned long flags;

	amd_iommu_reset_ext_irte(iommu, eirte);

	spin_lock_irqsave(&iommu->ext_irte_hlist_lock, flags);
	hash_del(&eirte->hnode);
	spin_unlock_irqrestore(&iommu->ext_irte_hlist_lock, flags);

	kfree(eirte);
}

void amd_viommu_remove_ext_int_remap_hw(struct amd_iommu *iommu,
					struct amd_iommu_viommu *aviommu)
{
	static const enum ext_intremap_type types[] = {
		EXT_INTREMAP_EVENT,
		EXT_INTREMAP_PPR,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		struct ext_irte *eirte;
		u32 ext_id = EXT_IR_ID(types[i], aviommu->gid);

		eirte = find_ext_irte(iommu, ext_id);
		if (!eirte)
			continue;

		remove_ext_irte(iommu, eirte);
	}
}

void amd_viommu_clear_ext_int_remap(struct kvm *kvm, struct amd_iommu *iommu,
				    struct amd_iommu_viommu *aviommu)
{
	static const enum ext_intremap_type types[] = {
		EXT_INTREMAP_EVENT,
		EXT_INTREMAP_PPR,
	};
	const struct amd_iommu_svm_ops *ops;
	void (*clear)(struct kvm *kvm, void *ir_data);
	int i;

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		struct ext_irte *eirte;
		u32 ext_id = EXT_IR_ID(types[i], aviommu->gid);

		eirte = find_ext_irte(iommu, ext_id);
		if (!eirte)
			continue;

		/*
		 * Sample under RCU, then call outside it. The callback frees
		 * an entry and waits for an IRTE flush. ext_ir_kvm still holds
		 * the kvm-amd pin, so the sampled callback stays mapped.
		 */
		rcu_read_lock();
		ops = rcu_dereference(svm_ops);
		clear = NULL;
		if (ops)
			clear = ops->clear_ext_ir_affinity;
		rcu_read_unlock();
		if (clear)
			clear(kvm, &eirte->ir_data);
		remove_ext_irte(iommu, eirte);
	}
}

int amd_viommu_resume(struct amd_iommu *iommu)
{
	if (!(iommu->flags & AMD_IOMMU_FLAG_VIOMMU_EN))
		return 0;

	return viommu_enable(iommu);
}
