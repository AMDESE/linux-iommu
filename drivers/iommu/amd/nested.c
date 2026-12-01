// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Advanced Micro Devices, Inc.
 */

#define dev_fmt(fmt)	"AMD-Vi: " fmt

#include <linux/iommu.h>
#include <linux/refcount.h>
#include <uapi/linux/iommufd.h>

#include "amd_iommu.h"
#include "amd_viommu.h"

static const struct iommu_domain_ops nested_domain_ops;

static inline struct nested_domain *to_ndomain(struct iommu_domain *dom)
{
	return container_of(dom, struct nested_domain, domain);
}

/*
 * Validate guest DTE to make sure that configuration for host (v1)
 * and guest (v2) page tables are valid when allocating nested domain.
 */
static int validate_gdte_nested(struct iommu_hwpt_amd_guest *gdte)
{
	u32 gpt_level = FIELD_GET(DTE_GPT_LEVEL_MASK, gdte->dte[2]);

	/* Must be zero: Mode, Host-TPR */
	if (FIELD_GET(DTE_MODE_MASK, gdte->dte[0]) != 0 ||
	    FIELD_GET(DTE_HOST_TRP, gdte->dte[0]) != 0)
		return -EINVAL;

	/* GCR3 TRP must be non-zero if V, GV is set */
	if (FIELD_GET(DTE_FLAG_V, gdte->dte[0]) == 1 &&
	    FIELD_GET(DTE_FLAG_GV, gdte->dte[0]) == 1 &&
	    FIELD_GET(DTE_GCR3_14_12, gdte->dte[0]) == 0 &&
	    FIELD_GET(DTE_GCR3_30_15, gdte->dte[1]) == 0 &&
	    FIELD_GET(DTE_GCR3_51_31, gdte->dte[1]) == 0)
		return -EINVAL;

	/* Valid Guest Paging Mode values are 0 and 1 */
	if (gpt_level != GUEST_PGTABLE_4_LEVEL &&
	    gpt_level != GUEST_PGTABLE_5_LEVEL)
		return -EINVAL;

	/* GLX = 3 is reserved */
	if (FIELD_GET(DTE_GLX, gdte->dte[0]) == 3)
		return -EINVAL;

	/*
	 * We need to check host capability before setting
	 * the Guest Paging Mode
	 */
	if (gpt_level == GUEST_PGTABLE_5_LEVEL &&
	    amd_iommu_gpt_level < PAGE_MODE_5_LEVEL)
		return -EOPNOTSUPP;

	return 0;
}

static void *gdom_info_load_or_alloc_locked(struct xarray *xa,
					    unsigned long index,
					    unsigned long *flags)
{
	struct guest_domain_mapping_info *elm;
	int ret;

	elm = xa_load(xa, index);
	if (elm)
		return elm;

	xa_unlock_irqrestore(xa, *flags);
	elm = kzalloc_obj(struct guest_domain_mapping_info);
	xa_lock_irqsave(xa, *flags);
	if (!elm)
		return ERR_PTR(-ENOMEM);

	/*
	 * Only return @elm once it is really in the xarray: the parent
	 * flush and nested_domain_free() find the mapping through it.
	 */
	ret = __xa_insert(xa, index, elm, GFP_ATOMIC);
	if (ret) {
		kfree(elm);
		if (ret != -EBUSY)
			return ERR_PTR(ret);
		/* Published by a racing caller while the lock was dropped */
		elm = xa_load(xa, index);
		return elm ?: ERR_PTR(-EBUSY);
	}

	refcount_set(&elm->users, 0);
	return elm;
}

/*
 * This function is assigned to struct iommufd_viommu_ops.alloc_domain_nested()
 * during the call to struct iommu_ops.viommu_init().
 */
struct iommu_domain *
amd_iommu_alloc_domain_nested(struct iommufd_viommu *viommu, u32 flags,
			      const struct iommu_user_data *user_data)
{
	int ret, hdom_id;
	unsigned long irqflags;
	struct nested_domain *ndom;
	struct guest_domain_mapping_info *gdom_info;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);

	if (user_data->type != IOMMU_HWPT_DATA_AMD_GUEST)
		return ERR_PTR(-EOPNOTSUPP);

	ndom = kzalloc_obj(*ndom);
	if (!ndom)
		return ERR_PTR(-ENOMEM);

	ret = iommu_copy_struct_from_user(&ndom->gdte, user_data,
					  IOMMU_HWPT_DATA_AMD_GUEST,
					  dte);
	if (ret)
		goto out_err;

	ret = validate_gdte_nested(&ndom->gdte);
	if (ret)
		goto out_err;

	ndom->gdom_id = FIELD_GET(DTE_DOMID_MASK, ndom->gdte.dte[1]);
	ndom->domain.ops = &nested_domain_ops;
	ndom->domain.type = IOMMU_DOMAIN_NESTED;
	ndom->viommu = aviommu;

	/*
	 * Normally, when a guest has multiple pass-through devices,
	 * the IOMMU driver setup DTEs with the same stage-2 table and
	 * use the same host domain ID (hDomId). In case of nested translation,
	 * if the guest setup different stage-1 tables with same PASID,
	 * IOMMU would use the same TLB tag. This will results in TLB
	 * aliasing issue.
	 *
	 * The guest is assigning gDomIDs based on its own algorithm for managing
	 * cache tags of (DomID, PASID). Within a single viommu, the nest parent domain
	 * (w/ S2 table) is used by all DTEs. But we need to consistently map the gDomID
	 * to a single hDomID. This is done using an xarray in the vIOMMU to
	 * keep track of the gDomID mapping. When the S2 is changed, the INVALIDATE_IOMMU_PAGES
	 * command must be issued for each hDomID in the xarray.
	 */
	xa_lock_irqsave(&aviommu->gdomid_array, irqflags);

	gdom_info = gdom_info_load_or_alloc_locked(&aviommu->gdomid_array,
						   ndom->gdom_id, &irqflags);
	if (IS_ERR(gdom_info)) {
		xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);
		ret = PTR_ERR(gdom_info);
		goto out_err;
	}

	/* Check if gDomID exist */
	if (refcount_inc_not_zero(&gdom_info->users)) {
		ndom->gdom_info = gdom_info;
		xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);

		pr_debug("%s: Found gdom_id=%#x, hdom_id=%#x\n",
			  __func__, ndom->gdom_id, gdom_info->hdom_id);

		return &ndom->domain;
	}

	/* The gDomID does not exist. We allocate new hdom_id */
	hdom_id = amd_iommu_pdom_id_alloc();
	if (hdom_id <= 0) {
		__xa_cmpxchg(&aviommu->gdomid_array,
			     ndom->gdom_id, gdom_info, NULL, GFP_ATOMIC);
		xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);
		ret = -ENOSPC;
		goto out_err_gdom_info;
	}

	gdom_info->hdom_id = hdom_id;
	ndom->gdom_info = gdom_info;
	refcount_set(&gdom_info->users, 1);

	xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);

	pr_debug("%s: Allocate gdom_id=%#x, hdom_id=%#x\n",
		 __func__, ndom->gdom_id, gdom_info->hdom_id);

	return &ndom->domain;

out_err_gdom_info:
	kfree(gdom_info);
out_err:
	kfree(ndom);
	return ERR_PTR(ret);
}

/*
 * Build the nested DTE for @dev_data. @gdev_id is passed in rather than
 * looked up so this can run under the nest parent's lock. @top_paddr and
 * @top_level let the caller name a stage-2 top the pagetable API is not
 * reporting yet. Zero means take whichever top the parent currently has.
 */
static int build_dte_nested(struct amd_iommu *iommu, struct iommu_domain *dom,
			    struct iommu_dev_data *dev_data,
			    unsigned long gdev_id, phys_addr_t top_paddr,
			    unsigned int top_level,
			    struct dev_table_entry *new)
{
	u16 gid;
	struct protection_domain *parent;
	struct nested_domain *ndom = to_ndomain(dom);
	struct iommu_hwpt_amd_guest *gdte = &ndom->gdte;
	struct pt_iommu_amdv1_hw_info pt_info;

	/*
	 * The nest parent domain is attached during the call to the
	 * struct iommu_ops.viommu_init(), which will be stored as part
	 * of the struct amd_iommu_viommu.parent.
	 */
	if (WARN_ON(!ndom->viommu || !ndom->viommu->parent))
		return -EINVAL;

	gid = ndom->viommu->gid;
	parent = ndom->viommu->parent;

	amd_iommu_make_clear_dte(iommu, dev_data->devid, new);

	if (top_paddr) {
		pt_info.host_pt_root = top_paddr;
		pt_info.mode = top_level + 1;
	} else {
		pt_iommu_amdv1_hw_info(&parent->amdv1, &pt_info);
	}

	/*
	 * Use domain ID from nested domain to program DTE.
	 * See amd_iommu_alloc_domain_nested().
	 */
	amd_iommu_set_dte_v1(dev_data, parent, ndom->gdom_info->hdom_id,
			     &pt_info, new);

	/* GV is required for nested page table */
	new->data[0] |= DTE_FLAG_GV;

	/* Guest PPR */
	new->data[0] |= gdte->dte[0] & DTE_FLAG_PPR;

	/* Guest translation stuff */
	new->data[0] |= gdte->dte[0] & (DTE_GLX | DTE_FLAG_GIOV);

	/* GCR3 table */
	new->data[0] |= gdte->dte[0] & DTE_GCR3_14_12;
	new->data[1] |= gdte->dte[1] & (DTE_GCR3_30_15 | DTE_GCR3_51_31);

	/* Guest paging mode */
	new->data[2] |= gdte->dte[2] & DTE_GPT_LEVEL_MASK;

	new->data[3] |= 1ULL << DTE_VIOMMU_EN_SHIFT;
	new->data[3] |= FIELD_PREP(DTE_VIOMMU_GDEVICEID_MASK, gdev_id);
	new->data[3] |= FIELD_PREP(DTE_VIOMMU_GUESTID_MASK, gid);

	return 0;
}

/*
 * Resolve what building the nested DTE needs and cache it on the device.
 * An attach that cannot resolve the guest device ID fails before any
 * existing state is torn down, and the build itself can then run under
 * the nest parent's lock.
 */
static int nested_prepare_dev(struct iommu_domain *dom,
			      struct iommu_dev_data *dev_data)
{
	struct nested_domain *ndom = to_ndomain(dom);
	unsigned long gdev_id;
	int ret;

	if (WARN_ON(!ndom->viommu || !ndom->viommu->parent))
		return -EINVAL;

	ret = iommufd_viommu_get_vdev_id(&ndom->viommu->core, dev_data->dev,
					 &gdev_id);
	if (ret)
		return ret;

	dev_data->nested_gdevid = (u16)gdev_id;
	return 0;
}

/*
 * Rewrite a nest-attached device's DTE against a new stage-2 top.
 * Runs under the nest parent's lock, so it only uses what the attach
 * cached. set_dte_entry() would drop the guest translation.
 */
void amd_iommu_update_nested_dte(struct iommu_dev_data *dev_data,
				 phys_addr_t top_paddr, unsigned int top_level)
{
	struct amd_iommu *iommu = get_amd_iommu_from_dev_data(dev_data);
	struct dev_table_entry new = {0};

	if (WARN_ON(!dev_data->nested_dom))
		return;

	if (build_dte_nested(iommu, dev_data->nested_dom, dev_data,
			     dev_data->nested_gdevid, top_paddr, top_level,
			     &new))
		return;

	amd_iommu_update_dte(iommu, dev_data, &new);
}

static int nested_attach_device(struct iommu_domain *dom, struct device *dev,
				struct iommu_domain *old)
{
	struct nested_domain *ndom = to_ndomain(dom);
	struct iommu_dev_data *dev_data = dev_iommu_priv_get(dev);
	struct amd_iommu *iommu = get_amd_iommu_from_dev_data(dev_data);
	struct protection_domain *old_parent;
	int ret = 0;

	/*
	 * Needs to make sure PASID is not enabled
	 * for this attach path.
	 */
	if (WARN_ON(dev_data->pasid_enabled))
		return -EINVAL;

	mutex_lock(&dev_data->mutex);

	ret = nested_prepare_dev(dom, dev_data);
	if (ret)
		goto out_err;

	/*
	 * The device translates through the nest parent's v1 table, so
	 * that domain has to know about this IOMMU or its invalidations
	 * reach nothing. Taken before anything is torn down, so a failure
	 * leaves the previous attachment intact.
	 */
	ret = amd_iommu_pdom_bind_iommu(iommu, ndom->viommu->parent);
	if (ret)
		goto out_err;

	/*
	 * Program gdom_id -> hdom_id before the DTE is live with
	 * DTE_VIOMMU_EN. Hold vfctrl_lock across the update, the teardown
	 * and the link so a concurrent last-ref free cannot restore the
	 * idle map in between. vfctrl_lock is taken before the parent
	 * domain lock, which the unlink and nested_dev_link() acquire.
	 *
	 * -EBUSY means the doorbell was not written, so the previous
	 * attachment stays. -ETIMEDOUT means the new map is in flight,
	 * so the device is linked to this parent anyway.
	 */
	mutex_lock(&ndom->viommu->vfctrl_lock);
	ret = amd_viommu_domain_id_update_locked(ndom->viommu,
						 ndom->gdom_info->hdom_id,
						 ndom->gdom_id);
	if (ret == -ETIMEDOUT) {
		pr_err("%s: gdom_id %#x DomID doorbell still pending\n",
		       __func__, ndom->gdom_id);
		ret = 0;
	} else if (ret) {
		mutex_unlock(&ndom->viommu->vfctrl_lock);
		goto out_err;
	}

	/*
	 * Past the last failure. The old parent may be a different domain
	 * from the one being joined. Drop this device's reference on it
	 * only after the link has made the new DTE live.
	 */
	old_parent = amd_iommu_nested_dev_unlink(dev_data);
	amd_iommu_dev_list_remove(dev_data);
	amd_iommu_nested_dev_link(ndom->viommu->parent, dom, dev_data);
	amd_iommu_nested_parent_put(dev_data, old_parent);
	mutex_unlock(&ndom->viommu->vfctrl_lock);

	/*
	 * The nested DTE has replaced the old paging domain's. Release
	 * that domain, which may be freed once this attach returns.
	 */
	amd_iommu_nested_release_old_domain(dev_data);

out_err:
	mutex_unlock(&dev_data->mutex);

	return ret;
}

static void nested_domain_free(struct iommu_domain *dom)
{
	unsigned long irqflags;
	struct guest_domain_mapping_info *curr;
	struct nested_domain *ndom __free(kfree) = to_ndomain(dom);
	struct amd_iommu_viommu *aviommu = ndom->viommu;
	int ret;

	/*
	 * vfctrl_lock then gdomid_array: keep the slot empty in the
	 * xarray until CONTROL1 is idle so a concurrent alloc+attach
	 * for this gdom_id cannot publish H2 and then lose it to this
	 * restore. Attach takes the same lock around CONTROL1 + DTE.
	 */
	mutex_lock(&aviommu->vfctrl_lock);
	xa_lock_irqsave(&aviommu->gdomid_array, irqflags);

	if (!refcount_dec_and_test(&ndom->gdom_info->users)) {
		xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);
		mutex_unlock(&aviommu->vfctrl_lock);
		return;
	}

	/*
	 * The refcount for the gdom_id to hdom_id mapping is zero.
	 * It is now safe to remove the mapping.
	 */
	curr = __xa_cmpxchg(&aviommu->gdomid_array, ndom->gdom_id,
			    ndom->gdom_info, NULL, GFP_ATOMIC);

	xa_unlock_irqrestore(&aviommu->gdomid_array, irqflags);
	/*
	 * Any other entry belongs to a live mapping for this gdom_id;
	 * freeing it or its hdom_id would be a use-after-free.
	 */
	if (WARN_ON(curr != ndom->gdom_info)) {
		mutex_unlock(&aviommu->vfctrl_lock);
		return;
	}

	pr_debug("%s: Free gdom_id=%#x, hdom_id=%#x\n",
		 __func__, ndom->gdom_id, curr->hdom_id);

	/*
	 * Restore the idle DomID map before releasing hdom_id. Every
	 * slot stays V=1; unknown mapping raises an event. Idle is the
	 * nest parent CONTROL1 map, same as vIOMMU init prefill.
	 * amd_iommu_reset_vmmio() only resets guest MMIO.
	 *
	 * Guest INVALIDATE_IOMMU_ALL walks the HW table, not
	 * gdomid_array. The pdom_ids IDA is global, so a stale V=1
	 * entry can invalidate a recycled hdom_id that now belongs to
	 * another domain.
	 *
	 * Detach does not clear this slot: hdom_id stays allocated
	 * until this last free, so a lingering gdom_id -> hdom_id
	 * map cannot point at a recycled ID.
	 */
	ret = amd_viommu_domain_id_update_locked(aviommu,
						 aviommu->parent->id,
						 ndom->gdom_id);
	mutex_unlock(&aviommu->vfctrl_lock);
	if (ret)
		pr_err("%s: gdom_id %#x map not idle; hdom_id %#x leaked\n",
		       __func__, ndom->gdom_id, curr->hdom_id);
	else
		amd_iommu_pdom_id_free(curr->hdom_id);
	kfree(curr);
}

static const struct iommu_domain_ops nested_domain_ops = {
	.attach_dev = nested_attach_device,
	.free = nested_domain_free,
};
