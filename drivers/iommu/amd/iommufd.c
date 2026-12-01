// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Advanced Micro Devices, Inc.
 */

#include <linux/iommu.h>
#include <linux/amd-iommu.h>
#include <linux/rcupdate.h>

#include "iommufd.h"
#include "amd_iommu.h"
#include "amd_viommu.h"
#include "amd_iommu_types.h"
#include "viommu_mig.h"
#include "../iommufd/iommufd_private.h"

static const struct iommufd_viommu_ops amd_viommu_ops;

void *amd_iommufd_hw_info(struct device *dev, u32 *length, enum iommu_hw_info_type *type)
{
	struct iommu_hw_info_amd *hwinfo;

	if (*type != IOMMU_HW_INFO_TYPE_DEFAULT &&
	    *type != IOMMU_HW_INFO_TYPE_AMD)
		return ERR_PTR(-EOPNOTSUPP);

	hwinfo = kzalloc_obj(*hwinfo);
	if (!hwinfo)
		return ERR_PTR(-ENOMEM);

	*length = sizeof(*hwinfo);
	*type = IOMMU_HW_INFO_TYPE_AMD;

	hwinfo->efr = amd_iommu_efr;
	hwinfo->efr2 = amd_iommu_efr2;

	return hwinfo;
}

size_t amd_iommufd_get_viommu_size(struct device *dev, enum iommu_viommu_type viommu_type)
{
	struct amd_iommu *iommu;

	if (viommu_type != IOMMU_VIOMMU_TYPE_AMD)
		return 0;

	iommu = get_amd_iommu_from_dev(dev);
	if (!amd_iommu_viommu_enabled(iommu))
		return 0;

	return VIOMMU_STRUCT_SIZE(struct amd_iommu_viommu, core);
}

static int amd_iommufd_set_ext_int_remap(struct iommufd_viommu *viommu,
					 const struct iommu_viommu_ext_int_remap *arg)
{
	const struct amd_iommu_svm_ops *ops;
	struct kvm *kvm;
	enum ext_intremap_type type;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	int ret;

	switch (arg->type) {
	case IOMMU_VIOMMU_EXT_INT_EVENT:
		type = EXT_INTREMAP_EVENT;
		break;
	case IOMMU_VIOMMU_EXT_INT_PPR:
		type = EXT_INTREMAP_PPR;
		break;
	default:
		return -EINVAL;
	}

	/*
	 * kvm_from_fd() must run in this RCU section: it is the
	 * try_module_get() that pins kvm-amd. synchronize_rcu() in
	 * amd_iommu_register_svm_ops(NULL) only waits for RCU readers.
	 * kvm_from_fd() must not sleep.
	 */
	rcu_read_lock();
	ops = rcu_dereference(svm_ops);
	if (!ops || !ops->kvm_from_fd || !ops->put_kvm) {
		rcu_read_unlock();
		return -ENODEV;
	}
	kvm = ops->kvm_from_fd(arg->kvmfd);
	rcu_read_unlock();
	if (IS_ERR(kvm))
		return PTR_ERR(kvm);

	mutex_lock(&aviommu->vfctrl_lock);
	if (aviommu->ext_ir_kvm && aviommu->ext_ir_kvm != kvm) {
		ret = -EINVAL;
		goto out_unlock;
	}

	ret = amd_viommu_set_ext_int_remap_entry(viommu, ops, kvm, type,
						 arg->vcpu_id, (u8)arg->vector);
	if (ret)
		goto out_unlock;

	if (!amd_viommu_attach_ext_ir_kvm(aviommu, kvm, ops->put_kvm))
		ops->put_kvm(kvm);

	mutex_unlock(&aviommu->vfctrl_lock);
	return 0;

out_unlock:
	mutex_unlock(&aviommu->vfctrl_lock);
	ops->put_kvm(kvm);
	return ret;
}

static int amd_iommu_gid_alloc(struct amd_iommu *iommu)
{
	int ret = ida_alloc_range(&iommu->gid_ida, 1, VIOMMU_MAX_GID, GFP_KERNEL);

	if (ret >= 0)
		pr_debug("%s: iommu devid=%#x, gid=%u\n", __func__, iommu->devid, ret);

	return ret;
}

static void amd_iommu_gid_free(struct amd_iommu *iommu, int gid)
{
	pr_debug("%s: iommu devid=%#x, gid=%u\n", __func__, iommu->devid, gid);
	ida_free(&iommu->gid_ida, gid);
}

int amd_iommufd_viommu_init(struct iommufd_viommu *viommu, struct iommu_domain *parent,
			    const struct iommu_user_data *user_data)
{
	int ret;
	unsigned long flags;
	phys_addr_t page_base;
	bool trans_devid_allocated = false;
	bool trans_dte_set = false;
	bool uninit_on_err = false;
	bool gid_parked = false;
	struct iommu_viommu_amd data = {};
	struct protection_domain *pdom = to_pdomain(parent);
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	struct amd_iommu *iommu = container_of(viommu->iommu_dev, struct amd_iommu, iommu);

	if (!amd_iommu_viommu_enabled(iommu))
		return -EOPNOTSUPP;

	if (!user_data)
		return -EINVAL;

	ret = iommu_copy_struct_from_user(&data, user_data,
					  IOMMU_VIOMMU_TYPE_AMD,
					  out_vfmmio_mmap_offset);
	if (ret)
		return ret;

	mutex_init(&aviommu->trans_devid_lock);
	mutex_init(&aviommu->vfctrl_lock);
	INIT_LIST_HEAD(&aviommu->pdom_list);
	/*
	 * Indexed directly by guest DomID, never by xa_alloc(), and a
	 * guest may use DomID 0. Do not use XA_FLAGS_ALLOC1: it keeps
	 * index 0 reserved with XA_ZERO_ENTRY once the array holds
	 * another index, so a gDomID 0 mapping would never be stored.
	 * The parent flush would then miss its hdom_id. Locked with
	 * xa_lock_irqsave().
	 */
	xa_init_flags(&aviommu->gdomid_array, XA_FLAGS_LOCK_IRQ);
	aviommu->parent = pdom;

	ret = amd_iommu_gid_alloc(iommu);
	if (ret < 0)
		goto err_gid;
	aviommu->gid = ret;

	page_base = amd_viommu_get_vfmmio_addr(iommu, aviommu->gid);
	if (!page_base) {
		ret = -EINVAL;
		goto err_mmap;
	}

	ret = iommufd_viommu_alloc_mmap(&aviommu->core,
					page_base, SZ_4K,
					&aviommu->vfmmio_mmap_offset);
	if (ret)
		goto err_mmap;

	data.out_vfmmio_mmap_offset = aviommu->vfmmio_mmap_offset;

	/* Reset vIOMMU MMIOs before the trans_devid is visible in the pool. */
	ret = amd_iommu_reset_vmmio(iommu, aviommu->gid);
	if (ret)
		goto err_trans_devid;

	mutex_lock(&aviommu->trans_devid_lock);
	ret = amd_iommu_trans_devid_alloc(iommu->pci_seg, aviommu);
	if (ret < 0) {
		mutex_unlock(&aviommu->trans_devid_lock);
		goto err_trans_devid;
	}
	trans_devid_allocated = true;
	aviommu->trans_devid = ret;

	ret = amd_iommu_set_translate_dte(viommu);
	if (ret)
		goto err_init_unlock;
	trans_dte_set = true;
	amd_iommu_update_vfctrl_mmio_translate_devid(iommu, aviommu->gid,
						     aviommu->trans_devid);
	mutex_unlock(&aviommu->trans_devid_lock);

	ret = amd_viommu_init_one(iommu, aviommu);
	if (ret) {
		if (ret == -EBUSY)
			gid_parked = true;
		goto err_init;
	}
	uninit_on_err = true;

	ret = iommu_copy_struct_to_user(user_data, &data,
					IOMMU_VIOMMU_TYPE_AMD,
					out_vfmmio_mmap_offset);
	if (ret)
		goto err_init;

	viommu->ops = &amd_viommu_ops;

	return 0;
err_init:
	mutex_lock(&aviommu->trans_devid_lock);
err_init_unlock:
	if (trans_dte_set) {
		spin_lock_irqsave(&pdom->lock, flags);
		if (!list_empty(&aviommu->pdom_list))
			list_del_init(&aviommu->pdom_list);
		spin_unlock_irqrestore(&pdom->lock, flags);
		amd_iommu_update_vfctrl_mmio_translate_devid(iommu, aviommu->gid, 0);
		amd_iommu_clear_translate_dte(iommu, aviommu->trans_dev_data,
					      aviommu->trans_devid);
		amd_iommu_unbind_translate_parent(aviommu);
		amd_iommu_free_dev_data(iommu, aviommu->trans_dev_data);
		aviommu->trans_dev_data = NULL;
	}
	if (trans_devid_allocated)
		amd_iommu_trans_devid_free(iommu->pci_seg, aviommu->trans_devid,
					   aviommu);
	mutex_unlock(&aviommu->trans_devid_lock);
	if (uninit_on_err &&
	    amd_viommu_uninit_one(iommu, aviommu) == -EBUSY)
		gid_parked = true;
err_trans_devid:
	iommufd_viommu_destroy_mmap(&aviommu->core, aviommu->vfmmio_mmap_offset);
err_mmap:
	if (!gid_parked)
		amd_iommu_gid_free(iommu, aviommu->gid);
err_gid:
	mutex_destroy(&aviommu->trans_devid_lock);
	mutex_destroy(&aviommu->vfctrl_lock);
	return ret;
}

static void amd_iommufd_viommu_destroy(struct iommufd_viommu *viommu)
{
	unsigned long flags;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	struct protection_domain *pdom = aviommu->parent;
	struct amd_iommu *iommu = container_of(viommu->iommu_dev, struct amd_iommu, iommu);

	pr_debug("%s: gid=%#x, iommu devid=%#x\n", __func__, aviommu->gid, iommu->devid);

	spin_lock_irqsave(&pdom->lock, flags);
	list_del(&aviommu->pdom_list);
	spin_unlock_irqrestore(&pdom->lock, flags);

	/*
	 * Drop extended IRTEs for this vIOMMU on iommufd destroy.
	 *
	 * ext_ir_kvm is set on the first successful VIOMMU_EXT_INT_REMAP
	 * ioctl. When still attached, tear down KVM affinity then HW IRTEs.
	 *
	 * When ext_ir_kvm is NULL, EXT_INT_REMAP was never successfully
	 * programmed; drop any leftover HW IRTEs without touching KVM.
	 */
	if (aviommu->ext_ir_kvm)
		amd_viommu_clear_ext_int_remap(aviommu->ext_ir_kvm, iommu, aviommu);
	else
		amd_viommu_remove_ext_int_remap_hw(iommu, aviommu);

	amd_viommu_detach_ext_ir_kvm(aviommu);

	xa_destroy(&aviommu->gdomid_array);
	iommufd_viommu_destroy_mmap(&aviommu->core, aviommu->vfmmio_mmap_offset);

	mutex_lock(&aviommu->trans_devid_lock);
	amd_iommu_update_vfctrl_mmio_translate_devid(iommu, aviommu->gid, 0);
	amd_iommu_clear_translate_dte(iommu, aviommu->trans_dev_data,
				      aviommu->trans_devid);
	amd_iommu_unbind_translate_parent(aviommu);
	amd_iommu_free_dev_data(iommu, aviommu->trans_dev_data);
	aviommu->trans_dev_data = NULL;
	amd_iommu_trans_devid_free(iommu->pci_seg, aviommu->trans_devid,
				   aviommu);
	mutex_unlock(&aviommu->trans_devid_lock);

	if (!amd_viommu_uninit_one(iommu, aviommu))
		amd_iommu_gid_free(iommu, aviommu->gid);
	mutex_destroy(&aviommu->trans_devid_lock);
	mutex_destroy(&aviommu->vfctrl_lock);
}

/*
 * Called from drivers/iommu/iommufd/viommu.c: iommufd_vdevice_abort()
 *
 * Restore an idle DevID map entry for this virt_id. Every DevID mapping
 * table slot must have V=1 for both active and non-active devices. A
 * non-valid entry raises INVALID_DEVICE_REQUEST when the IOMMU processes
 * INVALIDATE_IOMMU_ALL. Use host device ID 0: that RID is the IOMMU PCI
 * function and does not normally host an endpoint.
 */
static void _amd_viommu_vdevice_destroy(struct iommufd_vdevice *vdev)
{
	struct iommufd_viommu *viommu = vdev->viommu;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);

	amd_viommu_set_device_mapping(aviommu, 0, vdev->virt_id);
}

/*
 * Called from drivers/iommu/iommufd/viommu.c: iommufd_vdevice_alloc_ioctl()
 */
static int _amd_viommu_vdevice_init(struct iommufd_vdevice *vdev)
{
	struct device *dev = iommufd_vdevice_to_device(vdev);
	struct pci_dev *pdev;
	struct iommufd_viommu *viommu = vdev->viommu;
	struct amd_iommu_viommu *aviommu = container_of(viommu, struct amd_iommu_viommu, core);
	int ret;

	if (!dev_is_pci(dev))
		return -EINVAL;
	pdev = to_pci_dev(dev);

	if (vdev->virt_id > VIOMMU_MAX_GDEVID)
		return -EINVAL;

	pr_debug("%s: gid=%#x, hdev_id=%#x, gdev_id=%#llx\n", __func__,
		 aviommu->gid, pci_dev_id(pdev), vdev->virt_id);

	ret = amd_viommu_set_device_mapping(aviommu, pci_dev_id(pdev),
					    vdev->virt_id);
	if (ret)
		return ret;
	vdev->destroy = _amd_viommu_vdevice_destroy;

	return 0;
}

static size_t amd_iommufd_get_hw_queue_size(struct iommufd_viommu *viommu,
					    enum iommu_hw_queue_type queue_type)
{
	/* Currently do not support Eventlog B and PPRlog B */
	if ((queue_type != IOMMU_HW_QUEUE_TYPE_AMD_CMD) &&
	    (queue_type != IOMMU_HW_QUEUE_TYPE_AMD_EVT) &&
	    (queue_type != IOMMU_HW_QUEUE_TYPE_AMD_PPR))
		return 0;

	return HW_QUEUE_STRUCT_SIZE(struct amd_iommu_hw_queue, core);
}

static u32 amd_iommufd_get_hw_queue_flags(struct iommufd_viommu *viommu,
					   enum iommu_hw_queue_type queue_type)
{
	const struct amd_viommu_ring_desc *desc =
		amd_viommu_ring_for_type(queue_type);

	return desc ? amd_viommu_ring_queue_flags(desc) : 0;
}

static int amd_iommufd_hw_queue_init(struct iommufd_hw_queue *hw_queue, u32 index)
{
	if (index)
		return -EINVAL;

	return amd_viommu_set_hw_queue_flags(hw_queue);
}

/*
 * See include/linux/iommufd.h
 * struct iommufd_viommu_ops - vIOMMU specific operations
 */
static const struct iommufd_viommu_ops amd_viommu_ops = {
	.alloc_domain_nested = amd_iommu_alloc_domain_nested,
	.destroy = amd_iommufd_viommu_destroy,
	.vdevice_size = VDEVICE_STRUCT_SIZE(struct amd_iommu_vdevice, core),
	.vdevice_init = _amd_viommu_vdevice_init,
	.get_hw_queue_size = amd_iommufd_get_hw_queue_size,
	.get_hw_queue_flags = amd_iommufd_get_hw_queue_flags,
	.hw_queue_init = amd_iommufd_hw_queue_init,
	.set_ext_int_remap = amd_iommufd_set_ext_int_remap,
	.mig_get_size = amd_viommu_mig_get_size,
	.mig_prepare_save = amd_viommu_mig_prepare_save,
	.mig_save = amd_viommu_mig_save,
	.mig_restore = amd_viommu_mig_restore,
	.mig_commit_restore = amd_viommu_mig_commit_restore,
	.mig_abort = amd_viommu_mig_abort,
};
