/*
 * Repo: torvalds/linux
 * Commit: 01ca667133d019edc9f0a1f70a272447c84ec41f
 * CVE: CVE-2019-15924
 * NVD CWE: CWE-476
 * Original file: drivers/net/ethernet/intel/fm10k/fm10k_main.c
 * Original function: fm10k_init_module
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): An issue was discovered in the Linux kernel before 5.0.11. fm10k_init_module in drivers/net/ethernet/intel/fm10k/fm10k_main.c has a NULL pointer dereference because there is no -ENOMEM upon an alloc_workqueue failure.
 * Fix (changed lines, for reference):
 *   + 	if (!fm10k_workqueue)
 *   + 		return -ENOMEM;
 */
static int __init fm10k_init_module(void)
{
	pr_info("%s - version %s\n", fm10k_driver_string, fm10k_driver_version);
	pr_info("%s\n", fm10k_copyright);

	/* create driver workqueue */
	fm10k_workqueue = alloc_workqueue("%s", WQ_MEM_RECLAIM, 0,
					  fm10k_driver_name);

	fm10k_dbg_init();

	return fm10k_register_pci_driver();
}
