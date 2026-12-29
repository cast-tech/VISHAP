/*
 * Repo: torvalds/linux
 * Commit: db8fd2cde93227e566a412cf53173ffa227998bc
 * CVE: CVE-2019-19056
 * NVD CWE: CWE-401
 * Original file: drivers/net/wireless/marvell/mwifiex/pcie.c
 * Original function: mwifiex_pcie_alloc_cmdrsp_buf
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): A memory leak in the mwifiex_pcie_alloc_cmdrsp_buf() function in drivers/net/wireless/marvell/mwifiex/pcie.c in the Linux kernel through 5.3.11 allows attackers to cause a denial of service (memory consumption) by triggering mwifiex_map_pci_memory() failures, aka CID-db8fd2cde932.
 * Fix (changed lines, for reference):
 *   - 				   PCI_DMA_FROMDEVICE))
 *   + 				   PCI_DMA_FROMDEVICE)) {
 *   + 		kfree_skb(skb);
 *   + 	}
 */
static int mwifiex_pcie_alloc_cmdrsp_buf(struct mwifiex_adapter *adapter)
{
	struct pcie_service_card *card = adapter->card;
	struct sk_buff *skb;

	/* Allocate memory for receiving command response data */
	skb = dev_alloc_skb(MWIFIEX_UPLD_SIZE);
	if (!skb) {
		mwifiex_dbg(adapter, ERROR,
			    "Unable to allocate skb for command response data.\n");
		return -ENOMEM;
	}
	skb_put(skb, MWIFIEX_UPLD_SIZE);
	if (mwifiex_map_pci_memory(adapter, skb, MWIFIEX_UPLD_SIZE,
				   PCI_DMA_FROMDEVICE))
		return -1;

	card->cmdrsp_buf = skb;

	return 0;
}
