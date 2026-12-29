/*
 * Repo: torvalds/linux
 * Commit: 77da160530dd1dc94f6ae15a981f24e5f0021e84
 * CVE: CVE-2016-7910
 * NVD CWE: CWE-416
 * Original file: genhd.c
 * Original function: disk_seqf_stop
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): Use-after-free vulnerability in the disk_seqf_stop function in block/genhd.c in the Linux kernel before 4.7.1 allows local users to gain privileges by leveraging the execution of a certain stop operation even if the corresponding start operation had failed.
 * Fix (changed lines, for reference):
 *   + 		seqf->private = NULL;
 */
static void disk_seqf_stop(struct seq_file *seqf, void *v)
{
	struct class_dev_iter *iter = seqf->private;

	/* stop is called even after start failed :-( */
 	if (iter) {
 		class_dev_iter_exit(iter);
 		kfree(iter);
 	}
 }
