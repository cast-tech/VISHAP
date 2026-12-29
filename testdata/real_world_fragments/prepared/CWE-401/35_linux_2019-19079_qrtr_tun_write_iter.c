/*
 * Repo: torvalds/linux
 * Commit: a21b7f0cff1906a93a0130b74713b15a0b36481d
 * CVE: CVE-2019-19079
 * NVD CWE: CWE-401
 * Original file: net/qrtr/tun.c
 * Original function: qrtr_tun_write_iter
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): A memory leak in the qrtr_tun_write_iter() function in net/qrtr/tun.c in the Linux kernel before 5.3 allows attackers to cause a denial of service (memory consumption), aka CID-a21b7f0cff19.
 * Fix (changed lines, for reference):
 *   - 	if (!copy_from_iter_full(kbuf, len, from))
 *   + 	if (!copy_from_iter_full(kbuf, len, from)) {
 *   + 		kfree(kbuf);
 *   + 	}
 *   + 	kfree(kbuf);
 */
static ssize_t qrtr_tun_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *filp = iocb->ki_filp;
	struct qrtr_tun *tun = filp->private_data;
	size_t len = iov_iter_count(from);
	ssize_t ret;
	void *kbuf;

	kbuf = kzalloc(len, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	if (!copy_from_iter_full(kbuf, len, from))
		return -EFAULT;

	ret = qrtr_endpoint_post(&tun->ep, kbuf, len);

	return ret < 0 ? ret : len;
}
