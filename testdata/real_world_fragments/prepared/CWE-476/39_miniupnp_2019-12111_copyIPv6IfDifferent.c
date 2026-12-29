/*
 * Repo: miniupnp/miniupnp
 * Commit: cb8a02af7a5677cf608e86d57ab04241cf34e24f
 * CVE: CVE-2019-12111
 * NVD CWE: CWE-476
 * Original file: miniupnpd/pcpserver.c
 * Original function: copyIPv6IfDifferent
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): A Denial Of Service vulnerability in MiniUPnP MiniUPnPd through 2.1 exists due to a NULL pointer dereference in copyIPv6IfDifferent in pcpserver.c.
 * Fix (changed lines, for reference):
 *   - 	if(dest != src) {
 *   + 	if(dest != src && src != NULL) {
 */
static void copyIPv6IfDifferent(void * dest, const void * src)
{
	if(dest != src) {
		memcpy(dest, src, sizeof(struct in6_addr));
	}
}
