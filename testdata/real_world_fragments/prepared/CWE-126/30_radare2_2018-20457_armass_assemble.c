/*
 * Repo: radareorg/radare2
 * Commit: e5c14c167b0dcf0a53d76bd50bacbbcc0dfc1ae7
 * CVE: CVE-2018-20457
 * NVD CWE: CWE-125
 * Original file: libr/asm/arch/arm/armass.c
 * Original function: armass_assemble
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): In radare2 through 3.1.3, the assemble function inside libr/asm/p/asm_arm_cs.c allows attackers to cause a denial-of-service (application crash via an r_num_calc out-of-bounds read) by crafting an arm assembly input because a loop uses an incorrect index in armass.c and certain length validation is missing in armass64.
 * Fix (changed lines, for reference):
 *   - 	for (i = j = 0; i < sizeof (buf) - 1 && str[i]; i++, j++) {
 *   + 	for (i = j = 0; i < sizeof (buf) - 1 && str[j]; i++, j++) {
 */
ut32 armass_assemble(const char *str, ut64 off, int thumb) {
	int i, j;
	char buf[128];
	ArmOpcode aop = {.off = off};
	for (i = j = 0; i < sizeof (buf) - 1 && str[i]; i++, j++) {
		if (str[j] == '#') {
			i--; continue;
		}
		buf[i] = tolower ((const ut8)str[j]);
	}
	buf[i] = 0;
	arm_opcode_parse (&aop, buf);
	aop.off = off;
	if (thumb < 0 || thumb > 1) {
		return -1;
	}
	if (!assemble[thumb] (&aop, off, buf)) {
		//eprintf ("armass: Unknown opcode (%s)\n", buf);
		return -1;
	}
	return aop.o;
}
