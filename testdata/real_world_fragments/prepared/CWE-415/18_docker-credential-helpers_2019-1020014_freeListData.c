/*
 * Repo: docker/docker-credential-helpers
 * Commit: 1c9f7ede70a5ab9851f4c9cb37d317fd89cd318a
 * CVE: CVE-2019-1020014
 * NVD CWE: CWE-415
 * Original file: osxkeychain/osxkeychain_darwin.c
 * Original function: freeListData
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): docker-credential-helpers before 0.6.3 has a double free in the List functions.
 * Fix (changed lines, for reference):
 *   -      free(*data);
 */
void freeListData(char *** data, unsigned int length) {
     for(int i=0; i<length; i++) {
        free((*data)[i]);
     }
     free(*data);
}
