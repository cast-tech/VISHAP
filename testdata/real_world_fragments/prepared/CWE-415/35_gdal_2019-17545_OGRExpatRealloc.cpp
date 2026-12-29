/*
 * Repo: OSGeo/gdal
 * Commit: 148115fcc40f1651a5d15fa34c9a8c528e7147bb
 * CVE: CVE-2019-17545
 * NVD CWE: CWE-415
 * Original file: ogr_expat.cpp
 * Original function: OGRExpatRealloc
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): GDAL through 3.0.1 has a poolDestroy double free in OGRExpatRealloc in ogr/ogr_expat.cpp when the 10MB threshold is exceeded.
 * Fix (changed lines, for reference):
 *   -     free(ptr);
 */
static void* OGRExpatRealloc( void *ptr, size_t size )
{
    if( CanAlloc(size) )
        return realloc(ptr, size);

    free(ptr);
    return nullptr;
}
