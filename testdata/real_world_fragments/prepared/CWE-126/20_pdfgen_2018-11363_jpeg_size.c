/*
 * Repo: AndreRenaud/PDFGen
 * Commit: ee58aff6918b8bbc3be29b9e3089485ea46ff956
 * CVE: CVE-2018-11363
 * NVD CWE: CWE-125
 * Original file: pdfgen.c
 * Original function: jpeg_size
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): jpeg_size in pdfgen.c in PDFGen before 2018-04-09 has a heap-based buffer over-read.
 * Fix (changed lines, for reference):
 *   -                 block_length = data[i] * 256 + data[i+1];
 *   +                 if (i + 1 < data_size)
 *   +                     block_length = data[i] * 256 + data[i+1];
 */
static int jpeg_size(unsigned char* data, unsigned int data_size,
                     int *width, int *height)
{
    int i = 0;
    if (i + 3 < data_size && data[i] == 0xFF && data[i+1] == 0xD8 &&
            data[i+2] == 0xFF && data[i+3] == 0xE0) {
        i += 4;
        if(i + 6 < data_size &&
                data[i+2] == 'J' && data[i+3] == 'F' && data[i+4] == 'I' &&
                data[i+5] == 'F' && data[i+6] == 0x00) {
            unsigned short block_length = data[i] * 256 + data[i+1];
            while(i<data_size) {
                i+=block_length;
                if((i + 1) >= data_size)
                    return -1;
                if(data[i] != 0xFF)
                    return -1;
                if(data[i+1] == 0xC0) {
                    *height = data[i+5]*256 + data[i+6];
                    *width = data[i+7]*256 + data[i+8];
                    return 0;
                }
                i+=2;
                block_length = data[i] * 256 + data[i+1];
            }
        }
    }

    return -1;
}
