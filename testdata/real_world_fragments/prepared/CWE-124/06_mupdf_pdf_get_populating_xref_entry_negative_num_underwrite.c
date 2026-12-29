/*
 * Repo: mupdf (ArtifexSoftware/mupdf; upstream at git.ghostscript.com/mupdf.git)
 * Commit: f5a16fe3f1bc2f40f76692669a0c16be27d644fb ("prevent heap
 * underflow in pdf_read_new_xref")
 * CVE: none assigned
 * Original file: source/pdf/pdf-xref.c
 * Original functions: pdf_get_populating_xref_entry(), pdf_read_new_xref()
 *
 * Bug: while reading a cross-reference STREAM object (an xref table
 * encoded as a compressed PDF stream), pdf_read_new_xref() first parses
 * the indirect-object header ("num gen obj") that the xref stream
 * itself is wrapped in via pdf_parse_ind_obj(), then calls
 * pdf_get_populating_xref_entry(doc, num) to get a pointer to that
 * object's slot in the xref table being populated, and immediately
 * WRITES several fields through it:
 *
 *     entry = pdf_get_populating_xref_entry(doc, num);
 *     entry->ofs = ofs;
 *     entry->gen = gen;
 *     entry->stm_ofs = stm_ofs;
 *     ...
 *
 * `num` comes straight from the file's indirect-object header, and the
 * PDF number lexer accepts a leading '-', so a crafted file whose xref
 * stream object is declared as e.g. "-1 0 obj" makes num == -1.
 * Inside pdf_get_populating_xref_entry(), the growth check
 *
 *     if (num >= xref->len)
 *         pdf_resize_xref(ctx, xref, num + 1);
 *
 * computes `num + 1 == 0` when num == -1, so 0 is not greater than the
 * table's current (already-populated) length and NO resize/growth
 * happens -- yet the function still unconditionally returns
 * `&xref->table[num]`, i.e. `&xref->table[-1]`: the address one whole
 * pdf_xref_entry BEFORE the start of the heap-allocated `table` array.
 * The caller then writes several struct fields through that pointer,
 * corrupting heap memory strictly before the buffer's start -- a
 * classic buffer underwrite driven entirely by an attacker-controlled
 * negative index. Fixed upstream by rejecting negative `num` up front
 * with an explicit "object number must not be negative" error before
 * ever indexing the table.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct pdf_xref_entry_s
{
    char type;
    int ofs;
    int gen;
    int stm_ofs;
    void *stm_buf;
    void *obj;
} pdf_xref_entry;

typedef struct pdf_xref_s
{
    int len;
    pdf_xref_entry *table;
    void *trailer;
} pdf_xref;

typedef struct pdf_document_s
{
    pdf_xref *xref_sections;
    int num_xref_sections;
} pdf_document;

static void pdf_resize_xref(pdf_xref *xref, int newlen)
{
    int i;
    xref->table = realloc(xref->table, (size_t)newlen * sizeof(pdf_xref_entry));
    for (i = xref->len; i < newlen; i++) {
        xref->table[i].type = 0;
        xref->table[i].ofs = 0;
        xref->table[i].gen = 0;
        xref->table[i].stm_ofs = 0;
        xref->table[i].stm_buf = NULL;
        xref->table[i].obj = NULL;
    }
    xref->len = newlen;
}

/* --- BEFORE (vulnerable) snippet begins --- */
/* Used while reading the individual xref sections from a file */
static pdf_xref_entry *pdf_get_populating_xref_entry(pdf_document *doc, int num)
{
    pdf_xref *xref;
    int i;

    if (doc->num_xref_sections == 0) {
        doc->xref_sections = calloc(1, sizeof(pdf_xref));
        doc->num_xref_sections = 1;
    }

    /* Ensure all xref sections map this entry */
    for (i = doc->num_xref_sections - 1; i >= 0; i--) {
        xref = &doc->xref_sections[i];

        if (num >= xref->len)
            pdf_resize_xref(xref, num + 1); /* num+1==0 for num==-1: no growth */
        else
            break; /* Remaining sections already of sufficient size */
    }

    /* Loop leaves xref pointing at the populating section */
    return &doc->xref_sections[doc->num_xref_sections - 1].table[num];
    /* num == -1 here reaches &table[-1]: before the heap buffer's start */
}

/* Simplified stand-in for pdf_read_new_xref()'s per-object-header path:
 * `num` below is exactly the object number pdf_parse_ind_obj() parsed
 * out of the file's "num gen obj" header for the xref stream object
 * itself -- fully attacker-controlled, and the PDF number grammar
 * allows a leading '-'. */
static void pdf_record_xref_stream_object(pdf_document *doc, int num, int gen,
                                           int ofs, int stm_ofs)
{
    pdf_xref_entry *entry = pdf_get_populating_xref_entry(doc, num);
    entry->ofs = ofs;
    entry->gen = gen;
    entry->stm_ofs = stm_ofs;
    entry->obj = NULL;
    entry->type = 'n';
}
/* --- BEFORE (vulnerable) snippet ends --- */

int reproduce_bug(void)
{
    pdf_document doc;
    memset(&doc, 0, sizeof(doc));

    /* Populate a normal-looking xref section first, as loading a real
     * file's earlier, well-formed objects would. */
    doc.xref_sections = calloc(1, sizeof(pdf_xref));
    doc.num_xref_sections = 1;
    pdf_resize_xref(&doc.xref_sections[0], 4);

    /* Malicious xref stream declared as "-1 0 obj ... endobj": num == -1. */
    pdf_record_xref_stream_object(&doc, -1, 0, 0x1000, 0x2000);

    free(doc.xref_sections[0].table);
    free(doc.xref_sections);
    return 0;
}

int main(void)
{
    return reproduce_bug();
}
