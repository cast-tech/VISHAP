/*
 * Repo: libexpat
 * Commit: 85a6f8fcdb2bc1530934f8cf684bdab86f1f2a1c
 * CVE: none (GH issue #544/#545, found by Clang LeakSanitizer)
 * Original file: expat/xmlwf/xmlwf.c
 * Original function: tmain() (per-file output-open error handling inside
 * the main file-processing loop)
 *
 * Bug: when opening the per-file output stream failed, cleanup of
 * `outName` and the XML_Parser only ran inside the `if (continueOnError)`
 * branch (via `continue`). When continueOnError was false, the `break`
 * path skipped that cleanup entirely, leaking `outName` and the parser
 * for the file that failed to open.
 */
#include <stdlib.h>
#include <string.h>

typedef struct XML_ParserStruct { int dummy; } *XML_Parser;
static XML_Parser XML_ParserCreate(void) { return malloc(sizeof(struct XML_ParserStruct)); }
static void XML_ParserFree(XML_Parser p) { free(p); }

struct UserData { void *fp; };
static void cleanupUserData(struct UserData *u) { (void)u; }
static void tperror(const char *name) { (void)name; }
static void *fopen_stub(const char *name) { (void)name; return NULL; /* simulate open failure */ }

enum { XMLWF_EXIT_OUTPUT_ERROR = 4 };

int process_files(char **filenames, int nfiles, int continueOnError)
{
    int i;
    int exitCode = 0;

    for (i = 0; i < nfiles; i++) {
        char *outName = strdup(filenames[i]);
        XML_Parser parser = XML_ParserCreate();
        struct UserData userData;
        userData.fp = fopen_stub(outName);

        /* --- BEFORE (vulnerable) snippet begins --- */
        if (!userData.fp) {
            tperror(outName);
            exitCode = XMLWF_EXIT_OUTPUT_ERROR;
            if (continueOnError) {
                free(outName);
                cleanupUserData(&userData);
                continue;
            } else {
                break;          /* leaks outName and parser on this path */
            }
        }
        /* --- BEFORE (vulnerable) snippet ends --- */

        free(outName);
        XML_ParserFree(parser);
    }
    return exitCode;
}
