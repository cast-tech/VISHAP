/*
 * Repo: curl/curl
 * Commit: 3da249e1f0716c06644ed3522a37a8bf81808012
 * CVE: CVE-2026-8925
 * Original file: lib/vauth/gsasl.c
 * Original function: Curl_auth_gsasl_is_supported()
 *
 * Bug: when starting a GSASL client context, if gsasl_client_start()
 * fails, the code calls gsasl_done(gsasl->ctx) to tear down the just
 * created GSASL context and returns. It does not, however, clear
 * gsasl->ctx afterward. If the caller's cleanup path later also tears
 * down the same SASL auth state (e.g. per-connection auth cleanup that
 * unconditionally calls gsasl_done() again whenever gsasl->ctx is
 * non-NULL), gsasl_done() is invoked a second time on the same
 * already-freed context pointer -- a double free.
 */
#include <stdlib.h>

typedef struct { int dummy; } Gsasl_session;

struct gsasldata {
    Gsasl_session *ctx;
};

#define GSASL_OK 0

static int gsasl_client_start_stub(struct gsasldata *gsasl, const char *mech,
                                    Gsasl_session **client)
{
    (void)gsasl; (void)mech; (void)client;
    return -1; /* simulates a failure to start the mechanism */
}

static void gsasl_done_stub(Gsasl_session *ctx)
{
    free(ctx); /* real gsasl_done() frees the session context */
}

/* real code: lib/vauth/gsasl.c */
int Curl_auth_gsasl_is_supported(const char *mech, struct gsasldata *gsasl)
{
    int res;
    Gsasl_session *client = NULL;

    res = gsasl_client_start_stub(gsasl, mech, &client);
    /* --- BEFORE (vulnerable) snippet begins --- */
    if(res != GSASL_OK) {
        gsasl_done_stub(gsasl->ctx);
        /* BUG: gsasl->ctx is not set to NULL here, unlike the fixed
           version which adds "gsasl->ctx = NULL;" right after this call */
        return 0; /* false */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
    gsasl->ctx = client;
    return 1; /* true */
}

/* real code: connection/auth teardown, called unconditionally whenever a
   SASL context might exist for this connection */
static void Curl_auth_gsasl_cleanup(struct gsasldata *gsasl)
{
    if(gsasl->ctx) {
        /* DOUBLE FREE: gsasl->ctx may already have been freed above by
           Curl_auth_gsasl_is_supported() on the failed-start path */
        gsasl_done_stub(gsasl->ctx);
    }
}

void simulate_gsasl_start_failure_then_cleanup(void)
{
    struct gsasldata gsasl;
    gsasl.ctx = malloc(sizeof(Gsasl_session)); /* pre-existing context */

    Curl_auth_gsasl_is_supported("SCRAM-SHA-1", &gsasl); /* frees gsasl.ctx, leaves it non-NULL */
    Curl_auth_gsasl_cleanup(&gsasl);                     /* double free */
}
