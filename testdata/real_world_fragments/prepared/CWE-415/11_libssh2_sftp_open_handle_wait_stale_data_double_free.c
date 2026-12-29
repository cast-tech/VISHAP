/*
 * Repo: libssh2/libssh2
 * Commit: 5e4776146552d898b9c0e1b313cd093fa8dc92d0 ("sftp_open: fix
 * double free of `data`")
 * CVE: CVE-2026-66032
 * Original file: src/sftp.c
 * Original function: sftp_open()
 *
 * Bug: sftp_open() waits for the server's response to an SSH_FXP_OPEN
 * request. Some (non-conformant but tolerated) servers answer with an
 * SSH_FXP_STATUS carrying FX_OK before sending the "real" SSH_FXP_HANDLE
 * packet. When that happens, sftp_open() frees the STATUS packet's
 * buffer -- `SSH2_FREE(session, data);` -- and then calls
 * `sftp_packet_require(sftp, SSH_FXP_HANDLE, ..., &data, &data_len, 10)`
 * to wait for the follow-up HANDLE packet, which is expected to
 * overwrite `data` with a freshly allocated buffer. The call site only
 * special-cases two of that function's possible outcomes:
 * LIBSSH2_ERROR_EAGAIN (return and retry later; `data` untouched) and
 * LIBSSH2_ERROR_BUFFER_TOO_SMALL (frees `data` if `data_len > 0` and
 * bails out). Any OTHER error `sftp_packet_require()` can report --
 * such as LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED, returned when the
 * server's next packet is oversized -- matches none of those `else if`
 * arms and none of the following `else if(!rc)` success arm either, so
 * control falls through to the generic `if(badness)` error path, which
 * unconditionally executes `SSH2_FREE(session, data);` again. Because
 * `data` was never reset to NULL after the FIRST free (and
 * sftp_packet_require() never touched it on this particular error
 * path), that second free operates on the exact same, already-freed
 * pointer: a double free. Any SSH server the client authenticates to
 * can trigger this simply by sending a FXP_STATUS/FX_OK ahead of the
 * HANDLE and then a channel packet large enough to trip
 * LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED, corrupting the client's heap
 * (glibc tcache dup) and potentially achieving remote code execution
 * in the SFTP client. Fixed by setting `data = NULL;` immediately
 * after the first `SSH2_FREE(session, data);`, so any later
 * unconditional free of `data` is a harmless no-op.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LIBSSH2_ERROR_EAGAIN                  (-37)
#define LIBSSH2_ERROR_BUFFER_TOO_SMALL         (-38)
#define LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED  (-39)
#define LIBSSH2_ERROR_SFTP_PROTOCOL            (-40)

#define SSH2_FREE(session, p) free(p)

/* Stand-in for sftp_packet_require(): waits for a specific SFTP
 * packet type. On success it allocates a NEW buffer and points
 * *data at it; on LIBSSH2_ERROR_EAGAIN or LIBSSH2_ERROR_BUFFER_TOO_SMALL
 * it behaves as the real function does; for
 * LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED -- modeling an oversized
 * follow-up packet from the server -- it fails WITHOUT touching
 * *data at all, exactly like the real function's corresponding
 * error path. */
static int sftp_packet_require(int want_eagain, int want_exceeded,
                                char **data, size_t *data_len)
{
    if (want_eagain)
        return LIBSSH2_ERROR_EAGAIN;
    if (want_exceeded)
        return LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED; /* *data left as-is */

    *data = (char *)malloc(16);
    *data_len = 16;
    return 0;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int sftp_open_handle_wait(char *data, size_t data_len,
                                  int server_sends_exceeded_next)
{
    int rc;
    int badness = 1;

    /* data[0] == SSH_FXP_STATUS, sftp->last_errno == LIBSSH2_FX_OK: the
     * server answered OPEN with an early STATUS/FX_OK. */
    (void)data_len;

    SSH2_FREE(NULL, data); /* first free of the STATUS packet's buffer */

    /* silly situation, but check for a HANDLE */
    rc = sftp_packet_require(0, server_sends_exceeded_next,
                              &data, &data_len);
    if(rc == LIBSSH2_ERROR_EAGAIN) {
        return LIBSSH2_ERROR_EAGAIN;
    }
    else if(rc == LIBSSH2_ERROR_BUFFER_TOO_SMALL) {
        if(data_len > 0)
            SSH2_FREE(NULL, data);
        return LIBSSH2_ERROR_SFTP_PROTOCOL;
    }
    else if(!rc)
        badness = 0; /* we got the handle so this is not a bad situation */

    /* BUG: rc == LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED (or any other
     * error sftp_packet_require() can return) matches none of the
     * arms above, so `badness` stays 1 and `data` is still the
     * pointer freed a few lines up -- never reset to NULL. */
    if(badness) {
        SSH2_FREE(NULL, data); /* CWE-415: double free of the STATUS
                                 * packet's buffer when the follow-up
                                 * sftp_packet_require() call fails
                                 * with an error other than EAGAIN or
                                 * BUFFER_TOO_SMALL */
        return LIBSSH2_ERROR_SFTP_PROTOCOL;
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char *data = (char *)malloc(16);
    memset(data, 0, 16);

    /* A malicious/misbehaving SSH server: answers OPEN with an early
     * STATUS/FX_OK, then sends an oversized follow-up packet that
     * makes sftp_packet_require() fail with
     * LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED instead of EAGAIN,
     * BUFFER_TOO_SMALL, or success. */
    int rc = sftp_open_handle_wait(data, 16, /*server_sends_exceeded_next=*/1);
    printf("sftp_open_handle_wait rc=%d\n", rc);
    return 0;
}
