/*
 * Repo: libssh (gitlab.com/libssh/libssh-mirror)
 * Merge request: !120 (fixes bugs.libssh.org/T232)
 * CVE: CVE-2020-16135
 * Original file: src/sftpserver.c (and src/buffer.c, ssh_buffer_add_data())
 * Original function: sftp_get_client_message()
 *
 * Bug: sftp_get_client_message() allocates a buffer with
 * ssh_buffer_new() to hold a copy of the incoming SFTP packet, then
 * immediately passes it to ssh_buffer_add_data() without checking
 * whether the allocation succeeded. ssh_buffer_new() returns NULL on
 * out-of-memory. ssh_buffer_add_data() itself also did not check its
 * `buffer` argument for NULL before calling buffer_verify(buffer),
 * which dereferences it -- so an OOM condition (attacker-influenced via
 * memory pressure, or directly reachable on constrained/embedded
 * targets) causes a NULL pointer dereference while processing an
 * incoming SFTP/TFTP request.
 */
#include <stddef.h>
#include <stdlib.h>

struct ssh_buffer_struct { unsigned char *data; unsigned int used; unsigned int allocated; };
typedef struct ssh_buffer_struct *ssh_buffer;

struct sftp_client_message_struct { ssh_buffer complete_message; unsigned int id; };
typedef struct sftp_client_message_struct *sftp_client_message;

static ssh_buffer ssh_buffer_new_stub(int simulate_oom)
{
    if(simulate_oom)
        return NULL; /* real ssh_buffer_new() returns NULL on OOM */
    return calloc(1, sizeof(struct ssh_buffer_struct));
}

static void buffer_verify_stub(ssh_buffer buffer)
{
    /* NULL DEREF: real buffer_verify() reads buffer->used / buffer->allocated */
    (void)buffer->used;
}

/* real code: src/buffer.c, ssh_buffer_add_data() */
static int ssh_buffer_add_data_stub(ssh_buffer buffer, const void *data, unsigned int len)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    buffer_verify_stub(buffer);
    /* BUG: `buffer` is not checked for NULL before this call, unlike the
       fixed version which adds "if (buffer == NULL) return -1;" first */

    if(data == NULL) {
        return -1;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    (void)len;
    return 0;
}

/* real code: src/sftpserver.c, sftp_get_client_message() */
static sftp_client_message sftp_get_client_message(const void *payload, unsigned int payload_len,
                                                     int simulate_oom)
{
    sftp_client_message msg = calloc(1, sizeof(*msg));

    /* --- BEFORE (vulnerable) snippet begins --- */
    msg->complete_message = ssh_buffer_new_stub(simulate_oom);
    /* BUG: no NULL check here before using msg->complete_message below */
    ssh_buffer_add_data_stub(msg->complete_message, payload, payload_len);
    /* --- BEFORE (vulnerable) snippet ends --- */

    return msg;
}

void simulate_sftp_message_oom(void)
{
    char payload[16] = {0};
    sftp_get_client_message(payload, sizeof(payload), /*simulate_oom=*/1);
}
