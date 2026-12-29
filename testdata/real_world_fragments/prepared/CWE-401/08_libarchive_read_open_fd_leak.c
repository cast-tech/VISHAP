/*
 * Repo: libarchive
 * Commit: 98546092b91380512c5357b8d14d73aed14c1cfc
 * CVE: none
 * Original file: libarchive/archive_read_open_fd.c
 * Original function: archive_read_open_fd()
 *
 * Bug: on failure of archive_read_set_callback_data(), the function
 * returned the error code directly without freeing the just-allocated
 * `mine` bookkeeping struct or its `mine->buffer` read buffer, leaking
 * both on that error path.
 */
#include <stdlib.h>

struct read_fd_data {
    int fd;
    size_t block_size;
    void *buffer;
};

struct archive;

static int archive_read_set_callback_data(struct archive *a, void *data)
{ (void)a; (void)data; return -1; /* simulate failure */ }
static int archive_read_open1(struct archive *a) { (void)a; return 0; }

int archive_read_open_fd(struct archive *a, int fd, size_t block_size)
{
    struct read_fd_data *mine;
    int r;

    mine = malloc(sizeof(*mine));
    if (mine == NULL)
        return -1; /* ARCHIVE_FATAL */
    mine->block_size = block_size;
    mine->buffer = malloc(block_size);
    if (mine->buffer == NULL) {
        free(mine);
        return -1;
    }
    mine->fd = fd;

    /* --- BEFORE (vulnerable) snippet begins --- */
    r = archive_read_set_callback_data(a, mine);
    if (r < 0)
        return (r);            /* leaks mine->buffer and mine */
    /* --- BEFORE (vulnerable) snippet ends --- */
    return archive_read_open1(a);
}
