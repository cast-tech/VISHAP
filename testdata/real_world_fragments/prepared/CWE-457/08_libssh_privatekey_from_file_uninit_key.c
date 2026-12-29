/*
 * Repo: libssh (git.libssh.org/projects/libssh.git)
 * Commit: b35ee876adc92a208d47194772e99f9c71e0bedb
 * CVE: CVE-2025-4878
 * Original file: src/legacy.c
 * Original function: privatekey_from_file()
 *
 * Bug: privatekey_from_file() imports a private key and checks the
 * result of the import step with "if (rc == SSH_ERROR) return NULL;".
 * The import helper can, however, return other non-success codes beyond
 * SSH_ERROR (in particular, when the given filename does not exist).
 * Because the check only compares against the single sentinel
 * SSH_ERROR rather than checking for "not SSH_OK", any other
 * non-success return value falls through the check as if the import had
 * succeeded. The code then proceeds to use the output `key` variable,
 * which the failed import never actually initialized -- leading to
 * signing failures or heap corruption from the garbage pointer value.
 * Fixed by checking "if (rc != SSH_OK) return NULL;" instead.
 */
#include <stddef.h>

typedef struct ssh_key_struct *ssh_key;
typedef struct ssh_private_key_struct *ssh_private_key;

#define SSH_OK     0
#define SSH_ERROR (-1)
#define SSH_EOF    2  /* e.g. "file does not exist" -- neither OK nor ERROR */

/* real code: imports (parses) a private key from disk; only fills in
   *key when it returns SSH_OK */
static int pki_import_privkey_file_stub(const char *filename, ssh_key *key)
{
    if(filename == NULL)
        return SSH_ERROR;
    /* simulates: the file does not exist */
    return SSH_EOF; /* neither SSH_OK nor SSH_ERROR */
}

static ssh_private_key ssh_private_key_wrap_stub(ssh_key key)
{
    /* real code eventually wraps/uses the ssh_key here */
    return (ssh_private_key)key;
}

/* real code: src/legacy.c, privatekey_from_file() */
ssh_private_key privatekey_from_file(const char *filename)
{
    ssh_key key; /* NOT initialized to NULL */
    int rc;

    rc = pki_import_privkey_file_stub(filename, &key);
    /* --- BEFORE (vulnerable) snippet begins --- */
    if(rc == SSH_ERROR) {
        return NULL;
    }
    /* BUG: rc == SSH_EOF (file not found) is neither SSH_OK nor
       SSH_ERROR, so it falls through this check as if successful, even
       though `key` above was never assigned by pki_import_privkey_file_stub()
       on this path */
    /* --- BEFORE (vulnerable) snippet ends --- */

    return ssh_private_key_wrap_stub(key); /* uses uninitialized `key` */
}

void simulate_privatekey_from_missing_file(void)
{
    privatekey_from_file("/nonexistent/path/id_rsa");
}
