/*
 * Repo: linux-nvme/nvme-cli
 * Commit: c79fcf765e... ("scaleflux: fix strcpy into fixed-size
 * buffer in nvme_expand_cap()")
 * CVE: none
 * Original file: plugins/scaleflux/sfx-nvme.c
 * Original function: nvme_expand_cap()
 *
 * Bug: nvme_expand_cap() resolves the device name for a namespace
 * resize/expand operation into a small, fixed-size stack buffer:
 *
 *     char dev_name[32] = "";
 *     ...
 *     if (libnvme_transport_handle_is_ctrl(hdl))
 *         snprintf(dev_name, 32, "%sn%u", ...);   // bounded, OK
 *     else
 *         strcpy(dev_name, libnvme_transport_handle_get_name(hdl));  // NOT bounded
 *
 * The controller-handle branch correctly uses `snprintf()` with an
 * explicit size cap. The namespace-handle branch, however, uses
 * `strcpy()`, which copies the ENTIRE device name string returned by
 * `libnvme_transport_handle_get_name(hdl)` with no length check at
 * all. That name ultimately derives from the `-d <device>` argument
 * nvme-cli was invoked with (or the device path opened via a
 * discovered/enumerated NVMe controller node) -- a value the
 * INVOKING USER (or a udev-created device symlink with an
 * unexpectedly long, attacker-influenced name) controls directly. Any
 * device name/path of 32 bytes or more overflows `dev_name`, a
 * CWE-121 stack buffer overflow. Fixed by replacing the `strcpy()`
 * with the same bounded `snprintf(dev_name, sizeof(dev_name), "%s",
 * ...)` pattern already used in the sibling branch.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "stack-buffer-overflow ... WRITE of size ..." into the
 * `dev_name` stack region at the `strcpy()` call below, for a device
 * name/path of more than 32 bytes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Simplified stand-in for libnvme_transport_handle_get_name(): the
 * device path/name nvme-cli was invoked against (e.g. via its `-d`
 * argument, or a udev-created symlink) -- caller/environment
 * controlled, arbitrary length. */
static const char *
libnvme_transport_handle_get_name_stub(const char *device_path)
{
    return device_path;
}

/* --- BEFORE (vulnerable) snippet begins:
 * plugins/scaleflux/sfx-nvme.c, nvme_expand_cap() --- */
static int
nvme_expand_cap(int is_ctrl, const char *device_path, unsigned int namespace_id)
{
    char dev_name[32] = "";

    if (is_ctrl) {
        snprintf(dev_name, 32, "%sn%u",
                 libnvme_transport_handle_get_name_stub(device_path), namespace_id);
    } else {
        /* CWE-121: no length check against sizeof(dev_name) -- the
         * device path/name can be arbitrarily long. */
        strcpy(dev_name, libnvme_transport_handle_get_name_stub(device_path));
    }

    printf("dev_name=%s\n", dev_name);
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A device path longer than dev_name's 32-byte capacity -- fully
     * plausible via a deeply-nested udev symlink or a crafted `-d`
     * argument passed to nvme-cli. */
    const char *device_path =
        "/dev/by-id/nvme-ScaleFlux_CSD3000-namespace-01-very-long-symlink-name";

    nvme_expand_cap(/* is_ctrl = */ 0, device_path, 1);

    return 0;
}
