/*
 * Repo: FFmpeg
 * Commit: 68c4d7ec8ca351c1ae21623e1a9883e4b6a07e9f
 * CVE: none
 * Original file: libavdevice/alsa.c
 * Original function: ff_alsa_get_device_list()
 *
 * Bug: snd_device_name_get_hint() can yield NULL for NAME/DESC hints.
 * av_strdup(name) / strrchr(descr, ...) were called unconditionally on
 * these values, dereferencing NULL when a hint lacked a name/description.
 */

typedef struct AVDeviceInfo AVDeviceInfo;
struct AVDeviceInfo {
    char *device_name;
    char *device_description;
};

static void alsa_add_device(AVDeviceInfo *new_device, const char *name, const char *descr)
{
    char *tmp;

    /* --- BEFORE (vulnerable) snippet begins --- */
    new_device->device_name = av_strdup(name);
    if ((tmp = strrchr(descr, '\n')) && tmp[1])
        new_device->device_description = av_strdup(&tmp[1]);
    else
        new_device->device_description = av_strdup(descr);
    /* --- BEFORE (vulnerable) snippet ends --- */
}
