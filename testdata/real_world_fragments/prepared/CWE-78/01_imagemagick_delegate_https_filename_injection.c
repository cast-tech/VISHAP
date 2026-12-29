/*
 * Repo: ImageMagick/ImageMagick
 * Commit: 06c41aba39b97203f6b9a0be6a2ccf8888cddc93
 *   ("Sanitize input filename for http / https delegates")
 * CVE: CVE-2016-3714 ("ImageTragick")
 * Original files: MagickCore/property.c (added the %F sanitizing
 *   property), config/delegates.xml.in (changed the https/mpeg:encode
 *   delegate command templates from %M to %F), MagickCore/delegate.c
 *   (InvokeDelegate() / ExternalDelegateCommand(), unchanged by this
 *   commit but is where the resulting string reaches system()).
 * Original function: InvokeDelegate() builds a shell command line by
 *   substituting delegate-template placeholders (here modeled as the
 *   https delegate's "wget ... "https:%M"" template) with fields taken
 *   from the image, including the raw, attacker-controlled filename
 *   embedded in a crafted MSL/SVG/etc. input file; ExternalDelegateCommand()
 *   then passes the resulting string straight to system().
 * Bug: before this commit, the https/http delegate command template used
 *   "%M" (the image's raw magick_filename, taken near-verbatim from the
 *   attacker-supplied input document) instead of a sanitized field. A
 *   crafted image (e.g. an MSL file) could set the filename to a string
 *   containing shell metacharacters (backticks, `;`, `|`, etc.), which
 *   were then interpolated unescaped into the command string handed to
 *   system(), yielding arbitrary command execution ("ImageTragick").
 *   The fix added a new '%F' property that copies the filename through a
 *   character whitelist (replacing anything outside
 *   "A-Za-z0-9_- .@&;<>()/\\'\":%=~`" with '_') and switched the http(s)
 *   delegate templates to use %F instead of %M.
 * Fragment note: minimal reproduction of the substitution + system() call
 *   pattern; the whitelist-sanitize step from the fix is omitted here
 *   (kept in the AFTER version only, not shown) so this fragment reflects
 *   the pre-fix (vulnerable) behavior.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MaxTextExtent 4096

/* Stand-in for Image: only the attacker-influenced filename field
   matters for this bug. */
typedef struct {
    char magick_filename[MaxTextExtent]; /* raw filename taken from the
                                             crafted input document */
} Image;

/* Stand-in for ExternalDelegateCommand(): in the real code this forks
   and calls system(sanitize_command) (MagickCore/delegate.c). */
static int ExternalDelegateCommand(const char *command)
{
    return system(command);
}

/*
 * Models InvokeDelegate()'s template substitution for the https delegate:
 *   command="\"wget\" -s -k -L -o \"%o\" \"https:%M\""
 * with "%M" replaced by the image's raw filename field.
 */
static int InvokeHttpsDelegate(Image *image, const char *output_path)
{
    char command[MaxTextExtent];

    /* --- BEFORE (vulnerable) snippet begins --- */
    /* %M is substituted with image->magick_filename VERBATIM -- no
       shell-metacharacter sanitization. A crafted MSL/SVG input can set
       magick_filename to something like:
           "index.html`touch /tmp/pwned`"
       which lands unescaped inside the double-quoted "https:%M" argument
       and breaks out via the backticks. */
    snprintf(command, sizeof(command),
             "wget -s -k -L -o \"%s\" \"https:%s\"",
             output_path, image->magick_filename);

    return ExternalDelegateCommand(command);
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    Image image;
    strncpy(image.magick_filename,
            "//example.com/x`touch /tmp/imagetragick_pwned`",
            sizeof(image.magick_filename) - 1);
    image.magick_filename[sizeof(image.magick_filename) - 1] = '\0';

    return InvokeHttpsDelegate(&image, "/tmp/out.html");
}
