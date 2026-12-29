#include <stdlib.h>
#include <string.h>

void process(const char *input) {
    char *buf = malloc(64);
    if (buf == NULL) return;
    strncpy(buf, input, 63);
    buf[63] = '\0';
    /* missing free(buf): buf leaks on every call */
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process(argv[1]);
    }
    return 0;
}
