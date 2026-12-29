#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void vulnerable(const char *input, int len) {
    char *buf = malloc(10);
    if (!buf) return;
    memcpy(buf, input, len); /* sink: len not validated against the 10-byte allocation */
    printf("copied %d bytes\n", len);
    free(buf);
}

int main(int argc, char **argv) {
    if (argc > 2) {
        int len = atoi(argv[2]); /* source: untrusted argv */
        vulnerable(argv[1], len);
    }
    return 0;
}
