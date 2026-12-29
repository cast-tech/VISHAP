#include <string.h>
#include <stdio.h>

void vulnerable(char *input) {
    char buf[16];
    strcpy(buf, input); /* sink: no bounds check against buf's size */
    printf("copied: %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vulnerable(argv[1]); /* source: untrusted argv */
    }
    return 0;
}
