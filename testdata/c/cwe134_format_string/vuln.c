#include <stdio.h>

void bad(char *data) {
    printf(data); // vulnerable: tainted format string
}

void good(char *data) {
    printf("%s", data); // safe: data is an argument, not the format string
}

int main(int argc, char **argv) {
    bad(argv[1]);
    good(argv[1]);
    return 0;
}
