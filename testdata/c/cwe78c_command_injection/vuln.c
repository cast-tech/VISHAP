#include <stdlib.h>

void bad(char *cmd) {
    system(cmd); // vulnerable: tainted command
}

void good() {
    system("/bin/ls"); // safe: hardcoded command
}

int main(int argc, char **argv) {
    bad(argv[1]);
    good();
    return 0;
}
