#include <stdlib.h>

void process(int index) {
    int buffer[10] = {0};
    /* FLAW: index is not validated against the array's upper bound before use */
    buffer[index] = 1;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process(atoi(argv[1]));
    }
    return 0;
}
