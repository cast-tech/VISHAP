#include <stdlib.h>

void bad() {
    char *p = (char *)malloc(10);
    free(p);
    free(p); // vulnerable: double free
}

void good() {
    char *p = (char *)malloc(10);
    free(p);
    p = NULL; // reassigned, no double free
}

int main() {
    bad();
    good();
    return 0;
}
