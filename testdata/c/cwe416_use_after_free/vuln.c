#include <stdlib.h>
#include <stdio.h>

void bad() {
    char *p = (char *)malloc(10);
    free(p);
    printf("%s\n", p); // vulnerable: use after free
}

void good() {
    char *p = (char *)malloc(10);
    free(p);
    p = NULL; // reassigned, no use-after-free below this point
}

int main() {
    bad();
    good();
    return 0;
}
