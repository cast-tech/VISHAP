#include <stdlib.h>

void bad() {
    int localVar = 5;
    int *p = &localVar;
    free(p); // vulnerable: freeing a stack address
}

void good() {
    int *p = (int *)malloc(sizeof(int));
    free(p); // safe: heap pointer
}

int main() {
    bad();
    good();
    return 0;
}
