#include <cstdlib>

void bad() {
    int *p = new int[10];
    free(p); // vulnerable: new'd memory released with free()
}

void bad2() {
    char *q = (char *)malloc(10);
    delete q; // vulnerable: malloc'd memory released with delete
}

void good() {
    int *p = new int[10];
    delete[] p; // safe: matching release
}

void good2() {
    char *q = (char *)malloc(10);
    free(q); // safe: matching release
}

int main() {
    bad();
    bad2();
    good();
    good2();
    return 0;
}
