#include <stdlib.h>

void bad() {
    char *p = (char *)malloc(10);
    *p = 'a'; // vulnerable: no NULL check before deref
}

void good() {
    char *p = (char *)malloc(10);
    if (p != NULL) {
        *p = 'a'; // safe: checked
    }
}

int main() {
    bad();
    good();
    return 0;
}
