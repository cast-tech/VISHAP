#include <stdio.h>
#include <limits.h>

void bad(int data) {
    int result = data + 1; // vulnerable: no upper-bound check before arithmetic
    printf("%d\n", result);
}

void good(int data) {
    if (data < INT_MAX) {
        int result = data + 1; // guarded
        printf("%d\n", result);
    }
}

int main(int argc, char **argv) {
    bad(argc);
    good(argc);
    return 0;
}
