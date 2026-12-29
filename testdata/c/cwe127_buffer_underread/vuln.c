#include <stdio.h>

void bad() {
    int buffer[10];
    int x = buffer[-1]; // vulnerable: negative index read
    printf("%d\n", x);
}

void good() {
    int buffer[10];
    int x = buffer[0]; // safe: in-bounds
    printf("%d\n", x);
}

int main() {
    bad();
    good();
    return 0;
}
