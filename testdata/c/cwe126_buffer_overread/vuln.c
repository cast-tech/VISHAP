#include <stdio.h>

void bad() {
    int buffer[10];
    int x = buffer[10]; // vulnerable: one past the end
    printf("%d\n", x);
}

void good() {
    int buffer[10];
    int x = buffer[9]; // safe: last valid index
    printf("%d\n", x);
}

int main() {
    bad();
    good();
    return 0;
}
