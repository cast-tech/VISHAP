#include <stdio.h>

void bad() {
    int x;
    printf("%d\n", x); // vulnerable: read before any assignment
}

void good() {
    int x;
    x = 5;
    printf("%d\n", x); // safe: assigned before read
}

void good_output_param() {
    int x;
    scanf("%d", &x); // safe idiom: &x is a write target, not a read
    printf("%d\n", x);
}

int main() {
    bad();
    good();
    good_output_param();
    return 0;
}
