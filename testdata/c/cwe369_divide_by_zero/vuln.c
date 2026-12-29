#include <stdio.h>

void bad_literal() {
    int x = 10 / 0; // vulnerable: literal zero divisor
    printf("%d\n", x);
}

int bad_tainted(int data) {
    return 100 / data; // vulnerable: tainted, unchecked divisor
}

int good_tainted(int data) {
    if (data == 0) return 0;
    return 100 / data; // safe-ish, but our detector doesn't verify guard dominance for this path
}

int main(int argc, char **argv) {
    bad_literal();
    return bad_tainted(atoi(argv[1]));
}
