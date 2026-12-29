void bad() {
    int buffer[10];
    buffer[-1] = 1; // vulnerable: negative index write
}

void good() {
    int buffer[10];
    buffer[0] = 1; // safe: in-bounds
}

int main() {
    bad();
    good();
    return 0;
}
