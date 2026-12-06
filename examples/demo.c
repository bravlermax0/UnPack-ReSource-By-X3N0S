#include <stdio.h>
#include <string.h>

static int secret_check(const char *s) {
    return strcmp(s, "hunter2") == 0;
}

int process(int a, int b) {
    int total = 0;
    for (int i = a; i <= b; i++) {
        total += i * i;
    }
    return total;
}

int main(int argc, char **argv) {
    printf("unsrc demo binary\n");
    if (argc > 1 && secret_check(argv[1])) {
        printf("access granted\n");
    }
    printf("sum of squares 1..10 = %d\n", process(1, 10));
    return 0;
}
