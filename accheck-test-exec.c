#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>

int main(int argc, char *argv[]) {
    if (argc != 2) return 1;
    const char *filepath = argv[1];

    uid_t real_uid = getuid();
    if (setuid(real_uid) != 0) { perror("Failed to drop privileges"); return 1; }

    // Use access() here just to check standard execute permission bit
    if (access(filepath, X_OK) == 0) {
        printf("Execute successful\n");
    } else {
        perror("Execute failed");
        return 1;
    }
    return 0;
}