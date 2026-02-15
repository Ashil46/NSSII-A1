#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

int main(int argc, char *argv[]) {
    if (argc != 2) return 1;
    const char *filepath = argv[1];

    uid_t real_uid = getuid();
    if (setuid(real_uid) != 0) { perror("Failed to drop privileges"); return 1; }

    int fd = open(filepath, O_WRONLY | O_APPEND);
    if (fd >= 0) {
        printf("Write successful\n");
        close(fd);
    } else {
        perror("Write failed");
        return 1;
    }
    return 0;
}