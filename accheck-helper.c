#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <pwd.h>
#include <fcntl.h>
#include <errno.h>

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <username> <read|write|execute> <filepath>\n", argv[0]);
        return 1;
    }

    const char *target_user = argv[1];
    const char *action = argv[2];
    const char *filepath = argv[3];

    struct passwd *pwd = getpwnam(target_user);
    if (pwd == NULL) { perror("User not found"); return 1; }

    // FIX: Correct Privilege Drop Order (initgroups MUST be first)
    if (initgroups(target_user, pwd->pw_gid) != 0) { perror("initgroups failed"); return 1; }
    if (setgid(pwd->pw_gid) != 0) { perror("Failed to set gid"); return 1; }
    if (setuid(pwd->pw_uid) != 0) { perror("Failed to set uid"); return 1; }

    int result = -1;

    // FIX: Strict string comparison
    if (strcmp(action, "read") == 0) {
        int fd = open(filepath, O_RDONLY);
        if (fd >= 0) { result = 0; close(fd); }
    } 
    else if (strcmp(action, "write") == 0) {
        // Use append mode to avoid destroying file content
        int fd = open(filepath, O_WRONLY | O_APPEND);
        if (fd >= 0) { result = 0; close(fd); }
    } 
    else if (strcmp(action, "execute") == 0) {
        // FIX: Use fork + execv for true execution test
        pid_t pid = fork();
        if (pid == 0) {
            // Child: Try to execute
            int null = open("/dev/null", O_WRONLY);
            dup2(null, 1); dup2(null, 2); // Silence output
            
            char *args[] = { (char *)filepath, NULL };
            execv(filepath, args);
            exit(127); // execv failed
        } else if (pid > 0) {
            int status;
            waitpid(pid, &status, 0);
            if (WIFEXITED(status) && WEXITSTATUS(status) != 127) result = 0;
        }
    } 
    else {
        fprintf(stderr, "Invalid action. Use: read, write, execute\n");
        return 1;
    }

    if (result == 0) printf("allowed\n");
    else printf("denied\n");

    return 0;
}