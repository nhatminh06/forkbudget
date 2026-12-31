/* Reuse the complete static M2.3 canary and lifecycle checks. */
#define main isolation_checks
#include "isolation.c"
#undef main

int main(int argc, char **argv) {
    alarm(4);
    CHECK(argc == 3);
    CHECK(!strcmp(argv[1], "workspace-a") || !strcmp(argv[1], "workspace-b"));
    CHECK(access("/work/manifest", F_OK) == -1 && errno == ENOENT);
    for (const char **name = (const char *[]){"seed", "delete-me", NULL}; *name; ++name) {
        char buf[8] = {0};
        int fd = open(*name, O_RDONLY | O_NOFOLLOW);
        CHECK(fd >= 0);
        CHECK(read(fd, buf, sizeof buf) == 6);
        CHECK(!memcmp(buf, "common", 6));
        CHECK(close(fd) == 0);
    }
    int fd = open("seed", O_WRONLY | O_TRUNC | O_NOFOLLOW);
    CHECK(fd >= 0);
    const char *value = !strcmp(argv[1], "workspace-a") ? "alpha" : "beta";
    CHECK(write(fd, value, strlen(value)) == (ssize_t)strlen(value));
    CHECK(close(fd) == 0);
    CHECK(unlink("delete-me") == 0);
    alarm(0);
    return isolation_checks(argc, argv);
}
