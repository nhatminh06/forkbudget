#define _DEFAULT_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void require(int condition) {
    if (!condition) { perror("fixture"); exit(2); }
}

static void path(char *out, size_t size, const char *root, const char *name) {
    int count = snprintf(out, size, "%s/%s", root, name);
    require(count > 0 && (size_t)count < size);
}

static void write_all(int fd, const unsigned char *bytes, size_t size) {
    while (size) {
        ssize_t count = write(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0);
        bytes += count;
        size -= (size_t)count;
    }
}

int main(int argc, char **argv) {
    require(argc == 4);
    alarm(5); /* Independent fixture watchdog, including if the supervisor dies. */
    const char *kind = argv[1], *root = argv[2];
    int index = atoi(argv[3]);
    require(index >= 0 && index <= 3);
    char filename[4096], record[4096];
    snprintf(record, sizeof record, "pid-%ld.stat", (long)getpid());
    path(filename, sizeof filename, root, record);
    FILE *source = fopen("/proc/self/stat", "r"), *destination = fopen(filename, "w");
    require(source && destination);
    require(fgets(record, sizeof record, source) != NULL);
    require(fputs(record, destination) >= 0);
    require(fclose(source) == 0 && fclose(destination) == 0);
    if (!strcmp(kind, "B2")) {
        uint64_t x = UINT64_C(0x123456789abcdef);
        for (unsigned i = 0; i < 2000000; ++i)
            x = (x * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407)) ^ (x >> 17);
        printf("%" PRIu64 "\n", x);
    } else if (!strcmp(kind, "B3")) {
        unsigned char buffer[4096];
        for (size_t i = 0; i < sizeof buffer; ++i) buffer[i] = (unsigned char)i;
        path(filename, sizeof filename, root, "data.bin");
        FILE *file = fopen(filename, "wb");
        require(file != NULL);
        for (int i = 0; i < 16; ++i) require(fwrite(buffer, 1, sizeof buffer, file) == sizeof buffer);
        require(fclose(file) == 0);
        file = fopen(filename, "rb"); require(file != NULL);
        unsigned long sum = 0;
        for (int block = 0; block < 16; ++block) {
            require(fread(buffer, 1, sizeof buffer, file) == sizeof buffer);
            for (size_t i = 0; i < sizeof buffer; ++i) {
                require(buffer[i] == (unsigned char)i); sum += buffer[i];
            }
        }
        require(fgetc(file) == EOF && !ferror(file)); require(fclose(file) == 0);
        printf("65536:%lu\n", sum);
    } else if (!strcmp(kind, "B4")) {
        unsigned char out[4096], err[4096];
        memset(out, 'O', sizeof out); memset(err, 'E', sizeof err);
        for (int i = 0; i < 64; ++i) { write_all(1, out, sizeof out); write_all(2, err, sizeof err); }
        path(filename, sizeof filename, root, "produced.txt");
        FILE *file = fopen(filename, "w"); require(file != NULL);
        require(fputs("262144 262144\n", file) >= 0); require(fclose(file) == 0);
    } else if (!strcmp(kind, "B5")) {
        const unsigned delays[] = {10000, 40000, 20000, 60000};
        require(usleep(delays[index]) == 0); printf("%u\n", delays[index]);
    } else { return 2; }
    require(fflush(stdout) == 0 && fflush(stderr) == 0);
    return 0;
}
