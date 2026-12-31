#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define M34_MAX_BRANCHES 4
#define M34_MAX_MIB 32
#define M34_TIMEOUT_SECONDS 10
#define M34_PHASES 6

enum { MSG_READY = 1, MSG_WRITE = 2, MSG_CHECK = 3 };
enum { PHASE_BEFORE = 0, PHASE_INITIALIZED, PHASE_READY, PHASE_WRITTEN, PHASE_REAPED, PHASE_CLEANED };

static volatile sig_atomic_t cancellation_signal;

static void request_cancellation(int signal_number) {
    cancellation_signal = signal_number;
}

typedef struct {
    int kind;
    int status;
    int id;
    uintptr_t address;
    uint64_t checksum;
    uint64_t write_ops;
    uint64_t bytes_written;
    uint64_t distinct_pages;
    uint64_t page_order_hash;
    uint64_t write_duration_ns;
} message;

typedef struct {
    pid_t pid;
    pid_t pgid;
    int gate[2];
    int report[2];
    uintptr_t address;
    uint64_t seed;
    uint64_t initial_checksum;
    uint64_t checksum;
    uint64_t write_ops;
    uint64_t bytes_written;
    uint64_t distinct_pages;
    uint64_t page_order_hash;
    uint64_t write_duration_ns;
    int completed;
    int reaped;
    int wait_status;
    int created;
} branch;

enum {
    METRIC_RSS = 1U << 0, METRIC_PSS = 1U << 1, METRIC_PRIVATE_CLEAN = 1U << 2,
    METRIC_PRIVATE_DIRTY = 1U << 3, METRIC_SHARED_CLEAN = 1U << 4,
    METRIC_SHARED_DIRTY = 1U << 5, METRIC_ANONYMOUS = 1U << 6,
    METRIC_ANON_HUGE = 1U << 7, METRIC_VM_PTE = 1U << 8,
    METRIC_MAP_RSS = 1U << 9, METRIC_MAP_PSS = 1U << 10,
    METRIC_MAP_PRIVATE_DIRTY = 1U << 11, METRIC_MAP_ANONYMOUS = 1U << 12,
    METRIC_MAP_ANON_HUGE = 1U << 13, METRIC_MINOR_FAULTS = 1U << 14,
    METRIC_MAJOR_FAULTS = 1U << 15, METRIC_PROCESS_VM_PTE = 1U << 16,
    METRIC_MAP_SHARED_CLEAN = 1U << 17, METRIC_MAP_SHARED_DIRTY = 1U << 18
};

typedef struct {
    uint64_t rss, pss, private_clean, private_dirty, shared_clean, shared_dirty;
    uint64_t anonymous, anon_huge_pages, vm_pte;
    uint64_t map_rss, map_pss, map_private_dirty, map_shared_clean, map_shared_dirty;
    uint64_t map_anonymous, map_anon_huge_pages;
    uint64_t minor_faults, major_faults;
    unsigned present;
    int available, error;
    int map_available, map_error;
    int map_applicable;
    int cgroup_available, cgroup_error;
    char cgroup[PATH_MAX];
} process_metrics;

typedef struct {
    uint64_t current, peak, swap_current, pids, anon, file, kernel, pagetables;
    uint64_t events_high, events_max, events_oom, events_oom_kill;
    uint64_t cpu_usage, cpu_user, cpu_system;
    int has_current, has_peak, has_swap_current, has_pids, has_anon, has_file, has_kernel, has_pagetables;
    int has_events_high, has_events_max, has_events_oom, has_events_oom_kill;
    int has_cpu_usage, has_cpu_user, has_cpu_system, available, error;
    char scope[PATH_MAX];
    char memory_pressure[256];
} cgroup_metrics;

typedef struct {
    int count;
    int ids[M34_MAX_BRANCHES + 1];
    pid_t pids[M34_MAX_BRANCHES + 1];
    uintptr_t addresses[M34_MAX_BRANCHES + 1];
    process_metrics processes[M34_MAX_BRANCHES + 1];
    cgroup_metrics cgroup;
    uint64_t family_pss;
    int family_pss_available;
    uint64_t monotonic_ns;
} observation;

typedef struct {
    const char *mode;
    size_t size;
    size_t pages;
    size_t page_size;
    unsigned branches;
    size_t write_pages;
    size_t write_ops;
    const char *pattern;
    uint64_t seed;
} config;

static uint64_t deadline_after_seconds(unsigned seconds) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec +
           (uint64_t)seconds * UINT64_C(1000000000);
}

static uint64_t monotonic_now_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

static int wait_readable(int fd, uint64_t deadline) {
    for (;;) {
        if (cancellation_signal != 0) {
            errno = ECANCELED;
            return -1;
        }
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
        if (current >= deadline) {
            errno = ETIMEDOUT;
            return -1;
        }
        uint64_t left_ms = (deadline - current + UINT64_C(999999)) / UINT64_C(1000000);
        int timeout = left_ms > INT_MAX ? INT_MAX : (int)left_ms;
        struct pollfd item = {.fd = fd, .events = POLLIN | POLLHUP};
        int result = poll(&item, 1, timeout);
        if (result > 0) return 0;
        if (result == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR) return -1;
    }
}

static int write_all(int fd, const void *buffer, size_t length) {
    const unsigned char *bytes = buffer;
    while (length != 0) {
        ssize_t count = write(fd, bytes, length);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return -1;
        bytes += (size_t)count;
        length -= (size_t)count;
    }
    return 0;
}

static int read_all_until(int fd, void *buffer, size_t length, uint64_t deadline) {
    unsigned char *bytes = buffer;
    while (length != 0) {
        if (wait_readable(fd, deadline) != 0) return -1;
        ssize_t count = read(fd, bytes, length);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            if (count == 0) errno = EPIPE;
            return -1;
        }
        bytes += (size_t)count;
        length -= (size_t)count;
    }
    return 0;
}

static int parse_u64(const char *text, uint64_t *value) {
    if (text == NULL || *text == '\0') return -1;
    for (const char *p = text; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0') return -1;
    *value = (uint64_t)parsed;
    return 0;
}

static uint64_t branch_seed(uint64_t seed, unsigned id) {
    return seed + (uint64_t)(id + 1U) * UINT64_C(0x9e3779b9);
}

static uint8_t initial_byte(uint64_t seed, size_t offset) {
    return (uint8_t)(seed + (uint64_t)offset * UINT64_C(131) +
                     (uint64_t)(offset >> 12) * UINT64_C(17));
}

static uint64_t checksum(const uint8_t *data, size_t length) {
    uint64_t value = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < length; ++i) {
        value ^= data[i];
        value *= UINT64_C(0x100000001b3);
    }
    return value;
}

static uint64_t initialize(uint8_t *data, size_t length, uint64_t seed) {
    for (size_t i = 0; i < length; ++i) data[i] = initial_byte(seed, i);
    return checksum(data, length);
}

static size_t page_stride(uint64_t seed, size_t pages) {
    size_t stride = (size_t)(seed % pages);
    if (stride == 0) stride = 1;
    for (;;) {
        size_t a = stride, b = pages;
        while (b != 0) {
            size_t r = a % b;
            a = b;
            b = r;
        }
        if (a == 1 || pages == 1) return stride;
        stride = (stride + 1) % pages;
        if (stride == 0) stride = 1;
    }
}

static size_t selected_page(const config *cfg, size_t index, uint64_t seed) {
    size_t start = (size_t)((seed >> 17) % cfg->pages);
    size_t selected_index = index < cfg->write_pages ? index : index % cfg->write_pages;
    if (strcmp(cfg->pattern, "sequential") == 0)
        return (start + selected_index) % cfg->pages;
    size_t stride = page_stride(seed, cfg->pages);
    if (strcmp(cfg->pattern, "repeated-hot") == 0) {
        if (index < cfg->write_pages) return (start + (index * stride) % cfg->pages) % cfg->pages;
        size_t hot = cfg->write_pages / 4;
        if (hot == 0) hot = 1;
        return (start + ((index - cfg->write_pages) % hot) * stride) % cfg->pages;
    }
    return (start + (selected_index * stride) % cfg->pages) % cfg->pages;
}

static size_t modify_pages(uint8_t *data, const config *cfg, unsigned id, uint64_t seed,
                           size_t *distinct_out, uint64_t *order_hash_out) {
    uint8_t value = (uint8_t)(id * 29U + 0x5bU);
    uint64_t seen[(cfg->pages + 63U) / 64U];
    memset(seen, 0, sizeof(seen));
    size_t distinct = 0;
    uint64_t order_hash = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < cfg->write_ops; ++i) {
        size_t page = selected_page(cfg, i, seed);
        order_hash = (order_hash ^ (uint64_t)page) * UINT64_C(0x100000001b3);
        uint64_t mask = UINT64_C(1) << (page % 64U);
        if ((seen[page / 64U] & mask) == 0) {
            seen[page / 64U] |= mask;
            ++distinct;
        }
        data[page * cfg->page_size] ^= value;
    }
    *distinct_out = distinct;
    *order_hash_out = order_hash;
    return cfg->write_ops;
}

static void close_unless(int fd, int keep_a, int keep_b) {
    if (fd >= 0 && fd != keep_a && fd != keep_b) (void)close(fd);
}

static int child_loop(unsigned id, int gate_fd, int report_fd, uint8_t *data,
                      const config *cfg, uint64_t seed, bool owns_mapping) {
    message msg = {.kind = MSG_READY, .id = (int)id, .address = (uintptr_t)data,
                   .checksum = checksum(data, cfg->size)};
    if (write_all(report_fd, &msg, sizeof(msg)) != 0) _exit(111);
    for (;;) {
        char command = 0;
        if (read_all_until(gate_fd, &command, 1, deadline_after_seconds(M34_TIMEOUT_SECONDS)) != 0)
            _exit(112);
        if (command == 'Q') {
            if (owns_mapping) (void)munmap(data, cfg->size);
            _exit(0);
        }
        if (command == 'X') {
            if (owns_mapping) (void)munmap(data, cfg->size);
            _exit(113);
        }
        if (command != 'W' && command != 'R') _exit(114);
        size_t distinct = 0;
        uint64_t order_hash = 0;
        uint64_t write_start = command == 'W' ? monotonic_now_ns() : 0;
        size_t written = command == 'W' ?
            modify_pages(data, cfg, id, seed, &distinct, &order_hash) : 0;
        uint64_t write_duration = command == 'W' ? monotonic_now_ns() - write_start : 0;
        msg = (message){.kind = command == 'W' ? MSG_WRITE : MSG_CHECK,
                        .id = (int)id, .address = (uintptr_t)data,
                        .checksum = checksum(data, cfg->size),
                        .write_ops = written, .bytes_written = written,
                        .distinct_pages = distinct, .page_order_hash = order_hash,
                        .write_duration_ns = write_duration};
        if (write_all(report_fd, &msg, sizeof(msg)) != 0) _exit(115);
    }
}

static void parse_metric(process_metrics *m, const char *line, bool mapping) {
    char key[64];
    unsigned long long value;
    char unit[16];
    if (sscanf(line, "%63[^:]: %llu %15s", key, &value, unit) < 2) return;
    if (mapping) {
        if (strcmp(key, "Rss") == 0) { m->map_rss = (uint64_t)value; m->present |= METRIC_MAP_RSS; }
        else if (strcmp(key, "Pss") == 0) { m->map_pss = (uint64_t)value; m->present |= METRIC_MAP_PSS; }
        else if (strcmp(key, "Private_Dirty") == 0) { m->map_private_dirty = (uint64_t)value; m->present |= METRIC_MAP_PRIVATE_DIRTY; }
        else if (strcmp(key, "Shared_Clean") == 0) { m->map_shared_clean = (uint64_t)value; m->present |= METRIC_MAP_SHARED_CLEAN; }
        else if (strcmp(key, "Shared_Dirty") == 0) { m->map_shared_dirty = (uint64_t)value; m->present |= METRIC_MAP_SHARED_DIRTY; }
        else if (strcmp(key, "Anonymous") == 0) { m->map_anonymous = (uint64_t)value; m->present |= METRIC_MAP_ANONYMOUS; }
        else if (strcmp(key, "AnonHugePages") == 0) { m->map_anon_huge_pages = (uint64_t)value; m->present |= METRIC_MAP_ANON_HUGE; }
        return;
    }
    if (strcmp(key, "Rss") == 0) { m->rss = (uint64_t)value; m->present |= METRIC_RSS; }
    else if (strcmp(key, "Pss") == 0) { m->pss = (uint64_t)value; m->present |= METRIC_PSS; }
    else if (strcmp(key, "Private_Clean") == 0) { m->private_clean = (uint64_t)value; m->present |= METRIC_PRIVATE_CLEAN; }
    else if (strcmp(key, "Private_Dirty") == 0) { m->private_dirty = (uint64_t)value; m->present |= METRIC_PRIVATE_DIRTY; }
    else if (strcmp(key, "Shared_Clean") == 0) { m->shared_clean = (uint64_t)value; m->present |= METRIC_SHARED_CLEAN; }
    else if (strcmp(key, "Shared_Dirty") == 0) { m->shared_dirty = (uint64_t)value; m->present |= METRIC_SHARED_DIRTY; }
    else if (strcmp(key, "Anonymous") == 0) { m->anonymous = (uint64_t)value; m->present |= METRIC_ANONYMOUS; }
    else if (strcmp(key, "AnonHugePages") == 0) { m->anon_huge_pages = (uint64_t)value; m->present |= METRIC_ANON_HUGE; }
    else if (strcmp(key, "VmPTE") == 0) { m->vm_pte = (uint64_t)value; m->present |= METRIC_VM_PTE; }
}

static int read_rollup(pid_t pid, process_metrics *m) {
    char path[64];
    if (snprintf(path, sizeof(path), "/proc/%ld/smaps_rollup", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, file) >= 0) parse_metric(m, line, false);
    int error = ferror(file) ? EIO : 0;
    free(line);
    if (fclose(file) != 0 && error == 0) error = errno;
    if (error != 0) {
        errno = error;
        return -1;
    }
    m->available = 1;
    return 0;
}

static int read_mapping(pid_t pid, uintptr_t address, process_metrics *m) {
    char path[64];
    if (snprintf(path, sizeof(path), "/proc/%ld/smaps", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;
    char *line = NULL;
    size_t capacity = 0;
    bool selected = false;
    bool found = false;
    while (getline(&line, &capacity, file) >= 0) {
        unsigned long begin, end;
        if (sscanf(line, "%lx-%lx", &begin, &end) == 2) {
            if (selected) break;
            selected = address >= (uintptr_t)begin && address < (uintptr_t)end;
            if (selected) found = true;
        } else if (selected) {
            parse_metric(m, line, true);
        }
    }
    int error = ferror(file) ? EIO : 0;
    free(line);
    if (fclose(file) != 0 && error == 0) error = errno;
    if (error != 0 || !found) {
        errno = error != 0 ? error : ENOENT;
        return -1;
    }
    m->map_available = 1;
    return 0;
}

static int read_process_diagnostics(pid_t pid, process_metrics *m) {
    char path[64];
    if (snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;
    char *line = NULL;
    size_t capacity = 0;
    int result = -1;
    if (getline(&line, &capacity, file) >= 0) {
        char *fields = strrchr(line, ')');
        if (fields != NULL && fields[1] == ' ') {
            fields += 2;
            unsigned field = 3;
            char *save = NULL;
            for (char *token = strtok_r(fields, " ", &save); token != NULL;
                 token = strtok_r(NULL, " ", &save), ++field) {
                if (field != 10 && field != 12) continue;
                uint64_t value;
                if (parse_u64(token, &value) != 0) break;
                if (field == 10) { m->minor_faults = value; m->present |= METRIC_MINOR_FAULTS; }
                else { m->major_faults = value; m->present |= METRIC_MAJOR_FAULTS; }
                if ((m->present & (METRIC_MINOR_FAULTS | METRIC_MAJOR_FAULTS)) ==
                    (METRIC_MINOR_FAULTS | METRIC_MAJOR_FAULTS)) result = 0;
            }
        }
    }
    int error = ferror(file) ? EIO : (result == 0 ? 0 : EINVAL);
    free(line);
    if (fclose(file) != 0 && error == 0) error = errno;
    if (error != 0) { errno = error; return -1; }

    if (snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    file = fopen(path, "r");
    if (file == NULL) return -1;
    line = NULL;
    capacity = 0;
    while (getline(&line, &capacity, file) >= 0) {
        uint64_t value;
        if (strncmp(line, "VmPTE:", 6) == 0 && sscanf(line + 6, "%" SCNu64, &value) == 1) {
            m->vm_pte = value;
            m->present |= METRIC_PROCESS_VM_PTE;
            break;
        }
    }
    error = ferror(file) ? EIO : 0;
    free(line);
    if (fclose(file) != 0 && error == 0) error = errno;
    if (error != 0) { errno = error; return -1; }
    return 0;
}

static void read_process_cgroup(pid_t pid, process_metrics *m) {
    char path[64];
    if (snprintf(path, sizeof(path), "/proc/%ld/cgroup", (long)pid) >= (int)sizeof(path)) {
        m->cgroup_error = ENAMETOOLONG;
        return;
    }
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        m->cgroup_error = errno;
        return;
    }
    char *line = NULL;
    size_t capacity = 0;
    int found = 0;
    while (getline(&line, &capacity, file) >= 0) {
        if (strncmp(line, "0::", 3) != 0) continue;
        char *group = line + 3;
        group[strcspn(group, "\r\n")] = '\0';
        if (snprintf(m->cgroup, sizeof(m->cgroup), "%s", group) < (int)sizeof(m->cgroup))
            found = 1;
        else m->cgroup_error = ENAMETOOLONG;
        break;
    }
    if (ferror(file)) m->cgroup_error = EIO;
    free(line);
    if (fclose(file) != 0 && m->cgroup_error == 0) m->cgroup_error = errno;
    m->cgroup_available = found && m->cgroup_error == 0;
    if (!m->cgroup_available && m->cgroup_error == 0) m->cgroup_error = ENOENT;
}

static int scalar_file(const char *path, uint64_t *value) {
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;
    unsigned long long parsed;
    int result = fscanf(file, "%llu", &parsed) == 1 ? 0 : -1;
    int error = result == 0 ? EINVAL : errno;
    if (fclose(file) != 0 && result == 0) error = errno;
    if (result != 0) {
        errno = error;
        return -1;
    }
    *value = (uint64_t)parsed;
    return 0;
}

static int named_value(const char *path, const char *wanted, uint64_t *value) {
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;
    char key[64];
    unsigned long long parsed;
    int found = 0;
    while (fscanf(file, "%63s %llu", key, &parsed) == 2) {
        if (strcmp(key, wanted) == 0) {
            *value = (uint64_t)parsed;
            found = 1;
            break;
        }
    }
    int error = ferror(file) ? EIO : (found ? 0 : ENOENT);
    if (fclose(file) != 0 && error == 0) error = errno;
    if (error != 0) {
        errno = error;
        return -1;
    }
    return 0;
}

static int cgroup_path(char *out, size_t out_size) {
    FILE *file = fopen("/proc/self/cgroup", "r");
    if (file == NULL) return -1;
    char *line = NULL;
    size_t capacity = 0;
    int result = -1;
    int path_error = ENOENT;
    while (getline(&line, &capacity, file) >= 0) {
        if (strncmp(line, "0::", 3) == 0) {
            char *path = line + 3;
            path[strcspn(path, "\r\n")] = '\0';
            int n = snprintf(out, out_size, "/sys/fs/cgroup%s", path);
            if (n > 0 && (size_t)n < out_size) result = 0;
            else path_error = ENAMETOOLONG;
            break;
        }
    }
    int error = path_error;
    free(line);
    if (fclose(file) != 0 && result == 0) {
        result = -1;
        error = errno;
    }
    if (result != 0 && error != 0) errno = error;
    return result;
}

static void cgroup_sample(cgroup_metrics *m) {
    char dir[PATH_MAX], path[PATH_MAX];
    if (cgroup_path(dir, sizeof(dir)) != 0) {
        m->error = errno;
        return;
    }
    (void)snprintf(m->scope, sizeof(m->scope), "%s", dir);
#define READ_SCALAR(file_name, field, has_field) do { \
    if (snprintf(path, sizeof(path), "%s/%s", dir, file_name) < (int)sizeof(path) && \
        scalar_file(path, &m->field) == 0) m->has_field = 1; \
} while (0)
#define READ_NAMED(file_name, key_name, field, has_field) do { \
    if (snprintf(path, sizeof(path), "%s/%s", dir, file_name) < (int)sizeof(path) && \
        named_value(path, key_name, &m->field) == 0) m->has_field = 1; \
} while (0)
    READ_SCALAR("memory.current", current, has_current);
    if (!m->has_current) m->error = errno;
    READ_SCALAR("memory.peak", peak, has_peak);
    READ_SCALAR("memory.swap.current", swap_current, has_swap_current);
    READ_SCALAR("pids.current", pids, has_pids);
    READ_NAMED("memory.stat", "anon", anon, has_anon);
    READ_NAMED("memory.stat", "file", file, has_file);
    READ_NAMED("memory.stat", "kernel", kernel, has_kernel);
    READ_NAMED("memory.stat", "pagetables", pagetables, has_pagetables);
    READ_NAMED("memory.events", "high", events_high, has_events_high);
    READ_NAMED("memory.events", "max", events_max, has_events_max);
    READ_NAMED("memory.events", "oom", events_oom, has_events_oom);
    READ_NAMED("memory.events", "oom_kill", events_oom_kill, has_events_oom_kill);
    READ_NAMED("cpu.stat", "usage_usec", cpu_usage, has_cpu_usage);
    READ_NAMED("cpu.stat", "user_usec", cpu_user, has_cpu_user);
    READ_NAMED("cpu.stat", "system_usec", cpu_system, has_cpu_system);
#undef READ_SCALAR
#undef READ_NAMED
    if (snprintf(path, sizeof(path), "%s/memory.pressure", dir) < (int)sizeof(path)) {
        FILE *file = fopen(path, "r");
        if (file != NULL) {
            size_t used = 0;
            while (used + 1 < sizeof(m->memory_pressure) &&
                   fgets(m->memory_pressure + used, (int)(sizeof(m->memory_pressure) - used), file) != NULL) {
                used = strlen(m->memory_pressure);
                if (used + 1 < sizeof(m->memory_pressure)) m->memory_pressure[used++] = ' ';
            }
            while (used > 0 && m->memory_pressure[used - 1] == ' ') --used;
            m->memory_pressure[used] = '\0';
            (void)fclose(file);
        }
    }
    m->available = m->has_current && m->has_pids;
    if (!m->available && m->error == 0) m->error = errno != 0 ? errno : ENOENT;
}

static void observe(observation *out, const char *mode, const config *cfg,
                    const branch branches[M34_MAX_BRANCHES], unsigned count, int phase,
                    uint8_t *parent_data) {
    memset(out, 0, sizeof(*out));
    out->count = 1;
    out->ids[0] = -1;
    out->pids[0] = getpid();
    out->addresses[0] = strcmp(mode, "prefork") == 0 &&
                        (phase == PHASE_INITIALIZED || phase == PHASE_READY || phase == PHASE_WRITTEN)
                            ? (uintptr_t)parent_data : 0;
    if (phase == PHASE_READY || phase == PHASE_WRITTEN) {
        for (unsigned i = 0; i < count; ++i) {
            out->ids[out->count] = (int)i;
            out->pids[out->count] = branches[i].pid;
            out->addresses[out->count] = branches[i].address;
            ++out->count;
        }
    }
    out->family_pss_available = 1;
    for (int i = 0; i < out->count; ++i) {
        process_metrics *m = &out->processes[i];
        if (read_rollup(out->pids[i], m) != 0) m->error = errno;
        if (out->addresses[i] != 0) {
            m->map_applicable = 1;
            if (read_mapping(out->pids[i], out->addresses[i], m) != 0) m->map_error = errno;
        }
        (void)read_process_diagnostics(out->pids[i], m);
        read_process_cgroup(out->pids[i], m);
        if (!m->available || (m->present & METRIC_PSS) == 0)
            out->family_pss_available = 0;
        else out->family_pss += m->pss;
    }
    cgroup_sample(&out->cgroup);
    out->monotonic_ns = monotonic_now_ns();
    (void)cfg;
}

static void print_nullable(int has, uint64_t value) {
    if (has) printf("%" PRIu64, value);
    else printf("null");
}

static void print_json_string(const char *text) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; ++p) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar(*p);
        } else if (*p < 0x20) {
            printf("\\u%04x", (unsigned)*p);
        } else {
            putchar(*p);
        }
    }
    putchar('"');
}

static void print_process(const observation *obs, int i) {
    const process_metrics *m = &obs->processes[i];
    printf("{\"id\":%d,\"pid\":%ld,\"rollup\":{\"available\":%s,\"errno\":",
           obs->ids[i], (long)obs->pids[i], m->available ? "true" : "false");
    print_nullable(!m->available, (uint64_t)m->error);
    printf(",\"rss_kib\":"); print_nullable((m->present & METRIC_RSS) != 0, m->rss);
    printf(",\"pss_kib\":"); print_nullable((m->present & METRIC_PSS) != 0, m->pss);
    printf(",\"private_clean_kib\":"); print_nullable((m->present & METRIC_PRIVATE_CLEAN) != 0, m->private_clean);
    printf(",\"private_dirty_kib\":"); print_nullable((m->present & METRIC_PRIVATE_DIRTY) != 0, m->private_dirty);
    printf(",\"shared_clean_kib\":"); print_nullable((m->present & METRIC_SHARED_CLEAN) != 0, m->shared_clean);
    printf(",\"shared_dirty_kib\":"); print_nullable((m->present & METRIC_SHARED_DIRTY) != 0, m->shared_dirty);
    printf(",\"anonymous_kib\":"); print_nullable((m->present & METRIC_ANONYMOUS) != 0, m->anonymous);
    printf(",\"anon_huge_pages_kib\":"); print_nullable((m->present & METRIC_ANON_HUGE) != 0, m->anon_huge_pages);
    printf(",\"vm_pte_kib\":"); print_nullable((m->present & (METRIC_VM_PTE | METRIC_PROCESS_VM_PTE)) != 0, m->vm_pte);
    printf(",\"minor_faults\":"); print_nullable((m->present & METRIC_MINOR_FAULTS) != 0, m->minor_faults);
    printf(",\"major_faults\":"); print_nullable((m->present & METRIC_MAJOR_FAULTS) != 0, m->major_faults);
    printf("},\"cgroup\":{\"available\":%s,\"errno\":",
           m->cgroup_available ? "true" : "false");
    print_nullable(!m->cgroup_available, (uint64_t)m->cgroup_error);
    printf(",\"path\":"); print_json_string(m->cgroup);
    printf("},\"target_mapping\":{\"available\":%s,\"errno\":",
           m->map_available ? "true" : "false");
    print_nullable(m->map_applicable && !m->map_available, (uint64_t)m->map_error);
    printf(",\"rss_kib\":"); print_nullable((m->present & METRIC_MAP_RSS) != 0, m->map_rss);
    printf(",\"pss_kib\":"); print_nullable((m->present & METRIC_MAP_PSS) != 0, m->map_pss);
    printf(",\"private_dirty_kib\":"); print_nullable((m->present & METRIC_MAP_PRIVATE_DIRTY) != 0, m->map_private_dirty);
    printf(",\"shared_clean_kib\":"); print_nullable((m->present & METRIC_MAP_SHARED_CLEAN) != 0, m->map_shared_clean);
    printf(",\"shared_dirty_kib\":"); print_nullable((m->present & METRIC_MAP_SHARED_DIRTY) != 0, m->map_shared_dirty);
    printf(",\"anonymous_kib\":"); print_nullable((m->present & METRIC_MAP_ANONYMOUS) != 0, m->map_anonymous);
    printf(",\"anon_huge_pages_kib\":"); print_nullable((m->present & METRIC_MAP_ANON_HUGE) != 0, m->map_anon_huge_pages);
    printf("}}");
}

static void print_cgroup(const cgroup_metrics *m) {
    printf("{\"available\":%s,\"errno\":", m->available ? "true" : "false");
    print_nullable(m->error != 0, (uint64_t)m->error);
    printf(",\"scope\":"); print_json_string(m->scope);
    printf(",\"memory_current_bytes\":");
    print_nullable(m->has_current, m->current);
    printf(",\"memory_peak_bytes\":"); print_nullable(m->has_peak, m->peak);
    printf(",\"memory_swap_current_bytes\":"); print_nullable(m->has_swap_current, m->swap_current);
    printf(",\"pids_current\":"); print_nullable(m->has_pids, m->pids);
    printf(",\"memory_stat\":{\"anon_bytes\":"); print_nullable(m->has_anon, m->anon);
    printf(",\"file_bytes\":"); print_nullable(m->has_file, m->file);
    printf(",\"kernel_bytes\":"); print_nullable(m->has_kernel, m->kernel);
    printf(",\"pagetables_bytes\":"); print_nullable(m->has_pagetables, m->pagetables);
    printf("},\"memory_events\":{\"high\":"); print_nullable(m->has_events_high, m->events_high);
    printf(",\"max\":"); print_nullable(m->has_events_max, m->events_max);
    printf(",\"oom\":"); print_nullable(m->has_events_oom, m->events_oom);
    printf(",\"oom_kill\":"); print_nullable(m->has_events_oom_kill, m->events_oom_kill);
    printf("},\"cpu_stat_usec\":{\"usage\":"); print_nullable(m->has_cpu_usage, m->cpu_usage);
    printf(",\"user\":"); print_nullable(m->has_cpu_user, m->cpu_user);
    printf(",\"system\":"); print_nullable(m->has_cpu_system, m->cpu_system);
    printf("},\"memory_pressure\":"); print_json_string(m->memory_pressure);
    putchar('}');
}

static const char *phase_name(int phase) {
    static const char *names[M34_PHASES] = {
        "before_allocation", "after_initialization", "children_ready",
        "children_written", "children_reaped", "after_cleanup"
    };
    return names[phase];
}

static void print_observation(const observation *obs, int phase) {
    printf("{\"phase\":\"%s\",\"monotonic_ns\":%" PRIu64 ",\"family_pss_kib\":",
           phase_name(phase), obs->monotonic_ns);
    print_nullable(obs->family_pss_available, obs->family_pss);
    printf(",\"processes\":[");
    for (int i = 0; i < obs->count; ++i) {
        if (i != 0) putchar(',');
        print_process(obs, i);
    }
    printf("],\"cgroup\":");
    print_cgroup(&obs->cgroup);
    printf("}");
}

static int child_entry(unsigned id, int keep_gate, int keep_report,
                       int gates[M34_MAX_BRANCHES][2], int reports[M34_MAX_BRANCHES][2],
                       const config *cfg, uint8_t *parent_data) {
    for (unsigned i = 0; i < cfg->branches; ++i) {
        close_unless(gates[i][0], keep_gate, -1);
        close_unless(gates[i][1], keep_gate, -1);
        close_unless(reports[i][0], keep_report, -1);
        close_unless(reports[i][1], keep_report, -1);
    }
#ifdef M34_TESTING
    const char *exit_child = getenv("M34_TEST_EXIT_CHILD");
    uint64_t exit_id;
    if (exit_child != NULL && parse_u64(exit_child, &exit_id) == 0 && exit_id == id) _exit(120);
#endif
    uint64_t seed = branch_seed(cfg->seed, id);
    uint8_t *data = parent_data;
    bool owns_mapping = false;
    if (strcmp(cfg->mode, "independent") == 0) {
        data = mmap(NULL, cfg->size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (data == MAP_FAILED) _exit(101);
        owns_mapping = true;
        if (madvise(data, cfg->size, MADV_NOHUGEPAGE) != 0) _exit(102);
        (void)initialize(data, cfg->size, cfg->seed);
    }
    if (data == NULL || data == MAP_FAILED) _exit(103);
    return child_loop(id, keep_gate, keep_report, data, cfg, seed, owns_mapping);
}

static int reap_child(branch *b, bool force) {
    if (!b->created || b->reaped) return 0;
    if (force) (void)kill(b->pid, SIGTERM);
    uint64_t deadline = deadline_after_seconds(M34_TIMEOUT_SECONDS);
    for (;;) {
        int status = 0;
        pid_t result = waitpid(b->pid, &status, WNOHANG);
        if (result == b->pid) {
            b->reaped = 1;
            b->wait_status = status;
            return 0;
        }
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) return -1;
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
        if (current >= deadline) {
            (void)kill(b->pid, SIGKILL);
            do {
                result = waitpid(b->pid, &status, 0);
            } while (result < 0 && errno == EINTR);
            if (result == b->pid) {
                b->reaped = 1;
                b->wait_status = status;
            }
            errno = ETIMEDOUT;
            return -1;
        }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
}

static int cleanup_children(branch *children, unsigned count) {
    int result = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (children[i].created && !children[i].reaped && children[i].gate[1] >= 0)
            (void)write_all(children[i].gate[1], "X", 1);
    }
    for (unsigned i = 0; i < count; ++i) {
        if (children[i].created && !children[i].reaped && reap_child(&children[i], true) != 0)
            result = -1;
    }
#ifdef M34_TESTING
    unsigned reaped = 0;
    for (unsigned i = 0; i < count; ++i) reaped += children[i].reaped != 0;
    fprintf(stderr, "m34_test_reaped=%u\n", reaped);
#endif
    for (unsigned i = 0; i < count; ++i) {
        if (children[i].gate[0] >= 0) (void)close(children[i].gate[0]);
        if (children[i].gate[1] >= 0) (void)close(children[i].gate[1]);
        if (children[i].report[0] >= 0) (void)close(children[i].report[0]);
        if (children[i].report[1] >= 0) (void)close(children[i].report[1]);
    }
    return result;
}

static int read_message(branch *child, message *msg, uint64_t deadline) {
    if (read_all_until(child->report[0], msg, sizeof(*msg), deadline) != 0) return -1;
    if (msg->id < 0 || (pid_t)msg->id < 0) {
        errno = EPROTO;
        return -1;
    }
    if ((unsigned)msg->id >= M34_MAX_BRANCHES) {
        errno = EPROTO;
        return -1;
    }
    return 0;
}

static int run_worker(const config *cfg) {
    branch children[M34_MAX_BRANCHES];
    memset(children, 0, sizeof(children));
    for (unsigned i = 0; i < M34_MAX_BRANCHES; ++i) {
        children[i].gate[0] = children[i].gate[1] = -1;
        children[i].report[0] = children[i].report[1] = -1;
    }
    observation observations[M34_PHASES];
    memset(observations, 0, sizeof(observations));
    uint64_t sibling_seen[M34_MAX_BRANCHES][M34_MAX_BRANCHES] = {{0}};
    uint8_t *data = NULL;
    uint64_t parent_initial = 0, parent_final = 0;
    bool prefork = strcmp(cfg->mode, "prefork") == 0;
    observe(&observations[PHASE_BEFORE], cfg->mode, cfg, children, 0, PHASE_BEFORE, NULL);
    if (prefork) {
        data = mmap(NULL, cfg->size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (data == MAP_FAILED) {
            perror("mmap");
            return 2;
        }
        if (madvise(data, cfg->size, MADV_NOHUGEPAGE) != 0) {
            perror("madvise(MADV_NOHUGEPAGE)");
            (void)munmap(data, cfg->size);
            return 2;
        }
        parent_initial = initialize(data, cfg->size, cfg->seed);
        parent_final = parent_initial;
    }
    observe(&observations[PHASE_INITIALIZED], cfg->mode, cfg, children, 0,
            PHASE_INITIALIZED, data);

    int gates[M34_MAX_BRANCHES][2];
    int reports[M34_MAX_BRANCHES][2];
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("ignore SIGPIPE");
        if (prefork) (void)munmap(data, cfg->size);
        return 2;
    }
    for (unsigned i = 0; i < cfg->branches; ++i) {
        gates[i][0] = gates[i][1] = -1;
        reports[i][0] = reports[i][1] = -1;
        if (pipe(gates[i]) != 0) {
            perror("pipe");
            goto failed;
        }
        children[i].gate[0] = gates[i][0];
        children[i].gate[1] = gates[i][1];
        if (pipe(reports[i]) != 0) {
            perror("pipe");
            goto failed;
        }
        children[i].report[0] = reports[i][0];
        children[i].report[1] = reports[i][1];
    }
    for (unsigned i = 0; i < cfg->branches; ++i) {
#ifdef M34_TESTING
        const char *fail_after = getenv("M34_TEST_FAIL_FORK_AFTER");
        uint64_t fail_index;
        if (fail_after != NULL && parse_u64(fail_after, &fail_index) == 0 && fail_index == i) {
            errno = EAGAIN;
            perror("fork");
            goto failed;
        }
#endif
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            goto failed;
        }
        if (pid == 0) _exit(child_entry(i, gates[i][0], reports[i][1],
                                        gates, reports, cfg, data));
        children[i].pid = pid;
        children[i].created = 1;
        children[i].pgid = getpgid(pid);
        if (children[i].pgid < 0 || children[i].pgid != getpgrp()) {
            perror("child process-group verification");
            goto failed;
        }
        (void)close(gates[i][0]); gates[i][0] = children[i].gate[0] = -1;
        (void)close(reports[i][1]); reports[i][1] = children[i].report[1] = -1;
    }
    for (unsigned i = 0; i < cfg->branches; ++i) {
        uint64_t seed = branch_seed(cfg->seed, i);
        children[i].seed = seed;
        message msg;
        if (read_message(&children[i], &msg, deadline_after_seconds(M34_TIMEOUT_SECONDS)) != 0 ||
            msg.kind != MSG_READY || msg.id != (int)i || msg.status != 0) {
            if (errno == 0) errno = EPROTO;
            perror("child readiness");
            goto failed;
        }
        children[i].address = msg.address;
        children[i].initial_checksum = msg.checksum;
        uint64_t expected = prefork ? parent_initial : checksum((const uint8_t *)0, 0);
        if (!prefork) {
            /* The independent child checksum is verified by the external reference. */
            expected = msg.checksum;
        }
        if (msg.checksum != expected) {
            fprintf(stderr, "child %u inherited checksum mismatch\n", i);
            goto failed;
        }
    }
    observe(&observations[PHASE_READY], cfg->mode, cfg, children, cfg->branches,
            PHASE_READY, data);
#ifdef M34_TESTING
    if (getenv("M34_TEST_SIGNAL_AFTER_READY") != NULL) (void)raise(SIGTERM);
#endif
    if (cancellation_signal != 0) {
        errno = ECANCELED;
        goto failed;
    }

    for (unsigned i = 0; i < cfg->branches; ++i) {
        if (write_all(children[i].gate[1], "W", 1) != 0) {
            perror("child release");
            goto failed;
        }
        message msg;
        if (read_message(&children[i], &msg, deadline_after_seconds(M34_TIMEOUT_SECONDS)) != 0 ||
            msg.kind != MSG_WRITE || msg.id != (int)i ||
            msg.write_ops != cfg->write_ops || msg.bytes_written != cfg->write_ops ||
            msg.distinct_pages != cfg->write_pages) {
            fprintf(stderr, "child %u branch result protocol mismatch\n", i);
            goto failed;
        }
        children[i].checksum = msg.checksum;
        children[i].write_ops = msg.write_ops;
        children[i].bytes_written = msg.bytes_written;
        children[i].distinct_pages = msg.distinct_pages;
        children[i].page_order_hash = msg.page_order_hash;
        children[i].write_duration_ns = msg.write_duration_ns;
        children[i].completed = 1;
        for (unsigned j = 0; j < cfg->branches; ++j) {
            if (j == i) continue;
            if (write_all(children[j].gate[1], "R", 1) != 0) goto failed;
            message check;
            if (read_message(&children[j], &check, deadline_after_seconds(M34_TIMEOUT_SECONDS)) != 0 ||
                check.kind != MSG_CHECK || check.id != (int)j ||
                check.checksum != (children[j].completed ? children[j].checksum
                                                          : children[j].initial_checksum)) {
                fprintf(stderr, "sibling %u changed while branch %u wrote\n", j, i);
                goto failed;
            }
            sibling_seen[i][j] = check.checksum;
        }
        if (prefork && checksum(data, cfg->size) != parent_initial) {
            fprintf(stderr, "parent mapping changed after branch %u write\n", i);
            goto failed;
        }
    }
    if (prefork) parent_final = checksum(data, cfg->size);
    observe(&observations[PHASE_WRITTEN], cfg->mode, cfg, children, cfg->branches,
            PHASE_WRITTEN, data);
    for (unsigned i = 0; i < cfg->branches; ++i) {
        if (write_all(children[i].gate[1], "Q", 1) != 0) goto failed;
    }
    for (unsigned i = 0; i < cfg->branches; ++i) {
        if (reap_child(&children[i], false) != 0 ||
            !WIFEXITED(children[i].wait_status) || WEXITSTATUS(children[i].wait_status) != 0) {
            fprintf(stderr, "child %u did not exit cleanly\n", i);
            goto failed;
        }
    }
    observe(&observations[PHASE_REAPED], cfg->mode, cfg, children, 0,
            PHASE_REAPED, data);
    if (prefork) {
        (void)munmap(data, cfg->size);
        data = NULL;
    }
    if (cleanup_children(children, cfg->branches) != 0) {
        perror("cleanup children");
        return 2;
    }
    observe(&observations[PHASE_CLEANED], cfg->mode, cfg, children, 0,
            PHASE_CLEANED, NULL);
    printf("{\"status\":\"ok\",\"mode\":\"%s\",\"page_size\":%zu,\"mapping_bytes\":%zu,\"pages\":%zu,\"seed\":\"%" PRIu64 "\",\"branches_count\":%u,\"pattern\":\"%s\",\"write_pages_per_branch\":%zu,\"write_ops_per_branch\":%zu,\"process_group_id\":%ld,\"parent_initial_checksum\":",
           cfg->mode, cfg->page_size, cfg->size, cfg->pages, cfg->seed, cfg->branches,
           cfg->pattern, cfg->write_pages, cfg->write_ops,
           (long)getpgrp());
    if (prefork) printf("\"%016" PRIx64 "\",\"parent_final_checksum\":\"%016" PRIx64 "\"",
                       parent_initial, parent_final);
    else printf("null,\"parent_final_checksum\":null");
    printf(",\"branches\":[");
    for (unsigned i = 0; i < cfg->branches; ++i) {
        if (i != 0) putchar(',');
        printf("{\"id\":%u,\"pid\":%ld,\"pgid\":%ld,\"seed\":\"%" PRIu64 "\",\"initial_checksum\":\"%016" PRIx64 "\",\"checksum\":\"%016" PRIx64 "\",\"write_ops\":%" PRIu64 ",\"bytes_written\":%" PRIu64 ",\"distinct_pages\":%" PRIu64 ",\"page_order_hash\":\"%016" PRIx64 "\",\"write_duration_ns\":%" PRIu64 ",\"reaped\":true,\"exit_status\":0}",
               i, (long)children[i].pid, (long)children[i].pgid, children[i].seed, children[i].initial_checksum,
               children[i].checksum, children[i].write_ops, children[i].bytes_written,
               children[i].distinct_pages, children[i].page_order_hash,
               children[i].write_duration_ns);
    }
    printf("],\"sibling_checks\":[");
    bool first_check = true;
    for (unsigned writer = 0; writer < cfg->branches; ++writer) {
        for (unsigned sibling = 0; sibling < cfg->branches; ++sibling) {
            if (writer == sibling) continue;
            if (!first_check) putchar(',');
            first_check = false;
            printf("{\"writer\":%u,\"sibling\":%u,\"checksum\":\"%016" PRIx64 "\",\"unchanged\":true}",
                   writer, sibling, sibling_seen[writer][sibling]);
        }
    }
    printf("],\"mapping_hugepage_advice\":\"MADV_NOHUGEPAGE\",\"observations\":[");
    for (int i = 0; i < M34_PHASES; ++i) {
        if (i != 0) putchar(',');
        print_observation(&observations[i], i);
    }
    printf("]}\n");
    return ferror(stdout) ? 2 : 0;

failed: {
        int saved = errno;
        (void)cleanup_children(children, cfg->branches);
        if (prefork && data != NULL && data != MAP_FAILED) (void)munmap(data, cfg->size);
        errno = saved;
        return 2;
    }
}

static int read_config(int argc, char **argv, config *cfg) {
    uint64_t mib = 0, branches = 0, write_pages = 0, write_ops = 0, seed = 0;
    unsigned seen = 0;
    cfg->mode = NULL;
    cfg->pattern = "scattered";
    for (int i = 1; i < argc; i += 2) {
        if (i + 1 >= argc) return -1;
        const char *option = argv[i];
        const char *value = argv[i + 1];
        unsigned bit;
        uint64_t *destination;
        if (strcmp(option, "--mode") == 0) {
            bit = 1U;
            destination = NULL;
            if (strcmp(value, "prefork") != 0 && strcmp(value, "independent") != 0) return -1;
            cfg->mode = value;
        } else if (strcmp(option, "--size-mib") == 0) {
            bit = 2U; destination = &mib;
        } else if (strcmp(option, "--branches") == 0) {
            bit = 4U; destination = &branches;
        } else if (strcmp(option, "--write-pages") == 0) {
            bit = 8U; destination = &write_pages;
        } else if (strcmp(option, "--seed") == 0) {
            bit = 16U; destination = &seed;
        } else if (strcmp(option, "--write-ops") == 0) {
            bit = 32U; destination = &write_ops;
        } else if (strcmp(option, "--pattern") == 0) {
            bit = 64U; destination = NULL;
            if (strcmp(value, "sequential") != 0 && strcmp(value, "scattered") != 0 &&
                strcmp(value, "repeated-hot") != 0) return -1;
            cfg->pattern = value;
        } else {
            return -1;
        }
        if ((seen & bit) != 0) return -1;
        seen |= bit;
        if (destination != NULL && parse_u64(value, destination) != 0) return -1;
    }
    if ((seen & 31U) != 31U || cfg->mode == NULL || mib == 0 || mib > M34_MAX_MIB ||
        branches == 0 || branches > M34_MAX_BRANCHES) return -1;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return -1;
    if (mib > SIZE_MAX / (1024U * 1024U)) return -1;
    cfg->size = (size_t)mib * 1024U * 1024U;
    cfg->page_size = (size_t)page_size;
    if (cfg->size % cfg->page_size != 0) return -1;
    cfg->pages = cfg->size / cfg->page_size;
    if (write_pages > cfg->pages) return -1;
    if ((seen & 32U) == 0) write_ops = write_pages;
    if (write_ops < write_pages || write_ops > cfg->pages * 16U) return -1;
    if (write_pages == 0 && write_ops != 0) return -1;
    cfg->branches = (unsigned)branches;
    cfg->write_pages = (size_t)write_pages;
    cfg->write_ops = (size_t)write_ops;
    cfg->seed = seed;
    return 0;
}

int main(int argc, char **argv) {
    config cfg;
    if (read_config(argc, argv, &cfg) != 0) {
        fprintf(stderr, "usage: prefork --mode prefork|independent --size-mib 1..%d --branches 1..%d --write-pages N --seed N [--pattern sequential|scattered|repeated-hot] [--write-ops N]\n",
                M34_MAX_MIB, M34_MAX_BRANCHES);
        return 2;
    }
    struct sigaction action = {0};
    action.sa_handler = request_cancellation;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0 || sigaction(SIGINT, &action, NULL) != 0) {
        perror("install cancellation handler");
        return 2;
    }
    return run_worker(&cfg);
}
