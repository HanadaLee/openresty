/* Reserve legacy snapshot ranges without replacing live process mappings. */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static void ngx_test_reserve_snapshots(void) __attribute__((constructor));


static void
ngx_test_reserve_snapshots(void)
{
    int            n;
    char           path[4096];
    void          *p;
    FILE          *f;
    size_t         i;
    const char    *dir;
    unsigned long  base, size;

    static const char *const files[] = { "cache.zone", "purge.zone" };

    dir = getenv("SNAPSHOT_TEST_DIR");
    if (dir == NULL) {
        return;
    }

    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        n = snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
        if (n < 0 || (size_t) n >= sizeof(path)) {
            _exit(91);
        }

        f = fopen(path, "r");
        if (f == NULL || fscanf(f, "%*[^;];%lx;%lx;", &base, &size) != 2) {
            _exit(92);
        }

        fclose(f);

        p = mmap((void *) base, size, PROT_NONE,
                 MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);

        if (p != (void *) base && !(p == MAP_FAILED && errno == EEXIST)) {
            _exit(93);
        }

        fprintf(stderr, "old address unavailable: %s\n", files[i]);
    }
}
