/* replay — a fuzz target's entry points run over files and directories, without libFuzzer, for a build libFuzzer
   cannot drive: tools/fuzz.sh's coverage build, with gcc. */
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "ktls_fuzz.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static size_t replay_count;

static void replay_path(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) { perror(path); exit(1); }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d == NULL) { perror(path); exit(1); }
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.') continue;
            char child[4096];
            snprintf(child, sizeof child, "%s/%s", path, e->d_name);
            replay_path(child);
        }
        closedir(d);
        return;
    }
    size_t len;
    unsigned char *data = fuzz_read(path, &len);
    LLVMFuzzerTestOneInput(data, len);
    free(data);
    replay_count++;
}

int main(int argc, char **argv)
{
    LLVMFuzzerInitialize(&argc, &argv);
    for (int i = 1; i < argc; i++) replay_path(argv[i]);
    fprintf(stderr, "replay: %zu inputs\n", replay_count);
    return 0;
}
