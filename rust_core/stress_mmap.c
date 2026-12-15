// SPDX-License-Identifier: MIT
// Test de carga sintético Fase 3: ejercita mmap/mprotect/malloc de Box64
// (y por tanto el rastreador de protecciones migrado a Rust) reteniendo
// memoria viva mientras measure_baseline.sh muestrea el RSS.
//
// Compilar:  gcc -O2 -o /tmp/stress_mmap rust_core/stress_mmap.c
// Medir:     BOX64_BIN=build-rust/box64 rust_core/measure_baseline.sh /tmp/stress_mmap
//            BOX64_BIN=build-rust/box64 rust_core/measure_baseline.sh /tmp/stress_mmap
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define NMAP 20000
#define NMALLOC 50000
#define HOLD_SECONDS 3

int main(void)
{
    void* maps[NMAP];
    // Miles de mmap anónimos + escritura + cambio de protección a RX.
    for (int i = 0; i < NMAP; i++) {
        maps[i] = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (maps[i] == MAP_FAILED) {
            perror("mmap");
            return 1;
        }
        memset(maps[i], i & 0xff, 4096);
        if (i % 3 == 0)
            mprotect(maps[i], 4096, PROT_READ | PROT_EXEC);
    }
    // Churn de malloc/free con tamaños variados; 1 de cada 5 se retiene.
    void* retained[NMALLOC / 5];
    int nretained = 0;
    long checksum = 0;
    for (int i = 0; i < NMALLOC; i++) {
        size_t sz = 16 + (size_t)((i * 37) % 8192);
        char* p = malloc(sz);
        if (!p) {
            perror("malloc");
            return 1;
        }
        memset(p, 0xab, sz);
        checksum += p[0] + p[sz - 1];
        if (i % 5)
            free(p);
        else
            retained[nretained++] = p;
    }
    // Liberar la mitad de los mapas para ejercitar munmap/freeProtection.
    for (int i = 0; i < NMAP; i += 2) {
        if (maps[i] && maps[i] != (void*)-1)
            munmap(maps[i], 4096);
    }
    (void)retained;
    printf("stress_mmap: %d mmap, %d malloc (%d retenidos), checksum=%ld, reteniendo %ds\n",
           NMAP, NMALLOC, nretained, checksum, HOLD_SECONDS);
    fflush(stdout);
    sleep(HOLD_SECONDS); // meseta para que el sampler capture el RSS pico
    return 0;
}
