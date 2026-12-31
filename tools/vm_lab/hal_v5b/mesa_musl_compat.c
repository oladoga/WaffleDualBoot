/* Minimal reentrant GNU qsort_r compatibility shim for OpenHarmony musl 1.2.3
 * (musl added qsort_r in 1.2.4; Mesa 24.3 calls GNU qsort_r with (base, nmemb,
 * size, compar(a, b, arg), arg)).
 *
 * Uses in-place O(N log N) worst-case iterative heapsort: zero heap allocations,
 * zero recursion, 100% thread-safe & reentrant, zero Bionic/glibc dependencies.
 */
#include <stddef.h>
#include <stdint.h>

static void swap_bytes(uint8_t *a, uint8_t *b, size_t n)
{
    while (n >= 8) {
        uint64_t t;
        __builtin_memcpy(&t, a, 8);
        __builtin_memcpy(a, b, 8);
        __builtin_memcpy(b, &t, 8);
        a += 8; b += 8; n -= 8;
    }
    while (n--) {
        uint8_t t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

static void sift_down(uint8_t *base, size_t start, size_t end, size_t size,
                      int (*cmp)(const void *, const void *, void *), void *arg)
{
    size_t root = start;
    for (;;) {
        size_t child = root * 2 + 1;
        if (child > end) break;
        size_t sw = root;
        if (cmp(base + sw * size, base + child * size, arg) < 0)
            sw = child;
        if (child + 1 <= end && cmp(base + sw * size, base + (child + 1) * size, arg) < 0)
            sw = child + 1;
        if (sw == root) return;
        swap_bytes(base + root * size, base + sw * size, size);
        root = sw;
    }
}

__attribute__((visibility("default")))
void qsort_r(void *base, size_t nmemb, size_t size,
             int (*compar)(const void *, const void *, void *), void *arg)
{
    if (!base || !compar || nmemb < 2 || size == 0) return;
    uint8_t *b = (uint8_t *)base;
    size_t start = (nmemb - 2) / 2;
    for (;;) {
        sift_down(b, start, nmemb - 1, size, compar, arg);
        if (start == 0) break;
        start--;
    }
    size_t end = nmemb - 1;
    while (end > 0) {
        swap_bytes(b, b + end * size, size);
        end--;
        sift_down(b, 0, end, size, compar, arg);
    }
}
