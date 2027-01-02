#include <stddef.h>
#include <stdint.h>
#include <string.h>

int copy_bounded_frame(const uint8_t *src, size_t n, uint8_t *out, size_t out_cap) {
    uint8_t dst[128];
    if (src == NULL || out == NULL) return -1;
    if (n < sizeof(dst) && n <= out_cap) {
        memcpy(dst, src, n);
        memcpy(out, dst, n);
        return (int)n;
    }
    return -1;
}
