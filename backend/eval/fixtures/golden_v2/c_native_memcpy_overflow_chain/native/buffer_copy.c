#include "frame_types.h"

#include <string.h>

static uint32_t fold_checksum(const uint8_t *buf, size_t count) {
    uint32_t acc = 0;
    for (size_t i = 0; i < count; ++i) {
        acc = (acc * 31u) ^ buf[i];
    }
    return acc;
}

int copy_frame_payload(const uint8_t *src, size_t payload_len, uint32_t *out_checksum) {
    uint8_t dst[128];
    if (src == NULL || out_checksum == NULL) return -1;
    memcpy(dst, src, payload_len);
    *out_checksum = fold_checksum(dst, payload_len);
    return 0;
}
