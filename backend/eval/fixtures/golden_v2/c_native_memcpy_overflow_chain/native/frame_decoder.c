#include "frame_types.h"

int decode_frame_body(uint16_t msg_type, const uint8_t *payload, size_t payload_len, uint32_t *out_checksum) {
    if (payload == NULL || out_checksum == NULL) {
        return -1;
    }
    if (msg_type == FRAME_TYPE_HEARTBEAT && payload_len == 0) {
        *out_checksum = 0;
        return 0;
    }
    if (msg_type != FRAME_TYPE_TELEMETRY) {
        return -4;
    }
    return copy_frame_payload(payload, payload_len, out_checksum);
}
