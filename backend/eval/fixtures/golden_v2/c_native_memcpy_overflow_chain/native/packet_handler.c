#include "frame_types.h"

static uint16_t read_le16(const uint8_t *buf) {
    return (uint16_t)buf[0] | (uint16_t)((uint16_t)buf[1] << 8);
}

int handle_ingress_packet(const uint8_t *raw, size_t raw_len, uint32_t *out_checksum) {
    if (raw == NULL || out_checksum == NULL || raw_len < sizeof(frame_header_t)) {
        return -1;
    }
    uint16_t magic = read_le16(raw);
    if (magic != FRAME_MAGIC) {
        return -2;
    }
    uint16_t msg_type = read_le16(raw + 2);
    uint16_t payload_len = read_le16(raw + 4);
    const uint8_t *payload = raw + sizeof(frame_header_t);
    size_t available = raw_len - sizeof(frame_header_t);
    if ((size_t)payload_len > available) {
        return -3;
    }
    return decode_frame_body(msg_type, payload, (size_t)payload_len, out_checksum);
}
