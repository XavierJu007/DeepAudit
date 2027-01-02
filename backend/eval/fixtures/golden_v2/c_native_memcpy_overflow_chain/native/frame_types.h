#ifndef FRAME_TYPES_H
#define FRAME_TYPES_H

#include <stddef.h>
#include <stdint.h>

#define FRAME_MAGIC 0x544C
#define FRAME_TYPE_TELEMETRY 0x01
#define FRAME_TYPE_HEARTBEAT 0x02
#define FRAME_BODY_BUF_CAP 128

typedef struct {
    uint16_t magic;
    uint16_t msg_type;
    uint16_t payload_len;
    uint16_t flags;
} frame_header_t;

int handle_ingress_packet(const uint8_t *raw, size_t raw_len, uint32_t *out_checksum);
int decode_frame_body(uint16_t msg_type, const uint8_t *payload, size_t payload_len, uint32_t *out_checksum);
int copy_frame_payload(const uint8_t *src, size_t payload_len, uint32_t *out_checksum);

#endif
