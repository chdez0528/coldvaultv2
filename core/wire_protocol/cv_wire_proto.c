/**
 * @file cv_wire_proto.c
 * @brief ColdVault Wire Protocol v1 chunked framing, CRC-32 verification. USB only; no radio transport.
 */

#include "cv_wire_proto.h"

#include <string.h>

#include "cv_entropy_bip39.h"

static uint16_t read_u16_be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_u32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void write_u16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_u32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

uint32_t cv_wire_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (unsigned int b = 0U; b < 8U; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

void cv_wire_reasm_reset(cv_wire_reasm_t *r)
{
    if (r != NULL) {
        cv_secure_zeroize(r, sizeof(*r));
    }
}

cv_wire_err_t cv_wire_reasm_feed(
    cv_wire_reasm_t *r,
    const uint8_t pkt[CV_WIRE_PKT_SIZE],
    size_t pkt_len,
    uint64_t now_ms,
    cv_wire_msg_t *msg_out)
{
    if (r == NULL || pkt == NULL || msg_out == NULL || pkt_len != CV_WIRE_PKT_SIZE) {
        return CV_WIRE_ERR_INVALID_ARG;
    }

    if (pkt[0] != CV_WIRE_MAGIC_0 || pkt[1] != CV_WIRE_MAGIC_1) {
        cv_wire_reasm_reset(r);
        return CV_WIRE_ERR_BAD_MAGIC;
    }

    uint8_t flags = pkt[2];
    if ((flags & (uint8_t)(~CV_WIRE_FLAG_MASK)) != 0U) {
        cv_wire_reasm_reset(r);
        return CV_WIRE_ERR_BAD_FLAGS;
    }

    uint8_t seq = pkt[3];

    if (seq == 0U) {
        /* Start of new logical message */
        cv_wire_reasm_reset(r);
        uint16_t total_len = read_u16_be(pkt + 4U);
        if (total_len < CV_WIRE_MSG_OVERHEAD || total_len > CV_WIRE_MAX_MSG_LEN) {
            return CV_WIRE_ERR_BAD_LENGTH;
        }
        size_t copy_len = (total_len < CV_WIRE_INIT_DATA_MAX)
                              ? (size_t)total_len
                              : CV_WIRE_INIT_DATA_MAX;
        memcpy(r->buf, pkt + CV_WIRE_INIT_HDR_SIZE, copy_len);
        r->active       = true;
        r->flags        = flags;
        r->expected_seq = 1U;
        r->expected_len = total_len;
        r->received_len = (uint16_t)copy_len;
        r->started_ms   = now_ms;
    } else {
        if (!r->active) {
            return CV_WIRE_ERR_BAD_SEQ;
        }
        if (now_ms < r->started_ms || (now_ms - r->started_ms) > CV_WIRE_REASM_TIMEOUT_MS) {
            cv_wire_reasm_reset(r);
            return CV_WIRE_ERR_TIMEOUT;
        }
        if (flags != r->flags) {
            cv_wire_reasm_reset(r);
            return CV_WIRE_ERR_BAD_FLAGS;
        }
        if (seq != r->expected_seq || r->expected_seq == 255U) {
            cv_wire_reasm_reset(r);
            return CV_WIRE_ERR_BAD_SEQ;
        }
        uint16_t rem = (uint16_t)(r->expected_len - r->received_len);
        size_t copy_len = (rem < CV_WIRE_CONT_DATA_MAX)
                              ? (size_t)rem
                              : CV_WIRE_CONT_DATA_MAX;
        memcpy(r->buf + r->received_len, pkt + CV_WIRE_CONT_HDR_SIZE, copy_len);
        r->received_len = (uint16_t)(r->received_len + (uint16_t)copy_len);
        r->expected_seq++;
    }

    if (r->received_len < r->expected_len) {
        return CV_WIRE_MORE;
    }

    /* Complete message received: verify payload_len and CRC-32 */
    uint16_t cmd_id      = read_u16_be(r->buf);
    uint16_t payload_len = read_u16_be(r->buf + 2U);
    if ((uint32_t)payload_len + CV_WIRE_MSG_OVERHEAD != (uint32_t)r->expected_len) {
        cv_wire_reasm_reset(r);
        return CV_WIRE_ERR_BAD_LENGTH;
    }

    uint32_t expected_crc = read_u32_be(r->buf + CV_WIRE_MSG_HDR_SIZE + payload_len);
    uint32_t actual_crc   = cv_wire_crc32(r->buf, (size_t)CV_WIRE_MSG_HDR_SIZE + payload_len);
    if (actual_crc != expected_crc) {
        cv_wire_reasm_reset(r);
        return CV_WIRE_ERR_BAD_CRC;
    }

    msg_out->cmd_id      = cmd_id;
    msg_out->payload_len = payload_len;
    msg_out->payload     = r->buf + CV_WIRE_MSG_HDR_SIZE;
    msg_out->flags       = r->flags;
    r->active            = false;
    return CV_WIRE_OK;
}

cv_wire_err_t cv_wire_encode_packets(
    uint16_t cmd_id,
    uint8_t flags,
    const uint8_t *payload,
    uint16_t payload_len,
    uint8_t *pkts_out,
    size_t max_pkts,
    size_t *pkts_written)
{
    if (pkts_out == NULL || pkts_written == NULL ||
        (payload == NULL && payload_len > 0U) ||
        payload_len > CV_WIRE_MAX_PAYLOAD_LEN ||
        (flags & (uint8_t)(~CV_WIRE_FLAG_MASK)) != 0U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }

    uint8_t msg[CV_WIRE_MAX_MSG_LEN];
    uint16_t total_len = (uint16_t)(CV_WIRE_MSG_OVERHEAD + payload_len);
    write_u16_be(msg, cmd_id);
    write_u16_be(msg + 2U, payload_len);
    if (payload_len > 0U) {
        memcpy(msg + CV_WIRE_MSG_HDR_SIZE, payload, payload_len);
    }
    uint32_t crc = cv_wire_crc32(msg, (size_t)CV_WIRE_MSG_HDR_SIZE + payload_len);
    write_u32_be(msg + CV_WIRE_MSG_HDR_SIZE + payload_len, crc);

    size_t num_pkts = 1U;
    if (total_len > CV_WIRE_INIT_DATA_MAX) {
        size_t rem = (size_t)(total_len - CV_WIRE_INIT_DATA_MAX);
        num_pkts += (rem + CV_WIRE_CONT_DATA_MAX - 1U) / CV_WIRE_CONT_DATA_MAX;
    }
    if (num_pkts > max_pkts || num_pkts > 255U) {
        cv_secure_zeroize(msg, sizeof(msg));
        return CV_WIRE_ERR_BAD_LENGTH;
    }

    size_t off = 0U;
    for (size_t p = 0U; p < num_pkts; p++) {
        uint8_t *pkt = pkts_out + (p * CV_WIRE_PKT_SIZE);
        memset(pkt, 0, CV_WIRE_PKT_SIZE);
        pkt[0] = CV_WIRE_MAGIC_0;
        pkt[1] = CV_WIRE_MAGIC_1;
        pkt[2] = flags;
        pkt[3] = (uint8_t)p;
        if (p == 0U) {
            write_u16_be(pkt + 4U, total_len);
            size_t n = (total_len < CV_WIRE_INIT_DATA_MAX) ? total_len : CV_WIRE_INIT_DATA_MAX;
            memcpy(pkt + CV_WIRE_INIT_HDR_SIZE, msg, n);
            off += n;
        } else {
            size_t rem = (size_t)total_len - off;
            size_t n = (rem < CV_WIRE_CONT_DATA_MAX) ? rem : CV_WIRE_CONT_DATA_MAX;
            memcpy(pkt + CV_WIRE_CONT_HDR_SIZE, msg + off, n);
            off += n;
        }
    }

    *pkts_written = num_pkts;
    cv_secure_zeroize(msg, sizeof(msg));
    return CV_WIRE_OK;
}

/* =========================================================================
 * Setup & Blind PIN Wire Protocol Helpers
 * ========================================================================= */
bool cv_wire_cmd_allowed_uninitialized(uint16_t cmd_id)
{
    switch (cmd_id) {
        case CV_CMD_PING:
        case CV_CMD_SETUP_STATUS:
        case CV_CMD_SETUP_START:
        case CV_CMD_SETUP_SEED_PAGE:
        case CV_CMD_SETUP_VERIFY_CHALLENGE:
        case CV_CMD_SETUP_VERIFY_ANSWER:
        case CV_CMD_PIN_MATRIX_START:
        case CV_CMD_PIN_MATRIX_SUBMIT:
            return true;
        default:
            return false;
    }
}

cv_wire_err_t cv_wire_decode_setup_start(
    const uint8_t *payload, size_t len, uint8_t *mode_out)
{
    if (payload == NULL || mode_out == NULL || len != 1U || payload[0] > 4U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    *mode_out = payload[0];
    return CV_WIRE_OK;
}

cv_wire_err_t cv_wire_decode_seed_page(
    const uint8_t *payload, size_t len, uint8_t *nav_out)
{
    if (payload == NULL || nav_out == NULL || len != 1U || payload[0] > 3U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    *nav_out = payload[0];
    return CV_WIRE_OK;
}

cv_wire_err_t cv_wire_decode_verify_answer(
    const uint8_t *payload, size_t len, uint8_t *option_out)
{
    if (payload == NULL || option_out == NULL || len != 1U || payload[0] >= 4U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    *option_out = payload[0];
    return CV_WIRE_OK;
}

cv_wire_err_t cv_wire_decode_pin_matrix_start(
    const uint8_t *payload, size_t len, uint8_t *purpose_out)
{
    if (payload == NULL || purpose_out == NULL || len != 1U || payload[0] > 2U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    *purpose_out = payload[0];
    return CV_WIRE_OK;
}

cv_wire_err_t cv_wire_decode_pin_matrix_submit(
    const uint8_t *payload, size_t len,
    uint8_t *purpose_out, uint8_t positions_out[8], size_t *pos_len_out)
{
    if (payload == NULL || purpose_out == NULL || positions_out == NULL ||
        pos_len_out == NULL || len < 6U || len > 10U) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    uint8_t purpose = payload[0];
    uint8_t count   = payload[1];
    if (purpose > 2U || count < 4U || count > 8U || len != (size_t)(2U + count)) {
        return CV_WIRE_ERR_INVALID_ARG;
    }
    for (size_t i = 0U; i < count; i++) {
        if (payload[2U + i] >= 10U) {
            return CV_WIRE_ERR_INVALID_ARG;
        }
        positions_out[i] = payload[2U + i];
    }
    *purpose_out = purpose;
    *pos_len_out = count;
    return CV_WIRE_OK;
}
