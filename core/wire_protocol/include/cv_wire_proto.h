/**
 * @file cv_wire_proto.h
 * @brief ColdVault Wire Protocol v1 — 64-byte USB HID chunked framing,
 *        CRC-32 integrity verification. USB only.
 *
 * Framing format (ARCHITECTURE.md Section 4.2):
 *   Logical message: [u16 BE cmd_id][u16 BE payload_len][payload...][u32 BE crc32]
 *   Init packet (seq=0): [0xC0, 0x1D][u8 flags][u8 0x00][u16 BE total_len][<= 58B data]
 *   Cont packet (seq>0): [0xC0, 0x1D][u8 flags][u8 seq][<= 60B data]
 */

#ifndef CV_WIRE_PROTO_H
#define CV_WIRE_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CV_WIRE_MAGIC_0             (0xC0U)
#define CV_WIRE_MAGIC_1             (0x1DU)
#define CV_WIRE_PKT_SIZE            (64U)
#define CV_WIRE_INIT_HDR_SIZE       (6U)
#define CV_WIRE_CONT_HDR_SIZE       (4U)
#define CV_WIRE_INIT_DATA_MAX       (CV_WIRE_PKT_SIZE - CV_WIRE_INIT_HDR_SIZE) /* 58 */
#define CV_WIRE_CONT_DATA_MAX       (CV_WIRE_PKT_SIZE - CV_WIRE_CONT_HDR_SIZE) /* 60 */

#define CV_WIRE_MSG_HDR_SIZE        (4U)  /* cmd_id(2) + payload_len(2) */
#define CV_WIRE_MSG_CRC_SIZE        (4U)  /* crc32(4) */
#define CV_WIRE_MSG_OVERHEAD        (CV_WIRE_MSG_HDR_SIZE + CV_WIRE_MSG_CRC_SIZE)
#define CV_WIRE_MAX_PAYLOAD_LEN     (2200U)
#define CV_WIRE_MAX_MSG_LEN         (CV_WIRE_MAX_PAYLOAD_LEN + CV_WIRE_MSG_OVERHEAD)
#define CV_WIRE_REASM_TIMEOUT_MS    (5000U)

#define CV_WIRE_FLAG_NONE           (0x00U)
#define CV_WIRE_FLAG_ENCRYPTED      (0x01U) /* reserved, no radio transport */
#define CV_WIRE_FLAG_MASK           (0x01U) /* Reserved bits MUST be 0 */

/* Multi-Coin RPC Command IDs (ARCHITECTURE.md Section 4.3) */
#define CV_CMD_PING                 (0x0001U)
#define CV_CMD_LIST_COINS           (0x0002U)
#define CV_CMD_GET_PUBKEY           (0x0010U)
#define CV_CMD_SIGN_TX              (0x0020U)
#define CV_CMD_LOCK                 (0x0030U)
#define CV_CMD_OTA_BEGIN            (0x0040U)
#define CV_CMD_OTA_CHUNK            (0x0041U)
#define CV_CMD_OTA_COMMIT           (0x0042U)

/* Interactive First-Time Setup & Trezor-Style Blind PIN RPC Commands */
#define CV_CMD_SETUP_STATUS           (0x0050U)
#define CV_CMD_SETUP_START            (0x0051U)
#define CV_CMD_SETUP_SEED_PAGE        (0x0052U)
#define CV_CMD_SETUP_VERIFY_CHALLENGE (0x0053U)
#define CV_CMD_SETUP_VERIFY_ANSWER    (0x0054U)
#define CV_CMD_PIN_MATRIX_START       (0x0060U)
#define CV_CMD_PIN_MATRIX_SUBMIT      (0x0061U)

typedef enum {
    CV_WIRE_OK = 0,
    CV_WIRE_MORE = 1,             /**< Valid packet accepted; waiting for more chunks */
    CV_WIRE_ERR_INVALID_ARG = -1,
    CV_WIRE_ERR_BAD_MAGIC = -2,
    CV_WIRE_ERR_BAD_FLAGS = -3,
    CV_WIRE_ERR_BAD_SEQ = -4,
    CV_WIRE_ERR_BAD_LENGTH = -5,
    CV_WIRE_ERR_BAD_CRC = -6,
    CV_WIRE_ERR_TIMEOUT = -7,
    CV_WIRE_ERR_CRYPTO = -8,
    CV_WIRE_ERR_NOT_INITIALIZED = -9,
    CV_WIRE_ERR_BAD_STATE = -10
} cv_wire_err_t;

typedef struct {
    uint16_t cmd_id;
    uint16_t payload_len;
    const uint8_t *payload;       /**< Points inside reassembler buffer */
    uint8_t  flags;
} cv_wire_msg_t;

typedef struct {
    bool     active;
    uint8_t  flags;
    uint8_t  expected_seq;
    uint16_t expected_len;
    uint16_t received_len;
    uint64_t started_ms;
    uint8_t  buf[CV_WIRE_MAX_MSG_LEN];
} cv_wire_reasm_t;

/* Compute IEEE 802.3 CRC-32. */
uint32_t cv_wire_crc32(const uint8_t *data, size_t len);

/* Reset and zeroize reassembler state. */
void cv_wire_reasm_reset(cv_wire_reasm_t *r);

/**
 * @brief Feed one 64-byte USB HID / BLE chunk into the reassembler.
 *
 * Returns:
 *   CV_WIRE_MORE when valid chunk accepted and more packets are needed.
 *   CV_WIRE_OK   when a complete, CRC-32-verified message is ready in msg_out.
 *   Negative cv_wire_err_t on any malformed packet (reassembler is auto-reset).
 */
cv_wire_err_t cv_wire_reasm_feed(
    cv_wire_reasm_t *r,
    const uint8_t pkt[CV_WIRE_PKT_SIZE],
    size_t pkt_len,
    uint64_t now_ms,
    cv_wire_msg_t *msg_out);

/**
 * @brief Serialize a logical message into one or more 64-byte HID packets.
 *
 * @param pkts_out      Buffer of at least (max_pkts * 64) bytes.
 * @param max_pkts      Maximum number of 64-byte packets in pkts_out.
 * @param pkts_written  Receives exact number of 64-byte packets written.
 */
cv_wire_err_t cv_wire_encode_packets(
    uint16_t cmd_id,
    uint8_t flags,
    const uint8_t *payload,
    uint16_t payload_len,
    uint8_t *pkts_out,
    size_t max_pkts,
    size_t *pkts_written);

/* =========================================================================
 * Setup & Blind PIN Wire Protocol Helpers
 * ========================================================================= */
/**
 * @brief Returns true ONLY for commands permitted while the device is
 *        uninitialized / completing first-time setup (PING, SETUP_*, PIN_MATRIX_*).
 *        All wallet commands (LIST_COINS, GET_PUBKEY, SIGN_TX, OTA_*) are blocked.
 */
bool cv_wire_cmd_allowed_uninitialized(uint16_t cmd_id);

/** Decode CV_CMD_SETUP_START payload: [u8 mode (0..4)]. */
cv_wire_err_t cv_wire_decode_setup_start(
    const uint8_t *payload, size_t len, uint8_t *mode_out);

/** Decode CV_CMD_SETUP_SEED_PAGE payload: [u8 nav (0..3)]. */
cv_wire_err_t cv_wire_decode_seed_page(
    const uint8_t *payload, size_t len, uint8_t *nav_out);

/** Decode CV_CMD_SETUP_VERIFY_ANSWER payload: [u8 chosen_option (0..3)]. */
cv_wire_err_t cv_wire_decode_verify_answer(
    const uint8_t *payload, size_t len, uint8_t *option_out);

/** Decode CV_CMD_PIN_MATRIX_START payload: [u8 purpose (0..2)]. */
cv_wire_err_t cv_wire_decode_pin_matrix_start(
    const uint8_t *payload, size_t len, uint8_t *purpose_out);

/**
 * @brief Decode CV_CMD_PIN_MATRIX_SUBMIT payload:
 *        [u8 purpose (0..2)][u8 count (4..8)][u8 pos_0 .. pos_{count-1} (each 0..9)].
 */
cv_wire_err_t cv_wire_decode_pin_matrix_submit(
    const uint8_t *payload, size_t len,
    uint8_t *purpose_out, uint8_t positions_out[8], size_t *pos_len_out);

#ifdef __cplusplus
}
#endif

#endif /* CV_WIRE_PROTO_H */
