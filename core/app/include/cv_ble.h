/*
 * The encrypted channel between the app and this chip, over a radio that is not
 * trusted. The Bluetooth chip and everyone in range see only ciphertext.
 *
 * Packets are the same 64-byte ones as on USB, with these commands only:
 *   PAIR1   u8 2, commitment 32                  -> device static 32, device ephemeral 32
 *   PAIR2   app static 32, app ephemeral 32, nonce 32, app ML-KEM key 1184
 *                -> ML-KEM ciphertext 1088, proof 32, AES-256-GCM(resume secret 32), tag 16,
 *                   once the person has confirmed the code
 *   RESUME  u8 2, app static 32, app ephemeral 32, app ML-KEM key 1184
 *                -> device ephemeral 32, ML-KEM ciphertext 1088, proof 32
 *   DATA    u64 counter, AES-256-GCM(u16 command, payload), tag 16      both ways
 *
 * Every connection mixes X25519 with ML-KEM-768 (FIPS 203), so someone who records it
 * would have to break both, also with a quantum computer. The ML-KEM key is new each
 * time. The resume secret, given to the app at pairing, goes into every later key: it
 * proves both sides without relying on X25519.
 *
 * commitment = SHA-256("ColdVault pair commit" | app static | app ephemeral | nonce |
 * SHA-256(app ML-KEM key)).
 * It binds the app before it sees the device's keys, so someone in the middle gets
 * one guess in a million at a matching code, not as many as he can compute.
 */
#ifndef CV_BLE_H
#define CV_BLE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cv_wire_proto.h"

#define CV_BLE_PAIR1  0x0070U
#define CV_BLE_PAIR2  0x0071U
#define CV_BLE_RESUME 0x0072U
#define CV_BLE_DATA   0x0073U
#define CV_BLE_MAX_PEERS 4U

typedef struct {
    uint32_t version, count;
    uint8_t key[32];                    /* this device's X25519 key for the radio only */
    uint8_t secret[32];                 /* the resume secret of each app is worked out from this */
    uint8_t peer[CV_BLE_MAX_PEERS][32]; /* paired apps, newest first */
} cv_ble_store_t;

typedef struct {
    void (*send)(const uint8_t pkt[64]);
    void (*drop)(void);                 /* end the radio connection */
    int (*load)(void *out, size_t n);   /* 0 OK, 1 none yet, -1 failed */
    int (*save)(const void *in, size_t n);
    void (*message)(const cv_wire_msg_t *m);    /* a decrypted, authenticated message */
    void (*code)(const char six[7]);    /* show this, then call cv_ble_confirm */
    uint8_t *packets;                   /* room for 40 packets on their way out */
} cv_ble_io_t;

int  cv_ble_init(const cv_ble_io_t *io);        /* makes the key on first use */
void cv_ble_rx(const uint8_t pkt[64], uint64_t now);
void cv_ble_reset(void);                        /* connection gone: forget its keys */
void cv_ble_allow_pairing(bool on);
void cv_ble_confirm(bool same);
bool cv_ble_ready(void);                        /* a paired app is connected */
unsigned cv_ble_peers(void);
int  cv_ble_forget(void);
void cv_ble_reply(uint16_t cmd, const uint8_t *d, size_t n);
#endif
