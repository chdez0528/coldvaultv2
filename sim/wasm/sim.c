/*
 * Runs the real device application inside the simulator. Only the parts that
 * are hardware on the board are replaced here: RNG, clock, storage and the two
 * secure elements. Their "secrets" sit in a file on the PC, so a simulated
 * wallet has none of the protection of a real one.
 */
#include <string.h>
#include "cv_app.h"
#include "cv_entropy_bip39.h"
#include "mbedtls/md.h"
#define IMPORT(n) __attribute__((import_module("env"), import_name(n)))
#define EXPORT(n) __attribute__((export_name(n)))
IMPORT("random") int h_random(void *p, int n);
IMPORT("load") int h_load(int id, void *p, int max);
IMPORT("save") int h_save(int id, const void *p, int n);
IMPORT("erase") int h_erase(int id);
IMPORT("now") long long h_now(void);
IMPORT("packet") void h_packet(const void *p);
IMPORT("radio") void h_radio(int on);
IMPORT("air") void h_air(const void *p);
IMPORT("drop") void h_drop(void);

static struct { uint32_t magic, counter; uint8_t a[32], b[32], uid[8]; } g_se;
static uint8_t g_io[64];
static cv_app_platform_t g_pf;

int cv_platform_random(uint8_t *o, size_t n) { return h_random(o, (int)n); }
void random_buffer(uint8_t *o, size_t n) { if (h_random(o, (int)n) != 0) { __builtin_trap(); } }
void randombytes_buf(void *const o, const size_t n) { random_buffer(o, n); }

static int rng(uint8_t *o, size_t n) { return h_random(o, (int)n); }
static int kdf(const uint8_t k[32], const uint8_t *in, size_t n, uint8_t out[32])
{ return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), k, 32U, in, n, out); }
static int d1(const uint8_t *in, size_t n, uint8_t o[32]) { return kdf(g_se.a, in, n, o); }
static int d2(const uint8_t *in, size_t n, uint8_t o[32]) { return kdf(g_se.b, in, n, o); }
static int put(void) { return h_save(1, &g_se, (int)sizeof(g_se)); }
static int cread(uint32_t *c) { *c = g_se.counter; return 0; }
static int cinc(uint32_t *c) { g_se.counter++; *c = g_se.counter; return put(); }
static int wipe(void) { return (h_random(g_se.a, 32) | h_random(g_se.b, 32) | put()); }
static int uid(uint8_t o[8]) { memcpy(o, g_se.uid, 8U); return 0; }
static uint64_t up(void) { return (uint64_t)h_now(); }
static int nload(void *o, size_t *n)
{ int r = h_load(0, o, (int)*n); if (r == -1) { return 1; } if (r < 0) { return -1; } *n = (size_t)r; return 0; }
static int nsave(const void *o, size_t n) { return h_save(0, o, (int)n); }
static int nerase(void) { return h_erase(0); }
static const cv_trng_hal_t g_rng = { rng, rng };
static const cv_vault_hal_t g_hal = { d1, d2, cread, cinc, wipe, uid, up, &g_rng, nload, nsave, nerase, NULL };

static void radio(bool on) { h_radio(on ? 1 : 0); }
static int pload(void *o, size_t n) { int r = h_load(2, o, (int)n); return (r == (int)n) ? 0 : ((r == -1) ? 1 : -1); }
static int psave(const void *i, size_t n) { return h_save(2, i, (int)n); }
EXPORT("sim_init") int sim_init(void)
{
    int r = h_load(1, &g_se, (int)sizeof(g_se));
    if (r == -1) {
        g_se.magic = 0x43563031U;
        g_se.counter = 1U;
        if ((h_random(g_se.a, 32) | h_random(g_se.b, 32) | h_random(g_se.uid, 8) | put()) != 0) { return -1; }
    } else if (r != (int)sizeof(g_se) || g_se.magic != 0x43563031U) { return -1; }
    g_pf.vault = &g_hal;
    g_pf.send_packet = (void (*)(const uint8_t *))h_packet;
    g_pf.simulated = true;
    g_pf.radio = radio;
    g_pf.radio_send = (void (*)(const uint8_t *))h_air;
    g_pf.radio_drop = h_drop;
    g_pf.pairs_load = pload;
    g_pf.pairs_save = psave;
    g_pf.notice = "Simulator. Never type a real recovery phrase here.";
    return cv_app_init(&g_pf) ? 0 : -1;
}
EXPORT("sim_key") void sim_key(int k, int down) { cv_app_key((cv_key_t)k, down != 0); }
EXPORT("sim_tick") int sim_tick(void) { cv_app_tick(); return cv_app_take_dirty() ? 1 : 0; }
EXPORT("sim_io") void *sim_io(void) { return g_io; }
EXPORT("sim_rx") void sim_rx(void) { cv_app_rx(g_io); }
EXPORT("sim_air") void sim_air(void) { cv_app_radio_rx(g_io); }
EXPORT("sim_radio") void sim_radio(int s) { cv_app_radio_event((cv_radio_t)s); }
EXPORT("sim_fb") const void *sim_fb(void) { return cv_app_framebuffer(); }
