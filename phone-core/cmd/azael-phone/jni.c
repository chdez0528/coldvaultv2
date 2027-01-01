//go:build android || jnihost

// Connects android/.../Core.kt to the functions in main.go. Nothing is decided here.
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include "_cgo_export.h"

static JavaVM *vm;
static jclass core;
static jmethodID on_open, on_send, on_close, on_link, on_guard;
static pthread_key_t attached;

static void detach(void *unused) { (void)unused; (*vm)->DetachCurrentThread(vm); }

// Go's threads are not Java's: they join at first use and leave when they end.
static JNIEnv *env(void)
{
    JNIEnv *e = NULL;
    if ((*vm)->GetEnv(vm, (void **)&e, JNI_VERSION_1_6) == JNI_OK) { return e; }
#ifdef __ANDROID__
    if ((*vm)->AttachCurrentThreadAsDaemon(vm, &e, NULL) != JNI_OK) { return NULL; }
#else
    if ((*vm)->AttachCurrentThreadAsDaemon(vm, (void **)&e, NULL) != JNI_OK) { return NULL; }
#endif
    pthread_setspecific(attached, e);
    return e;
}
static int failed(JNIEnv *e)
{
    if (!(*e)->ExceptionCheck(e)) { return 0; }
    (*e)->ExceptionClear(e);
    return 1;
}

static int32_t do_open(int32_t id, int32_t ms)
{
    JNIEnv *e = env();
    if (e == NULL) { return 4; }
    jint r = (*e)->CallStaticIntMethod(e, core, on_open, (jint)id, (jint)ms);
    return failed(e) ? 4 : r;
}
static int32_t do_send(int32_t id, const uint8_t *p)
{
    JNIEnv *e = env();
    if (e == NULL) { return 0; }
    jbyteArray b = (*e)->NewByteArray(e, 64);
    if (b == NULL) { (void)failed(e); return 0; }
    (*e)->SetByteArrayRegion(e, b, 0, 64, (const jbyte *)p);
    jboolean r = (*e)->CallStaticBooleanMethod(e, core, on_send, (jint)id, b);
    int bad = failed(e);
    (*e)->DeleteLocalRef(e, b);
    return (!bad && r) ? 1 : 0;
}
static void do_close(int32_t id)
{
    JNIEnv *e = env();
    if (e == NULL) { return; }
    (*e)->CallStaticVoidMethod(e, core, on_close, (jint)id);
    (void)failed(e);
}
static void do_link(const char *url)
{
    JNIEnv *e = env();
    if (e == NULL) { return; }
    jstring s = (*e)->NewStringUTF(e, url);
    if (s != NULL) { (*e)->CallStaticVoidMethod(e, core, on_link, s); }
    (void)failed(e);
    if (s != NULL) { (*e)->DeleteLocalRef(e, s); }
}

static int32_t do_guard(int32_t open, const uint8_t *in, int32_t n, uint8_t *out, int32_t room)
{
    JNIEnv *e = env();
    if (e == NULL) { return -1; }
    jbyteArray b = (*e)->NewByteArray(e, n);
    if (b == NULL) { (void)failed(e); return -1; }
    (*e)->SetByteArrayRegion(e, b, 0, n, (const jbyte *)in);
    jbyteArray r = (*e)->CallStaticObjectMethod(e, core, on_guard, (jboolean)(open != 0), b);
    int32_t got = -1;
    if (!failed(e) && r != NULL) {
        got = (*e)->GetArrayLength(e, r);
        if (got > room) { got = -1; } else { (*e)->GetByteArrayRegion(e, r, 0, got, (jbyte *)out); }
    }
    if (r != NULL) { (*e)->DeleteLocalRef(e, r); }
    (*e)->DeleteLocalRef(e, b);
    return got;
}

JNIEXPORT jboolean JNICALL Java_com_azael_companion_Core_start(JNIEnv *e, jclass c, jstring dir, jboolean simulator)
{
    if (core != NULL) { return JNI_TRUE; }
    if ((*e)->GetJavaVM(e, &vm) != JNI_OK || pthread_key_create(&attached, detach) != 0) { return JNI_FALSE; }
    on_open = (*e)->GetStaticMethodID(e, c, "onOpen", "(II)I");
    on_send = on_open == NULL ? NULL : (*e)->GetStaticMethodID(e, c, "onSend", "(I[B)Z");
    on_close = on_send == NULL ? NULL : (*e)->GetStaticMethodID(e, c, "onClose", "(I)V");
    on_link = on_close == NULL ? NULL : (*e)->GetStaticMethodID(e, c, "onLink", "(Ljava/lang/String;)V");
    on_guard = on_link == NULL ? NULL : (*e)->GetStaticMethodID(e, c, "onGuard", "(Z[B)[B");
    if (on_guard == NULL) { return JNI_FALSE; }
    const char *d = (*e)->GetStringUTFChars(e, dir, NULL);
    if (d == NULL) { return JNI_FALSE; }
    core = (*e)->NewGlobalRef(e, c);
    AzaelHost h = { do_open, do_send, do_close, do_link, do_guard };
    AzaelStart((char *)d, h, simulator ? 1 : 0);
    (*e)->ReleaseStringUTFChars(e, dir, d);
    return JNI_TRUE;
}

// head receives the content type and the policy, status the HTTP status.
JNIEXPORT jbyteArray JNICALL Java_com_azael_companion_Core_request(JNIEnv *e, jclass c, jstring method, jstring path, jbyteArray body, jintArray status, jobjectArray head)
{
    (void)c;
    const char *m = (*e)->GetStringUTFChars(e, method, NULL);
    const char *p = m == NULL ? NULL : (*e)->GetStringUTFChars(e, path, NULL);
    jbyte *b = p == NULL ? NULL : (*e)->GetByteArrayElements(e, body, NULL);
    jbyteArray r = NULL;
    if (b != NULL) {
        AzaelAnswer a = AzaelRequest((char *)m, (char *)p, b, (*e)->GetArrayLength(e, body));
        jint s = a.status;
        (*e)->SetIntArrayRegion(e, status, 0, 1, &s);
        jstring mime = (*e)->NewStringUTF(e, a.mime == NULL ? "text/plain" : a.mime);
        jstring policy = mime == NULL ? NULL : (*e)->NewStringUTF(e, a.policy == NULL ? "default-src 'none'" : a.policy);
        if (policy != NULL) {
            (*e)->SetObjectArrayElement(e, head, 0, mime);
            (*e)->SetObjectArrayElement(e, head, 1, policy);
            r = (*e)->NewByteArray(e, a.size);
            if (r != NULL && a.size > 0) { (*e)->SetByteArrayRegion(e, r, 0, a.size, a.body); }
        }
        AzaelFree(a);
        (*e)->ReleaseByteArrayElements(e, body, b, JNI_ABORT);
    }
    if (p != NULL) { (*e)->ReleaseStringUTFChars(e, path, p); }
    if (m != NULL) { (*e)->ReleaseStringUTFChars(e, method, m); }
    return r;
}

JNIEXPORT jboolean JNICALL Java_com_azael_companion_Core_busy(JNIEnv *e, jclass c) { (void)e; (void)c; return AzaelBusy() == 1; }
JNIEXPORT void JNICALL Java_com_azael_companion_Core_leave(JNIEnv *e, jclass c, jboolean release) { (void)e; (void)c; AzaelLeave(release ? 1 : 0); }
JNIEXPORT void JNICALL Java_com_azael_companion_Core_comeBack(JNIEnv *e, jclass c) { (void)e; (void)c; AzaelReturn(); }
JNIEXPORT void JNICALL Java_com_azael_companion_Core_lost(JNIEnv *e, jclass c, jint id) { (void)e; (void)c; AzaelRadioLost(id); }
JNIEXPORT void JNICALL Java_com_azael_companion_Core_received(JNIEnv *e, jclass c, jint id, jbyteArray packet)
{
    (void)c;
    jbyte b[64];
    if ((*e)->GetArrayLength(e, packet) != 64) { return; }
    (*e)->GetByteArrayRegion(e, packet, 0, 64, b);
    AzaelRadioReceived(id, b, 64);
}
