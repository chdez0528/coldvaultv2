package com.azael.companion

import java.util.concurrent.Executors

/** The wallet itself: Go code, see phone-core/cmd/azael-phone. jni.c there is the other side of this file. */
object Core {
    class Answer(val status: Int, val mime: String, val policy: String, val body: ByteArray)

    /** Requests can wait minutes for the person at the device, so never on the main thread. */
    private val work = Executors.newCachedThreadPool()

    @Volatile lateinit var radio: Link
    @Volatile var openLink: (String) -> Unit = {}

    /** What Go needs from Bluetooth: see Radio. */
    interface Link {
        fun open(id: Int, milliseconds: Int): Int
        fun send(id: Int, packet: ByteArray): Boolean
        fun close(id: Int)
    }

    init { System.loadLibrary("azael") }

    fun ask(method: String, path: String, body: String, done: (Answer) -> Unit) {
        work.execute { done(answer(method, path, body)) }
    }

    fun answer(method: String, path: String, body: String): Answer {
        val status = IntArray(1)
        val head = arrayOfNulls<String>(2)
        val bytes = request(method, path, body.toByteArray(), status, head)
        return Answer(status[0], head[0] ?: "text/plain", head[1] ?: "default-src 'none'", bytes ?: ByteArray(0))
    }

    @JvmStatic external fun start(folder: String, simulator: Boolean): Boolean
    @JvmStatic private external fun request(method: String, path: String, body: ByteArray, status: IntArray, head: Array<String?>): ByteArray?

    /** The person is busy with the device: pairing, or checking a payment or an address. */
    @JvmStatic external fun busy(): Boolean
    @JvmStatic external fun leave(release: Boolean)
    @JvmStatic external fun comeBack()
    @JvmStatic external fun received(id: Int, packet: ByteArray)
    @JvmStatic external fun lost(id: Int)

    // Called by Go, on threads of its own.
    @JvmStatic fun onOpen(id: Int, milliseconds: Int): Int = radio.open(id, milliseconds)
    @JvmStatic fun onSend(id: Int, packet: ByteArray): Boolean = radio.send(id, packet)
    @JvmStatic fun onClose(id: Int) = radio.close(id)
    @JvmStatic fun onGuard(open: Boolean, data: ByteArray): ByteArray? = if (open) Safe.open(data) else Safe.lock(data)
    @JvmStatic fun onLink(url: String) { if (url.startsWith("https://")) openLink(url) }
}
