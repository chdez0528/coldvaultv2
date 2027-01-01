package com.azael.companion

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Shows the pages of phone-core/internal/companion. They come from inside the app: no web server, and nothing from
 * the internet can load here, because every request of the web view is answered below.
 */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private val main = Handler(Looper.getMainLooper())
    private var scanning = 0
    private var left = 0L

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        front = WeakReference(this)
        begin(applicationContext)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false) // no balances in the app switcher
        else window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        show()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun show() {
        web = WebView(this)
        web.setBackgroundColor(getColor(R.color.background))
        web.filterTouchesWhenObscured = true // no taps through another app's window
        web.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            textZoom = 100
        }
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
        web.webViewClient = Pages()
        web.addJavascriptInterface(Page(), "AzaelAndroid")
        web.setOnApplyWindowInsetsListener { view, insets -> room(view, insets) }
        setContentView(web)
        web.loadUrl(HOME)
    }

    /** Keeps the pages clear of the system bars, the camera and the keyboard. */
    private fun room(view: View, insets: WindowInsets): WindowInsets {
        if (Build.VERSION.SDK_INT >= 30) {
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            (view.parent as View).setPadding(i.left, i.top, i.right, i.bottom)
            return WindowInsets.CONSUMED
        }
        @Suppress("DEPRECATION")
        (view.parent as View).setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
        @Suppress("DEPRECATION")
        return insets.consumeSystemWindowInsets()
    }

    private inner class Pages : WebViewClient() {
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse {
            val url = request.url
            val ours = url.scheme == "https" && url.host == HOST && request.method == "GET" && !(url.path ?: "").startsWith("/api/")
            val a = if (ours) Core.answer("GET", url.path ?: "/", "") else Core.Answer(403, "text/plain", "default-src 'none'", ByteArray(0))
            val mime = a.mime.substringBefore(';')
            return WebResourceResponse(mime, if (a.mime.contains("utf-8")) "utf-8" else null, a.status, if (a.status == 200) "OK" else "No",
                mapOf("Cache-Control" to "no-store", "X-Content-Type-Options" to "nosniff", "Content-Security-Policy" to a.policy), ByteArrayInputStream(a.body))
        }
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true // the pages never lead elsewhere
        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
            (view.parent as? android.view.ViewGroup)?.removeView(view) // Android ended the page to save memory
            view.destroy()
            show()
            return true
        }
    }

    /** What the pages may call. Only our own pages can load, so nobody else can. Runs on a thread of the web view. */
    private inner class Page {
        @JavascriptInterface fun request(id: Int, method: String, path: String, body: String) {
            when (path) {
                "/api/copy" -> main.post {
                    val text = JSONObject(body).optString("Text")
                    (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Azael", text))
                    reply(id, 200, "{\"ok\":true}")
                }
                "/api/scan" -> main.post { scan(id) }
                else -> Core.ask(method, path, body) { a ->
                    val awake = if (path == "/api/state") Core.busy() else null
                    main.post {
                        if (awake == true) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                        else if (awake == false) window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                        reply(id, a.status, String(a.body))
                    }
                }
            }
        }
    }

    private fun reply(id: Int, status: Int, text: String) {
        if (!isDestroyed) web.evaluateJavascript("azaelAnswer($id,$status,${JSONObject.quote(text)})", null)
    }

    // The camera, for the QR code of a receiver. What the code means is decided in phone-core/internal/wallet/scan.go.

    private fun scan(id: Int) {
        if (scanning != 0) return reply(id, 200, "{\"text\":\"\"}")
        scanning = id
        IntentIntegrator(this).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE).setPrompt(getString(R.string.scan))
            .setBeepEnabled(false).setOrientationLocked(true).setCaptureActivity(ScanActivity::class.java).initiateScan()
    }

    @Deprecated("The replacement needs a library")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        val found = IntentIntegrator.parseActivityResult(request, result, data) ?: return
        val id = scanning
        scanning = 0
        if (id != 0) reply(id, 200, JSONObject().put("text", found.contents ?: "").toString())
    }

    // Permission for Bluetooth, asked when the person starts pairing

    override fun onRequestPermissionsResult(request: Int, names: Array<String>, results: IntArray) {
        if (request == PERMIT) answered?.countDown()
    }

    @Deprecated("The replacement exists from Android 13 on")
    override fun onBackPressed() {
        web.evaluateJavascript("window.azaelBack ? azaelBack() : false") { if (it != "true") moveTaskToBack(true) }
    }

    // An Azael talks to one app at a time. A few seconds elsewhere, to copy an address, keep the connection. After that
    // it is free for the Windows app. Android may freeze an app soon after it is left, so this cannot wait long.

    private val letGo = object : Runnable {
        override fun run() {
            // Longer while a payment is being checked on the device, or our own camera screen is in front
            if ((Core.busy() || scanning != 0) && System.currentTimeMillis() - left < 140_000) main.postDelayed(this, 1_000)
            else Core.leave(true)
        }
    }

    override fun onStart() {
        super.onStart()
        front = WeakReference(this)
        main.removeCallbacks(letGo)
        Core.comeBack()
    }

    override fun onStop() {
        super.onStop()
        if (isChangingConfigurations) return
        left = System.currentTimeMillis()
        Core.leave(false)
        main.postDelayed(letGo, 8_000)
    }

    companion object {
        private const val HOST = "app.azael.invalid" // .invalid never exists on the internet
        private const val HOME = "https://$HOST/"
        private const val PERMIT = 7
        private var front = WeakReference<MainActivity>(null)
        private var started = false
        @Volatile private var answered: CountDownLatch? = null
        private var asked = false

        private fun begin(app: Context) {
            if (started) return
            started = true
            Core.radio = Radio(app) { Radio.allowed(app) || permit(app) }
            Core.openLink = { url ->
                front.get()?.let { a -> a.runOnUiThread { try { a.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (e: ActivityNotFoundException) { /* no browser */ } } }
            }
            // An emulator has no Bluetooth: there a debug build uses an Azael Simulator, see android/README.md
            val simulator = BuildConfig.DEBUG && Build.HARDWARE in listOf("ranchu", "goldfish")
            check(Core.start(app.noBackupFilesDir.resolve("Azael").path, simulator)) { "the wallet library did not start" }
        }

        /** Asks once each time the app runs, and waits for the answer. Called on a thread of Go's. */
        @Synchronized private fun permit(app: Context): Boolean {
            val a = front.get()
            if (asked || a == null) return false
            asked = true
            val wait = CountDownLatch(1)
            answered = wait
            a.runOnUiThread { a.requestPermissions(Radio.permissions, PERMIT) }
            wait.await(2, TimeUnit.MINUTES)
            return Radio.allowed(app)
        }
    }
}
