package com.azael.companion

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelUuid
import java.util.UUID
import java.util.concurrent.CountDownLatch

/**
 * Finds an Azael and carries 64-byte packets. It sees only encrypted data, and decides nothing.
 * The service is the one in firmware/radio/main.c.
 *
 * open, send and close are called on Go's threads. Everything else runs on one thread, `line`.
 */
@SuppressLint("MissingPermission") // open asks first; if it is taken away later, Android stops the app
class Radio(private val context: Context, private val permit: () -> Boolean) : Core.Link {
    companion object {
        private fun uuid(n: Int) = UUID.fromString("7f1c000$n-9a35-4c0e-8d0c-c01dc01dc01d")
        private val SERVICE = uuid(1)
        private val TO_DEVICE = uuid(2)
        private val FROM_DEVICE = uuid(3)
        private val SUBSCRIBE = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        // As in phone-core/internal/phone/bridge.go
        private const val OK = 0
        private const val NOT_FOUND = 1
        private const val OFF = 2
        private const val DENIED = 3
        private const val FAILED = 4
        private const val NO_LOCATION = 5

        val permissions: Array<String> =
            if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
            else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

        fun allowed(context: Context) = permissions.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

        /** Android ignores an app that starts more than five searches in 30 seconds. */
        private const val SHORTEST_SEARCH = 8_000L
    }

    /** One result that another thread waits for. Only the first one counts. */
    private class Waiting {
        private val done = CountDownLatch(1)
        private var value = FAILED
        @Synchronized fun give(v: Int) {
            if (done.count == 0L) return
            value = v
            done.countDown()
        }
        fun take(): Int { done.await(); return synchronized(this) { value } }
    }

    private val line = Handler(HandlerThread("azael.bluetooth").apply { start() }.looper)
    private val adapter: BluetoothAdapter? = (context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager?)?.adapter
    private var id = 0
    private var opening: Waiting? = null
    private var sending: Waiting? = null
    private var step = 0
    private var scan: ScanCallback? = null
    private var gatt: BluetoothGatt? = null
    private var output: BluetoothGattCharacteristic? = null

    // Called by Go

    override fun open(id: Int, milliseconds: Int): Int {
        if (!permit()) return DENIED // may wait for the person's answer
        val waiting = Waiting()
        line.post { begin(id, maxOf(milliseconds.toLong(), SHORTEST_SEARCH), waiting) }
        return waiting.take()
    }

    override fun send(id: Int, packet: ByteArray): Boolean {
        val waiting = Waiting()
        line.post {
            val g = gatt
            val to = output
            if (id != this.id || opening != null || sending != null || g == null || to == null) {
                waiting.give(FAILED)
            } else {
                sending = waiting
                if (!write(g, to, packet)) lost()
                else line.postDelayed({ if (sending === waiting) lost() }, 10_000)
            }
        }
        return waiting.take() == OK
    }

    override fun close(id: Int) { line.post { if (id == this.id) end(FAILED) } }

    // Opening

    private fun begin(id: Int, search: Long, waiting: Waiting) {
        end(FAILED)
        this.id = id
        opening = waiting
        val scanner = adapter?.bluetoothLeScanner
        if (adapter == null) return end(FAILED)
        if (!adapter.isEnabled || scanner == null) return end(OFF)
        if (Build.VERSION.SDK_INT < 31 && !locationOn()) return end(NO_LOCATION)
        val seen = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) {
                line.post { if (scan === this) connect(result.device) }
            }
            override fun onScanFailed(error: Int) { line.post { if (scan === this) end(FAILED) } }
        }
        scan = seen
        deadline(search, NOT_FOUND)
        try {
            scanner.startScan(listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), seen)
        } catch (e: RuntimeException) { // switched off, or not allowed, just now
            end(FAILED)
        }
    }

    private fun locationOn(): Boolean {
        val l = context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
        return if (Build.VERSION.SDK_INT >= 28) l.isLocationEnabled
        else l.isProviderEnabled(LocationManager.GPS_PROVIDER) || l.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
    }

    private fun connect(device: BluetoothDevice) {
        stopScan()
        deadline(10_000, FAILED)
        gatt = device.connectGatt(context, false, calls, BluetoothDevice.TRANSPORT_LE, BluetoothDevice.PHY_LE_1M_MASK, line)
        if (gatt == null) end(FAILED)
    }

    /** Gives up on the current step of opening. A later call replaces an earlier one. */
    private fun deadline(after: Long, result: Int) {
        val mine = ++step
        line.postDelayed({ if (step == mine && opening != null) end(result) }, after)
    }

    private fun stopScan() {
        val s = scan ?: return
        scan = null
        try { adapter?.bluetoothLeScanner?.stopScan(s) } catch (e: RuntimeException) { /* Bluetooth is off: it stopped by itself */ }
    }

    /** Ends whatever is going on, and tells those who wait. */
    private fun end(result: Int) {
        step++
        stopScan()
        val g = gatt
        gatt = null
        output = null
        if (g != null) try { g.disconnect(); g.close() } catch (e: RuntimeException) { /* already gone */ }
        opening?.give(result)
        opening = null
        sending?.give(FAILED)
        sending = null
    }

    /** The connection ended by itself. */
    private fun lost() {
        val open = gatt != null && opening == null
        end(FAILED)
        if (open) Core.lost(id)
    }

    @Suppress("DEPRECATION") // the newer calls exist from Android 13 on
    private fun write(g: BluetoothGatt, to: BluetoothGattCharacteristic, packet: ByteArray): Boolean {
        val kind = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT // the device confirms each one
        if (Build.VERSION.SDK_INT >= 33) return g.writeCharacteristic(to, packet, kind) == BluetoothStatusCodes.SUCCESS
        to.writeType = kind
        return to.setValue(packet) && g.writeCharacteristic(to)
    }

    @Suppress("DEPRECATION")
    private fun subscribe(g: BluetoothGatt, from: BluetoothGattCharacteristic): Boolean {
        val d = from.getDescriptor(SUBSCRIBE) ?: return false
        if (!g.setCharacteristicNotification(from, true)) return false
        val on = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        if (Build.VERSION.SDK_INT >= 33) return g.writeDescriptor(d, on) == BluetoothStatusCodes.SUCCESS
        return d.setValue(on) && g.writeDescriptor(d)
    }

    /** Android calls these on `line`. */
    private val calls = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, state: Int) {
            if (g !== gatt) return
            if (state != BluetoothProfile.STATE_CONNECTED || status != BluetoothGatt.GATT_SUCCESS) return lost()
            if (opening != null && !g.requestMtu(247)) lost() // at first a packet of 64 bytes would not fit
        }
        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            if (g !== gatt || opening == null) return
            if (mtu < 67 || !g.discoverServices()) lost()
        }
        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            if (g !== gatt || opening == null) return
            val s = g.getService(SERVICE)
            val from = s?.getCharacteristic(FROM_DEVICE)
            output = s?.getCharacteristic(TO_DEVICE)
            if (output == null || from == null || !subscribe(g, from)) lost()
        }
        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) {
            if (g !== gatt || opening == null) return
            if (status != BluetoothGatt.GATT_SUCCESS) return lost()
            opening?.give(OK)
            opening = null
        }
        override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
            if (g !== gatt) return
            sending?.give(if (status == BluetoothGatt.GATT_SUCCESS) OK else FAILED)
            sending = null
        }
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) {
            if (g === gatt && c.uuid == FROM_DEVICE) Core.received(id, value)
        }
        @Deprecated("Android 12 and older call this one")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < 33) onCharacteristicChanged(g, c, c.value.clone())
        }
    }
}
