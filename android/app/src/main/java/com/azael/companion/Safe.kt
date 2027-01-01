package com.azael.companion

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Protects the stored pairing with a key in the Android Keystore, which never leaves it. */
object Safe {
    private const val STORE = "AndroidKeyStore"
    private const val NAME = "azael-pairing"
    private const val KIND = "AES/GCM/NoPadding"
    private const val NONCE = 12

    private fun key(make: Boolean): SecretKey? {
        (KeyStore.getInstance(STORE).apply { load(null) }.getKey(NAME, null) as? SecretKey)?.let { return it }
        if (!make) return null
        val rules = KeyGenParameterSpec.Builder(NAME, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply { init(rules) }.generateKey()
    }

    /** The random start value, then the protected bytes. */
    @Synchronized fun lock(data: ByteArray): ByteArray? = runCatching {
        val c = Cipher.getInstance(KIND)
        c.init(Cipher.ENCRYPT_MODE, key(true))
        check(c.iv.size == NONCE)
        c.iv + c.doFinal(data)
    }.getOrNull()

    @Synchronized fun open(data: ByteArray): ByteArray? = runCatching {
        val c = Cipher.getInstance(KIND)
        c.init(Cipher.DECRYPT_MODE, key(false)!!, GCMParameterSpec(128, data, 0, NONCE))
        c.doFinal(data, NONCE, data.size - NONCE)
    }.getOrNull()
}
