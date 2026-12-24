package com.upirc.trzup

import java.security.SecureRandom
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.engines.Salsa20Engine
import org.bouncycastle.crypto.engines.XSalsa20Engine
import org.bouncycastle.crypto.macs.Poly1305
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.util.Pack

/** Padanan crypto_box_seal libsodium, format yang diwajibkan GitHub untuk secrets. */
fun seal(message: ByteArray, recipient: ByteArray): ByteArray {
    val secret = X25519PrivateKeyParameters(SecureRandom())
    val sender = secret.generatePublicKey().encoded
    val shared = ByteArray(32)
    secret.generateSecret(X25519PublicKeyParameters(recipient, 0), shared, 0)

    val nonce = ByteArray(24)
    Blake2bDigest(null, nonce.size, null, null).apply {
        update(sender, 0, sender.size)
        update(recipient, 0, recipient.size)
        doFinal(nonce, 0)
    }

    val stream = XSalsa20Engine().apply { init(true, ParametersWithIV(KeyParameter(hsalsa(shared)), nonce)) }
    // 32 byte pertama aliran kunci menjadi kunci Poly1305, sisanya mengenkripsi pesan.
    val macKey = ByteArray(32)
    stream.processBytes(ByteArray(32), 0, 32, macKey, 0)
    val encrypted = ByteArray(message.size)
    stream.processBytes(message, 0, message.size, encrypted, 0)
    val tag = ByteArray(16)
    Poly1305().apply {
        init(KeyParameter(macKey))
        update(encrypted, 0, encrypted.size)
        doFinal(tag, 0)
    }
    return sender + tag + encrypted
}

/** HSalsa20 dengan masukan nol, seperti crypto_box_beforenm. */
private fun hsalsa(key: ByteArray): ByteArray {
    val input = IntArray(16)
    intArrayOf(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574).forEachIndexed { i, word -> input[i * 5] = word }
    for (i in 0 until 4) {
        input[1 + i] = Pack.littleEndianToInt(key, i * 4)
        input[11 + i] = Pack.littleEndianToInt(key, 16 + i * 4)
    }
    val x = IntArray(16)
    Salsa20Engine.salsaCore(20, input, x)
    val out = ByteArray(32)
    intArrayOf(0, 5, 10, 15, 6, 7, 8, 9).forEachIndexed { i, at -> Pack.intToLittleEndian(x[at] - input[at], out, i * 4) }
    return out
}
