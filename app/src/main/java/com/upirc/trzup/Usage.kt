package com.upirc.trzup

import org.json.JSONObject

/** Token terpakai. [input] tidak termasuk yang ditulis ke atau dibaca dari cache. [output] termasuk token berpikir. */
data class Usage(
    val input: Long = 0, val output: Long = 0, val cacheWrite: Long = 0, val cacheRead: Long = 0, val calls: Int = 0
) {
    val total get() = input + output + cacheWrite + cacheRead

    operator fun plus(other: Usage) = Usage(
        input + other.input, output + other.output, cacheWrite + other.cacheWrite,
        cacheRead + other.cacheRead, calls + other.calls
    )

    fun toJson(): JSONObject = JSONObject().put("in", input).put("out", output)
        .put("write", cacheWrite).put("read", cacheRead).put("calls", calls)

    companion object {
        fun from(o: JSONObject?) = if (o == null) Usage() else Usage(
            o.optLong("in"), o.optLong("out"), o.optLong("write"), o.optLong("read"), o.optInt("calls")
        )
    }
}

/** Menjumlahkan pemakaian beberapa panggilan untuk satu perintah. */
class Meter {
    var total = Usage()
        @Synchronized get
        private set

    @Synchronized
    fun add(usage: Usage) {
        total += usage
    }
}

/** Hasil satu panggilan model. [problem] diisi bila panggilan dibayar tetapi balasannya tidak bisa dipakai. */
class Reply(val text: String, val usage: Usage, val cut: Boolean, val problem: String? = null)
