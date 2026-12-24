package com.upirc.trzup

/**
 * Perintah disusun dari yang paling jarang berubah: [fixed] (aturan, format balasan, peta), lalu [files] (isi file),
 * dan [task] (perintah) paling akhir. Claude memasang batas cache di ujung [fixed] dan [files];
 * penyedia lain dan mode salin-tempel memakai [text].
 * [low] memaksa effort Claude rendah untuk tugas ringan, apa pun pilihan pengguna.
 */
class Prompt(val task: String, val fixed: String = "", val files: String = "", val low: Boolean = false) {
    val text get() = fixed + files + task
}
