package com.upirc.trzup

import javax.xml.parsers.DocumentBuilderFactory
import org.json.JSONTokener

/** Pemeriksaan ringan, bukan compiler. null berarti tidak ditemukan masalah. */
fun checkSyntax(path: String, text: String): String? = when (path.substringAfterLast('.')) {
    "kt", "kts", "java" -> checkPairs(text)
    "xml" -> runCatching {
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(text.byteInputStream())
    }.exceptionOrNull()?.let { "XML rusak: ${it.message}" }
    "json" -> runCatching {
        val reader = JSONTokener(text)
        reader.nextValue()
        check(reader.nextClean() == '\u0000') { "ada teks berlebih" }
    }.exceptionOrNull()?.let { "JSON rusak: ${it.message}" }
    else -> null
}

private const val QUOTE = 'q'
private const val RAW = 'r'
private const val TEMPLATE = 't'

private fun checkPairs(text: String): String? {
    val stack = ArrayDeque<Char>()
    var i = 0
    var line = 1
    fun at(token: String) = text.startsWith(token, i)
    fun problem(what: String) = "$what di sekitar baris $line"
    while (i < text.length) {
        val c = text[i]
        val top = stack.lastOrNull()
        if (c == '\n') {
            if (top == QUOTE) return problem("Tanda kutip tidak ditutup")
            line++
        }
        if (top == QUOTE || top == RAW) {
            if (top == QUOTE && c == '\\') i++
            else if (top == QUOTE && c == '"') stack.removeLast()
            else if (top == RAW && at("\"\"\"") && !text.startsWith("\"\"\"\"", i)) {
                stack.removeLast()
                i += 2
            } else if (at("\${")) {
                stack.addLast(TEMPLATE)
                i++
            }
        } else if (at("//")) {
            val end = text.indexOf('\n', i)
            i = if (end < 0) text.length else end - 1
        } else if (at("/*")) {
            val end = text.indexOf("*/", i + 2)
            if (end < 0) return problem("Komentar tidak ditutup")
            line += text.substring(i, end).count { it == '\n' }
            i = end + 1
        } else if (at("\"\"\"")) {
            stack.addLast(RAW)
            i += 2
        } else if (c == '"') {
            stack.addLast(QUOTE)
        } else if (c == '\'' || c == '`') {
            var j = i + 1
            while (j < text.length && text[j] != c && text[j] != '\n') j += if (text[j] == '\\' && c == '\'') 2 else 1
            if (j >= text.length || text[j] != c) return problem("Tanda kutip tidak ditutup")
            i = j
        } else if (c in "([{") {
            stack.addLast(c)
        } else if (c in ")]}") {
            val open = stack.removeLastOrNull()
            val fits = when (c) {
                ')' -> open == '('
                ']' -> open == '['
                else -> open == '{' || open == TEMPLATE
            }
            if (!fits) return problem("Kurung '$c' tidak berpasangan")
        }
        i++
    }
    return if (stack.isEmpty()) null else problem("Ada kurung atau kutip yang belum ditutup")
}
