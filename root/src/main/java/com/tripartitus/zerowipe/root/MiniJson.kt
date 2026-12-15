package com.tripartitus.zerowipe.root

/**
 * A small reader for the profile files. It needs no Android and no library.
 * Broken text throws. The caller turns that into an empty list.
 */
internal class MiniJson(private val text: String) {

    private var at = 0

    fun parse(): Any? {
        skipSpace()
        val value = value()
        skipSpace()
        if (at != text.length) fail("trailing text")
        return value
    }

    private fun value(): Any? {
        if (at >= text.length) fail("unexpected end")
        val c = text[at]
        return when {
            c == '{' -> readObject()
            c == '[' -> readArray()
            c == '"' -> readString()
            c == 't' -> readWord("true") { true }
            c == 'f' -> readWord("false") { false }
            c == 'n' -> readWord("null") { null }
            c == '-' || c in '0'..'9' -> readNumber()
            else -> fail("unexpected '$c'")
        }
    }

    private fun readWord(word: String, result: () -> Any?): Any? {
        if (!text.startsWith(word, at)) fail("expected $word")
        at += word.length
        return result()
    }

    private fun readObject(): Map<String, Any?> {
        at++
        val out = LinkedHashMap<String, Any?>()
        skipSpace()
        if (peek() == '}') {
            at++
            return out
        }
        while (true) {
            skipSpace()
            val key = readString()
            skipSpace()
            expect(':')
            skipSpace()
            out[key] = value()
            skipSpace()
            when (peek()) {
                ',' -> at++
                '}' -> {
                    at++
                    return out
                }
                else -> fail("expected , or }")
            }
        }
    }

    private fun readArray(): List<Any?> {
        at++
        val out = ArrayList<Any?>()
        skipSpace()
        if (peek() == ']') {
            at++
            return out
        }
        while (true) {
            skipSpace()
            out += value()
            skipSpace()
            when (peek()) {
                ',' -> at++
                ']' -> {
                    at++
                    return out
                }
                else -> fail("expected , or ]")
            }
        }
    }

    private fun readString(): String {
        expect('"')
        val sb = StringBuilder()
        while (true) {
            if (at >= text.length) fail("unterminated string")
            when (val c = text[at++]) {
                '"' -> return sb.toString()
                '\\' -> {
                    if (at >= text.length) fail("bad escape")
                    when (val e = text[at++]) {
                        '"', '\\', '/' -> sb.append(e)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (at + 4 > text.length) fail("bad unicode escape")
                            val hex = text.substring(at, at + 4)
                            at += 4
                            val code = hex.toIntOrNull(16) ?: fail("bad unicode escape")
                            sb.append(code.toChar())
                        }
                        else -> fail("bad escape")
                    }
                }
                else -> sb.append(c)
            }
        }
    }

    private fun readNumber(): Double {
        val start = at
        if (peek() == '-') at++
        while (at < text.length && text[at].isDigit()) at++
        if (at < text.length && text[at] == '.') {
            at++
            while (at < text.length && text[at].isDigit()) at++
        }
        if (at < text.length && (text[at] == 'e' || text[at] == 'E')) {
            at++
            if (at < text.length && (text[at] == '+' || text[at] == '-')) at++
            while (at < text.length && text[at].isDigit()) at++
        }
        return text.substring(start, at).toDoubleOrNull() ?: fail("bad number")
    }

    private fun skipSpace() {
        while (at < text.length && text[at].isWhitespace()) at++
    }

    private fun peek(): Char = if (at < text.length) text[at] else fail("unexpected end")

    private fun expect(c: Char) {
        if (peek() != c) fail("expected '$c'")
        at++
    }

    private fun fail(message: String): Nothing =
        throw IllegalArgumentException("$message at $at")
}
