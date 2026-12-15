/*
 * ZeroWipe 4.7 -- Ed25519 signature verification for threat-list manifests.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.math.BigInteger
import java.security.MessageDigest

/**
 * A small, dependency-free RFC 8032 Ed25519 verifier.
 *
 * Android API 26 does not provide Ed25519 in the JCA, so verification uses
 * BigInteger arithmetic over the twisted Edwards curve. This code verifies
 * signatures only; it never creates or stores a private key.
 */
object Ed25519 {

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modInverse(P))
        .mod(P)
    private val TWO_D: BigInteger = D.shiftLeft(1).mod(P)
    private val SQRT_MINUS_ONE: BigInteger =
        BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)
    private val EXPONENT: BigInteger = P.subtract(BigInteger.valueOf(5)).shiftRight(3)

    private data class Point(
        val x: BigInteger,
        val y: BigInteger,
        val z: BigInteger,
        val t: BigInteger,
    )

    private val IDENTITY = Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
    private val BASE: Point = decodePoint(
        hex("5866666666666666666666666666666666666666666666666666666666666666")
            ?: error("invalid base point"),
    ) ?: error("invalid base point")

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val a = decodePoint(publicKey) ?: return false
        val r = decodePoint(signature.copyOfRange(0, 32)) ?: return false
        if (a == IDENTITY || r == IDENTITY) return false
        val s = littleEndian(signature.copyOfRange(32, 64))
        if (s >= L) return false

        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(signature, 0, 32)
        digest.update(publicKey)
        digest.update(message)
        val h = littleEndian(digest.digest()).mod(L)

        val left = scalarMultiply(BASE, s)
        val right = add(r, scalarMultiply(a, h))
        return equal(left, right)
    }

    internal fun hex(value: String): ByteArray? {
        if (value.length % 2 != 0) return null
        val out = ByteArray(value.length / 2)
        for (i in out.indices) {
            val high = value[i * 2].digitToIntOrNull(16) ?: return null
            val low = value[i * 2 + 1].digitToIntOrNull(16) ?: return null
            out[i] = ((high shl 4) or low).toByte()
        }
        return out
    }

    private fun decodePoint(bytes: ByteArray): Point? {
        if (bytes.size != 32) return null
        val copy = bytes.copyOf()
        val sign = (copy[31].toInt() ushr 7) and 1
        copy[31] = (copy[31].toInt() and 0x7f).toByte()
        val y = littleEndian(copy)
        if (y >= P) return null

        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        if (v.signum() == 0) return null
        val v3 = v.pow(3).mod(P)
        val v7 = v.pow(7).mod(P)
        var x = u.multiply(v3).mod(P)
            .multiply(u.multiply(v7).mod(P).modPow(EXPONENT, P))
            .mod(P)
        if (v.multiply(x.multiply(x)).mod(P) != u) {
            x = x.multiply(SQRT_MINUS_ONE).mod(P)
        }
        if (v.multiply(x.multiply(x)).mod(P) != u) return null
        if (x.testBit(0) != (sign == 1)) {
            x = P.subtract(x).mod(P)
        }
        if (x.signum() == 0 && sign == 1) return null
        return Point(x, y, BigInteger.ONE, x.multiply(y).mod(P))
    }

    private fun add(a: Point, b: Point): Point {
        val aa = a.y.subtract(a.x).mod(P).multiply(b.y.subtract(b.x).mod(P)).mod(P)
        val bb = a.y.add(a.x).mod(P).multiply(b.y.add(b.x).mod(P)).mod(P)
        val cc = a.t.multiply(TWO_D).mod(P).multiply(b.t).mod(P)
        val dd = a.z.shiftLeft(1).mod(P).multiply(b.z).mod(P)
        val e = bb.subtract(aa).mod(P)
        val f = dd.subtract(cc).mod(P)
        val g = dd.add(cc).mod(P)
        val h = bb.add(aa).mod(P)
        return Point(
            x = e.multiply(f).mod(P),
            y = g.multiply(h).mod(P),
            z = f.multiply(g).mod(P),
            t = e.multiply(h).mod(P),
        )
    }

    private fun scalarMultiply(point: Point, scalar: BigInteger): Point {
        var result = IDENTITY
        var addend = point
        for (bit in 0 until scalar.bitLength()) {
            if (scalar.testBit(bit)) result = add(result, addend)
            addend = add(addend, addend)
        }
        return result
    }

    private fun equal(a: Point, b: Point): Boolean =
        a.x.multiply(b.z).mod(P) == b.x.multiply(a.z).mod(P) &&
            a.y.multiply(b.z).mod(P) == b.y.multiply(a.z).mod(P)

    private fun littleEndian(bytes: ByteArray): BigInteger =
        BigInteger(1, bytes.reversedArray())
}
