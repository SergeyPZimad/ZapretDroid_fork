package com.zapret.droid.proxy

import com.zapret.droid.strategies.*
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket

class DpiBypass(private val strategy: Strategy) {

    /**
     * Применяет DPI-обход к первому пакету клиента (обычно TLS ClientHello).
     *
     * ВАЖНО:
     *  - Реальные пакеты к серверу шлём через java.net.Socket, который НЕ даёт
     *    контроля над TCP seq / IP ID. BADSEQ и ipIdZero физически не реализуемы
     *    в socket-режиме — no-op с логом.
     *  - MULTIDISORDER и FAKEDSPLIT реализованы как SPLIT, а не как перестановка
     *    фрагментов: disorder на уровне OutputStream ломает TLS (сервер не парсит
     *    record без 0x16 в начале и не собирает ClientHello из переставленных кусков).
     *  - Fake-пакеты шлём в ТОТ ЖЕ сокет только если fakeTtl <= 3 и TTL реально
     *    выставился. Иначе fake долетают до сервера (GGC ближе 8 хопов) и ломают
     *    handshake → ERR_SSL_VERSION_OR_CIPHER_MISMATCH.
     */
    fun applyOnConnect(socket: Socket, clientData: ByteArray, out: OutputStream, log: (String) -> Unit = {}) {
        socket.tcpNoDelay = true

        if (strategy.fooling.contains(FoolingMethod.BADSEQ)) {
            log("[DPI] BADSEQ not supported in socket mode — ignored")
        }
        if (strategy.ipIdZero) {
            log("[DPI] ipIdZero not supported in socket mode — ignored")
        }

        val methods = strategy.dpiDesync

        when {
            methods.contains(DesyncMethod.SYNDATA) ->
                sendSplit(out, clientData, 1)

            methods.contains(DesyncMethod.MULTIDISORDER) ->
                // FIX: disorder → split. Перестановка фрагментов ломает TLS.
                sendSplit(out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.HOSTFAKESPLIT) ->
                sendHostFakeSplit(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.FAKE) && methods.contains(DesyncMethod.MULTISPLIT) -> {
                sendFakePackets(socket, out, log)
                sendSplitWithSeqovl(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))
            }

            methods.contains(DesyncMethod.FAKE) && methods.contains(DesyncMethod.FAKEDSPLIT) -> {
                sendFakePackets(socket, out, log)
                // FIX: FAKEDSPLIT = fake + SPLIT, а не disorder.
                sendSplit(out, clientData, getSplitPosition(clientData, strategy.splitPos))
            }

            methods.contains(DesyncMethod.MULTISPLIT) ->
                sendSplitWithSeqovl(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.FAKE) -> {
                sendFakePackets(socket, out, log)
                out.write(clientData)
                out.flush()
            }

            else -> {
                out.write(clientData)
                out.flush()
            }
        }
    }

    /**
     * Отправляет UDP payload с DPI-обходом.
     * @return true если fake отправлены (или не требовались), false если fake нужен,
     *         но TTL выставить не удалось — fake НЕ отправлялись.
     */
    fun applyOnUdpSend(socket: DatagramSocket, realDst: InetSocketAddress, payload: ByteArray): Boolean {
        var fakeSent = true

        if (strategy.dpiDesync.contains(DesyncMethod.FAKE)) {
            val fakeData = getFakeUdpData()
            val ttlApplied = setUdpTtl(socket, strategy.fakeTtl)

            if (ttlApplied) {
                repeat(strategy.dpiDesyncRepeats) {
                    try {
                        socket.send(DatagramPacket(fakeData, fakeData.size, realDst))
                    } catch (_: Exception) {}
                }
                setUdpTtl(socket, 64)
            } else {
                fakeSent = false
            }
        }

        socket.send(DatagramPacket(payload, payload.size, realDst))
        return fakeSent
    }

    /** @return true если TTL успешно выставлен. */
    private fun setTtl(socket: Socket, ttl: Int): Boolean {
        return try {
            val implField = Socket::class.java.getDeclaredField("impl")
            implField.isAccessible = true
            val impl = implField.get(socket)
            val setOptMethod = impl.javaClass.getMethod("setOption", Int::class.java, Any::class.java)
            setOptMethod.invoke(impl, 0x03 /* IP_TTL */, ttl)
            true
        } catch (_: Exception) {
            false
        }
    }

    /** @return true если TTL успешно выставлен. */
    private fun setUdpTtl(socket: DatagramSocket, ttl: Int): Boolean {
        return try {
            val implField = DatagramSocket::class.java.getDeclaredField("impl")
            implField.isAccessible = true
            val impl = implField.get(socket)
            val setOptMethod = impl.javaClass.getMethod(
                "setOption", Int::class.java, Any::class.java
            )
            setOptMethod.invoke(impl, 0x03 /* IP_TTL */, ttl)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * FIX: fake в тот же сокет — рискованно.
     *  - Если fakeTtl > 3 — не шлём (GGC/edge ближе 8 хопов, fake долетит до сервера).
     *  - Если setTtl не сработал — не шлём.
     * Лучше без fake, чем сломанный TLS-хендшейк.
     */
    private fun sendFakePackets(socket: Socket, out: OutputStream, log: (String) -> Unit) {
        if (strategy.fakeTtl > 3) {
            log("[DPI] fakeTtl=${strategy.fakeTtl} too high for same-socket fake — fake skipped")
            return
        }
        if (!setTtl(socket, strategy.fakeTtl)) {
            log("[DPI] setTtl failed — fake TCP packets NOT sent")
            return
        }
        val fakeData = getFakeTcpData()
        try {
            repeat(strategy.dpiDesyncRepeats) {
                out.write(fakeData)
                out.flush()
            }
        } catch (_: Exception) {}
        setTtl(socket, 64)
    }

    /**
     * Обычный split: оба куска с TTL=64 (реальные данные).
     */
    private fun sendSplit(out: OutputStream, data: ByteArray, splitAt: Int) {
        if (data.size < 2) {
            out.write(data); out.flush(); return
        }
        val pos = splitAt.coerceIn(1, data.size - 1)
        out.write(data, 0, pos)
        out.flush()
        Thread.sleep(1)
        out.write(data, pos, data.size - pos)
        out.flush()
    }

    private fun sendSplitWithSeqovl(socket: Socket, out: OutputStream, data: ByteArray, splitAt: Int) {
        // fake-префикс (короткий) — только если TTL реально выставился и невелик.
        if (strategy.fakeTtl <= 3 && setTtl(socket, strategy.fakeTtl)) {
            try {
                val fakeChunk = getFakeTcpData().copyOf(splitAt.coerceAtLeast(1))
                out.write(fakeChunk)
                out.flush()
            } catch (_: Exception) {}
            setTtl(socket, 64)
        }

        if (data.size < 2) {
            out.write(data); out.flush(); return
        }
        val pos = splitAt.coerceIn(1, data.size - 1)
        out.write(data, 0, pos)
        out.flush()
        Thread.sleep(1)
        out.write(data, pos, data.size - pos)
        out.flush()
    }

    private fun sendHostFakeSplit(socket: Socket, out: OutputStream, data: ByteArray, splitAt: Int) {
        if (strategy.fakeTtl <= 3 && setTtl(socket, strategy.fakeTtl)) {
            try {
                out.write("GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n".toByteArray())
                out.flush()
            } catch (_: Exception) {}
            setTtl(socket, 64)
        }
        sendSplit(out, data, splitAt)
    }

    private fun getSplitPosition(data: ByteArray, pos: SplitPos): Int = when (pos) {
        SplitPos.POS_1 -> 1
        SplitPos.POS_2 -> 2
        SplitPos.MIDSLD -> {
            val mid = FakePackets.findSniMidSld(data)
            if (mid > 0) mid else data.size / 2
        }
        SplitPos.SNIEXT_PLUS_1 -> {
            val off = FakePackets.findSniOffset(data)
            if (off > 0) off + 1 else data.size / 2
        }
    }

    private fun getFakeTcpData(): ByteArray = when (strategy.fakeTlsMod) {
        FakeTlsMod.RND -> FakePackets.buildTlsClientHello(strategy.fakeTlsSni, randomize = true)
        FakeTlsMod.DUPSID -> FakePackets.buildTlsClientHello(strategy.fakeTlsSni, dupSid = true)
        FakeTlsMod.NONE -> when (strategy.fakeData) {
            FakeData.QUIC_GOOGLE -> FakePackets.QUIC_INITIAL_GOOGLE
            FakeData.QUIC_DBANK -> FakePackets.QUIC_INITIAL_DBANK
            FakeData.TLS_GOOGLE -> FakePackets.TLS_CLIENT_HELLO_GOOGLE
            FakeData.TLS_MAX -> FakePackets.TLS_CLIENT_HELLO_MAX
            FakeData.TLS_4PDA -> FakePackets.TLS_CLIENT_HELLO_4PDA
            FakeData.STUN -> FakePackets.STUN_BINDING
            FakeData.UNKNOWN_UDP -> FakePackets.UNKNOWN_UDP
        }
    }

    private fun getFakeUdpData(): ByteArray = when (strategy.fakeData) {
        FakeData.QUIC_GOOGLE -> FakePackets.QUIC_INITIAL_GOOGLE
        FakeData.QUIC_DBANK -> FakePackets.QUIC_INITIAL_DBANK
        FakeData.STUN -> FakePackets.STUN_BINDING
        else -> FakePackets.UNKNOWN_UDP
    }
}
