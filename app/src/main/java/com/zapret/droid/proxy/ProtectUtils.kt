package com.zapret.droid.proxy

import android.net.VpnService
import android.util.Log
import java.net.DatagramSocket
import java.net.Socket
import kotlin.random.Random

/**
 * Надёжный protect() с ретраями.
 *
 * Причины отказов protect():
 *  - гонка при старте VPN (маршруты ещё не применены) — ретрай помогает;
 *  - underlying-сеть недоступна — ретрай не поможет, вернём false;
 *  - rate-limit системы — ретрай с backoff помогает.
 *
 * ВАЖНО: сокет должен быть НЕ привязан (unbound) и НЕ connect()-нут.
 * Для UDP используйте DatagramSocket(null), protect(), затем bind(0).
 * Для TCP используйте Socket(), protect(), затем connect().
 */
object ProtectUtils {

    private const val TAG = "ZapretProtect"
    private const val MAX_ATTEMPTS = 5
    private const val BASE_DELAY_MS = 20L
    private const val MAX_DELAY_MS = 300L

    fun protectTcp(vpn: VpnService, socket: Socket): Boolean {
        return retryProtect { vpn.protect(socket) }
    }

    fun protectUdp(vpn: VpnService, socket: DatagramSocket): Boolean {
        return retryProtect { vpn.protect(socket) }
    }

    /**
     * Создаёт UDP-сокет правильно: unbound → protect → bind.
     * MulticastSocket здесь НЕ используется (он биндится в конструкторе и ломает protect).
     * TTL для fake-пакетов выставляем через reflection (см. DpiBypass.setUdpTtl).
     */
    fun createProtectedUdpSocket(vpn: VpnService): DatagramSocket? {
        // DatagramSocket(null) — unbound, bind произойдёт после protect()
        val sock = try { DatagramSocket(null as java.net.SocketAddress?) } catch (_: Exception) { return null }
        if (!protectUdp(vpn, sock)) {
            try { sock.close() } catch (_: Exception) {}
            return null
        }
        return try {
            sock.bind(java.net.InetSocketAddress(0))
            sock
        } catch (_: Exception) {
            try { sock.close() } catch (_: Exception) {}
            null
        }
    }

    private inline fun retryProtect(block: () -> Boolean): Boolean {
        var delay = BASE_DELAY_MS
        repeat(MAX_ATTEMPTS) { attempt ->
            if (block()) return true
            if (attempt == MAX_ATTEMPTS - 1) return false
            try {
                Thread.sleep(delay + Random.nextLong(0, delay / 2 + 1))
            } catch (_: InterruptedException) {
                return false
            }
            delay = (delay * 2).coerceAtMost(MAX_DELAY_MS)
        }
        return false
    }
}
