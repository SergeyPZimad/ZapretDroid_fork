package com.zapret.droid.proxy

import android.net.VpnService
import kotlinx.coroutines.*
import java.io.*
import java.net.*
import java.security.MessageDigest
import java.util.*
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocketFactory

class TelegramWsProxy(
    private val vpnService: VpnService,
    private val onLog: (String) -> Unit
) {
    companion object {
        const val LOCAL_PORT = 1443
        private val DC_HOSTS = mapOf(
            1 to listOf("kws1.web.telegram.org", "kws1-1.web.telegram.org"),
            2 to listOf("kws2.web.telegram.org", "kws2-1.web.telegram.org"),
            3 to listOf("kws3.web.telegram.org", "kws3-1.web.telegram.org"),
            4 to listOf("kws4.web.telegram.org", "kws4-1.web.telegram.org"),
            5 to listOf("kws5.web.telegram.org", "kws5-1.web.telegram.org")
        )
        private const val WS_PATH = "/apiws"
        private const val HANDSHAKE_SIZE = 64
    }

    private var serverSocket: ServerSocket? = null
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val connectionPool = Collections.synchronizedMap(mutableMapOf<Int, List<WsConnection>>())

    suspend fun start() {
        try {
            serverSocket = ServerSocket(LOCAL_PORT)
            onLog("Telegram WS proxy listening on port $LOCAL_PORT")
            while (scope.isActive) {
                val client = withContext(Dispatchers.IO) {
                    serverSocket?.accept()
                } ?: break
                scope.launch { handleClient(client) }
            }
        } catch (e: Exception) {
            onLog("Telegram proxy error: ${e.message}")
        }
    }

    suspend fun stop() {
        scope.cancel()
        try { serverSocket?.close() } catch (_: Exception) {}
    }

    private suspend fun handleClient(client: Socket) {
        try {
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()

            val handshake = ByteArray(HANDSHAKE_SIZE)
            var read = 0
            while (read < HANDSHAKE_SIZE) {
                val n = withContext(Dispatchers.IO) { clientIn.read(handshake, read, HANDSHAKE_SIZE - read) }
                if (n < 0) return
                read += n
            }

            val prekey = handshake.copyOfRange(8, 40)
            val iv = handshake.copyOfRange(40, 56)

            val sha256 = MessageDigest.getInstance("SHA-256")
            sha256.update(prekey)
            sha256.update(byteArrayOf(0x54, 0x47, 0x00, 0x00))
            val key = sha256.digest()

            val cipher = Cipher.getInstance("AES/CTR/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))

            val decrypted = cipher.doFinal(handshake)
            val dcIdRaw = ((decrypted[60].toInt() and 0xFF) or ((decrypted[61].toInt() and 0xFF) shl 8)).toShort()
            val dcId = Math.abs(dcIdRaw.toInt()).coerceIn(1, 5)

            onLog("Telegram: client connected, DC=$dcId")

            val wsConn = connectToTelegramWs(dcId) ?: run {
                onLog("Telegram: failed to connect WS for DC$dcId")
                client.close()
                return
            }

            val encCipher
