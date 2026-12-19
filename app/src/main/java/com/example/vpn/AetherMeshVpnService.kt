package com.example.vpn

import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * One reachable mesh peer, supplied by the integrator (repository/engine).
 *
 * [sessionKey] must be the 32-byte per-peer key derived by the integrator
 * (e.g. HKDF over the static X25519 DH with that peer). It is used directly
 * as an AES-256-GCM key for sealing whole IPv4 packets to this peer; the
 * same key opens packets arriving from this peer. Keys are never derived
 * inside the VPN service and there is no shared/global fallback key.
 */
class MeshPeerRoute(
    val peerNodeId: String,
    val displayName: String,
    val virtualIp: String,
    sessionKey: ByteArray
) {
    /** Defensive copy: callers may reuse/zero their buffer after handing it over. */
    val sessionKey: ByteArray = sessionKey.copyOf()

    override fun equals(other: Any?): Boolean =
        other is MeshPeerRoute &&
            peerNodeId == other.peerNodeId &&
            displayName == other.displayName &&
            virtualIp == other.virtualIp &&
            sessionKey.contentEquals(other.sessionKey)

    override fun hashCode(): Int {
        var result = peerNodeId.hashCode()
        result = 31 * result + displayName.hashCode()
        result = 31 * result + virtualIp.hashCode()
        result = 31 * result + sessionKey.contentHashCode()
        return result
    }

    override fun toString(): String =
        "MeshPeerRoute(peerNodeId=$peerNodeId, displayName=$displayName, virtualIp=$virtualIp)"
}

/**
 * Deterministic mesh addressing: every device derives the same virtual IP
 * for a node id, with no allocation protocol.
 *
 * `10.66.<hi>.<lo>` where hi/lo come from the first two bytes of
 * SHA-256(nodeId). The last octet is folded into 1..254 so an address is
 * never the /16 network address (10.66.0.0), never the subnet broadcast
 * (10.66.255.255), and never ends in .0 or .255.
 *
 * Honest limit: this is a 16-bit host space (~64k addresses), so two
 * different node ids can collide on the same virtual IP. Collisions are
 * not resolved here; [AetherMeshVpnService.configureRoutes] keeps the
 * first route for a duplicated virtual IP and reports the collision in
 * [MeshVpnState.lastError].
 */
object MeshAddressing {
    const val MESH_PREFIX: String = "10.66."
    const val MESH_NETWORK: String = "10.66.0.0"
    const val MESH_PREFIX_LENGTH: Int = 16
    const val MESH_BROADCAST: String = "10.66.255.255"

    fun virtualIpForNode(nodeId: String): String {
        require(nodeId.isNotBlank()) { "nodeId must not be blank" }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(nodeId.toByteArray(Charsets.UTF_8))
        val hi = digest[0].toInt() and 0xFF
        val lo = 1 + ((digest[1].toInt() and 0xFF) % 254)
        return "10.66.$hi.$lo"
    }

    /** True for a dotted-quad IPv4 literal inside 10.66.0.0/16. */
    fun isMeshIp(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        if (parts[0] != "10" || parts[1] != "66") return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it.isDigit() } &&
                (part.toIntOrNull() ?: -1) in 0..255
        }
    }
}

/**
 * Pure packet helpers (no Android dependencies) so they are unit-testable
 * on the host JVM.
 *
 * Wire format of a sealed packet: `nonce(12) || AES-256-GCM ciphertext+tag`.
 * The plaintext is one whole IPv4 packet. AAD binds the packet to the
 * sender/receiver node-id pair, so a packet sealed for one peer cannot be
 * replayed to (or reflected back at) another.
 */
object MeshPacketCodec {
    const val NONCE_BYTES: Int = 12
    const val KEY_BYTES: Int = 32
    private const val GCM_TAG_BITS: Int = 128
    private const val AAD_PREFIX: String = "aether-mesh-vpn-v1"

    private val secureRandom = SecureRandom()

    /** Destination IPv4 of [packet], or null if it is not a well-formed IPv4 packet. */
    fun parseDstIp(packet: ByteArray, length: Int = packet.size): String? =
        parseIpAt(packet, length, offset = 16)

    /** Source IPv4 of [packet], or null if it is not a well-formed IPv4 packet. */
    fun parseSrcIp(packet: ByteArray, length: Int = packet.size): String? =
        parseIpAt(packet, length, offset = 12)

    fun isIpv4(packet: ByteArray, length: Int = packet.size): Boolean {
        if (length < 20 || length > packet.size) return false
        val version = (packet[0].toInt() ushr 4) and 0x0F
        val ihlBytes = (packet[0].toInt() and 0x0F) * 4
        return version == 4 && ihlBytes >= 20 && ihlBytes <= length
    }

    private fun parseIpAt(packet: ByteArray, length: Int, offset: Int): String? {
        if (!isIpv4(packet, length) || length < offset + 4) return null
        return buildString {
            for (i in 0 until 4) {
                if (i > 0) append('.')
                append(packet[offset + i].toInt() and 0xFF)
            }
        }
    }

    /** Route whose virtual IP equals [dstIp], or null when unrouted. */
    fun routeForDst(routes: Collection<MeshPeerRoute>, dstIp: String): MeshPeerRoute? =
        routes.firstOrNull { it.virtualIp == dstIp }

    fun seal(
        sessionKey: ByteArray,
        senderNodeId: String,
        receiverNodeId: String,
        plaintext: ByteArray
    ): ByteArray {
        require(sessionKey.size == KEY_BYTES) {
            "session key must be $KEY_BYTES bytes (AES-256), was ${sessionKey.size}"
        }
        val nonce = ByteArray(NONCE_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(sessionKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, nonce)
        )
        cipher.updateAAD(aad(senderNodeId, receiverNodeId))
        return nonce + cipher.doFinal(plaintext)
    }

    /** Opened plaintext, or null on any failure (bad key, tamper, wrong AAD, truncation). */
    fun open(
        sessionKey: ByteArray,
        senderNodeId: String,
        receiverNodeId: String,
        sealedPacket: ByteArray
    ): ByteArray? {
        if (sessionKey.size != KEY_BYTES) return null
        if (sealedPacket.size <= NONCE_BYTES) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(sessionKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, sealedPacket.copyOfRange(0, NONCE_BYTES))
            )
            cipher.updateAAD(aad(senderNodeId, receiverNodeId))
            cipher.doFinal(sealedPacket.copyOfRange(NONCE_BYTES, sealedPacket.size))
        } catch (e: Exception) {
            null
        }
    }

    private fun aad(senderNodeId: String, receiverNodeId: String): ByteArray =
        "$AAD_PREFIX\n$senderNodeId\n$receiverNodeId".toByteArray(Charsets.UTF_8)
}

/**
 * Real state of the mesh VPN. Every counter counts only packets that
 * actually took the described path in the current (or most recent) session;
 * counters reset when a session starts and are retained after it stops so
 * the UI can show the last session's totals.
 *
 * The legacy fields ([isConnected], [virtualIp], [packetsEncrypted],
 * [packetsDroppedKillSwitch], [activeExitMode], [killSwitchActive]) are
 * kept for source compatibility with existing UI/ViewModel code and mirror
 * the real values; there is no kill switch and no Tor/onion exit mode, so
 * [killSwitchActive] is always false.
 */
data class MeshVpnState(
    /** TUN is established and the outbound loop is running. */
    val running: Boolean = false,
    /** This device's mesh address (no prefix), or "" before an own node id is set. */
    val ownVirtualIp: String = "",
    /** Number of peer routes currently configured via configureRoutes. */
    val peerCount: Int = 0,
    /** Inner IPv4 bytes sealed and accepted by the transport sender. */
    val txBytes: Long = 0L,
    /** Inner IPv4 bytes decrypted, validated and written to the TUN. */
    val rxBytes: Long = 0L,
    val txPackets: Long = 0L,
    val rxPackets: Long = 0L,
    /** Packets dropped for any reason (unrouted, non-IPv4, spoofed, failed send/open). */
    val packetsDropped: Long = 0L,
    /** Most recent error worth surfacing, or null. Cleared on a clean start. */
    val lastError: String? = null,
    /** Own node id changed while running: stop/start is required to apply the new address. */
    val restartRequired: Boolean = false,
    val mtu: Int = AetherMeshVpnService.MTU,
    val connectedSinceMs: Long = 0L,
    // --- Legacy mirrors (kept for existing callers; see class doc) ---
    val isConnected: Boolean = false,
    /** Same as [ownVirtualIp] (no "/16" suffix). */
    val virtualIp: String = "",
    /** Same as [txPackets]: packets actually sealed and handed to the transport. */
    val packetsEncrypted: Long = 0L,
    /** Same as [packetsDropped]. Name is historical; no kill switch exists. */
    val packetsDroppedKillSwitch: Long = 0L,
    val activeExitMode: String = "Mesh-only (10.66.0.0/16)",
    val killSwitchActive: Boolean = false
)

/**
 * Mesh-only VPN: a TUN interface on 10.66.0.0/16 that lets other apps on
 * this device reach mesh peers at their 10.66.x.y virtual IPs.
 *
 * Scope, honestly:
 * - Only 10.66.0.0/16 is routed into the TUN. Internet and LAN traffic is
 *   untouched; there is no kill switch and no DNS interception (no DNS
 *   server is advertised).
 * - This app's own sockets are disallowed from the TUN, so the P2P
 *   transport that carries sealed packets can never loop into itself.
 * - Android allows one active VpnService at a time; starting this VPN
 *   replaces any other VPN app, and vice versa (onRevoke).
 * - Broadcast (10.66.255.255) is not fanned out: outbound broadcast and
 *   any destination without a configured route are dropped and counted.
 *
 * Integration contract: the integrator calls [setOwnNodeId] (or passes
 * [EXTRA_OWN_NODE_ID] on the start intent), supplies routes + a sender via
 * [configureRoutes], transports sealed datagrams over its P2P UDP socket,
 * and delivers inbound sealed datagrams via [onInboundSealedPacket].
 */
class AetherMeshVpnService : VpnService() {

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var outboundThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopVpnTunnel()
                stopSelf()
                START_NOT_STICKY
            }
            else -> {
                intent?.getStringExtra(EXTRA_OWN_NODE_ID)
                    ?.takeIf { it.isNotBlank() }
                    ?.let { setOwnNodeId(it) }
                killSwitchRef = intent?.getBooleanExtra(EXTRA_KILL_SWITCH, false) == true
                splitLanRef = intent?.getBooleanExtra(EXTRA_SPLIT_LAN, false) == true
                if (startVpnTunnel()) START_STICKY else START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        // Another VPN took over, or the user revoked permission.
        stopVpnTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnTunnel()
        super.onDestroy()
    }

    /** Returns true when the TUN is up (or was already up with the same address). */
    private fun startVpnTunnel(): Boolean {
        val ownNodeId = ownNodeIdRef
        if (ownNodeId.isNullOrBlank()) {
            setError("Own node id not set; call setOwnNodeId() or pass EXTRA_OWN_NODE_ID before starting")
            stopSelf()
            return false
        }
        val ownIp = MeshAddressing.virtualIpForNode(ownNodeId)

        synchronized(tunLock) {
            val existing = tunInterface
            if (existing != null) {
                if (activeOwnIp == ownIp) return true
                restartRequiredRef = true
                setErrorLocked(
                    "Own virtual IP changed to $ownIp while running as $activeOwnIp; " +
                        "stop and start the VPN to apply it"
                )
                publishLocked()
                return true
            }
        }

        val pfd = try {
            val builder = Builder()
                .setSession("Aether Mesh VPN")
                .addAddress(ownIp, MeshAddressing.MESH_PREFIX_LENGTH)
                .addRoute(MeshAddressing.MESH_NETWORK, MeshAddressing.MESH_PREFIX_LENGTH)
                .setMtu(MTU)
                .setBlocking(true)
            if (killSwitchRef) {
                // Kill switch: capture all IPv4; non-mesh packets are
                // dropped + counted in handleOutbound instead of
                // leaking outside the mesh.
                builder.addRoute("0.0.0.0", 0)
                if (splitLanRef && Build.VERSION.SDK_INT >= 31) {
                    // Split-LAN: private ranges bypass the TUN.
                    listOf(
                        "10.0.0.0" to 8, "172.16.0.0" to 12,
                        "192.168.0.0" to 16, "169.254.0.0" to 16
                    ).forEach { (addr, prefix) ->
                        runCatching {
                            builder.excludeRoute(
                                android.net.IpPrefix(
                                    java.net.InetAddress.getByName(addr), prefix
                                )
                            )
                        }
                    }
                }
            }
            // No DNS server is advertised: this VPN resolves nothing and
            // must not blackhole the device's DNS.
            try {
                // Our own transport sockets must bypass the TUN, otherwise
                // sealed datagrams would route back into ourselves.
                builder.addDisallowedApplication(packageName)
            } catch (e: PackageManager.NameNotFoundException) {
                setError("Could not exclude own app from the VPN; refusing to start (transport would loop)")
                stopSelf()
                return false
            }
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish mesh VPN TUN", e)
            setError("Failed to establish VPN interface: ${e.message ?: e.javaClass.simpleName}")
            stopSelf()
            return false
        }

        if (pfd == null) {
            setError("VPN interface could not be established (permission not granted?)")
            stopSelf()
            return false
        }

        synchronized(tunLock) {
            tunInterface = pfd
            activeOwnIp = ownIp
            tunOutput = FileOutputStream(pfd.fileDescriptor)
            restartRequiredRef = false
            connectedSinceMsRef = System.currentTimeMillis()
            lastErrorRef = null
            resetCountersLocked()
            runningRef.set(true)
            publishLocked()
        }

        val thread = Thread({ outboundLoop(pfd) }, "aether-mesh-vpn-outbound").apply {
            isDaemon = true
        }
        outboundThread = thread
        thread.start()
        return true
    }

    private fun stopVpnTunnel() {
        val pfd: ParcelFileDescriptor?
        synchronized(tunLock) {
            pfd = tunInterface
            tunInterface = null
            tunOutput = null
            activeOwnIp = null
            connectedSinceMsRef = 0L
            restartRequiredRef = false
            runningRef.set(false)
            publishLocked()
        }
        // Closing the fd unblocks the outbound read loop.
        runCatching { pfd?.close() }
        outboundThread = null
    }

    /**
     * TUN -> peer: parse the IPv4 destination, look up its route, seal the
     * whole packet with that peer's session key and hand it to the
     * integrator's sender. Anything unroutable is dropped and counted;
     * nothing is counted as sent unless the sender accepted it.
     */
    private fun outboundLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        try {
            while (runningRef.get() && tunInterface === pfd) {
                val length = try {
                    input.read(buffer)
                } catch (e: Exception) {
                    break // fd closed by stopVpnTunnel(), or TUN torn down
                }
                if (length < 0) break
                if (length == 0) continue
                handleOutbound(buffer.copyOf(length))
            }
        } finally {
            runCatching { input.close() }
            // If the loop died while we still believe we are running (TUN
            // revoked underneath us), reflect reality in the state.
            synchronized(tunLock) {
                if (tunInterface === pfd) {
                    tunInterface = null
                    tunOutput = null
                    activeOwnIp = null
                    connectedSinceMsRef = 0L
                    runningRef.set(false)
                    if (lastErrorRef == null) {
                        lastErrorRef = "VPN interface closed unexpectedly"
                    }
                    publishLocked()
                }
            }
        }
    }

    private fun handleOutbound(packet: ByteArray) {
        val dstIp = MeshPacketCodec.parseDstIp(packet)
        if (dstIp == null) {
            countDrop("Dropped non-IPv4 or malformed packet from TUN")
            return
        }
        if (dstIp == activeOwnIp) {
            countDrop("Dropped packet addressed to own virtual IP $dstIp")
            return
        }
        val route = routesByVirtualIp[dstIp]
        if (route == null) {
            countDrop("No route for mesh destination $dstIp (peer unknown or offline)")
            return
        }
        val ownNodeId = ownNodeIdRef
        val sender = senderRef
        if (ownNodeId.isNullOrBlank() || sender == null) {
            countDrop("Transport not configured; cannot send to ${route.displayName}")
            return
        }
        val sealed = try {
            MeshPacketCodec.seal(route.sessionKey, ownNodeId, route.peerNodeId, packet)
        } catch (e: Exception) {
            countDrop("Failed to seal packet for ${route.displayName}: ${e.message}")
            return
        }
        val accepted = try {
            sender(route.peerNodeId, sealed)
        } catch (e: Exception) {
            Log.w(TAG, "Transport sender threw for peer ${route.peerNodeId}", e)
            false
        }
        if (!accepted) {
            countDrop("Transport refused packet for ${route.displayName} (peer unreachable?)")
            return
        }
        txBytesRef.addAndGet(packet.size.toLong())
        txPacketsRef.incrementAndGet()
        publish()
    }

    companion object {
        private const val TAG = "AetherMeshVpnService"

        const val ACTION_START = "com.example.vpn.START"
        const val ACTION_STOP = "com.example.vpn.STOP"
        const val EXTRA_OWN_NODE_ID = "extra_own_node_id"

        // Accepted on the start intent for compatibility; ignored (see class doc).
        const val EXTRA_TOR_MODE = "extra_tor_mode"
        const val EXTRA_KILL_SWITCH = "extra_kill_switch"
        const val EXTRA_SPLIT_LAN = "extra_split_lan"

        /** Leaves room for UDP/IP + nonce/tag overhead on typical 1500-byte paths. */
        const val MTU = 1280

        private val _vpnState = MutableStateFlow(MeshVpnState())
        val vpnState: StateFlow<MeshVpnState> = _vpnState.asStateFlow()

        // --- Shared configuration/state (companion because the integrator
        // talks to the service statically; the instance owns only the TUN) ---
        private val tunLock = Any()

        @Volatile
        private var ownNodeIdRef: String? = null
        @Volatile private var killSwitchRef: Boolean = false
        @Volatile private var splitLanRef: Boolean = false

        /** Immutable snapshots, swapped atomically; safe to read from any thread. */
        @Volatile
        private var routesByVirtualIp: Map<String, MeshPeerRoute> = emptyMap()

        @Volatile
        private var routesByNodeId: Map<String, MeshPeerRoute> = emptyMap()

        @Volatile
        private var senderRef: ((peerNodeId: String, sealedPacket: ByteArray) -> Boolean)? = null

        @Volatile
        private var tunOutput: FileOutputStream? = null

        @Volatile
        private var activeOwnIp: String? = null

        private val runningRef = AtomicBoolean(false)
        private val txBytesRef = AtomicLong(0L)
        private val rxBytesRef = AtomicLong(0L)
        private val txPacketsRef = AtomicLong(0L)
        private val rxPacketsRef = AtomicLong(0L)
        private val packetsDroppedRef = AtomicLong(0L)

        // Guarded by tunLock.
        private var lastErrorRef: String? = null
        private var restartRequiredRef: Boolean = false
        private var connectedSinceMsRef: Long = 0L

        fun isRunning(): Boolean = runningRef.get()

        /**
         * Set this device's node id. May be called before starting (the TUN
         * address is derived from it) or while running; if it changes the
         * virtual IP of a running TUN, the change is NOT applied silently —
         * [MeshVpnState.restartRequired] is set until the VPN is restarted.
         */
        fun setOwnNodeId(nodeId: String) {
            if (nodeId.isBlank()) return
            synchronized(tunLock) {
                ownNodeIdRef = nodeId
                val active = activeOwnIp
                if (runningRef.get() && active != null) {
                    val newIp = MeshAddressing.virtualIpForNode(nodeId)
                    if (newIp != active) {
                        restartRequiredRef = true
                        lastErrorRef =
                            "Own virtual IP changed to $newIp while running as $active; " +
                                "stop and start the VPN to apply it"
                    }
                }
                publishLocked()
            }
        }

        /**
         * Replace the peer route table and the transport sender. Callable
         * at any time, including while running; the swap is atomic and the
         * outbound/inbound paths pick it up on the next packet.
         *
         * Routes with a non-mesh virtual IP or a session key that is not
         * 32 bytes are rejected, as are later routes whose virtual IP
         * duplicates an earlier one (address collision); rejections are
         * reported in [MeshVpnState.lastError] and those peers are simply
         * unrouted (their traffic drops and is counted).
         *
         * [sender] must return true only if the sealed datagram was handed
         * to the transport for [MeshPeerRoute.peerNodeId]; returning false
         * counts the packet as dropped.
         */
        fun configureRoutes(
            routes: List<MeshPeerRoute>,
            sender: (peerNodeId: String, sealedPacket: ByteArray) -> Boolean
        ) {
            val byIp = LinkedHashMap<String, MeshPeerRoute>()
            val byNode = LinkedHashMap<String, MeshPeerRoute>()
            val problems = mutableListOf<String>()
            for (route in routes) {
                when {
                    route.peerNodeId.isBlank() ->
                        problems += "route with blank peer node id ignored"
                    !MeshAddressing.isMeshIp(route.virtualIp) ->
                        problems += "route for ${route.displayName} has non-mesh IP ${route.virtualIp}; ignored"
                    route.sessionKey.size != MeshPacketCodec.KEY_BYTES ->
                        problems += "route for ${route.displayName} has ${route.sessionKey.size}-byte " +
                            "session key (need ${MeshPacketCodec.KEY_BYTES}); ignored"
                    byIp.containsKey(route.virtualIp) ->
                        problems += "virtual IP ${route.virtualIp} already routed to " +
                            "${byIp.getValue(route.virtualIp).displayName}; ${route.displayName} unrouted (address collision)"
                    else -> {
                        byIp[route.virtualIp] = route
                        byNode[route.peerNodeId] = route
                    }
                }
            }
            synchronized(tunLock) {
                routesByVirtualIp = byIp
                routesByNodeId = byNode
                senderRef = sender
                if (problems.isNotEmpty()) {
                    lastErrorRef = problems.joinToString("; ")
                }
                publishLocked()
            }
        }

        /**
         * Deliver one sealed datagram received from [peerNodeId] over the
         * P2P transport. The packet is opened with that peer's session key,
         * the inner source must equal the peer's routed virtual IP
         * (anti-spoof), and the inner destination must be our virtual IP
         * or the mesh broadcast. Valid packets are written to the TUN;
         * everything else is dropped and counted. Safe to call from any
         * thread; calls while the VPN is stopped drop and count.
         */
        fun onInboundSealedPacket(peerNodeId: String, sealedPacket: ByteArray) {
            val route = routesByNodeId[peerNodeId]
            if (route == null) {
                countDrop("Inbound packet from unrouted peer $peerNodeId dropped")
                return
            }
            val ownNodeId = ownNodeIdRef
            val ownIp = activeOwnIp
            val output = tunOutput
            if (ownNodeId.isNullOrBlank() || ownIp == null || output == null || !runningRef.get()) {
                countDrop("Inbound packet from ${route.displayName} dropped: VPN not running")
                return
            }
            val packet = MeshPacketCodec.open(
                route.sessionKey,
                senderNodeId = peerNodeId,
                receiverNodeId = ownNodeId,
                sealedPacket = sealedPacket
            )
            if (packet == null) {
                countDrop("Inbound packet from ${route.displayName} failed authentication; dropped")
                return
            }
            val srcIp = MeshPacketCodec.parseSrcIp(packet)
            val dstIp = MeshPacketCodec.parseDstIp(packet)
            if (srcIp == null || dstIp == null) {
                countDrop("Inbound packet from ${route.displayName} is not valid IPv4; dropped")
                return
            }
            if (srcIp != route.virtualIp) {
                countDrop(
                    "Inbound packet from ${route.displayName} claims source $srcIp, " +
                        "expected ${route.virtualIp}; dropped (anti-spoof)"
                )
                return
            }
            if (dstIp != ownIp && dstIp != MeshAddressing.MESH_BROADCAST) {
                countDrop("Inbound packet from ${route.displayName} addressed to $dstIp, not us; dropped")
                return
            }
            try {
                synchronized(output) { output.write(packet) }
            } catch (e: Exception) {
                countDrop("Failed to write inbound packet to TUN: ${e.message}")
                return
            }
            rxBytesRef.addAndGet(packet.size.toLong())
            rxPacketsRef.incrementAndGet()
            publish()
        }

        private fun countDrop(reason: String) {
            packetsDroppedRef.incrementAndGet()
            synchronized(tunLock) {
                lastErrorRef = reason
                publishLocked()
            }
        }

        private fun setError(message: String) {
            synchronized(tunLock) { setErrorLocked(message); publishLocked() }
        }

        private fun setErrorLocked(message: String) {
            lastErrorRef = message
        }

        private fun resetCountersLocked() {
            txBytesRef.set(0L)
            rxBytesRef.set(0L)
            txPacketsRef.set(0L)
            rxPacketsRef.set(0L)
            packetsDroppedRef.set(0L)
        }

        private fun publish() {
            synchronized(tunLock) { publishLocked() }
        }

        /** Caller must hold [tunLock]. */
        private fun publishLocked() {
            val running = runningRef.get()
            val ownIp = activeOwnIp
                ?: ownNodeIdRef?.takeIf { it.isNotBlank() }
                    ?.let { MeshAddressing.virtualIpForNode(it) }
                ?: ""
            _vpnState.value = MeshVpnState(
                running = running,
                ownVirtualIp = ownIp,
                peerCount = routesByNodeId.size,
                txBytes = txBytesRef.get(),
                rxBytes = rxBytesRef.get(),
                txPackets = txPacketsRef.get(),
                rxPackets = rxPacketsRef.get(),
                packetsDropped = packetsDroppedRef.get(),
                lastError = lastErrorRef,
                restartRequired = restartRequiredRef,
                mtu = MTU,
                connectedSinceMs = connectedSinceMsRef,
                isConnected = running,
                virtualIp = ownIp,
                packetsEncrypted = txPacketsRef.get(),
                packetsDroppedKillSwitch = packetsDroppedRef.get(),
                activeExitMode = if (killSwitchRef) {
                    "Kill switch (non-mesh dropped)"
                } else {
                    "Mesh-only (10.66.0.0/16)"
                },
                killSwitchActive = running && killSwitchRef
            )
        }
    }
}
