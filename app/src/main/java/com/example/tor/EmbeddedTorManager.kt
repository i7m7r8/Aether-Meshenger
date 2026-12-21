package com.example.tor

import android.content.Context
import android.util.Log
import io.matthewnelson.kmp.tor.resource.exec.tor.ResourceLoaderTorExec
import io.matthewnelson.kmp.tor.runtime.Action.Companion.startDaemonAsync
import io.matthewnelson.kmp.tor.runtime.Action.Companion.stopDaemonAsync
import io.matthewnelson.kmp.tor.runtime.RuntimeEvent
import io.matthewnelson.kmp.tor.runtime.TorRuntime
import io.matthewnelson.kmp.tor.runtime.core.OnEvent
import io.matthewnelson.kmp.tor.runtime.core.OnFailure
import io.matthewnelson.kmp.tor.runtime.core.OnSuccess
import io.matthewnelson.kmp.tor.runtime.core.TorEvent
import io.matthewnelson.kmp.tor.runtime.core.config.TorOption
import io.matthewnelson.kmp.tor.runtime.core.ctrl.TorCmd
import io.matthewnelson.kmp.tor.runtime.core.net.Port
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

data class TorDaemonState(
    val isStarting: Boolean = false,
    val isRunning: Boolean = false,
    val isBootstrapped: Boolean = false,
    val bootstrapPercent: Int = 0,
    val socksHost: String = "127.0.0.1",
    val socksPort: Int = 0,
    val realOnionAddress: String? = null,
    val statusMessage: String = "Tor daemon idle",
    val recentLogs: List<String> = emptyList()
)

/**
 * Production embedded Tor daemon manager backed by kmp-tor (real C Tor binary bundled in APK).
 * Preloads Tor on startup, binds a real SOCKS5 port, and exposes a v3 Hidden Service (.onion)
 * pointing directly to AetherMesh's serverless P2P TCP port.
 */
class EmbeddedTorManager(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var torRuntime: TorRuntime? = null
    private var hiddenServiceDir: File? = null

    private val _state = MutableStateFlow(TorDaemonState())
    val state: StateFlow<TorDaemonState> = _state.asStateFlow()

    @Synchronized
    fun preloadAndStart(p2pListenPort: Int) {
        if (torRuntime != null && (_state.value.isRunning || _state.value.isStarting)) return

        _state.update {
            it.copy(
                isStarting = true,
                statusMessage = "Preloading embedded Tor binary..."
            )
        }

        scope.launch {
            try {
                val workDir = File(context.filesDir, "tor_work").apply { mkdirs() }
                val cacheDir = File(context.cacheDir, "tor_cache").apply { mkdirs() }
                val hsDir = File(workDir, "aether_hs_v3").apply { mkdirs() }
                hiddenServiceDir = hsDir

                val env = TorRuntime.Environment.Builder(
                    workDirectory = workDir,
                    cacheDirectory = cacheDir,
                    loader = ResourceLoaderTorExec::getOrCreate
                )

                val targetP2pPort = p2pListenPort.coerceIn(1024, 65535)

                val runtime = TorRuntime.Builder(env) {
                    config { _ ->
                        TorOption.SocksPort.configure { auto() }
                        TorOption.HiddenServiceDir.tryConfigure {
                            directory(hsDir)
                            version(3)
                            with(Port) {
                                port(42420.toPort()) {
                                    target(targetP2pPort.toPort())
                                }
                            }
                        }
                    }

                    observerStatic(RuntimeEvent.STATE, OnEvent.Executor.Immediate) { torState ->
                        val daemon = torState.daemon
                        val pct = daemon.bootstrap.toInt().coerceIn(0, 100)
                        _state.update { s ->
                            s.copy(
                                isStarting = daemon.isStarting,
                                isRunning = daemon.isOn,
                                isBootstrapped = daemon.isBootstrapped,
                                bootstrapPercent = pct,
                                statusMessage = when {
                                    daemon.isBootstrapped -> "Tor Onion Circuit Ready (100%)"
                                    daemon.isOn -> "Bootstrapping Tor ($pct%)..."
                                    daemon.isStarting -> "Starting Tor daemon..."
                                    else -> "Tor daemon stopped"
                                }
                            )
                        }
                        if (daemon.isOn || daemon.isBootstrapped) {
                            refreshOnionHostname()
                        }
                    }

                    observerStatic(RuntimeEvent.LISTENERS, OnEvent.Executor.Immediate) { listeners ->
                        val socksAddr = listeners.socks.firstOrNull()
                        if (socksAddr != null) {
                            _state.update {
                                it.copy(
                                    socksHost = socksAddr.address.value,
                                    socksPort = socksAddr.port.value,
                                    isRunning = true
                                )
                            }
                        }
                    }

                    observerStatic(RuntimeEvent.READY, OnEvent.Executor.Immediate) { _ ->
                        refreshOnionHostname()
                        _state.update {
                            it.copy(
                                isStarting = false,
                                isRunning = true,
                                isBootstrapped = true,
                                bootstrapPercent = 100,
                                statusMessage = "Tor 100% Bootstrapped • Onion Ready"
                            )
                        }
                    }

                    observerStatic(TorEvent.NOTICE, OnEvent.Executor.Immediate) { msg ->
                        appendLog("NOTICE: $msg")
                    }

                    observerStatic(TorEvent.WARN, OnEvent.Executor.Immediate) { msg ->
                        appendLog("WARN: $msg")
                    }

                    observerStatic(TorEvent.ERR, OnEvent.Executor.Immediate) { msg ->
                        appendLog("ERR: $msg")
                    }

                    required(TorEvent.NOTICE)
                    required(TorEvent.WARN)
                    required(TorEvent.ERR)
                }

                torRuntime = runtime
                runtime.startDaemonAsync()
                refreshOnionHostname()
            } catch (t: Throwable) {
                Log.e(TAG, "Embedded Tor failed to start", t)
                appendLog("ERR: ${t.message ?: t.javaClass.simpleName}")
                _state.update {
                    it.copy(
                        isStarting = false,
                        isRunning = false,
                        statusMessage = "Tor init error: ${t.message ?: "unknown"}"
                    )
                }
            }
        }
    }

    fun requestNewCircuit() {
        val runtime = torRuntime ?: return
        runtime.enqueue(
            TorCmd.Signal.NewNym,
            OnFailure { err ->
                appendLog("WARN: NewNym failed (${err.message})")
            },
            OnSuccess {
                appendLog("CIRCUIT: NewNym clean Tor identity established")
            }
        )
    }

    fun stopTor() {
        val runtime = torRuntime ?: return
        torRuntime = null
        scope.launch {
            runCatching { runtime.stopDaemonAsync() }
            _state.update {
                TorDaemonState(statusMessage = "Tor daemon stopped")
            }
        }
    }

    private fun refreshOnionHostname() {
        val dir = hiddenServiceDir ?: return
        val hostFile = File(dir, "hostname")
        if (hostFile.exists()) {
            val addr = runCatching { hostFile.readText().trim() }.getOrNull()
            if (!addr.isNullOrBlank() && addr.endsWith(".onion")) {
                _state.update { it.copy(realOnionAddress = addr) }
            }
        }
    }

    private fun appendLog(line: String) {
        // Log capture is debug-only; release builds keep no Tor log lines.
        if (!com.example.BuildConfig.DEBUG) return
        _state.update { s ->
            val updated = (s.recentLogs + line).takeLast(14)
            s.copy(recentLogs = updated)
        }
    }

    companion object {
        private const val TAG = "EmbeddedTorManager"
    }
}
