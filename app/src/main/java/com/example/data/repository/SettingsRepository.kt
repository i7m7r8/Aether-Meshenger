package com.example.data.repository

import com.example.p2p.TorPolicy

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "aether_settings")

data class SecurityAndNetworkSettings(
    val preloadTorDaemon: Boolean = false,
    val torParanoidMode: Boolean = false,
    val torSocksBridge: Boolean = false,
    val torCircuitHops: Int = 3,
    val screenshotProtection: Boolean = false,
    val stripExifMetadata: Boolean = true,
    val vpnKillSwitch: Boolean = true,
    val vpnSplitTunnelLan: Boolean = true,
    val videoCall4kTarget: Boolean = true,
    val autoSeedSwarm: Boolean = true,
    val lanDiscoveryEnabled: Boolean = true,
    /** Share online/last-seen presence with contacts (Signal-style). */
    val sharePresence: Boolean = true,
    /** Automatically check GitHub Releases for app updates. */
    val autoUpdateCheck: Boolean = true
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val PRELOAD_TOR = booleanPreferencesKey("preload_tor_daemon")
        val TOR_PARANOID = booleanPreferencesKey("tor_paranoid_mode")
        val TOR_SOCKS = booleanPreferencesKey("tor_socks_bridge")
        val TOR_HOPS = intPreferencesKey("tor_circuit_hops")
        val SCREENSHOT_PROTECTION = booleanPreferencesKey("screenshot_protection")
        val STRIP_EXIF = booleanPreferencesKey("strip_exif")
        val VPN_KILL_SWITCH = booleanPreferencesKey("vpn_kill_switch")
        val VPN_SPLIT_LAN = booleanPreferencesKey("vpn_split_lan")
        val VIDEO_4K = booleanPreferencesKey("video_4k_target")
        val AUTO_SEED = booleanPreferencesKey("auto_seed_swarm")
        val LAN_DISCOVERY = booleanPreferencesKey("lan_discovery")
        val SHARE_PRESENCE = booleanPreferencesKey("share_presence")
        val AUTO_UPDATE = booleanPreferencesKey("auto_update_check")
        /** v1.1.7 one-time sticky-Tor migration marker. */
        val TOR_SOCKS_MIGRATED_V117 = booleanPreferencesKey("tor_socks_migrated_v117")
    }

    val settingsFlow: Flow<SecurityAndNetworkSettings> = context.dataStore.data.map { prefs ->
        val paranoid = prefs[Keys.TOR_PARANOID] ?: false
        val torMigrated = prefs[Keys.TOR_SOCKS_MIGRATED_V117] ?: false
        SecurityAndNetworkSettings(
            // Read normalization (v1.1.7): a sticky pre-migration
            // bridge/preload value is ignored outside paranoid mode
            // until the migration runs or the user toggles manually.
            preloadTorDaemon = TorPolicy.preloadNormalized(
                paranoid, torMigrated, prefs[Keys.PRELOAD_TOR] ?: false
            ),
            torParanoidMode = paranoid,
            torSocksBridge = TorPolicy.socksBridgeNormalized(
                paranoid, torMigrated, prefs[Keys.TOR_SOCKS] ?: false
            ),
            torCircuitHops = prefs[Keys.TOR_HOPS] ?: 3,
            screenshotProtection = prefs[Keys.SCREENSHOT_PROTECTION] ?: paranoid,
            stripExifMetadata = prefs[Keys.STRIP_EXIF] ?: true,
            vpnKillSwitch = prefs[Keys.VPN_KILL_SWITCH] ?: true,
            vpnSplitTunnelLan = prefs[Keys.VPN_SPLIT_LAN] ?: true,
            videoCall4kTarget = prefs[Keys.VIDEO_4K] ?: true,
            autoSeedSwarm = prefs[Keys.AUTO_SEED] ?: true,
            lanDiscoveryEnabled = if (paranoid) false else (prefs[Keys.LAN_DISCOVERY] ?: true),
            sharePresence = prefs[Keys.SHARE_PRESENCE] ?: true,
            autoUpdateCheck = prefs[Keys.AUTO_UPDATE] ?: true
        )
    }

    /**
     * One-time v1.1.7 migration: clear sticky tor_socks_bridge /
     * preload_tor_daemon left behind by an earlier paranoid-mode
     * session, unless paranoid mode is currently on. Manual toggles
     * mark the migration done so a deliberate choice is never cleared.
     */
    suspend fun migrateStickyTorSettingsV117() {
        context.dataStore.edit { prefs ->
            val migrated = prefs[Keys.TOR_SOCKS_MIGRATED_V117] ?: false
            if (!migrated) {
                val paranoid = prefs[Keys.TOR_PARANOID] ?: false
                if (TorPolicy.shouldClearStickyTorOnMigration(paranoid, migrated)) {
                    prefs[Keys.TOR_SOCKS] = false
                    prefs[Keys.PRELOAD_TOR] = false
                }
                prefs[Keys.TOR_SOCKS_MIGRATED_V117] = true
            }
        }
    }

    suspend fun setPreloadTorDaemon(enabled: Boolean) {
        context.dataStore.edit {
            it[Keys.PRELOAD_TOR] = enabled
            it[Keys.TOR_SOCKS_MIGRATED_V117] = true
        }
    }

    suspend fun setTorParanoidMode(enabled: Boolean) {
        context.dataStore.edit { prefs ->
            prefs[Keys.TOR_SOCKS_MIGRATED_V117] = true
            prefs[Keys.TOR_PARANOID] = enabled
            if (enabled) {
                prefs[Keys.PRELOAD_TOR] = true
                prefs[Keys.TOR_SOCKS] = true
                prefs[Keys.SCREENSHOT_PROTECTION] = true
                prefs[Keys.LAN_DISCOVERY] = false
                prefs[Keys.STRIP_EXIF] = true
            } else {
                prefs[Keys.LAN_DISCOVERY] = true
                // Clear the SOCKS bridge paranoid mode forced on; leaving
                // it sticky rerouted clearnet sends through Tor and
                // disabled DHT fallback after paranoid mode was off.
                prefs[Keys.TOR_SOCKS] =
                    TorPolicy.socksBridgeAfterParanoidToggle(false, prefs[Keys.TOR_SOCKS] ?: false)
                // Paranoid mode forced preload on too; clear it so Tor
                // does not keep preloading after paranoid mode is off.
                prefs[Keys.PRELOAD_TOR] = false
            }
        }
    }

    suspend fun setTorSocksBridge(enabled: Boolean) {
        context.dataStore.edit {
            it[Keys.TOR_SOCKS] = enabled
            it[Keys.TOR_SOCKS_MIGRATED_V117] = true
        }
    }

    suspend fun setTorCircuitHops(hops: Int) {
        context.dataStore.edit { it[Keys.TOR_HOPS] = hops.coerceIn(3, 5) }
    }

    suspend fun setScreenshotProtection(enabled: Boolean) {
        context.dataStore.edit { it[Keys.SCREENSHOT_PROTECTION] = enabled }
    }

    suspend fun setStripExifMetadata(enabled: Boolean) {
        context.dataStore.edit { it[Keys.STRIP_EXIF] = enabled }
    }

    suspend fun setVpnKillSwitch(enabled: Boolean) {
        context.dataStore.edit { it[Keys.VPN_KILL_SWITCH] = enabled }
    }

    suspend fun setVpnSplitTunnelLan(enabled: Boolean) {
        context.dataStore.edit { it[Keys.VPN_SPLIT_LAN] = enabled }
    }

    suspend fun setVideoCall4kTarget(enabled: Boolean) {
        context.dataStore.edit { it[Keys.VIDEO_4K] = enabled }
    }

    suspend fun setAutoSeedSwarm(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_SEED] = enabled }
    }

    suspend fun setLanDiscoveryEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.LAN_DISCOVERY] = enabled }
    }

    suspend fun setSharePresence(enabled: Boolean) {
        context.dataStore.edit { it[Keys.SHARE_PRESENCE] = enabled }
    }

    suspend fun setAutoUpdateCheck(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_UPDATE] = enabled }
    }
}
