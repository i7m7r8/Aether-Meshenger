package com.example.discover

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject

private val Context.extensionsStore: DataStore<Preferences> by preferencesDataStore(name = "aether_extensions")

class ExtensionRepository(private val context: Context) {

    private val extensionsKey = stringPreferencesKey("installed_extensions_json")
    val engine = ExtensionEngine()

    val extensionsFlow: Flow<List<InstalledExtension>> = context.extensionsStore.data.map { prefs ->
        val raw = prefs[extensionsKey]
        val userExtensions = if (raw.isNullOrBlank()) emptyList() else decodeExtensions(raw)
        val hasCinemeta = userExtensions.any { it.id == ExtensionEngine.CINEMETA_EXTENSION_ID }
        if (hasCinemeta) userExtensions else listOf(ExtensionEngine.builtInCinemeta()) + userExtensions
    }

    suspend fun installExtension(
        rawUrl: String,
        preferredKind: ExtensionKind?,
        directRequestsAllowed: Boolean
    ): InstalledExtension {
        val ext = engine.inspectAndInstall(rawUrl, preferredKind, directRequestsAllowed)
        upsertExtension(ext)
        return ext
    }

    suspend fun toggleExtensionEnabled(extensionId: String, enabled: Boolean) {
        context.extensionsStore.edit { prefs ->
            val current = ensureInitializedList(prefs[extensionsKey])
            val updated = current.map {
                if (it.id == extensionId) it.copy(isEnabled = enabled) else it
            }
            prefs[extensionsKey] = encodeExtensions(updated)
        }
    }

    suspend fun toggleSubPluginEnabled(extensionId: String, subPluginId: String, enabled: Boolean) {
        context.extensionsStore.edit { prefs ->
            val current = ensureInitializedList(prefs[extensionsKey])
            val updated = current.map { ext ->
                if (ext.id != extensionId) {
                    ext
                } else {
                    ext.copy(
                        nuvioProviders = ext.nuvioProviders.map { p ->
                            if (p.id == subPluginId) p.copy(isEnabled = enabled) else p
                        },
                        cloudStreamPlugins = ext.cloudStreamPlugins.map { p ->
                            if (p.internalName == subPluginId || p.name == subPluginId) p.copy(isEnabled = enabled) else p
                        }
                    )
                }
            }
            prefs[extensionsKey] = encodeExtensions(updated)
        }
    }

    suspend fun removeExtension(extensionId: String) {
        if (extensionId == ExtensionEngine.CINEMETA_EXTENSION_ID) return
        context.extensionsStore.edit { prefs ->
            val current = ensureInitializedList(prefs[extensionsKey])
            val updated = current.filterNot { it.id == extensionId }
            prefs[extensionsKey] = encodeExtensions(updated)
        }
    }

    private suspend fun upsertExtension(ext: InstalledExtension) {
        context.extensionsStore.edit { prefs ->
            val current = ensureInitializedList(prefs[extensionsKey])
            val filtered = current.filterNot { it.id == ext.id }
            prefs[extensionsKey] = encodeExtensions(filtered + ext)
        }
    }

    private fun ensureInitializedList(raw: String?): List<InstalledExtension> {
        val list = if (raw.isNullOrBlank()) emptyList() else decodeExtensions(raw)
        return if (list.any { it.id == ExtensionEngine.CINEMETA_EXTENSION_ID }) list else listOf(ExtensionEngine.builtInCinemeta()) + list
    }

    private fun encodeExtensions(list: List<InstalledExtension>): String {
        val arr = JSONArray()
        list.forEach { ext ->
            val obj = JSONObject().apply {
                put("id", ext.id)
                put("name", ext.name)
                put("version", ext.version)
                put("kind", ext.kind.name)
                put("sourceUrl", ext.sourceUrl)
                put("description", ext.description)
                put("isEnabled", ext.isEnabled)
                put("isBuiltIn", ext.isBuiltIn)
                put("resources", JSONArray(ext.resources.toList()))
                put("catalogs", JSONArray().apply {
                    ext.catalogs.forEach { cat ->
                        put(JSONObject().apply {
                            put("type", cat.type)
                            put("id", cat.id)
                            put("name", cat.name)
                            put("supportsSearch", cat.supportsSearch)
                        })
                    }
                })
                put("cloudStreamPlugins", JSONArray().apply {
                    ext.cloudStreamPlugins.forEach { p ->
                        put(JSONObject().apply {
                            put("name", p.name)
                            put("internalName", p.internalName)
                            put("description", p.description)
                            put("tvTypes", JSONArray(p.tvTypes))
                            put("language", p.language)
                            put("streamEndpointTemplate", p.streamEndpointTemplate ?: "")
                            put("searchEndpointTemplate", p.searchEndpointTemplate ?: "")
                            put("regexExtractor", p.regexExtractor ?: "")
                            put("isEnabled", p.isEnabled)
                        })
                    }
                })
                put("nuvioProviders", JSONArray().apply {
                    ext.nuvioProviders.forEach { np ->
                        put(JSONObject().apply {
                            put("id", np.id)
                            put("name", np.name)
                            put("description", np.description)
                            put("version", np.version)
                            put("manifestUrl", np.manifestUrl ?: "")
                            put("streamEndpointTemplate", np.streamEndpointTemplate ?: "")
                            put("searchEndpointTemplate", np.searchEndpointTemplate ?: "")
                            put("regexPattern", np.regexPattern ?: "")
                            put("supportedTypes", JSONArray(np.supportedTypes))
                            put("isEnabled", np.isEnabled)
                            put("headers", JSONObject(np.headers))
                        })
                    }
                })
                ext.extractor?.let { spec ->
                    put("extractor", JSONObject().apply {
                        put("streamEndpoint", spec.streamEndpointTemplate ?: "")
                        put("searchEndpoint", spec.searchEndpointTemplate ?: "")
                        put("regexPattern", spec.regexPattern ?: "")
                        put("headers", JSONObject(spec.headers))
                    })
                }
            }
            arr.put(obj)
        }
        return arr.toString()
    }

    private fun decodeExtensions(raw: String): List<InstalledExtension> = runCatching {
        val arr = JSONArray(raw)
        buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val resArr = obj.optJSONArray("resources") ?: JSONArray()
                val res = (0 until resArr.length()).mapNotNull { resArr.optString(it).takeIf { s -> s.isNotBlank() } }.toSet()
                val catArr = obj.optJSONArray("catalogs") ?: JSONArray()
                val cats = (0 until catArr.length()).mapNotNull { idx ->
                    val c = catArr.optJSONObject(idx) ?: return@mapNotNull null
                    ExtensionCatalogDef(
                        type = c.optString("type"),
                        id = c.optString("id"),
                        name = c.optString("name"),
                        supportsSearch = c.optBoolean("supportsSearch", true)
                    )
                }
                val csArr = obj.optJSONArray("cloudStreamPlugins") ?: JSONArray()
                val csPlugins = (0 until csArr.length()).mapNotNull { idx ->
                    val p = csArr.optJSONObject(idx) ?: return@mapNotNull null
                    val tv = p.optJSONArray("tvTypes") ?: JSONArray()
                    CloudStreamPluginEntry(
                        name = p.optString("name"),
                        internalName = p.optString("internalName"),
                        description = p.optString("description"),
                        tvTypes = (0 until tv.length()).mapNotNull { tv.optString(it).takeIf { s -> s.isNotBlank() } },
                        language = p.optString("language", "en"),
                        streamEndpointTemplate = p.optString("streamEndpointTemplate").takeIf { it.isNotBlank() },
                        searchEndpointTemplate = p.optString("searchEndpointTemplate").takeIf { it.isNotBlank() },
                        regexExtractor = p.optString("regexExtractor").takeIf { it.isNotBlank() },
                        isEnabled = p.optBoolean("isEnabled", true)
                    )
                }
                val npArr = obj.optJSONArray("nuvioProviders") ?: JSONArray()
                val nuvioProviders = (0 until npArr.length()).mapNotNull { idx ->
                    val np = npArr.optJSONObject(idx) ?: return@mapNotNull null
                    val stArr = np.optJSONArray("supportedTypes") ?: JSONArray()
                    val hdrMap = mutableMapOf<String, String>()
                    np.optJSONObject("headers")?.let { h ->
                        h.keys().forEach { k -> hdrMap[k] = h.optString(k) }
                    }
                    NuvioProviderEntry(
                        id = np.optString("id"),
                        name = np.optString("name"),
                        description = np.optString("description"),
                        version = np.optString("version", "1.0.0"),
                        manifestUrl = np.optString("manifestUrl").takeIf { it.isNotBlank() },
                        streamEndpointTemplate = np.optString("streamEndpointTemplate").takeIf { it.isNotBlank() },
                        searchEndpointTemplate = np.optString("searchEndpointTemplate").takeIf { it.isNotBlank() },
                        regexPattern = np.optString("regexPattern").takeIf { it.isNotBlank() },
                        supportedTypes = (0 until stArr.length()).mapNotNull { stArr.optString(it).takeIf { s -> s.isNotBlank() } }
                            .ifEmpty { listOf("movie", "series") },
                        isEnabled = np.optBoolean("isEnabled", true),
                        headers = hdrMap
                    )
                }
                val specObj = obj.optJSONObject("extractor")
                val extractor = specObj?.let { s ->
                    val hdrMap = mutableMapOf<String, String>()
                    s.optJSONObject("headers")?.let { h ->
                        h.keys().forEach { k -> hdrMap[k] = h.optString(k) }
                    }
                    DeclarativeExtractorSpec(
                        streamEndpointTemplate = s.optString("streamEndpoint").takeIf { it.isNotBlank() },
                        searchEndpointTemplate = s.optString("searchEndpoint").takeIf { it.isNotBlank() },
                        regexPattern = s.optString("regexPattern").takeIf { it.isNotBlank() },
                        headers = hdrMap
                    )
                }
                add(
                    InstalledExtension(
                        id = obj.optString("id"),
                        name = obj.optString("name"),
                        version = obj.optString("version", "1.0.0"),
                        kind = runCatching { ExtensionKind.valueOf(obj.optString("kind")) }.getOrDefault(ExtensionKind.STREMIO),
                        sourceUrl = obj.optString("sourceUrl"),
                        description = obj.optString("description"),
                        isEnabled = obj.optBoolean("isEnabled", true),
                        isBuiltIn = obj.optBoolean("isBuiltIn", false),
                        catalogs = cats,
                        resources = res,
                        cloudStreamPlugins = csPlugins,
                        nuvioProviders = nuvioProviders,
                        extractor = extractor
                    )
                )
            }
        }
    }.getOrDefault(emptyList())
}
