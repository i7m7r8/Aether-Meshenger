package com.example.discover

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicBoolean

/**
 * A deliberately small, pinned Cinemeta client: manifest, catalog and metadata only.
 * The trusted v3 Cinemeta HTTPS origin is hardcoded; redirects are blocked, and callers must
 * explicitly allow direct networking (Tor Paranoid Mode does not route these calls).
 */
class StremioAddonClient(
    private val openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
) {
    suspend fun fetchManifest(directRequestsAllowed: Boolean): StremioManifest =
        withContext(Dispatchers.IO) {
            val json = request(URL(CINEMETA_MANIFEST_URL), directRequestsAllowed)
            parseManifest(json)
        }

    suspend fun fetchCatalog(
        manifest: StremioManifest,
        type: String,
        catalogId: String,
        directRequestsAllowed: Boolean,
        search: String? = null
    ): List<StremioMeta> = withContext(Dispatchers.IO) {
        val safeType = validateSegment(type, "content type")
        val safeCatalogId = validateSegment(catalogId, "catalog ID")
        require("catalog" in manifest.resources) { "This addon does not declare the catalog resource." }
        val catalog = manifest.catalogs.firstOrNull { it.type == safeType && it.id == safeCatalogId }
            ?: throw IllegalArgumentException("Choose a catalog listed in this addon's manifest.")
        val trimmedSearch = search?.trim()?.takeIf(String::isNotEmpty)
        if (trimmedSearch != null && (!catalog.supportsSearch || trimmedSearch.length > MAX_SEARCH_LENGTH || containsControls(trimmedSearch))) {
            throw IllegalArgumentException("This catalog does not support that search request.")
        }
        val endpoint = resourceEndpoint("catalog/$safeType/$safeCatalogId", trimmedSearch)
        parseCatalog(request(endpoint, directRequestsAllowed))
    }

    suspend fun fetchMetadata(
        manifest: StremioManifest,
        type: String,
        id: String,
        directRequestsAllowed: Boolean
    ): StremioMeta = withContext(Dispatchers.IO) {
        val safeType = validateSegment(type, "content type")
        val safeId = validateMetadataId(id)
        require("meta" in manifest.resources) { "This addon does not declare the metadata resource." }
        val endpoint = resourceEndpoint("meta/$safeType/$safeId", null)
        parseMetadata(request(endpoint, directRequestsAllowed))
    }

    @OptIn(InternalCoroutinesApi::class)
    private suspend fun request(url: URL, directRequestsAllowed: Boolean): String {
        if (!directRequestsAllowed) throw IOException("Direct addon requests are blocked in Tor Paranoid Mode.")
        val connection = openConnection(url)
        val disconnected = AtomicBoolean(false)
        fun disconnectOnce() {
            if (disconnected.compareAndSet(false, true)) runCatching { connection.disconnect() }
        }
        val cancellationHandle = currentCoroutineContext().job.invokeOnCompletion(
            onCancelling = true,
            invokeImmediately = true
        ) { cause -> if (cause is CancellationException) disconnectOnce() }
        try {
            currentCoroutineContext().ensureActive()
            connection.instanceFollowRedirects = false
            connection.requestMethod = "GET"
            connection.connectTimeout = TIMEOUT_MILLIS
            connection.readTimeout = TIMEOUT_MILLIS
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Cache-Control", "no-store")
            val status = connection.responseCode
            if (status !in 200..299) {
                throw IOException(when (status) {
                    in 300..399 -> "Cinemeta redirect blocked."
                    else -> "Addon request failed (HTTP $status)."
                })
            }
            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8_192)
                var total = 0
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_RESPONSE_BYTES) throw IOException("Addon response exceeded the size limit.")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            return bytes.toString(Charsets.UTF_8)
        } finally {
            cancellationHandle.dispose()
            disconnectOnce()
        }
    }

    companion object {
        const val CINEMETA_MANIFEST_URL = "https://v3-cinemeta.strem.io/manifest.json"
        private const val MAX_RESPONSE_BYTES = 1_048_576
        private const val MAX_SEARCH_LENGTH = 160
        private const val MAX_CATALOGS = 200
        private const val MAX_CATALOG_ITEMS = 200
        private const val MAX_RESOURCES = 64
        private const val TIMEOUT_MILLIS = 10_000
        private val SAFE_SEGMENT = Regex("[A-Za-z0-9._~-]{1,128}")
        private val SAFE_METADATA_ID = Regex("[A-Za-z0-9._~:-]{1,200}")
        private fun resourceEndpoint(resourcePath: String, search: String?): URL {
            val path = if (search == null) "$resourcePath.json"
                else "$resourcePath/search=${encodePathSegment(search)}.json"
            return URL("https://v3-cinemeta.strem.io/$path")
        }

        private fun encodePathSegment(value: String): String =
            URLEncoder.encode(value, Charsets.UTF_8.name())
                .replace("+", "%20")
                .replace("%7E", "~", ignoreCase = true)

        private fun validateSegment(value: String, label: String): String {
            require(SAFE_SEGMENT.matches(value) && value != "." && value != "..") {
                "Invalid addon $label."
            }
            return value
        }

        private fun validateMetadataId(value: String): String {
            require(SAFE_METADATA_ID.matches(value) && value != "." && value != "..") {
                "Invalid addon metadata ID."
            }
            return value
        }

        private fun containsControls(value: String): Boolean = value.any { it.code < 0x20 || it.code == 0x7f }

        internal fun parseManifest(json: String): StremioManifest {
            val root = JSONObject(json)
            val id = root.optString("id").trim()
            val name = root.optString("name").trim()
            val version = root.optString("version").trim()
            require(id.isNotEmpty() && name.isNotEmpty() && version.isNotEmpty()) {
                "Addon manifest is missing its ID, name, or version."
            }
            val resourcesJson = root.optJSONArray("resources") ?: JSONArray()
            val resources = buildSet {
                for (index in 0 until minOf(resourcesJson.length(), MAX_RESOURCES)) {
                    when (val item = resourcesJson.opt(index)) {
                        is String -> add(item)
                        is JSONObject -> item.optString("name").takeIf(String::isNotBlank)?.let(::add)
                    }
                }
            }
            val catalogsJson = root.optJSONArray("catalogs") ?: JSONArray()
            val catalogs = buildList {
                for (index in 0 until minOf(catalogsJson.length(), MAX_CATALOGS)) {
                    val item = catalogsJson.optJSONObject(index) ?: continue
                    val type = item.optString("type").trim()
                    val catalogId = item.optString("id").trim()
                    if (!SAFE_SEGMENT.matches(type) || type == "." || type == ".." ||
                        !SAFE_SEGMENT.matches(catalogId) || catalogId == "." || catalogId == "..") continue
                    val extra = item.optJSONArray("extra") ?: JSONArray()
                    val supportsSearch = (0 until extra.length()).any { extra.optJSONObject(it)?.optString("name") == "search" }
                    add(StremioCatalog(type, catalogId, item.optString("name").takeIf(String::isNotBlank) ?: catalogId, supportsSearch))
                }
            }
            return StremioManifest(
                id = id.take(128),
                name = name.take(120),
                version = version.take(40),
                description = root.optString("description").takeUnless { it == "null" }?.take(2_000).orEmpty(),
                resources = resources,
                catalogs = catalogs
            )
        }

        internal fun parseCatalog(json: String): List<StremioMeta> {
            val metas = JSONObject(json).optJSONArray("metas") ?: return emptyList()
            return buildList {
                for (index in 0 until minOf(metas.length(), MAX_CATALOG_ITEMS)) {
                    metas.optJSONObject(index)?.let { parseMeta(it) }?.let(::add)
                }
            }
        }

        internal fun parseMetadata(json: String): StremioMeta {
            val root = JSONObject(json)
            val meta = root.optJSONObject("meta") ?: root
            return parseMeta(meta) ?: throw IOException("Addon returned incomplete metadata.")
        }

        private fun parseMeta(item: JSONObject): StremioMeta? {
            val id = item.optString("id").trim()
            val type = item.optString("type").trim()
            val title = item.optString("name").trim().ifEmpty { item.optString("title").trim() }
            if (!SAFE_METADATA_ID.matches(id) || id == "." || id == ".." || title.isEmpty() ||
                !SAFE_SEGMENT.matches(type) || type == "." || type == "..") return null
            return StremioMeta(
                id = id,
                type = type,
                title = title.take(300),
                description = item.optString("description").takeUnless { it == "null" }?.take(4_000).orEmpty(),
                year = item.optString("year").takeIf { it.matches(Regex("[0-9]{4}")) }
                    ?: item.optString("releaseInfo").takeIf { it.matches(Regex("[0-9]{4}(?:[-/].*)?")) }
                        ?.take(4)
            )
        }
    }
}

data class StremioManifest(
    val id: String,
    val name: String,
    val version: String,
    val description: String,
    val resources: Set<String>,
    val catalogs: List<StremioCatalog>
)

data class StremioCatalog(val type: String, val id: String, val name: String, val supportsSearch: Boolean)

data class StremioMeta(val id: String, val type: String, val title: String, val description: String, val year: String?)
