package com.example.discover

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

enum class ExtensionKind(val badgeLabel: String) {
    STREMIO("Stremio"),
    NUVIO("Nuvio"),
    CLOUDSTREAM("CloudStream")
}

data class ExtensionCatalogDef(
    val type: String,
    val id: String,
    val name: String,
    val supportsSearch: Boolean = true
)

data class CloudStreamPluginEntry(
    val name: String,
    val internalName: String,
    val description: String,
    val tvTypes: List<String>,
    val language: String,
    val streamEndpointTemplate: String? = null,
    val regexExtractor: String? = null
)

data class DeclarativeExtractorSpec(
    val streamEndpointTemplate: String? = null,
    val searchEndpointTemplate: String? = null,
    val regexPattern: String? = null,
    val headers: Map<String, String> = emptyMap()
)

data class InstalledExtension(
    val id: String,
    val name: String,
    val version: String,
    val kind: ExtensionKind,
    val sourceUrl: String,
    val description: String,
    val isEnabled: Boolean = true,
    val isBuiltIn: Boolean = false,
    val catalogs: List<ExtensionCatalogDef> = emptyList(),
    val resources: Set<String> = emptySet(),
    val cloudStreamPlugins: List<CloudStreamPluginEntry> = emptyList(),
    val extractor: DeclarativeExtractorSpec? = null
)

data class MediaTitleItem(
    val id: String,
    val type: String,
    val title: String,
    val posterUrl: String?,
    val backgroundUrl: String?,
    val year: String?,
    val rating: String?,
    val description: String,
    val genres: List<String> = emptyList(),
    val addonSource: String = "Cinemeta"
)

data class EpisodeItem(
    val id: String,
    val season: Int,
    val episode: Int,
    val title: String,
    val overview: String,
    val thumbnail: String?,
    val released: String?
)

data class MediaTitleDetail(
    val item: MediaTitleItem,
    val episodes: List<EpisodeItem>,
    val cast: List<String>,
    val runtime: String?
)

data class PlayableStreamSource(
    val id: String,
    val title: String,
    val subtitle: String,
    val addonName: String,
    val addonKind: ExtensionKind,
    val url: String?,
    val infoHash: String?,
    val fileIdx: Int? = null,
    val quality: String? = null,
    val headers: Map<String, String> = emptyMap()
) {
    val isDirectPlayable: Boolean
        get() = !url.isNullOrBlank() && (
            url.startsWith("http://", true) ||
                url.startsWith("https://", true) ||
                url.startsWith("file://", true) ||
                url.startsWith("content://", true)
            )
}

class ExtensionEngine(
    private val httpClient: OkHttpClient = defaultHttpClient()
) {

    suspend fun inspectAndInstall(
        rawUrl: String,
        preferredKind: ExtensionKind? = null,
        directRequestsAllowed: Boolean = true
    ): InstalledExtension = withContext(Dispatchers.IO) {
        if (!directRequestsAllowed) {
            throw IOException("Direct extension requests are blocked while Tor Paranoid Mode is active.")
        }
        val normalizedUrl = normalizeExtensionUrl(rawUrl)
        val body = fetchText(normalizedUrl)
        parseExtensionPayload(normalizedUrl, body, preferredKind, directRequestsAllowed)
    }

    internal suspend fun parseExtensionPayload(
        sourceUrl: String,
        rawJson: String,
        preferredKind: ExtensionKind?,
        directRequestsAllowed: Boolean
    ): InstalledExtension {
        val trimmed = rawJson.trim()
        if (trimmed.startsWith("[")) {
            val arr = JSONArray(trimmed)
            return parseCloudStreamPluginsArray(sourceUrl, "CloudStream Plugin List", arr)
        }

        val obj = JSONObject(trimmed)

        if (obj.has("pluginLists") || (preferredKind == ExtensionKind.CLOUDSTREAM && (obj.has("plugins") || obj.has("extractors")))) {
            val repoName = obj.optString("name").ifBlank { "CloudStream Repository" }
            val repoDesc = obj.optString("description").ifBlank {
                "CloudStream declarative catalog & safe HTTP/Regex extractors (no DEX bytecode)"
            }
            val plugins = mutableListOf<CloudStreamPluginEntry>()
            val pluginLists = obj.optJSONArray("pluginLists")
            if (pluginLists != null) {
                for (i in 0 until minOf(pluginLists.length(), 4)) {
                    val listUrl = pluginLists.optString(i).trim()
                    if (listUrl.startsWith("http", true)) {
                        runCatching {
                            if (directRequestsAllowed) {
                                val listBody = fetchText(listUrl).trim()
                                val arr = if (listBody.startsWith("[")) JSONArray(listBody) else JSONObject(listBody).optJSONArray("plugins") ?: JSONArray()
                                plugins += extractCloudStreamPlugins(arr)
                            }
                        }
                    }
                }
            }
            obj.optJSONArray("plugins")?.let { plugins += extractCloudStreamPlugins(it) }
            val extractor = parseExtractorSpec(obj.optJSONObject("extractor") ?: obj)
            return InstalledExtension(
                id = "cs_${sourceUrl.hashCode().toUInt()}",
                name = repoName,
                version = obj.optString("manifestVersion").ifBlank { obj.optString("version", "1.0") },
                kind = ExtensionKind.CLOUDSTREAM,
                sourceUrl = sourceUrl,
                description = repoDesc,
                isEnabled = true,
                isBuiltIn = false,
                catalogs = emptyList(),
                resources = setOf("stream"),
                cloudStreamPlugins = plugins,
                extractor = extractor
            )
        }

        if (preferredKind == ExtensionKind.NUVIO ||
            obj.optString("type").equals("nuvio", ignoreCase = true) ||
            obj.has("providers") ||
            obj.has("streamEndpoint")
        ) {
            val id = obj.optString("id").ifBlank { "nuvio_${sourceUrl.hashCode().toUInt()}" }
            val name = obj.optString("name").ifBlank { "Nuvio Provider" }
            val version = obj.optString("version").ifBlank { "1.0.0" }
            val desc = obj.optString("description").ifBlank { "Nuvio multi-provider streaming extension" }
            val catalogs = parseStremioCatalogs(obj.optJSONArray("catalogs"))
            val extractor = parseExtractorSpec(obj)
            val streamEndpoint = extractor?.streamEndpointTemplate
                ?: obj.optJSONArray("providers")?.optJSONObject(0)?.optString("streamEndpoint")?.takeIf { it.isNotBlank() }
            return InstalledExtension(
                id = id,
                name = name,
                version = version,
                kind = ExtensionKind.NUVIO,
                sourceUrl = sourceUrl,
                description = desc,
                isEnabled = true,
                isBuiltIn = false,
                catalogs = catalogs,
                resources = parseStremioResources(obj.optJSONArray("resources")) + "stream",
                extractor = DeclarativeExtractorSpec(
                    streamEndpointTemplate = streamEndpoint ?: "${deriveBaseUrl(sourceUrl)}/stream/{type}/{id}.json",
                    searchEndpointTemplate = extractor?.searchEndpointTemplate,
                    regexPattern = extractor?.regexPattern,
                    headers = extractor?.headers.orEmpty()
                )
            )
        }

        val id = obj.optString("id").trim()
        val name = obj.optString("name").trim()
        val version = obj.optString("version").trim().ifBlank { "1.0.0" }
        require(id.isNotBlank() && name.isNotBlank()) {
            "Invalid extension JSON: missing id or name."
        }
        val resources = parseStremioResources(obj.optJSONArray("resources"))
        val catalogs = parseStremioCatalogs(obj.optJSONArray("catalogs"))
        return InstalledExtension(
            id = id,
            name = name,
            version = version,
            kind = preferredKind ?: ExtensionKind.STREMIO,
            sourceUrl = sourceUrl,
            description = obj.optString("description").takeUnless { it == "null" }.orEmpty(),
            isEnabled = true,
            isBuiltIn = id == CINEMETA_EXTENSION_ID,
            catalogs = catalogs,
            resources = resources
        )
    }

    suspend fun fetchCatalog(
        extension: InstalledExtension,
        type: String,
        catalogId: String,
        searchQuery: String? = null,
        directRequestsAllowed: Boolean = true
    ): List<MediaTitleItem> = withContext(Dispatchers.IO) {
        if (!directRequestsAllowed) {
            throw IOException("Direct extension requests are blocked in Tor Paranoid Mode.")
        }
        val base = deriveBaseUrl(extension.sourceUrl)
        val trimmedSearch = searchQuery?.trim()?.takeIf { it.isNotEmpty() }
        val url = if (trimmedSearch != null) {
            val enc = URLEncoder.encode(trimmedSearch, "UTF-8").replace("+", "%20")
            "$base/catalog/$type/$catalogId/search=$enc.json"
        } else {
            "$base/catalog/$type/$catalogId.json"
        }
        val json = fetchText(url)
        val metas = JSONObject(json).optJSONArray("metas") ?: return@withContext emptyList()
        buildList {
            for (i in 0 until minOf(metas.length(), 100)) {
                metas.optJSONObject(i)?.let { parseMetaItem(it, extension.name) }?.let(::add)
            }
        }
    }

    suspend fun fetchMetaDetail(
        extension: InstalledExtension,
        type: String,
        id: String,
        directRequestsAllowed: Boolean = true
    ): MediaTitleDetail = withContext(Dispatchers.IO) {
        if (!directRequestsAllowed) {
            throw IOException("Direct extension requests are blocked in Tor Paranoid Mode.")
        }
        val base = deriveBaseUrl(extension.sourceUrl)
        val encodedId = URLEncoder.encode(id, "UTF-8").replace("+", "%20")
        val json = fetchText("$base/meta/$type/$encodedId.json")
        val root = JSONObject(json)
        val metaObj = root.optJSONObject("meta") ?: root
        val item = parseMetaItem(metaObj, extension.name)
            ?: throw IOException("Extension returned invalid metadata.")

        val videos = metaObj.optJSONArray("videos") ?: JSONArray()
        val episodes = buildList {
            for (i in 0 until videos.length()) {
                val v = videos.optJSONObject(i) ?: continue
                val vidId = v.optString("id").ifBlank { "$id:${v.optInt("season", 1)}:${v.optInt("episode", i + 1)}" }
                val season = v.optInt("season", 1)
                val episodeNum = when {
                    v.has("episode") -> v.optInt("episode", i + 1)
                    v.has("number") -> v.optInt("number", i + 1)
                    else -> i + 1
                }
                add(
                    EpisodeItem(
                        id = vidId,
                        season = season,
                        episode = episodeNum,
                        title = v.optString("title").ifBlank { v.optString("name", "Episode $episodeNum") },
                        overview = v.optString("overview").ifBlank { v.optString("description") },
                        thumbnail = v.optString("thumbnail").takeIf { it.startsWith("http", true) },
                        released = v.optString("released").take(10).takeIf { it.isNotBlank() }
                    )
                )
            }
        }.sortedWith(compareBy<EpisodeItem> { it.season }.thenBy { it.episode })

        val castJson = metaObj.optJSONArray("cast") ?: JSONArray()
        val cast = (0 until minOf(castJson.length(), 10)).mapNotNull {
            castJson.optString(it).takeIf { s -> s.isNotBlank() }
        }
        val runtime = metaObj.optString("runtime").takeIf { it.isNotBlank() && it != "null" }

        MediaTitleDetail(
            item = item,
            episodes = episodes,
            cast = cast,
            runtime = runtime
        )
    }

    suspend fun fetchStreamsFromExtensions(
        extensions: List<InstalledExtension>,
        type: String,
        streamId: String,
        titleQuery: String,
        season: Int? = null,
        episode: Int? = null,
        directRequestsAllowed: Boolean = true
    ): List<PlayableStreamSource> = withContext(Dispatchers.IO) {
        if (!directRequestsAllowed) {
            throw IOException("Direct extension requests are blocked in Tor Paranoid Mode.")
        }
        val collected = mutableListOf<PlayableStreamSource>()
        for (ext in extensions) {
            if (!ext.isEnabled || ext.id == CINEMETA_EXTENSION_ID) continue
            val streams = runCatching {
                when (ext.kind) {
                    ExtensionKind.STREMIO -> fetchStremioStreams(ext, type, streamId)
                    ExtensionKind.NUVIO -> fetchNuvioStreams(ext, type, streamId, titleQuery, season, episode)
                    ExtensionKind.CLOUDSTREAM -> fetchCloudStreamDeclarativeStreams(ext, type, streamId, titleQuery, season, episode)
                }
            }.getOrDefault(emptyList())
            collected += streams
        }
        collected
    }

    private fun fetchStremioStreams(
        ext: InstalledExtension,
        type: String,
        streamId: String
    ): List<PlayableStreamSource> {
        if (!ext.resources.contains("stream") && ext.resources.isNotEmpty()) return emptyList()
        val base = deriveBaseUrl(ext.sourceUrl)
        val encodedId = URLEncoder.encode(streamId, "UTF-8").replace("+", "%20").replace("%3A", ":")
        val json = fetchText("$base/stream/$type/$encodedId.json")
        return parseStandardStreamsJson(json, ext)
    }

    private fun fetchNuvioStreams(
        ext: InstalledExtension,
        type: String,
        streamId: String,
        titleQuery: String,
        season: Int?,
        episode: Int?
    ): List<PlayableStreamSource> {
        val template = ext.extractor?.streamEndpointTemplate
            ?: "${deriveBaseUrl(ext.sourceUrl)}/stream/{type}/{id}.json"
        val url = applyTemplate(template, type, streamId, titleQuery, season, episode)
        val body = fetchText(url, ext.extractor?.headers.orEmpty())
        val trimmed = body.trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return parseStandardStreamsJson(trimmed, ext)
        }
        return extractMediaUrlsViaRegex(trimmed, ext, ext.extractor?.regexPattern, ext.extractor?.headers.orEmpty())
    }

    private fun fetchCloudStreamDeclarativeStreams(
        ext: InstalledExtension,
        type: String,
        streamId: String,
        titleQuery: String,
        season: Int?,
        episode: Int?
    ): List<PlayableStreamSource> {
        val results = mutableListOf<PlayableStreamSource>()
        val template = ext.extractor?.streamEndpointTemplate
        if (!template.isNullOrBlank()) {
            val url = applyTemplate(template, type, streamId, titleQuery, season, episode)
            val body = fetchText(url, ext.extractor.headers)
            val trimmed = body.trim()
            results += if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                parseStandardStreamsJson(trimmed, ext)
            } else {
                extractMediaUrlsViaRegex(trimmed, ext, ext.extractor.regexPattern, ext.extractor.headers)
            }
        }
        ext.cloudStreamPlugins.forEach { plugin ->
            val pTemplate = plugin.streamEndpointTemplate ?: return@forEach
            runCatching {
                val url = applyTemplate(pTemplate, type, streamId, titleQuery, season, episode)
                val body = fetchText(url, ext.extractor?.headers.orEmpty())
                val trimmed = body.trim()
                results += if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    parseStandardStreamsJson(trimmed, ext, labelOverride = plugin.name)
                } else {
                    extractMediaUrlsViaRegex(trimmed, ext, plugin.regexExtractor, ext.extractor?.headers.orEmpty(), plugin.name)
                }
            }
        }
        return results
    }

    internal fun parseStandardStreamsJson(
        json: String,
        ext: InstalledExtension,
        labelOverride: String? = null
    ): List<PlayableStreamSource> {
        val arr = if (json.trim().startsWith("[")) {
            JSONArray(json)
        } else {
            val root = JSONObject(json)
            root.optJSONArray("streams")
                ?: root.optJSONArray("sources")
                ?: root.optJSONArray("links")
                ?: JSONArray()
        }
        return buildList {
            for (i in 0 until minOf(arr.length(), 60)) {
                val obj = arr.optJSONObject(i) ?: continue
                val streamUrl = obj.optString("url").takeIf { it.isNotBlank() && it != "null" }
                    ?: obj.optString("file").takeIf { it.isNotBlank() && it != "null" }
                val infoHash = obj.optString("infoHash").takeIf { it.isNotBlank() && it != "null" }
                if (streamUrl == null && infoHash == null) continue

                val name = obj.optString("name").ifBlank { obj.optString("quality", ext.name) }
                val desc = obj.optString("title").ifBlank {
                    obj.optString("description").ifBlank { streamUrl ?: "InfoHash: $infoHash" }
                }
                val quality = obj.optString("quality").takeIf { it.isNotBlank() && it != "null" }
                    ?: Regex("(2160p|4K|1080p|720p|480p)", RegexOption.IGNORE_CASE).find("$name $desc")?.value
                val headersMap = mutableMapOf<String, String>()
                obj.optJSONObject("behaviorHints")
                    ?.optJSONObject("proxyHeaders")
                    ?.optJSONObject("request")
                    ?.let { hdrObj ->
                        hdrObj.keys().forEach { k ->
                            headersMap[k] = hdrObj.optString(k)
                        }
                    }
                obj.optJSONObject("headers")?.let { hdrObj ->
                    hdrObj.keys().forEach { k ->
                        headersMap[k] = hdrObj.optString(k)
                    }
                }
                add(
                    PlayableStreamSource(
                        id = "${ext.id}_$i",
                        title = name.take(120),
                        subtitle = desc.take(240),
                        addonName = labelOverride ?: ext.name,
                        addonKind = ext.kind,
                        url = streamUrl,
                        infoHash = infoHash,
                        fileIdx = if (obj.has("fileIdx")) obj.optInt("fileIdx") else null,
                        quality = quality,
                        headers = headersMap
                    )
                )
            }
        }
    }

    private fun extractMediaUrlsViaRegex(
        body: String,
        ext: InstalledExtension,
        customRegex: String?,
        headers: Map<String, String>,
        labelOverride: String? = null
    ): List<PlayableStreamSource> {
        val pattern = customRegex?.takeIf { it.isNotBlank() }?.let { Regex(it) }
            ?: DEFAULT_MEDIA_URL_REGEX
        val matches = pattern.findAll(body).map { match ->
            if (match.groupValues.size > 1) match.groupValues[1] else match.value
        }.distinct().take(25).toList()
        return matches.mapIndexed { idx, mediaUrl ->
            val cleanUrl = mediaUrl.trim().trim('"', '\'', '\\')
            val extType = when {
                cleanUrl.contains(".m3u8", true) -> "HLS"
                cleanUrl.contains(".mkv", true) -> "MKV"
                else -> "MP4"
            }
            PlayableStreamSource(
                id = "${ext.id}_rx_$idx",
                title = "${labelOverride ?: ext.name} • $extType Stream",
                subtitle = cleanUrl,
                addonName = labelOverride ?: ext.name,
                addonKind = ext.kind,
                url = cleanUrl,
                infoHash = null,
                quality = Regex("(2160p|1080p|720p|480p)", RegexOption.IGNORE_CASE).find(cleanUrl)?.value,
                headers = headers
            )
        }
    }

    private fun parseCloudStreamPluginsArray(
        sourceUrl: String,
        repoName: String,
        arr: JSONArray
    ): InstalledExtension {
        val plugins = extractCloudStreamPlugins(arr)
        return InstalledExtension(
            id = "cs_${sourceUrl.hashCode().toUInt()}",
            name = repoName,
            version = "1.0",
            kind = ExtensionKind.CLOUDSTREAM,
            sourceUrl = sourceUrl,
            description = "${plugins.size} CloudStream plugins indexed (declarative HTTP/Regex extractors)",
            isEnabled = true,
            isBuiltIn = false,
            catalogs = emptyList(),
            resources = setOf("stream"),
            cloudStreamPlugins = plugins
        )
    }

    private fun extractCloudStreamPlugins(arr: JSONArray): List<CloudStreamPluginEntry> {
        return buildList {
            for (i in 0 until minOf(arr.length(), 100)) {
                val obj = arr.optJSONObject(i) ?: continue
                val name = obj.optString("name").ifBlank { obj.optString("internalName") }
                if (name.isBlank()) continue
                val tvArr = obj.optJSONArray("tvTypes") ?: JSONArray()
                val tvTypes = (0 until tvArr.length()).mapNotNull { tvArr.optString(it).takeIf { s -> s.isNotBlank() } }
                val streamTemplate = obj.optString("streamEndpoint").takeIf { it.startsWith("http", true) }
                val regex = obj.optString("regexPattern").takeIf { it.isNotBlank() && it != "null" }
                add(
                    CloudStreamPluginEntry(
                        name = name,
                        internalName = obj.optString("internalName").ifBlank { name },
                        description = obj.optString("description").takeUnless { it == "null" }.orEmpty(),
                        tvTypes = tvTypes,
                        language = obj.optString("language").ifBlank { "en" },
                        streamEndpointTemplate = streamTemplate,
                        regexExtractor = regex
                    )
                )
            }
        }
    }

    private fun parseExtractorSpec(obj: JSONObject?): DeclarativeExtractorSpec? {
        if (obj == null) return null
        val streamEp = obj.optString("streamEndpoint").takeIf { it.isNotBlank() && it != "null" }
        val searchEp = obj.optString("searchEndpoint").takeIf { it.isNotBlank() && it != "null" }
        val regex = obj.optString("regexPattern").takeIf { it.isNotBlank() && it != "null" }
        val headers = mutableMapOf<String, String>()
        obj.optJSONObject("headers")?.let { hdr ->
            hdr.keys().forEach { k -> headers[k] = hdr.optString(k) }
        }
        if (streamEp == null && searchEp == null && regex == null && headers.isEmpty()) return null
        return DeclarativeExtractorSpec(streamEp, searchEp, regex, headers)
    }

    private fun parseStremioResources(arr: JSONArray?): Set<String> {
        if (arr == null) return emptySet()
        return buildSet {
            for (i in 0 until arr.length()) {
                when (val entry = arr.opt(i)) {
                    is String -> add(entry)
                    is JSONObject -> entry.optString("name").takeIf { it.isNotBlank() }?.let(::add)
                }
            }
        }
    }

    private fun parseStremioCatalogs(arr: JSONArray?): List<ExtensionCatalogDef> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until minOf(arr.length(), 40)) {
                val obj = arr.optJSONObject(i) ?: continue
                val type = obj.optString("type").trim()
                val id = obj.optString("id").trim()
                if (type.isBlank() || id.isBlank()) continue
                val name = obj.optString("name").ifBlank { "$type / $id" }
                val extra = obj.optJSONArray("extra") ?: JSONArray()
                val supportsSearch = (0 until extra.length()).any {
                    extra.optJSONObject(it)?.optString("name") == "search"
                }
                add(ExtensionCatalogDef(type = type, id = id, name = name, supportsSearch = supportsSearch))
            }
        }
    }

    private fun parseMetaItem(obj: JSONObject, addonSource: String): MediaTitleItem? {
        val id = obj.optString("id").trim()
        val type = obj.optString("type").trim().ifBlank { "movie" }
        val title = obj.optString("name").trim().ifBlank { obj.optString("title").trim() }
        if (id.isBlank() || title.isBlank()) return null
        val genresArr = obj.optJSONArray("genres") ?: JSONArray()
        val genres = (0 until minOf(genresArr.length(), 5)).mapNotNull {
            genresArr.optString(it).takeIf { g -> g.isNotBlank() }
        }
        val year = obj.optString("year").takeIf { it.matches(Regex("[0-9]{4}")) }
            ?: obj.optString("releaseInfo").take(4).takeIf { it.matches(Regex("[0-9]{4}")) }
        val rating = obj.optString("imdbRating").takeIf { it.isNotBlank() && it != "null" }
        return MediaTitleItem(
            id = id,
            type = type,
            title = title,
            posterUrl = obj.optString("poster").takeIf { it.startsWith("http", true) },
            backgroundUrl = obj.optString("background").takeIf { it.startsWith("http", true) },
            year = year,
            rating = rating,
            description = obj.optString("description").takeUnless { it == "null" }.orEmpty(),
            genres = genres,
            addonSource = addonSource
        )
    }

    private fun applyTemplate(
        template: String,
        type: String,
        id: String,
        titleQuery: String,
        season: Int?,
        episode: Int?
    ): String {
        val encId = URLEncoder.encode(id, "UTF-8").replace("+", "%20")
        val encQuery = URLEncoder.encode(titleQuery, "UTF-8").replace("+", "%20")
        return template
            .replace("{type}", type)
            .replace("{id}", encId)
            .replace("{imdb}", encId)
            .replace("{query}", encQuery)
            .replace("{title}", encQuery)
            .replace("{season}", (season ?: 1).toString())
            .replace("{episode}", (episode ?: 1).toString())
    }

    private fun fetchText(url: String, headers: Map<String, String> = emptyMap()): String {
        val reqBuilder = Request.Builder()
            .url(url)
            .header("Accept", "application/json, text/plain, */*")
            .header("User-Agent", "AetherMesh-Media/1.0")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("HTTP ${resp.code} from ${resp.request.url.host}")
            }
            val body = resp.body?.string() ?: throw IOException("Empty response body")
            if (body.length > 4_000_000) throw IOException("Extension response too large")
            return body
        }
    }

    companion object {
        const val CINEMETA_EXTENSION_ID = "com.linvo.cinemeta"
        const val CINEMETA_MANIFEST_URL = "https://v3-cinemeta.strem.io/manifest.json"
        private val DEFAULT_MEDIA_URL_REGEX = Regex("""https?://[^\s"'<>]+\.(?:m3u8|mp4|mkv)(?:\?[^\s"'<>]*)?""", RegexOption.IGNORE_CASE)

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(true)
            .followSslRedirects(true)
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .build()

        fun normalizeExtensionUrl(raw: String): String {
            val trimmed = raw.trim()
            val httpUrl = when {
                trimmed.startsWith("stremio://", true) -> "https://" + trimmed.removePrefix("stremio://")
                trimmed.startsWith("nuvio://", true) -> "https://" + trimmed.removePrefix("nuvio://")
                trimmed.startsWith("cloudstream://", true) -> "https://" + trimmed.removePrefix("cloudstream://")
                else -> trimmed
            }
            require(httpUrl.startsWith("https://", true) || httpUrl.startsWith("http://", true)) {
                "Extension URL must start with https://, http://, stremio://, nuvio://, or cloudstream://"
            }
            return httpUrl
        }

        fun deriveBaseUrl(manifestOrRepoUrl: String): String {
            val noQuery = manifestOrRepoUrl.substringBefore("?").trimEnd('/')
            return when {
                noQuery.endsWith("/manifest.json", true) -> noQuery.removeSuffix("/manifest.json")
                noQuery.endsWith("/repo.json", true) -> noQuery.removeSuffix("/repo.json")
                noQuery.endsWith("/plugins.json", true) -> noQuery.removeSuffix("/plugins.json")
                else -> noQuery
            }
        }

        fun builtInCinemeta(): InstalledExtension = InstalledExtension(
            id = CINEMETA_EXTENSION_ID,
            name = "Cinemeta",
            version = "3.0.13",
            kind = ExtensionKind.STREMIO,
            sourceUrl = CINEMETA_MANIFEST_URL,
            description = "Official Stremio Cinemeta catalog for Movies & TV Series (No TMDB API key required).",
            isEnabled = true,
            isBuiltIn = true,
            catalogs = listOf(
                ExtensionCatalogDef("movie", "top", "Popular Movies", supportsSearch = true),
                ExtensionCatalogDef("movie", "year", "New Movies", supportsSearch = true),
                ExtensionCatalogDef("movie", "imdbRating", "Top Rated Movies", supportsSearch = true),
                ExtensionCatalogDef("series", "top", "Popular Series", supportsSearch = true),
                ExtensionCatalogDef("series", "year", "New Series", supportsSearch = true),
                ExtensionCatalogDef("series", "imdbRating", "Top Rated Series", supportsSearch = true)
            ),
            resources = setOf("catalog", "meta")
        )
    }
}
