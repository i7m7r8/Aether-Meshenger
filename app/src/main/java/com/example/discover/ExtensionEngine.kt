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
    val searchEndpointTemplate: String? = null,
    val regexExtractor: String? = null,
    val isEnabled: Boolean = true
)

data class NuvioProviderEntry(
    val id: String,
    val name: String,
    val description: String = "",
    val version: String = "1.0.0",
    val manifestUrl: String? = null,
    val streamEndpointTemplate: String? = null,
    val searchEndpointTemplate: String? = null,
    val regexPattern: String? = null,
    val supportedTypes: List<String> = listOf("movie", "series"),
    val isEnabled: Boolean = true,
    val headers: Map<String, String> = emptyMap()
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
    val nuvioProviders: List<NuvioProviderEntry> = emptyList(),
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

data class CloudStreamSearchResult(
    val id: String,
    val title: String,
    val posterUrl: String? = null,
    val type: String = "movie",
    val year: String? = null,
    val rating: String? = null,
    val description: String = "",
    val pluginName: String,
    val extensionId: String,
    val directMediaUrl: String? = null,
    val streamEndpoint: String? = null,
    val headers: Map<String, String> = emptyMap()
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
    val headers: Map<String, String> = emptyMap(),
    val sources: List<String> = emptyList()
) {
    val isDirectPlayable: Boolean
        get() = !url.isNullOrBlank() && (
            url.startsWith("http://", true) ||
                url.startsWith("https://", true) ||
                url.startsWith("file://", true) ||
                url.startsWith("content://", true)
            )

    val isTorrentStream: Boolean
        get() = !infoHash.isNullOrBlank() || url?.startsWith("magnet:", true) == true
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
        val baseUrl = deriveBaseUrl(sourceUrl)

        // Top-level JSON array: could be either a Nuvio provider bundle OR CloudStream plugins list
        if (trimmed.startsWith("[")) {
            val arr = JSONArray(trimmed)
            val looksNuvio = preferredKind == ExtensionKind.NUVIO || detectNuvioArray(arr)
            if (looksNuvio) {
                val expanded = expandNuvioProviderArray(arr, baseUrl, directRequestsAllowed)
                return InstalledExtension(
                    id = "nuvio_bundle_${sourceUrl.hashCode().toUInt()}",
                    name = deriveBundleNameFromUrl(sourceUrl, "Nuvio Provider Bundle"),
                    version = "1.0.0",
                    kind = ExtensionKind.NUVIO,
                    sourceUrl = sourceUrl,
                    description = "${expanded.size} Nuvio sub-plugins installed & ready",
                    isEnabled = true,
                    isBuiltIn = false,
                    resources = setOf("stream"),
                    nuvioProviders = expanded
                )
            }
            return parseCloudStreamPluginsArray(sourceUrl, deriveBundleNameFromUrl(sourceUrl, "CloudStream Plugin List"), arr)
        }

        val obj = JSONObject(trimmed)

        // CloudStream Repo JSON
        if (obj.has("pluginLists") || (preferredKind == ExtensionKind.CLOUDSTREAM && (obj.has("plugins") || obj.has("extractors")))) {
            val repoName = obj.optString("name").ifBlank { "CloudStream Repository" }
            val repoDesc = obj.optString("description").ifBlank {
                "CloudStream declarative catalog & safe HTTP/Regex extractors (no DEX bytecode)"
            }
            val plugins = mutableListOf<CloudStreamPluginEntry>()
            val pluginLists = obj.optJSONArray("pluginLists")
            if (pluginLists != null) {
                for (i in 0 until minOf(pluginLists.length(), 6)) {
                    val rawListUrl = pluginLists.optString(i).trim()
                    val listUrl = resolveRelativeUrl(baseUrl, rawListUrl)
                    if (listUrl.startsWith("http", true)) {
                        runCatching {
                            if (directRequestsAllowed) {
                                val listBody = fetchText(listUrl).trim()
                                val arr = if (listBody.startsWith("[")) {
                                    JSONArray(listBody)
                                } else {
                                    val subObj = JSONObject(listBody)
                                    subObj.optJSONArray("plugins")
                                        ?: subObj.optJSONArray("providers")
                                        ?: JSONArray()
                                }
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
                description = if (plugins.isNotEmpty()) "${plugins.size} CloudStream plugins • $repoDesc" else repoDesc,
                isEnabled = true,
                isBuiltIn = false,
                catalogs = emptyList(),
                resources = setOf("stream"),
                cloudStreamPlugins = plugins,
                extractor = extractor
            )
        }

        // Nuvio Bundle / Provider Manifest (supports providers[], plugins[], addons[], extensions[], or single Nuvio manifest)
        val bundleArr = obj.optJSONArray("providers")
            ?: obj.optJSONArray("addons")
            ?: obj.optJSONArray("extensions")
            ?: if (preferredKind == ExtensionKind.NUVIO) obj.optJSONArray("plugins") else null

        if (preferredKind == ExtensionKind.NUVIO ||
            obj.optString("type").equals("nuvio", ignoreCase = true) ||
            bundleArr != null ||
            obj.has("streamEndpoint")
        ) {
            val id = obj.optString("id").ifBlank { "nuvio_${sourceUrl.hashCode().toUInt()}" }
            val name = obj.optString("name").ifBlank { deriveBundleNameFromUrl(sourceUrl, "Nuvio Bundle") }
            val version = obj.optString("version").ifBlank { "1.0.0" }
            val extractor = parseExtractorSpec(obj)

            val subProviders = if (bundleArr != null && bundleArr.length() > 0) {
                expandNuvioProviderArray(bundleArr, baseUrl, directRequestsAllowed)
            } else {
                listOf(
                    NuvioProviderEntry(
                        id = "${id}_primary",
                        name = name,
                        description = obj.optString("description").ifBlank { "Nuvio streaming provider" },
                        version = version,
                        manifestUrl = sourceUrl,
                        streamEndpointTemplate = extractor?.streamEndpointTemplate
                            ?: "$baseUrl/stream/{type}/{id}.json",
                        searchEndpointTemplate = extractor?.searchEndpointTemplate,
                        regexPattern = extractor?.regexPattern,
                        supportedTypes = listOf("movie", "series"),
                        isEnabled = true,
                        headers = extractor?.headers.orEmpty()
                    )
                )
            }

            val desc = obj.optString("description").ifBlank {
                if (subProviders.size > 1) {
                    "Bundle with ${subProviders.size} Nuvio sub-plugins ready"
                } else {
                    "Nuvio streaming extension"
                }
            }

            return InstalledExtension(
                id = id,
                name = name,
                version = version,
                kind = ExtensionKind.NUVIO,
                sourceUrl = sourceUrl,
                description = desc,
                isEnabled = true,
                isBuiltIn = false,
                catalogs = parseStremioCatalogs(obj.optJSONArray("catalogs")),
                resources = parseStremioResources(obj.optJSONArray("resources")) + "stream",
                nuvioProviders = subProviders,
                extractor = extractor ?: DeclarativeExtractorSpec(
                    streamEndpointTemplate = subProviders.firstOrNull()?.streamEndpointTemplate
                        ?: "$baseUrl/stream/{type}/{id}.json"
                )
            )
        }

        // Standard Stremio Addon Manifest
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

    private fun detectNuvioArray(arr: JSONArray): Boolean {
        val first = arr.optJSONObject(0) ?: return false
        return first.has("formats") ||
            first.has("filename") ||
            first.has("manifestUrl") ||
            first.has("providers") ||
            first.optString("type").equals("nuvio", ignoreCase = true) ||
            first.optString("url").endsWith(".js", ignoreCase = true) ||
            first.optString("url").endsWith("manifest.json", ignoreCase = true)
    }

    private fun expandNuvioProviderArray(
        arr: JSONArray,
        bundleBaseUrl: String,
        directRequestsAllowed: Boolean
    ): List<NuvioProviderEntry> {
        val out = mutableListOf<NuvioProviderEntry>()
        for (i in 0 until minOf(arr.length(), 40)) {
            val item = arr.optJSONObject(i) ?: continue
            val rawName = item.optString("name").ifBlank {
                item.optString("title").ifBlank { item.optString("id").ifBlank { "Sub-Provider ${i + 1}" } }
            }
            val rawId = item.optString("id").ifBlank {
                rawName.lowercase().replace(Regex("[^a-z0-9]+"), "_") + "_$i"
            }
            val rawManifestOrUrl = item.optString("manifestUrl")
                .ifBlank { item.optString("manifest") }
                .ifBlank { item.optString("url") }
                .ifBlank { item.optString("filename") }
                .trim()
            val resolvedUrl = rawManifestOrUrl.takeIf { it.isNotBlank() }?.let { resolveRelativeUrl(bundleBaseUrl, it) }

            val directSpec = parseExtractorSpec(item)
            var streamEp = directSpec?.streamEndpointTemplate
                ?: item.optString("apiUrl").takeIf { it.startsWith("http", true) }
                ?: item.optString("endpoint").takeIf { it.startsWith("http", true) }
            var searchEp = directSpec?.searchEndpointTemplate
            var regex = directSpec?.regexPattern
            var headers = directSpec?.headers.orEmpty()
            var subDesc = item.optString("description").takeUnless { it == "null" }.orEmpty()
            var subVersion = item.optString("version").ifBlank { "1.0.0" }

            val formatsArr = item.optJSONArray("formats") ?: item.optJSONArray("supportedTypes") ?: item.optJSONArray("types")
            val supportedTypes = if (formatsArr != null && formatsArr.length() > 0) {
                (0 until formatsArr.length()).mapNotNull { formatsArr.optString(it).takeIf { s -> s.isNotBlank() } }
            } else {
                listOf("movie", "series")
            }

            // If sub-plugin points to a JSON manifest (Stremio/Nuvio sub-manifest), fetch & resolve its endpoints!
            if (directRequestsAllowed && resolvedUrl != null && i < 16 &&
                (resolvedUrl.endsWith(".json", true) || resolvedUrl.contains("/manifest", true))
            ) {
                runCatching {
                    val subBody = fetchText(resolvedUrl).trim()
                    if (subBody.startsWith("{")) {
                        val subObj = JSONObject(subBody)
                        val subSpec = parseExtractorSpec(subObj)
                        val subBase = deriveBaseUrl(resolvedUrl)
                        streamEp = subSpec?.streamEndpointTemplate
                            ?: "$subBase/stream/{type}/{id}.json"
                        searchEp = subSpec?.searchEndpointTemplate ?: searchEp
                        regex = subSpec?.regexPattern ?: regex
                        if (subSpec != null && subSpec.headers.isNotEmpty()) headers = subSpec.headers
                        if (subDesc.isBlank()) subDesc = subObj.optString("description").takeUnless { it == "null" }.orEmpty()
                        subVersion = subObj.optString("version").ifBlank { subVersion }
                    }
                }
            } else if (streamEp == null && resolvedUrl != null) {
                // If sub-plugin references a base URL or .js path in repo, check companion manifest or derive Stremio stream endpoint if HTTP base
                val childBase = deriveBaseUrl(resolvedUrl)
                if (resolvedUrl.endsWith(".js", true) && !resolvedUrl.contains("raw.githubusercontent.com", true)) {
                    streamEp = "$childBase/stream/{type}/{id}.json"
                } else if (!resolvedUrl.endsWith(".js", true)) {
                    streamEp = "$childBase/stream/{type}/{id}.json"
                }
                if (subDesc.isBlank() && resolvedUrl.endsWith(".js", true)) {
                    subDesc = "Nuvio bundle sub-plugin ($resolvedUrl)"
                }
            }

            out += NuvioProviderEntry(
                id = rawId,
                name = rawName,
                description = subDesc.ifBlank { "Nuvio sub-plugin (${supportedTypes.joinToString(", ")})" },
                version = subVersion,
                manifestUrl = resolvedUrl,
                streamEndpointTemplate = streamEp,
                searchEndpointTemplate = searchEp,
                regexPattern = regex,
                supportedTypes = supportedTypes,
                isEnabled = item.optBoolean("enabled", true),
                headers = headers
            )
        }
        return out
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

    suspend fun searchCloudStreamUniversal(
        extensions: List<InstalledExtension>,
        query: String,
        directRequestsAllowed: Boolean = true
    ): List<CloudStreamSearchResult> = withContext(Dispatchers.IO) {
        if (!directRequestsAllowed) {
            throw IOException("Direct CloudStream searches are blocked in Tor Paranoid Mode.")
        }
        val cleanQuery = query.trim()
        if (cleanQuery.isBlank()) return@withContext emptyList()
        val encQuery = URLEncoder.encode(cleanQuery, "UTF-8").replace("+", "%20")
        val csExtensions = extensions.filter { it.isEnabled && it.kind == ExtensionKind.CLOUDSTREAM }
        val results = mutableListOf<CloudStreamSearchResult>()

        for (ext in csExtensions) {
            val headers = ext.extractor?.headers.orEmpty()
            val base = deriveBaseUrl(ext.sourceUrl)

            // 1. Extension-level searchEndpoint
            ext.extractor?.searchEndpointTemplate?.let { tmpl ->
                runCatching {
                    val url = applyTemplate(tmpl, "movie", encQuery, cleanQuery, null, null)
                    val body = fetchText(url, headers)
                    results += parseCloudStreamSearchPayload(body, ext.id, ext.name, headers, ext.extractor.streamEndpointTemplate)
                }
            }

            // 2. Per-plugin searchEndpoint or streamEndpoint query across enabled sub-plugins
            for (plugin in ext.cloudStreamPlugins.filter { it.isEnabled }) {
                val searchTmpl = plugin.searchEndpointTemplate
                if (!searchTmpl.isNullOrBlank()) {
                    runCatching {
                        val url = applyTemplate(searchTmpl, "movie", encQuery, cleanQuery, null, null)
                        val body = fetchText(url, headers)
                        results += parseCloudStreamSearchPayload(
                            body = body,
                            extensionId = ext.id,
                            pluginName = plugin.name,
                            headers = headers,
                            fallbackStreamEndpoint = plugin.streamEndpointTemplate
                        )
                    }
                } else if (plugin.name.contains(cleanQuery, ignoreCase = true) ||
                    plugin.description.contains(cleanQuery, ignoreCase = true) ||
                    plugin.tvTypes.any { it.contains(cleanQuery, ignoreCase = true) }
                ) {
                    // If plugin is an index entry matching the search query, probe its streamEndpoint if declarative
                    val streamUrl = plugin.streamEndpointTemplate?.let {
                        applyTemplate(it, "movie", encQuery, cleanQuery, null, null)
                    }
                    results += CloudStreamSearchResult(
                        id = "${ext.id}:${plugin.internalName}:$encQuery",
                        title = "$cleanQuery (${plugin.name})",
                        type = if (plugin.tvTypes.any { it.contains("series", true) || it.contains("anime", true) }) "series" else "movie",
                        description = plugin.description.ifBlank { "CloudStream plugin • ${plugin.language.uppercase()}" },
                        pluginName = plugin.name,
                        extensionId = ext.id,
                        streamEndpoint = streamUrl,
                        headers = headers
                    )
                }
            }

            // 3. Stremio-style catalog search fallback if declared on CloudStream repo
            for (cat in ext.catalogs.filter { it.supportsSearch }.take(2)) {
                runCatching {
                    val body = fetchText("$base/catalog/${cat.type}/${cat.id}/search=$encQuery.json", headers)
                    results += parseCloudStreamSearchPayload(body, ext.id, ext.name, headers, ext.extractor?.streamEndpointTemplate)
                }
            }
        }
        results.distinctBy { "${it.extensionId}_${it.pluginName}_${it.id}_${it.title}" }
    }

    private fun parseCloudStreamSearchPayload(
        body: String,
        extensionId: String,
        pluginName: String,
        headers: Map<String, String>,
        fallbackStreamEndpoint: String?
    ): List<CloudStreamSearchResult> {
        val trimmed = body.trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            val arr = if (trimmed.startsWith("[")) {
                JSONArray(trimmed)
            } else {
                val root = JSONObject(trimmed)
                root.optJSONArray("results")
                    ?: root.optJSONArray("metas")
                    ?: root.optJSONArray("items")
                    ?: root.optJSONArray("data")
                    ?: JSONArray()
            }
            return buildList {
                for (i in 0 until minOf(arr.length(), 40)) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val title = obj.optString("title").ifBlank { obj.optString("name") }.trim()
                    if (title.isBlank()) continue
                    val id = obj.optString("id").ifBlank { obj.optString("url").ifBlank { "${pluginName}_$i" } }
                    val directUrl = obj.optString("url").takeIf {
                        it.contains(".mp4", true) || it.contains(".m3u8", true) || it.contains(".mkv", true)
                    }
                    add(
                        CloudStreamSearchResult(
                            id = id,
                            title = title,
                            posterUrl = obj.optString("poster").takeIf { it.startsWith("http", true) }
                                ?: obj.optString("posterUrl").takeIf { it.startsWith("http", true) },
                            type = obj.optString("type").ifBlank { "movie" },
                            year = obj.optString("year").takeIf { it.matches(Regex("[0-9]{4}")) },
                            rating = obj.optString("imdbRating").takeIf { it.isNotBlank() && it != "null" },
                            description = obj.optString("description").ifBlank { obj.optString("plot") }
                                .takeUnless { it == "null" }.orEmpty(),
                            pluginName = pluginName,
                            extensionId = extensionId,
                            directMediaUrl = directUrl,
                            streamEndpoint = obj.optString("streamEndpoint").takeIf { it.startsWith("http", true) }
                                ?: fallbackStreamEndpoint,
                            headers = headers
                        )
                    )
                }
            }
        }
        return DEFAULT_MEDIA_URL_REGEX.findAll(trimmed).take(15).mapIndexed { idx, match ->
            val mediaUrl = match.value
            CloudStreamSearchResult(
                id = "${pluginName}_rx_$idx",
                title = "$pluginName Stream #${idx + 1}",
                description = mediaUrl,
                pluginName = pluginName,
                extensionId = extensionId,
                directMediaUrl = mediaUrl,
                headers = headers
            )
        }.toList()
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
        collected.distinctBy { "${it.addonName}_${it.url ?: it.infoHash}_${it.title}" }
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
        val collected = mutableListOf<PlayableStreamSource>()
        val activeProviders = ext.nuvioProviders.filter { it.isEnabled }
        if (activeProviders.isNotEmpty()) {
            for (provider in activeProviders) {
                val template = provider.streamEndpointTemplate
                    ?: provider.manifestUrl?.takeIf { !it.endsWith(".js", true) }
                        ?.let { "${deriveBaseUrl(it)}/stream/{type}/{id}.json" }
                    ?: continue
                runCatching {
                    val url = applyTemplate(template, type, streamId, titleQuery, season, episode)
                    val body = fetchText(url, provider.headers)
                    val trimmed = body.trim()
                    collected += if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                        parseStandardStreamsJson(trimmed, ext, labelOverride = provider.name)
                    } else {
                        extractMediaUrlsViaRegex(trimmed, ext, provider.regexPattern, provider.headers, provider.name)
                    }
                }
            }
            if (collected.isNotEmpty()) return collected
        }

        val fallbackTemplate = ext.extractor?.streamEndpointTemplate
            ?: "${deriveBaseUrl(ext.sourceUrl)}/stream/{type}/{id}.json"
        val url = applyTemplate(fallbackTemplate, type, streamId, titleQuery, season, episode)
        val body = fetchText(url, ext.extractor?.headers.orEmpty())
        val trimmed = body.trim()
        return if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            parseStandardStreamsJson(trimmed, ext)
        } else {
            extractMediaUrlsViaRegex(trimmed, ext, ext.extractor?.regexPattern, ext.extractor?.headers.orEmpty())
        }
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
            runCatching {
                val url = applyTemplate(template, type, streamId, titleQuery, season, episode)
                val body = fetchText(url, ext.extractor.headers)
                val trimmed = body.trim()
                results += if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    parseStandardStreamsJson(trimmed, ext)
                } else {
                    extractMediaUrlsViaRegex(trimmed, ext, ext.extractor.regexPattern, ext.extractor.headers)
                }
            }
        }
        ext.cloudStreamPlugins.filter { it.isEnabled }.forEach { plugin ->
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

                val name = obj.optString("name").ifBlank { obj.optString("quality", labelOverride ?: ext.name) }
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
                val sourcesArr = obj.optJSONArray("sources") ?: JSONArray()
                val sourcesList = (0 until sourcesArr.length()).mapNotNull {
                    sourcesArr.optString(it).takeIf { s -> s.isNotBlank() }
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
                        headers = headersMap,
                        sources = sourcesList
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
                val searchTemplate = obj.optString("searchEndpoint").takeIf { it.startsWith("http", true) }
                val regex = obj.optString("regexPattern").takeIf { it.isNotBlank() && it != "null" }
                add(
                    CloudStreamPluginEntry(
                        name = name,
                        internalName = obj.optString("internalName").ifBlank { name },
                        description = obj.optString("description").takeUnless { it == "null" }.orEmpty(),
                        tvTypes = tvTypes,
                        language = obj.optString("language").ifBlank { "en" },
                        streamEndpointTemplate = streamTemplate,
                        searchEndpointTemplate = searchTemplate,
                        regexExtractor = regex,
                        isEnabled = obj.optBoolean("enabled", true)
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

    private fun resolveRelativeUrl(baseUrl: String, candidate: String): String {
        if (candidate.startsWith("http://", true) || candidate.startsWith("https://", true)) {
            return candidate
        }
        val cleanBase = baseUrl.trimEnd('/')
        val cleanRel = candidate.trimStart('/')
        return "$cleanBase/$cleanRel"
    }

    private fun deriveBundleNameFromUrl(url: String, fallback: String): String {
        val seg = url.substringBefore("?").trimEnd('/')
            .split("/")
            .filter { it.isNotBlank() && !it.endsWith(".json", true) }
            .lastOrNull()
        return seg?.replace('-', ' ')?.replace('_', ' ')
            ?.replaceFirstChar { it.uppercase() }
            ?: fallback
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
                noQuery.endsWith("/providers.json", true) -> noQuery.removeSuffix("/providers.json")
                else -> noQuery.substringBeforeLast("/", noQuery).takeIf { noQuery.endsWith(".json", true) || noQuery.endsWith(".js", true) } ?: noQuery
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
