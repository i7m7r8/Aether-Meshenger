package com.example

import com.example.discover.ExtensionEngine
import com.example.discover.ExtensionKind
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.IOException

@RunWith(RobolectricTestRunner::class)
class ExtensionEngineTest {

    @Test
    fun normalizesExtensionSchemesCorrectly() {
        assertEquals(
            "https://v3-cinemeta.strem.io/manifest.json",
            ExtensionEngine.normalizeExtensionUrl("stremio://v3-cinemeta.strem.io/manifest.json")
        )
        assertEquals(
            "https://nuvio.example.org/manifest.json",
            ExtensionEngine.normalizeExtensionUrl("nuvio://nuvio.example.org/manifest.json")
        )
        assertEquals(
            "https://cs.example.org/repo.json",
            ExtensionEngine.normalizeExtensionUrl("cloudstream://cs.example.org/repo.json")
        )
        assertEquals(
            "https://v3-cinemeta.strem.io",
            ExtensionEngine.deriveBaseUrl("https://v3-cinemeta.strem.io/manifest.json")
        )
    }

    @Test
    fun parsesStremioNuvioAndCloudStreamPayloadsWithoutDexLoading() = runBlocking {
        val engine = ExtensionEngine()

        val stremioJson = """
            {
              "id": "community.streams.test",
              "name": "Test Stremio Addon",
              "version": "1.2.0",
              "resources": ["catalog", "stream"],
              "catalogs": [{"type":"movie","id":"top","name":"Top","extra":[{"name":"search"}]}]
            }
        """.trimIndent()
        val stremioExt = engine.parseExtensionPayload(
            sourceUrl = "https://addon.example.com/manifest.json",
            rawJson = stremioJson,
            preferredKind = null,
            directRequestsAllowed = true
        )
        assertEquals(ExtensionKind.STREMIO, stremioExt.kind)
        assertTrue(stremioExt.resources.contains("stream"))
        assertEquals(1, stremioExt.catalogs.size)

        val nuvioJson = """
            {
              "id": "nuvio.hls.provider",
              "name": "Nuvio Edge",
              "version": "2.0.0",
              "type": "nuvio",
              "streamEndpoint": "https://nuvio.example.com/stream/{type}/{id}.json"
            }
        """.trimIndent()
        val nuvioExt = engine.parseExtensionPayload(
            sourceUrl = "https://nuvio.example.com/manifest.json",
            rawJson = nuvioJson,
            preferredKind = ExtensionKind.NUVIO,
            directRequestsAllowed = true
        )
        assertEquals(ExtensionKind.NUVIO, nuvioExt.kind)
        assertEquals("https://nuvio.example.com/stream/{type}/{id}.json", nuvioExt.extractor?.streamEndpointTemplate)

        val cloudStreamJson = """
            {
              "name": "Safe Declarative CS Repo",
              "manifestVersion": 1,
              "plugins": [
                {
                  "name": "HLS Extractor",
                  "internalName": "hls_ext",
                  "tvTypes": ["Movie", "TvSeries"],
                  "language": "en",
                  "streamEndpoint": "https://cdn.example.com/api?q={query}&s={season}&e={episode}"
                }
              ]
            }
        """.trimIndent()
        val csExt = engine.parseExtensionPayload(
            sourceUrl = "https://cs.example.com/repo.json",
            rawJson = cloudStreamJson,
            preferredKind = ExtensionKind.CLOUDSTREAM,
            directRequestsAllowed = true
        )
        assertEquals(ExtensionKind.CLOUDSTREAM, csExt.kind)
        assertEquals(1, csExt.cloudStreamPlugins.size)
        assertEquals("HLS Extractor", csExt.cloudStreamPlugins.first().name)
    }

    @Test
    fun parsesStreamsWithHeadersAndTorrentInfoHash() {
        val engine = ExtensionEngine()
        val ext = ExtensionEngine.builtInCinemeta().copy(id = "test.stream", name = "TestProvider")
        val streamsJson = """
            {
              "streams": [
                {
                  "name": "TestProvider 1080p",
                  "title": "Sample.Movie.2025.1080p.mp4",
                  "url": "https://media.example.com/video.mp4",
                  "behaviorHints": {
                    "proxyHeaders": {
                      "request": { "Referer": "https://media.example.com/" }
                    }
                  }
                },
                {
                  "name": "Swarm P2P",
                  "title": "Sample.Movie.2025.2160p.mkv",
                  "infoHash": "0123456789abcdef0123456789abcdef01234567",
                  "fileIdx": 0
                }
              ]
            }
        """.trimIndent()

        val parsed = engine.parseStandardStreamsJson(streamsJson, ext)
        assertEquals(2, parsed.size)
        assertTrue(parsed[0].isDirectPlayable)
        assertEquals("1080p", parsed[0].quality)
        assertEquals("https://media.example.com/", parsed[0].headers["Referer"])
        assertFalse(parsed[1].isDirectPlayable)
        assertTrue(parsed[1].isTorrentStream)
        assertEquals("2160p", parsed[1].quality)
    }

    @Test
    fun expandsNuvioBundleWithMultipleRealSubPlugins() = runBlocking {
        val engine = ExtensionEngine()

        // Object bundle format (providers[])
        val bundleJson = """
            {
              "id": "nuvio.mega.bundle",
              "name": "Nuvio Community Bundle",
              "version": "3.1.0",
              "providers": [
                {
                  "id": "sub_hd_1",
                  "name": "VidSrc Edge",
                  "streamEndpoint": "https://vid.example.com/stream/{type}/{id}.json",
                  "formats": ["movie", "series"]
                },
                {
                  "id": "sub_4k_2",
                  "name": "TorrentHub Nuvio",
                  "streamEndpoint": "https://thub.example.com/stream/{type}/{id}.json",
                  "formats": ["movie"]
                },
                {
                  "id": "sub_off_3",
                  "name": "Disabled Sub",
                  "streamEndpoint": "https://off.example.com/stream/{type}/{id}.json",
                  "enabled": false
                }
              ]
            }
        """.trimIndent()

        val ext = engine.parseExtensionPayload(
            sourceUrl = "https://repo.example.com/nuvio-bundle.json",
            rawJson = bundleJson,
            preferredKind = null,
            directRequestsAllowed = false
        )
        assertEquals(ExtensionKind.NUVIO, ext.kind)
        assertEquals(3, ext.nuvioProviders.size)
        assertEquals("VidSrc Edge", ext.nuvioProviders[0].name)
        assertTrue(ext.nuvioProviders[0].isEnabled)
        assertEquals("TorrentHub Nuvio", ext.nuvioProviders[1].name)
        assertFalse(ext.nuvioProviders[2].isEnabled)

        // Array bundle format ([{...}, {...}])
        val arrayBundleJson = """
            [
              {
                "id": "showbox",
                "name": "ShowBox Nuvio",
                "formats": ["movie", "tv"],
                "apiUrl": "https://sb.example.com/stream/{type}/{id}.json"
              },
              {
                "id": "anime_edge",
                "name": "Anime Edge",
                "manifestUrl": "providers/anime/manifest.json",
                "formats": ["tv"]
              }
            ]
        """.trimIndent()

        val arrayExt = engine.parseExtensionPayload(
            sourceUrl = "https://raw.example.com/nuvio/providers.json",
            rawJson = arrayBundleJson,
            preferredKind = null,
            directRequestsAllowed = false
        )
        assertEquals(ExtensionKind.NUVIO, arrayExt.kind)
        assertEquals(2, arrayExt.nuvioProviders.size)
        assertEquals("https://sb.example.com/stream/{type}/{id}.json", arrayExt.nuvioProviders[0].streamEndpointTemplate)
        assertEquals("https://raw.example.com/nuvio/providers/anime/manifest.json", arrayExt.nuvioProviders[1].manifestUrl)
    }

    @Test
    fun searchesCloudStreamUniversallyAcrossInstalledPlugins() = runBlocking {
        val engine = ExtensionEngine()
        val csJson = """
            {
              "name": "Universal CS Repo",
              "plugins": [
                {
                  "name": "AnimePahe Declarative",
                  "internalName": "animepahe_dec",
                  "description": "Anime HD streams",
                  "tvTypes": ["Anime", "TvSeries"],
                  "language": "en",
                  "streamEndpoint": "https://anime.example.com/stream?q={query}"
                },
                {
                  "name": "CineZone",
                  "internalName": "cinezone",
                  "description": "Latest Hollywood movies",
                  "tvTypes": ["Movie"],
                  "language": "en"
                }
              ]
            }
        """.trimIndent()

        val csExt = engine.parseExtensionPayload(
            sourceUrl = "https://cs.example.com/repo.json",
            rawJson = csJson,
            preferredKind = ExtensionKind.CLOUDSTREAM,
            directRequestsAllowed = true
        )

        val results = engine.searchCloudStreamUniversal(
            extensions = listOf(csExt),
            query = "Anime",
            directRequestsAllowed = true
        )
        assertTrue(results.any { it.pluginName == "AnimePahe Declarative" })
        assertFalse(results.any { it.pluginName == "CineZone" })
    }

    @Test
    fun builtInCinemetaIncludesMovieAndSeriesCatalogsAndBlocksInParanoidMode() = runBlocking {
        val cinemeta = ExtensionEngine.builtInCinemeta()
        assertTrue(cinemeta.isBuiltIn)
        assertTrue(cinemeta.catalogs.any { it.type == "movie" && it.id == "top" })
        assertTrue(cinemeta.catalogs.any { it.type == "series" && it.id == "top" })

        val engine = ExtensionEngine()
        val err = runCatching {
            engine.fetchCatalog(cinemeta, "movie", "top", directRequestsAllowed = false)
        }.exceptionOrNull()
        assertTrue(err is IOException)
    }
}
