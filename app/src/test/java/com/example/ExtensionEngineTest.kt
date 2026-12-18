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
        assertEquals("2160p", parsed[1].quality)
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
