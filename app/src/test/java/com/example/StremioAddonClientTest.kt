package com.example

import com.example.discover.StremioAddonClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

@RunWith(RobolectricTestRunner::class)
class StremioAddonClientTest {
    @Test
    fun readsManifestCatalogAndMetadataWithoutTmdbAndUsesSearchPathExtras() = runBlocking {
        val manifestResponse = FakeConnection(MANIFEST_JSON)
        var requestedUrl: URL? = null
        val client = StremioAddonClient { url -> requestedUrl = url; manifestResponse }

        val manifest = client.fetchManifest(directRequestsAllowed = true)

        assertEquals("com.example.catalog", manifest.id)
        assertEquals("Sample catalog", manifest.name)
        assertEquals(1, manifest.catalogs.size)
        assertTrue(manifest.catalogs.single().supportsSearch)
        assertEquals(StremioAddonClient.CINEMETA_MANIFEST_URL, requestedUrl.toString())
        assertTrue(manifestResponse.disconnected)

        val catalogConnection = FakeConnection("""{"metas":[{"id":"tt1","type":"movie","name":"A Film","year":"2024","description":"A summary"},{"id":"broken","type":"movie"}]}""")
        val catalogClient = StremioAddonClient { url -> requestedUrl = url; catalogConnection }
        val metas = catalogClient.fetchCatalog(
            manifest = manifest,
            type = "movie",
            catalogId = "top",
            search = " Dune & Arrival ",
            directRequestsAllowed = true
        )

        assertEquals("https://v3-cinemeta.strem.io/catalog/movie/top/search=Dune%20%26%20Arrival.json", requestedUrl.toString())
        assertEquals(1, metas.size)
        assertEquals("A Film", metas.single().title)
        assertEquals("2024", metas.single().year)
        assertTrue(catalogConnection.disconnected)

        val metadataConnection = FakeConnection("""{"meta":{"id":"tt1","type":"movie","name":"A Film","description":"Full details"}}""")
        val metadataClient = StremioAddonClient { url -> requestedUrl = url; metadataConnection }
        val metadata = metadataClient.fetchMetadata(manifest, "movie", "tt1", directRequestsAllowed = true)
        assertEquals("https://v3-cinemeta.strem.io/meta/movie/tt1.json", requestedUrl.toString())
        assertEquals("Full details", metadata.description)
    }

    @Test
    fun readsYearFromStandardStremioReleaseInfoWhenYearIsAbsent() {
        val metas = StremioAddonClient.parseCatalog(
            """{"metas":[{"id":"custom:film","type":"movie","name":"Release Info Film","releaseInfo":"2023-11-12"}]}"""
        )
        assertEquals("2023", metas.single().year)
    }

    @Test
    fun requestsArePinnedToCinemetaInsteadOfAcceptingAddonUrls() = runBlocking {
        var requestedUrl: URL? = null
        val client = StremioAddonClient { url -> requestedUrl = url; FakeConnection(MANIFEST_JSON) }
        client.fetchManifest(directRequestsAllowed = true)
        assertEquals("https://v3-cinemeta.strem.io/manifest.json", requestedUrl.toString())
    }

    @Test
    fun torParanoidGateBlocksManifestCatalogAndMetadataBeforeConnecting() = runBlocking {
        var opened = false
        val client = StremioAddonClient { opened = true; FakeConnection("{}") }
        val manifest = StremioAddonClient.parseManifest(MANIFEST_JSON)

        assertTrue(runCatching { client.fetchManifest(directRequestsAllowed = false) }.exceptionOrNull() is IOException)
        assertTrue(runCatching {
            client.fetchCatalog(manifest, "movie", "top", directRequestsAllowed = false)
        }.exceptionOrNull() is IOException)
        assertTrue(runCatching {
            client.fetchMetadata(manifest, "movie", "tt1", directRequestsAllowed = false)
        }.exceptionOrNull() is IOException)
        assertFalse("No direct request is allowed in Tor Paranoid Mode", opened)
    }

    @Test
    fun rejectsCatalogInputNotDeclaredByManifestAndUnsupportedSearch() = runBlocking {
        var opened = false
        val client = StremioAddonClient { opened = true; FakeConnection("{}") }
        val manifest = StremioAddonClient.parseManifest(MANIFEST_JSON)
        assertTrue(runCatching {
            client.fetchCatalog(manifest, "movie", "../../other", directRequestsAllowed = true)
        }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(runCatching {
            client.fetchCatalog(manifest, "series", "top", directRequestsAllowed = true)
        }.exceptionOrNull() is IllegalArgumentException)
        assertFalse(opened)
    }

    @Test
    fun cancellationDisconnectsAnInFlightAddonRequest() = runBlocking {
        val connection = FakeConnection("{}", blockResponseUntilDisconnected = true)
        val client = StremioAddonClient { connection }
        val request = async(Dispatchers.IO) { client.fetchManifest(directRequestsAllowed = true) }

        assertTrue(connection.requestStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))
        withTimeout(2_000) { request.cancelAndJoin() }
        assertTrue("Cancellation should disconnect the active request", connection.disconnected)
    }

    @Test
    fun blocksRedirectsAndOversizedResponses() = runBlocking {
        val redirect = FakeConnection("", status = 302)
        val redirectFailure = runCatching {
            StremioAddonClient { redirect }.fetchManifest(directRequestsAllowed = true)
        }.exceptionOrNull()
        assertTrue(redirectFailure is IOException)
        assertFalse(redirect.instanceFollowRedirects)
        assertTrue(redirect.disconnected)

        val tooLarge = FakeConnection("x".repeat(1_048_577))
        val largeFailure = runCatching {
            StremioAddonClient { tooLarge }.fetchManifest(directRequestsAllowed = true)
        }.exceptionOrNull()
        assertTrue(largeFailure is IOException)
        assertTrue(tooLarge.disconnected)
    }

    private class FakeConnection(
        private val responseBody: String,
        private val status: Int = 200,
        private val blockResponseUntilDisconnected: Boolean = false
    ) : HttpURLConnection(URL("https://v3-cinemeta.strem.io/")) {
        @Volatile var disconnected = false
            private set
        val requestStarted = java.util.concurrent.CountDownLatch(1)
        private val disconnectedSignal = java.util.concurrent.CountDownLatch(1)

        override fun disconnect() {
            disconnected = true
            disconnectedSignal.countDown()
        }
        override fun usingProxy(): Boolean = false
        override fun connect() = Unit
        override fun getResponseCode(): Int {
            requestStarted.countDown()
            if (blockResponseUntilDisconnected) disconnectedSignal.await(5, java.util.concurrent.TimeUnit.SECONDS)
            return status
        }
        override fun getInputStream() = ByteArrayInputStream(responseBody.toByteArray(Charsets.UTF_8))
    }

    private companion object {
        const val MANIFEST_JSON = """
            {
              "id":"com.example.catalog",
              "version":"1.0.0",
              "name":"Sample catalog",
              "resources":["catalog","meta"],
              "catalogs":[
                {"type":"movie","id":"top","name":"Top films","extra":[{"name":"search","isRequired":false}]}
              ]
            }
        """
    }
}
