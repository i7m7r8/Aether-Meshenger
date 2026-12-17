package com.example

import com.example.discover.TmdbApiClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
class TmdbApiClientTest {

    @Test
    fun parsesMovieAndTvRecordsAndSkipsPeopleAndIncompleteItems() {
        val json = """
            {
              "results": [
                {"id": 10, "media_type": "movie", "title": "A Film", "release_date": "2024-05-01", "poster_path": "/film.jpg", "overview": "Film summary", "vote_average": 7.25},
                {"id": 20, "media_type": "tv", "name": "A Series", "first_air_date": "2022-03-04", "poster_path": null, "overview": "Series summary", "vote_average": 8.1},
                {"id": 30, "media_type": "person", "name": "Not a title"},
                {"id": 40, "media_type": "movie", "title": ""},
                {"media_type": "tv", "name": "Missing id"},
                {"id": 50, "media_type": "movie", "title": "Invalid poster", "poster_path": "//attacker.example/poster.jpg", "vote_average": 11}
              ]
            }
        """.trimIndent()

        val results = TmdbApiClient.parseResults(json)

        assertEquals(3, results.size)
        assertEquals("A Film", results[0].title)
        assertEquals("movie", results[0].mediaType)
        assertEquals("2024-05-01", results[0].releaseDate)
        assertEquals("https://image.tmdb.org/t/p/w342/film.jpg", results[0].posterUrl)
        assertEquals(7.25, results[0].rating!!, 0.001)
        assertEquals("A Series", results[1].title)
        assertEquals("tv", results[1].mediaType)
        assertNull(results[1].posterUrl)
        assertNull(results[2].posterUrl)
        assertNull(results[2].rating)
    }

    @Test
    fun missingResultsProducesAnEmptyList() {
        assertTrue(TmdbApiClient.parseResults("{}").isEmpty())
        assertTrue(TmdbApiClient.parseResults("{\"results\":[]}").isEmpty())
    }

    @Test
    fun trendingUsesBearerHeaderAndDisconnects() = runBlocking {
        val connection = FakeConnection("""{"results": []}""")
        var requestedUrl: URL? = null
        val client = TmdbApiClient { url -> requestedUrl = url; connection }

        assertTrue(client.trending("  user-token  ").isEmpty())

        assertEquals("https://api.themoviedb.org/3/trending/all/week", requestedUrl.toString())
        assertEquals("Bearer user-token", connection.getRequestProperty("Authorization"))
        assertEquals("application/json", connection.getRequestProperty("Accept"))
        assertEquals("no-store", connection.getRequestProperty("Cache-Control"))
        assertFalse(connection.useCaches)
        assertEquals("GET", connection.requestMethod)
        assertTrue(connection.disconnected)
    }

    @Test
    fun cancellationDisconnectsWhileResponseCodeIsBlocked() = runBlocking {
        val connection = FakeConnection("""{"results": []}""", blockResponseUntilDisconnected = true)
        val client = TmdbApiClient { connection }
        val request = async(Dispatchers.IO) { client.trending("token") }

        assertTrue(connection.requestStarted.await(2, TimeUnit.SECONDS))
        withTimeout(2_000) { request.cancelAndJoin() }

        assertTrue("Cancellation should disconnect the active request", connection.disconnected)
    }

    @Test
    fun searchEncodesQueryAndDisablesRedirects() = runBlocking {
        val connection = FakeConnection("""{"results": []}""")
        var requestedUrl: URL? = null
        val client = TmdbApiClient { url -> requestedUrl = url; connection }

        client.search("token", "  Arrival & Dune  ")

        assertEquals(
            "https://api.themoviedb.org/3/search/multi?query=Arrival+%26+Dune&include_adult=false",
            requestedUrl.toString()
        )
        assertFalse(connection.instanceFollowRedirects)
        assertTrue(connection.disconnected)
    }

    @Test
    fun rejectsEmptyOrControlCharacterTokensBeforeConnecting() = runBlocking {
        var opened = false
        val client = TmdbApiClient { opened = true; FakeConnection("{}") }

        val empty = runCatching { client.trending("  ") }.exceptionOrNull()
        val control = runCatching { client.trending("token\r\ninjected") }.exceptionOrNull()

        assertTrue(empty is IllegalArgumentException)
        assertTrue(control is IllegalArgumentException)
        assertFalse(opened)
    }

    @Test
    fun rejectsBlankSearchBeforeConnecting() = runBlocking {
        var opened = false
        val client = TmdbApiClient { opened = true; FakeConnection("{}") }

        val failure = runCatching { client.search("token", "   ") }.exceptionOrNull()

        assertTrue(failure is IllegalArgumentException)
        assertFalse(opened)
    }

    @Test
    fun mapsAuthenticationAndRateLimitFailuresAndDisconnects() = runBlocking {
        listOf(
            401 to "Check your API Read Access Token",
            429 to "rate limit"
        ).forEach { (status, expectedMessage) ->
            val connection = FakeConnection("", status = status)
            val client = TmdbApiClient { connection }

            val failure = runCatching { client.trending("token") }.exceptionOrNull()

            assertTrue(failure is IOException)
            assertTrue(failure?.message.orEmpty().contains(expectedMessage, ignoreCase = true))
            assertTrue(connection.disconnected)
        }
    }

    @Test
    fun rejectsRedirectsAndDisconnectsWithoutFollowingThem() = runBlocking {
        val connection = FakeConnection("", status = 302)
        val client = TmdbApiClient { connection }

        val failure = runCatching { client.trending("token") }.exceptionOrNull()

        assertTrue(failure is IOException)
        assertTrue(failure?.message.orEmpty().contains("redirect"))
        assertFalse(connection.instanceFollowRedirects)
        assertTrue(connection.disconnected)
    }

    private class FakeConnection(
        private val responseBody: String,
        private val status: Int = 200,
        private val blockResponseUntilDisconnected: Boolean = false
    ) : HttpURLConnection(URL("https://api.themoviedb.org/")) {
        @Volatile var disconnected = false
            private set
        val requestStarted = CountDownLatch(1)
        private val disconnectedSignal = CountDownLatch(1)

        override fun disconnect() {
            disconnected = true
            disconnectedSignal.countDown()
        }

        override fun usingProxy(): Boolean = false

        override fun connect() = Unit

        override fun getResponseCode(): Int {
            requestStarted.countDown()
            if (blockResponseUntilDisconnected) disconnectedSignal.await(5, TimeUnit.SECONDS)
            return status
        }

        override fun getInputStream() = ByteArrayInputStream(responseBody.toByteArray(Charsets.UTF_8))
    }
}
