package com.example.discover

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicBoolean

/** Basic TMDB v3 client. The user's bearer token is passed per call and is never persisted here. */
class TmdbApiClient(
    private val openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
) {
    suspend fun trending(token: String): List<TmdbTitle> = withContext(Dispatchers.IO) {
        request("/trending/all/week", token)
    }

    suspend fun search(token: String, query: String): List<TmdbTitle> = withContext(Dispatchers.IO) {
        val trimmedQuery = query.trim()
        require(trimmedQuery.isNotEmpty()) { "Enter a title to search for." }
        val encodedQuery = URLEncoder.encode(trimmedQuery, Charsets.UTF_8.name())
        request("/search/multi?query=$encodedQuery&include_adult=false", token)
    }

    @OptIn(InternalCoroutinesApi::class)
    private suspend fun request(path: String, token: String): List<TmdbTitle> {
        val cleanToken = token.trim()
        require(cleanToken.isNotEmpty()) { "Enter your TMDB API Read Access Token." }
        require(cleanToken.length <= MAX_TOKEN_LENGTH && cleanToken.all { it.code in 0x21..0x7e }) {
            "The TMDB token contains invalid characters. Please check it and try again."
        }

        val connection = openConnection(URL("$API_BASE$path"))
        val disconnected = AtomicBoolean(false)
        fun disconnectOnce() {
            if (disconnected.compareAndSet(false, true)) {
                runCatching { connection.disconnect() }
            }
        }
        // HttpURLConnection I/O is blocking; withContext cancellation alone cannot stop it.
        // Request an immediate disconnect on cancellation, including an already-cancelled job.
        val cancellationHandle = currentCoroutineContext().job.invokeOnCompletion(
            onCancelling = true,
            invokeImmediately = true
        ) { cause ->
            if (cause is CancellationException) disconnectOnce()
        }
        try {
            currentCoroutineContext().ensureActive()
            connection.instanceFollowRedirects = false
            connection.requestMethod = "GET"
            connection.connectTimeout = TIMEOUT_MILLIS
            connection.readTimeout = TIMEOUT_MILLIS
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.setRequestProperty("Authorization", "Bearer $cleanToken")

            currentCoroutineContext().ensureActive()
            val status = connection.responseCode
            if (status !in 200..299) {
                throw IOException(when (status) {
                    401, 403 -> "TMDB rejected this token (HTTP $status). Check your API Read Access Token."
                    429 -> "TMDB rate limit reached. Please wait a little and retry."
                    in 300..399 -> "TMDB returned a redirect; it was blocked for token safety. Please retry later."
                    else -> "TMDB request failed (HTTP $status). Please retry later."
                })
            }
            val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            return parseResults(body)
        } finally {
            cancellationHandle.dispose()
            disconnectOnce()
        }
    }

    companion object {
        private const val API_BASE = "https://api.themoviedb.org/3"
        private const val MAX_TOKEN_LENGTH = 8_192
        private const val TIMEOUT_MILLIS = 12_000

        /** Parse only movie and TV records; people and malformed/incomplete items are omitted. */
        internal fun parseResults(json: String): List<TmdbTitle> {
            val results = JSONObject(json).optJSONArray("results") ?: return emptyList()
            return buildList {
                for (index in 0 until results.length()) {
                    val item = results.optJSONObject(index) ?: continue
                    val mediaType = item.optString("media_type")
                    if (mediaType != "movie" && mediaType != "tv") continue
                    val id = item.optInt("id", 0)
                    val title = item.optString(if (mediaType == "movie") "title" else "name").trim()
                    if (id <= 0 || title.isEmpty()) continue
                    val rawPoster = item.optString("poster_path")
                        .takeUnless { it.isBlank() || it == "null" }
                        ?.takeIf { it.startsWith('/') && !it.startsWith("//") && !it.contains('\\') }
                    val date = item.optString(if (mediaType == "movie") "release_date" else "first_air_date")
                        .takeUnless { it.isBlank() || it == "null" }
                    val rating = item.optDouble("vote_average", Double.NaN)
                        .takeIf { it.isFinite() && it in 0.0..10.0 }
                    add(
                        TmdbTitle(
                            id = id,
                            title = title,
                            mediaType = mediaType,
                            overview = item.optString("overview").takeUnless { it == "null" }.orEmpty(),
                            posterUrl = rawPoster?.let { "$IMAGE_BASE$it" },
                            releaseDate = date,
                            rating = rating
                        )
                    )
                }
            }
        }

        private const val IMAGE_BASE = "https://image.tmdb.org/t/p/w342"
    }
}

data class TmdbTitle(
    val id: Int,
    val title: String,
    val mediaType: String,
    val overview: String,
    val posterUrl: String?,
    val releaseDate: String?,
    val rating: Double?
)
