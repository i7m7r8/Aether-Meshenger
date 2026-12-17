package com.example.discover

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Basic TMDB v3 client. The user's bearer token is passed per call and is never persisted here. */
class TmdbApiClient(
    private val openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
) {
    suspend fun trending(token: String): List<TmdbTitle> = withContext(Dispatchers.IO) {
        request("/trending/all/week", token)
    }

    suspend fun search(token: String, query: String): List<TmdbTitle> = withContext(Dispatchers.IO) {
        val encodedQuery = URLEncoder.encode(query.trim(), Charsets.UTF_8.name())
        request("/search/multi?query=$encodedQuery&include_adult=false", token)
    }

    private fun request(path: String, token: String): List<TmdbTitle> {
        val cleanToken = token.trim()
        require(cleanToken.isNotEmpty()) { "Enter your TMDB API Read Access Token." }

        val connection = openConnection(URL("$API_BASE$path"))
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = 12_000
            connection.readTimeout = 12_000
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Authorization", "Bearer $cleanToken")

            val status = connection.responseCode
            if (status !in 200..299) {
                throw IOException(when (status) {
                    401, 403 -> "TMDB rejected this token (HTTP $status). Check your API Read Access Token."
                    429 -> "TMDB rate limit reached. Please wait a little and retry."
                    else -> "TMDB request failed (HTTP $status). Please retry later."
                })
            }
            val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            return parseResults(body)
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private const val API_BASE = "https://api.themoviedb.org/3"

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
                    val rawPoster = item.optString("poster_path").takeUnless { it.isBlank() || it == "null" }
                    val date = item.optString(if (mediaType == "movie") "release_date" else "first_air_date")
                        .takeUnless { it.isBlank() || it == "null" }
                    add(
                        TmdbTitle(
                            id = id,
                            title = title,
                            mediaType = mediaType,
                            overview = item.optString("overview").takeUnless { it == "null" }.orEmpty(),
                            posterUrl = rawPoster?.let { "$IMAGE_BASE$it" },
                            releaseDate = date,
                            rating = item.optDouble("vote_average", 0.0).takeIf { it.isFinite() }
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
