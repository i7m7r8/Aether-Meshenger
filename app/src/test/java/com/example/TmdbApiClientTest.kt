package com.example

import com.example.discover.TmdbApiClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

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
                {"media_type": "tv", "name": "Missing id"}
              ]
            }
        """.trimIndent()

        val results = TmdbApiClient.parseResults(json)

        assertEquals(2, results.size)
        assertEquals("A Film", results[0].title)
        assertEquals("movie", results[0].mediaType)
        assertEquals("2024-05-01", results[0].releaseDate)
        assertEquals("https://image.tmdb.org/t/p/w342/film.jpg", results[0].posterUrl)
        assertEquals(7.25, results[0].rating!!, 0.001)
        assertEquals("A Series", results[1].title)
        assertEquals("tv", results[1].mediaType)
        assertNull(results[1].posterUrl)
    }

    @Test
    fun missingResultsProducesAnEmptyList() {
        assertTrue(TmdbApiClient.parseResults("{}").isEmpty())
        assertTrue(TmdbApiClient.parseResults("{\"results\":[]}").isEmpty())
    }
}
