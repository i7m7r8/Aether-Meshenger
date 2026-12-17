package com.example.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.example.R
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import coil.request.CachePolicy
import coil.request.ImageRequest
import com.example.discover.TmdbApiClient
import com.example.discover.TmdbTitle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import java.util.Locale

@Composable
fun DiscoverScreen(directRequestsAllowed: Boolean, modifier: Modifier = Modifier) {
    val api = remember { TmdbApiClient() }
    val scope = rememberCoroutineScope()
    var accessToken by remember { mutableStateOf("") }
    var query by remember { mutableStateOf("") }
    var titles by remember { mutableStateOf(emptyList<TmdbTitle>()) }
    var error by remember { mutableStateOf<String?>(null) }
    var isLoading by remember { mutableStateOf(false) }
    var hasLoaded by remember { mutableStateOf(false) }
    var requestJob by remember { mutableStateOf<Job?>(null) }

    LaunchedEffect(directRequestsAllowed) {
        if (!directRequestsAllowed) {
            requestJob?.cancel()
            requestJob = null
            isLoading = false
            accessToken = ""
            query = ""
            titles = emptyList()
            error = null
            hasLoaded = false
        }
    }

    fun load(searchQuery: String?) {
        if (!directRequestsAllowed || accessToken.isBlank() || isLoading) return
        isLoading = true
        error = null
        hasLoaded = false
        titles = emptyList()
        val requestToken = accessToken
        requestJob = scope.launch {
            val thisJob = currentCoroutineContext()[Job]
            try {
                val results = if (searchQuery.isNullOrBlank()) {
                    api.trending(requestToken)
                } else {
                    api.search(requestToken, searchQuery)
                }
                if (requestJob === thisJob) {
                    titles = results
                    hasLoaded = true
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                if (requestJob === thisJob) {
                    error = failure.message ?: "Could not load TMDB results. Check your connection and retry."
                }
            } finally {
                if (requestJob === thisJob) {
                    isLoading = false
                    requestJob = null
                }
            }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Discover", style = MaterialTheme.typography.headlineMedium)
                Text(
                    "Trending films and series, with search powered by TMDB.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        if (!directRequestsAllowed) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Text(
                        "Discover is paused in Tor Paranoid Mode. Requests are not routed through Tor. The token, query, and visible results are cleared; in-flight requests may not stop immediately. Turn off Tor Paranoid Mode to use Discover.",
                        modifier = Modifier.fillMaxWidth().padding(14.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }
        }
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Image(
                        painter = painterResource(R.drawable.tmdb_logo),
                        contentDescription = "TMDB logo",
                        modifier = Modifier.size(width = 112.dp, height = 48.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Credits", style = MaterialTheme.typography.titleSmall)
                        Text(
                            "This product uses TMDB and the TMDB APIs but is not endorsed, certified, or otherwise approved by TMDB.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text("Connect to TMDB", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Enter your TMDB API Read Access Token. It stays in screen memory and is not saved by the app. Requests go directly to TMDB and its image CDN; TMDB receives your search query and network address. Get a token from themoviedb.org/settings/api.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = accessToken,
                        onValueChange = { accessToken = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("TMDB API Read Access Token") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        enabled = directRequestsAllowed && !isLoading
                    )
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Search films or TV") },
                        singleLine = true,
                        enabled = directRequestsAllowed && !isLoading
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { load(query.trim().ifEmpty { null }) },
                            enabled = directRequestsAllowed && accessToken.isNotBlank() && !isLoading
                        ) {
                            Text(if (query.isBlank()) "Load trending" else "Search")
                        }
                        OutlinedButton(
                            onClick = { query = ""; load(null) },
                            enabled = directRequestsAllowed && accessToken.isNotBlank() && !isLoading
                        ) {
                            Text("Trending")
                        }
                        if (accessToken.isNotEmpty()) {
                            OutlinedButton(
                                onClick = {
                                    accessToken = ""
                                    query = ""
                                    titles = emptyList()
                                    error = null
                                    hasLoaded = false
                                },
                                enabled = directRequestsAllowed && !isLoading
                            ) {
                                Text("Clear token")
                            }
                        }
                    }
                }
            }
        }

        if (isLoading) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(12.dp))
                    Text("Loading from TMDB…", style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        error?.let { message ->
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Could not load results", style = MaterialTheme.typography.titleSmall)
                        Text(message, style = MaterialTheme.typography.bodySmall)
                        OutlinedButton(onClick = { load(query.trim().ifEmpty { null }) }, enabled = !isLoading) {
                            Text("Retry")
                        }
                    }
                }
            }
        }
        if (hasLoaded && titles.isEmpty()) {
            item { Text("TMDB returned no matching films or TV shows.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        items(if (directRequestsAllowed) titles else emptyList(), key = { "${it.mediaType}-${it.id}" }) { title ->
            TmdbTitleCard(title)
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Discovery only: torrent sources and media playback are not included.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun TmdbTitleCard(title: TmdbTitle) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            if (title.posterUrl != null) {
                AsyncImage(
                    model = ImageRequest.Builder(LocalContext.current)
                        .data(title.posterUrl)
                        .memoryCachePolicy(CachePolicy.DISABLED)
                        .diskCachePolicy(CachePolicy.DISABLED)
                        .build(),
                    contentDescription = "Poster for ${title.title}",
                    modifier = Modifier.size(width = 82.dp, height = 122.dp)
                )
            } else {
                Box(
                    modifier = Modifier.size(width = 82.dp, height = 122.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text("No poster", style = MaterialTheme.typography.labelSmall)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                val year = title.releaseDate?.take(4)
                val metadata = buildList {
                    add(if (title.mediaType == "movie") "Film" else "TV series")
                    if (!year.isNullOrBlank()) add(year)
                    title.rating?.takeIf { it > 0.0 }?.let { add("★ ${String.format(Locale.US, "%.1f", it)}") }
                }.joinToString(" · ")
                Text(metadata, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (title.overview.isNotBlank()) {
                    Text(
                        title.overview,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 4,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
