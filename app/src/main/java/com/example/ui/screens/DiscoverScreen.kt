package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.LiveTv
import androidx.compose.material.icons.filled.Movie
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import com.example.discover.EpisodeItem
import com.example.discover.ExtensionEngine
import com.example.discover.ExtensionKind
import com.example.discover.InstalledExtension
import com.example.discover.MediaTitleDetail
import com.example.discover.MediaTitleItem
import com.example.discover.PlayableStreamSource
import com.example.ui.components.StatusPill
import com.example.ui.theme.AmberAlert
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.ObsidianSurfaceVariant
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.TorViolet
import kotlinx.coroutines.launch

private enum class DiscoverCategory(val label: String, val cinemetaType: String) {
    MOVIES("Movies", "movie"),
    SERIES("TV Series", "series")
}

private enum class CinemetaCatalogSort(val catalogId: String, val label: String) {
    TOP("top", "Popular"),
    YEAR("year", "New Releases"),
    RATING("imdbRating", "Top Rated")
}

@Composable
fun DiscoverScreen(
    directRequestsAllowed: Boolean,
    extensionEngine: ExtensionEngine,
    extensions: List<InstalledExtension>,
    onInstallExtension: (rawUrl: String, preferredKind: ExtensionKind?) -> Unit,
    onToggleExtension: (id: String, enabled: Boolean) -> Unit,
    onRemoveExtension: (id: String) -> Unit,
    onPlayStreamInVlc: (url: String, title: String, headers: Map<String, String>) -> Unit,
    onStartMultiChunkDownload: (url: String, title: String, headers: Map<String, String>) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()

    var selectedCategory by remember { mutableStateOf(DiscoverCategory.MOVIES) }
    var selectedSort by remember { mutableStateOf(CinemetaCatalogSort.TOP) }
    var searchQuery by remember { mutableStateOf("") }
    var submittedQuery by remember { mutableStateOf("") }

    var items by remember { mutableStateOf<List<MediaTitleItem>>(emptyList()) }
    var isLoading by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    var selectedItem by remember { mutableStateOf<MediaTitleItem?>(null) }
    var showExtensionsSheet by remember { mutableStateOf(false) }

    val cinemetaExtension = remember(extensions) {
        extensions.firstOrNull { it.id == ExtensionEngine.CINEMETA_EXTENSION_ID }
            ?: ExtensionEngine.builtInCinemeta()
    }

    val enabledProvidersCount = remember(extensions) {
        extensions.count { it.isEnabled && it.id != ExtensionEngine.CINEMETA_EXTENSION_ID }
    }

    fun loadCatalog() {
        scope.launch {
            isLoading = true
            errorMessage = null
            runCatching {
                extensionEngine.fetchCatalog(
                    extension = cinemetaExtension,
                    type = selectedCategory.cinemetaType,
                    catalogId = selectedSort.catalogId,
                    searchQuery = submittedQuery.takeIf { it.isNotBlank() },
                    directRequestsAllowed = directRequestsAllowed
                )
            }.onSuccess { result ->
                items = result
            }.onFailure { err ->
                errorMessage = err.message ?: "Failed to load Cinemeta catalog"
            }
            isLoading = false
        }
    }

    LaunchedEffect(selectedCategory, selectedSort, submittedQuery, directRequestsAllowed) {
        loadCatalog()
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(horizontal = 16.dp)
    ) {
        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Discover",
                    style = MaterialTheme.typography.headlineMedium
                )
                Text(
                    text = "Cinemeta Built-In • Stremio, Nuvio & CloudStream",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            OutlinedButton(
                onClick = { showExtensionsSheet = true },
                modifier = Modifier.testTag("manage_extensions_button")
            ) {
                Icon(Icons.Filled.Extension, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Addons (${extensions.size})")
            }
        }

        Spacer(Modifier.height(10.dp))

        // Search input
        OutlinedTextField(
            value = searchQuery,
            onValueChange = {
                searchQuery = it
                if (it.isBlank()) submittedQuery = ""
            },
            placeholder = { Text("Search movies & TV series on Cinemeta...") },
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = {
                        searchQuery = ""
                        submittedQuery = ""
                    }) {
                        Icon(Icons.Filled.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            keyboardActions = KeyboardActions(onSearch = { submittedQuery = searchQuery.trim() }),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("discover_search_input")
        )

        Spacer(Modifier.height(8.dp))

        // Category + Catalog chips
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            DiscoverCategory.entries.forEach { cat ->
                FilterChip(
                    selected = selectedCategory == cat,
                    onClick = { selectedCategory = cat },
                    leadingIcon = {
                        Icon(
                            if (cat == DiscoverCategory.MOVIES) Icons.Filled.Movie else Icons.Filled.LiveTv,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                    },
                    label = { Text(cat.label) },
                    modifier = Modifier.testTag("discover_cat_${cat.name.lowercase()}")
                )
            }
            CinemetaCatalogSort.entries.forEach { sort ->
                FilterChip(
                    selected = selectedSort == sort,
                    onClick = { selectedSort = sort },
                    label = { Text(sort.label) }
                )
            }
        }

        if (enabledProvidersCount == 0) {
            Surface(
                color = ObsidianSurfaceVariant,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Install Stremio, Nuvio or CloudStream addons to stream & multi-chunk download.",
                        style = MaterialTheme.typography.labelSmall,
                        color = QuantumCyan,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(onClick = { showExtensionsSheet = true }) {
                        Text("Install")
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        when {
            !directRequestsAllowed -> {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(24.dp)
                    ) {
                        StatusPill(label = "TOR PARANOID MODE ACTIVE", color = TorViolet)
                        Text(
                            text = "Clearnet Cinemeta & Extension HTTP fetches are paused while Ultra-Paranoid Tor Mode is enabled. Switch to Standalone P2P to browse.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            isLoading -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = QuantumCyan)
                }
            }
            errorMessage != null -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.padding(24.dp)
                    ) {
                        Text(errorMessage ?: "", color = CrimsonAlert, style = MaterialTheme.typography.bodyMedium)
                        Button(onClick = { loadCatalog() }) {
                            Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Retry Cinemeta")
                        }
                    }
                }
            }
            items.isEmpty() -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        text = "No titles matched on Cinemeta.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            else -> {
                LazyVerticalGrid(
                    columns = GridCells.Adaptive(148.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 84.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(items, key = { "${it.type}_${it.id}" }) { item ->
                        MediaPosterCard(
                            item = item,
                            onClick = { selectedItem = item }
                        )
                    }
                }
            }
        }
    }

    selectedItem?.let { item ->
        TitleDetailAndStreamsSheet(
            item = item,
            cinemetaExtension = cinemetaExtension,
            extensions = extensions,
            extensionEngine = extensionEngine,
            directRequestsAllowed = directRequestsAllowed,
            onDismiss = { selectedItem = null },
            onOpenExtensions = {
                selectedItem = null
                showExtensionsSheet = true
            },
            onPlayInVlc = { url, title, headers ->
                selectedItem = null
                onPlayStreamInVlc(url, title, headers)
            },
            onMultiChunkDownload = { url, title, headers ->
                onStartMultiChunkDownload(url, title, headers)
            },
            onShowMessage = onShowMessage
        )
    }

    if (showExtensionsSheet) {
        ExtensionsManagerSheet(
            extensions = extensions,
            onDismiss = { showExtensionsSheet = false },
            onInstallExtension = onInstallExtension,
            onToggleExtension = onToggleExtension,
            onRemoveExtension = onRemoveExtension
        )
    }
}

@Composable
private fun MediaPosterCard(
    item: MediaTitleItem,
    onClick: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("discover_card_${item.id}")
    ) {
        Column {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(0.68f)
                    .background(ObsidianSurfaceHigh)
            ) {
                AsyncImage(
                    model = item.posterUrl,
                    contentDescription = item.title,
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize()
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(60.dp)
                        .align(Alignment.BottomCenter)
                        .background(
                            Brush.verticalGradient(
                                listOf(Color.Transparent, Color.Black.copy(alpha = 0.85f))
                            )
                        )
                )
                item.rating?.let { rating ->
                    Surface(
                        color = ObsidianBg.copy(alpha = 0.82f),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Icon(Icons.Filled.Star, contentDescription = null, tint = AmberAlert, modifier = Modifier.size(12.dp))
                            Text(rating, style = MaterialTheme.typography.labelSmall, color = Color.White)
                        }
                    }
                }
            }
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = listOfNotNull(
                        item.year,
                        if (item.type == "series") "Series" else "Movie"
                    ).joinToString(" • ").ifBlank { item.addonSource },
                    style = MaterialTheme.typography.labelSmall,
                    color = QuantumCyan,
                    maxLines = 1
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TitleDetailAndStreamsSheet(
    item: MediaTitleItem,
    cinemetaExtension: InstalledExtension,
    extensions: List<InstalledExtension>,
    extensionEngine: ExtensionEngine,
    directRequestsAllowed: Boolean,
    onDismiss: () -> Unit,
    onOpenExtensions: () -> Unit,
    onPlayInVlc: (url: String, title: String, headers: Map<String, String>) -> Unit,
    onMultiChunkDownload: (url: String, title: String, headers: Map<String, String>) -> Unit,
    onShowMessage: (String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var detail by remember(item.id) { mutableStateOf<MediaTitleDetail?>(null) }
    var isLoadingDetail by remember(item.id) { mutableStateOf(true) }
    var selectedSeason by remember(item.id) { mutableIntStateOf(1) }
    var selectedEpisode by remember(item.id) { mutableStateOf<EpisodeItem?>(null) }

    var streams by remember(item.id) { mutableStateOf<List<PlayableStreamSource>>(emptyList()) }
    var isLoadingStreams by remember(item.id) { mutableStateOf(false) }
    var streamStatus by remember(item.id) { mutableStateOf<String?>(null) }

    LaunchedEffect(item.id) {
        isLoadingDetail = true
        runCatching {
            extensionEngine.fetchMetaDetail(
                extension = cinemetaExtension,
                type = item.type,
                id = item.id,
                directRequestsAllowed = directRequestsAllowed
            )
        }.onSuccess { loaded ->
            detail = loaded
            val seasons = loaded.episodes.map { it.season }.distinct().sorted()
            val firstSeason = seasons.firstOrNull { it > 0 } ?: seasons.firstOrNull() ?: 1
            selectedSeason = firstSeason
            selectedEpisode = loaded.episodes.firstOrNull { it.season == firstSeason }
        }
        isLoadingDetail = false
    }

    fun queryStreams(episodeOverride: EpisodeItem? = selectedEpisode) {
        val enabledStreamAddons = extensions.filter { it.isEnabled && it.id != ExtensionEngine.CINEMETA_EXTENSION_ID }
        if (enabledStreamAddons.isEmpty()) {
            streamStatus = "No Stremio, Nuvio, or CloudStream extensions installed yet."
            return
        }
        scope.launch {
            isLoadingStreams = true
            streamStatus = null
            val targetId = if (item.type == "series" && episodeOverride != null) {
                episodeOverride.id
            } else {
                item.id
            }
            runCatching {
                extensionEngine.fetchStreamsFromExtensions(
                    extensions = enabledStreamAddons,
                    type = item.type,
                    streamId = targetId,
                    titleQuery = item.title,
                    season = episodeOverride?.season,
                    episode = episodeOverride?.episode,
                    directRequestsAllowed = directRequestsAllowed
                )
            }.onSuccess { found ->
                streams = found
                if (found.isEmpty()) {
                    streamStatus = "No streams returned by ${enabledStreamAddons.size} enabled addon(s)."
                }
            }.onFailure { err ->
                streamStatus = err.message ?: "Extension stream query failed"
            }
            isLoadingStreams = false
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp),
            contentPadding = PaddingValues(bottom = 36.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    AsyncImage(
                        model = item.posterUrl,
                        contentDescription = item.title,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .width(96.dp)
                            .height(140.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianSurfaceHigh)
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(item.title, style = MaterialTheme.typography.titleLarge)
                        Text(
                            text = listOfNotNull(
                                item.year,
                                detail?.runtime,
                                item.rating?.let { "IMDb $it" }
                            ).joinToString(" • "),
                            style = MaterialTheme.typography.labelMedium,
                            color = QuantumCyan
                        )
                        if (item.genres.isNotEmpty()) {
                            Text(
                                text = item.genres.joinToString(" • "),
                                style = MaterialTheme.typography.labelSmall,
                                color = MeshEmerald
                            )
                        }
                        Text(
                            text = detail?.item?.description?.ifBlank { item.description } ?: item.description,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 4,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            if (isLoadingDetail) {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp), color = QuantumCyan)
                    }
                }
            }

            // TV Series Seasons & Episodes from Cinemeta
            val episodes = detail?.episodes.orEmpty()
            if (item.type == "series" && episodes.isNotEmpty()) {
                val seasons = episodes.map { it.season }.distinct().sorted()
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Seasons", style = MaterialTheme.typography.titleSmall, color = QuantumCyan)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            seasons.forEach { s ->
                                FilterChip(
                                    selected = selectedSeason == s,
                                    onClick = {
                                        selectedSeason = s
                                        selectedEpisode = episodes.firstOrNull { it.season == s }
                                    },
                                    label = { Text(if (s == 0) "Specials" else "Season $s") }
                                )
                            }
                        }
                        val seasonEps = episodes.filter { it.season == selectedSeason }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            seasonEps.forEach { ep ->
                                val isSel = selectedEpisode?.id == ep.id
                                FilterChip(
                                    selected = isSel,
                                    onClick = {
                                        selectedEpisode = ep
                                        queryStreams(ep)
                                    },
                                    label = { Text("E${ep.episode} • ${ep.title.take(18)}") }
                                )
                            }
                        }
                    }
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { queryStreams() },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("fetch_extension_streams_button")
                    ) {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (selectedEpisode != null) {
                                "Load S${selectedEpisode!!.season}E${selectedEpisode!!.episode} Streams"
                            } else {
                                "Load Streams from Addons"
                            }
                        )
                    }
                    OutlinedButton(onClick = onOpenExtensions) {
                        Icon(Icons.Filled.Extension, contentDescription = "Manage extensions")
                    }
                }
            }

            if (isLoadingStreams) {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(28.dp), color = MeshEmerald)
                    }
                }
            }

            streamStatus?.let { msg ->
                item {
                    Surface(
                        color = ObsidianSurfaceHigh,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = AmberAlert,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }

            items(streams, key = { "${it.addonName}_${it.id}_${it.url ?: it.infoHash}" }) { stream ->
                val epSuffix = selectedEpisode?.let { " S${it.season}E${it.episode}" } ?: ""
                val displayTitle = "${item.title}$epSuffix"

                Card(
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = stream.title,
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            StatusPill(
                                label = "${stream.addonKind.badgeLabel} • ${stream.quality ?: "HD"}",
                                color = when (stream.addonKind) {
                                    ExtensionKind.STREMIO -> QuantumCyan
                                    ExtensionKind.NUVIO -> MeshEmerald
                                    ExtensionKind.CLOUDSTREAM -> TorViolet
                                }
                            )
                        }
                        Text(
                            text = stream.subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (stream.isDirectPlayable && stream.url != null) {
                                Button(
                                    onClick = { onPlayInVlc(stream.url, displayTitle, stream.headers) },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Filled.PlayCircle, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Play VLC")
                                }
                                OutlinedButton(
                                    onClick = {
                                        onMultiChunkDownload(stream.url, "$displayTitle.mp4", stream.headers)
                                    },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Filled.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Multi-Chunk")
                                }
                            } else if (stream.infoHash != null) {
                                OutlinedButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString("magnet:?xt=urn:btih:${stream.infoHash}"))
                                        onShowMessage("Copied torrent magnet InfoHash")
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Copy Magnet InfoHash (${stream.infoHash.take(10)}...)")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ExtensionsManagerSheet(
    extensions: List<InstalledExtension>,
    onDismiss: () -> Unit,
    onInstallExtension: (rawUrl: String, preferredKind: ExtensionKind?) -> Unit,
    onToggleExtension: (id: String, enabled: Boolean) -> Unit,
    onRemoveExtension: (id: String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var urlInput by remember { mutableStateOf("") }
    var selectedKind by remember { mutableStateOf<ExtensionKind?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Stremio, Nuvio & CloudStream Addons", style = MaterialTheme.typography.titleLarge)
            Text(
                text = "Paste an addon manifest/repo URL (https://, stremio://, nuvio://, cloudstream://). Declarative CloudStream JSON/Regex repos run safely inside the app sandbox without DEX code loading.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = selectedKind == null,
                    onClick = { selectedKind = null },
                    label = { Text("Auto Detect") }
                )
                ExtensionKind.entries.forEach { kind ->
                    FilterChip(
                        selected = selectedKind == kind,
                        onClick = { selectedKind = kind },
                        label = { Text(kind.badgeLabel) }
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    label = { Text("Manifest / Repo JSON URL") },
                    singleLine = true,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("extension_url_input")
                )
                Button(
                    onClick = {
                        if (urlInput.isNotBlank()) {
                            onInstallExtension(urlInput.trim(), selectedKind)
                            urlInput = ""
                        }
                    },
                    enabled = urlInput.isNotBlank(),
                    modifier = Modifier.testTag("install_extension_button")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = "Install extension")
                }
            }

            HorizontalDivider(color = ObsidianOutline)

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(300.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 24.dp)
            ) {
                items(extensions, key = { it.id }) { ext ->
                    Card(
                        shape = RoundedCornerShape(14.dp),
                        colors = CardDefaults.cardColors(containerColor = ObsidianSurfaceVariant),
                        border = BorderStroke(
                            1.dp,
                            if (ext.isEnabled) QuantumCyan.copy(alpha = 0.35f) else ObsidianOutline
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(ext.name, style = MaterialTheme.typography.titleSmall)
                                    StatusPill(
                                        label = ext.kind.badgeLabel,
                                        color = when (ext.kind) {
                                            ExtensionKind.STREMIO -> QuantumCyan
                                            ExtensionKind.NUVIO -> MeshEmerald
                                            ExtensionKind.CLOUDSTREAM -> TorViolet
                                        }
                                    )
                                }
                                Text(
                                    text = ext.description.ifBlank { ext.sourceUrl },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (!ext.isBuiltIn) {
                                IconButton(onClick = { onRemoveExtension(ext.id) }) {
                                    Icon(Icons.Filled.Delete, contentDescription = "Remove addon", tint = CrimsonAlert)
                                }
                            }
                            Switch(
                                checked = ext.isEnabled,
                                onCheckedChange = { onToggleExtension(ext.id, it) }
                            )
                        }
                    }
                }
            }
        }
    }
}
