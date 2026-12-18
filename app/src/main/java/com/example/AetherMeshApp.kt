package com.example

import android.app.Application
import android.net.Uri
import com.example.data.local.AppDatabase
import com.example.data.repository.AetherRepository
import com.example.data.repository.SettingsRepository
import com.example.download.MultiChunkDownloader
import com.example.p2p.FileChunker
import com.example.p2p.P2pNetworkEngine
import com.example.p2p.TorrentStreamServer
import com.example.tor.EmbeddedTorManager
import com.example.update.UpdateManager

class AetherMeshApp : Application() {

    lateinit var database: AppDatabase
        private set
    lateinit var settingsRepository: SettingsRepository
        private set
    lateinit var p2pEngine: P2pNetworkEngine
        private set
    lateinit var torManager: EmbeddedTorManager
        private set
    lateinit var repository: AetherRepository
        private set
    lateinit var multiChunkDownloader: MultiChunkDownloader
        private set
    lateinit var torrentStreamServer: TorrentStreamServer
        private set
    lateinit var updateManager: UpdateManager
        private set

    override fun onCreate() {
        super.onCreate()
        // First: capture even a crash in the init below for next launch.
        CrashCapture.install(this)
        database = AppDatabase.getInstance(this)
        settingsRepository = SettingsRepository(this)
        p2pEngine = P2pNetworkEngine(this)
        torManager = EmbeddedTorManager(this)
        repository = AetherRepository(
            context = this,
            db = database,
            settingsRepository = settingsRepository,
            p2pEngine = p2pEngine,
            torManager = torManager
        )
        torrentStreamServer = TorrentStreamServer()
        updateManager = UpdateManager(this)
        multiChunkDownloader = MultiChunkDownloader(this) { downloadedFile, _ ->
            val swarmEntity = FileChunker.ingestUriToSwarm(
                context = this,
                uri = Uri.fromFile(downloadedFile),
                chatId = null
            )
            if (swarmEntity != null) {
                database.swarmFileDao().upsertFile(swarmEntity)
            }
        }
    }

    override fun onTerminate() {
        torrentStreamServer.shutdown()
        torManager.stopTor()
        p2pEngine.shutdown()
        super.onTerminate()
    }
}
