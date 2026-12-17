package com.example

import android.app.Application
import com.example.data.local.AppDatabase
import com.example.data.repository.AetherRepository
import com.example.data.repository.SettingsRepository
import com.example.p2p.P2pNetworkEngine
import com.example.tor.EmbeddedTorManager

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

    override fun onCreate() {
        super.onCreate()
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
    }

    override fun onTerminate() {
        torManager.stopTor()
        p2pEngine.shutdown()
        super.onTerminate()
    }
}
