package adzero.android

import adzero.engine.Engine
import adzero.engine.EngineConfig
import adzero.engine.EngineException
import adzero.engine.version
import android.app.Application
import java.io.File

/**
 * Le moteur est unique dans le processus : le service VPN et l'écran
 * partagent la même instance (elle est sûre entre fils).
 */
class AdzeroApplication : Application() {
    private var cached: Engine? = null

    /** Message de la dernière erreur d'ouverture du moteur. */
    @Volatile
    var engineError: String? = null
        private set

    /** Le moteur, ouvert à la première demande ; `null` s'il ne peut pas l'être. */
    @Synchronized
    fun engine(): Engine? {
        cached?.let { return it }
        return try {
            Engine(EngineConfig(File(filesDir, "adzero.db").path, emptyList())).also {
                // Listes recommandées (publicités du monde entier et de chaque
                // région) : ajoutées sans rien demander, téléchargées à la
                // prochaine mise à jour ; une liste retirée n'est pas remise.
                runCatching { it.addCatalogLists() }
                cached = it
                engineError = null
            }
        } catch (e: EngineException) {
            engineError = e.message
            null
        }
    }

    /** Le téléchargeur des listes de l'application. */
    fun fetcher(): HttpsListFetcher = HttpsListFetcher(userAgent = "adzero-android/${version()}")
}
