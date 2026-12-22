package adzero.android

import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Un fil de travail unique, hors du fil d'interface. Une tâche soumise après
 * l'arrêt (écran détruit, par exemple par une rotation) est ignorée : elle ne
 * lève pas d'exception sur le fil d'interface, qui ferait tomber le processus,
 * et le service VPN avec lui.
 */
class SerialWorker {
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()

    /** Exécute `task` sur le fil de travail. Faux si le fil est arrêté. */
    fun submit(task: () -> Unit): Boolean {
        if (executor.isShutdown) return false
        return try {
            executor.execute(task)
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    /** Arrête le fil ; les tâches déjà soumises se terminent. */
    fun shutdown() = executor.shutdown()

    /** Vrai une fois le fil arrêté. */
    val isShutdown: Boolean get() = executor.isShutdown
}
