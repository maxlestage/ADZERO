package adzero.android

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * La file des requêtes DNS à transmettre : quelques fils et une file bornée.
 * Pleine, elle refuse la requête (le tunnel répond alors SERVFAIL aussitôt,
 * plutôt que de la laisser attendre sans fin). Une requête restée plus de
 * `staleMs` en file n'est plus transmise : son client a déjà abandonné ou
 * réessayé, et la transmettre ne ferait qu'allonger la file.
 */
class ForwardQueue(
    threads: Int,
    capacity: Int,
    private val staleMs: Long,
    private val clock: () -> Long = System::nanoTime,
) {
    private val pool = ThreadPoolExecutor(
        threads, threads, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(capacity),
    )

    /**
     * Confie `task` à un fil ; si elle a attendu plus de `staleMs`, c'est
     * `stale` qui est appelée à sa place. Faux si la file est pleine ou
     * arrêtée (ni `task` ni `stale` ne seront appelées).
     */
    fun submit(task: () -> Unit, stale: () -> Unit): Boolean {
        val queued = clock()
        return try {
            pool.execute {
                if ((clock() - queued) / 1_000_000L > staleMs) stale() else task()
            }
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    /** Vrai une fois la file arrêtée. */
    val isShutdown: Boolean get() = pool.isShutdown

    /** Arrête les fils ; les requêtes en file sont abandonnées. */
    fun shutdownNow() {
        pool.shutdownNow()
    }
}
