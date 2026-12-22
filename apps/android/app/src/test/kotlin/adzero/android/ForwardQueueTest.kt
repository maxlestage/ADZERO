package adzero.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ForwardQueueTest {
    @Test
    fun fileBorneeEtRequetesPerimees() {
        val queue = ForwardQueue(threads = 1, capacity = 2, staleMs = 100)
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        // Le seul fil est occupé par un résolveur muet.
        assertTrue(queue.submit(task = { started.countDown(); release.await(5, TimeUnit.SECONDS) }, stale = {}))
        assertTrue(started.await(5, TimeUnit.SECONDS))

        val forwarded = AtomicInteger()
        val dropped = AtomicInteger()
        val done = CountDownLatch(2)
        repeat(2) {
            assertTrue(
                queue.submit(
                    task = { forwarded.incrementAndGet(); done.countDown() },
                    stale = { dropped.incrementAndGet(); done.countDown() },
                ),
            )
        }
        // File pleine : refusée tout de suite (le tunnel répond SERVFAIL), au
        // lieu de s'empiler sans limite.
        assertFalse(queue.submit(task = {}, stale = {}))

        // Restées trop longtemps en file : plus transmises.
        Thread.sleep(250)
        release.countDown()
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(0, forwarded.get())
        assertEquals(2, dropped.get())

        // La file désengorgée transmet de nouveau.
        val fresh = CountDownLatch(1)
        assertTrue(queue.submit(task = { fresh.countDown() }, stale = {}))
        assertTrue(fresh.await(5, TimeUnit.SECONDS))

        queue.shutdownNow()
        assertTrue(queue.isShutdown)
        assertFalse(queue.submit(task = {}, stale = {}))
    }
}
