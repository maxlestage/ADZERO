package adzero.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SerialWorkerTest {
    @Test
    fun executeAvantLArret() {
        val worker = SerialWorker()
        val done = CountDownLatch(1)
        assertTrue(worker.submit { done.countDown() })
        assertTrue(done.await(5, TimeUnit.SECONDS))
        worker.shutdown()
    }

    @Test
    fun ignoreSansExceptionApresLArret() {
        // Écran détruit (rotation) pendant une action : la tâche qui se termine
        // redemande un rafraîchissement. Rien ne doit être levé sur le fil
        // d'interface, sinon le processus, et le VPN avec lui, tombe.
        val worker = SerialWorker()
        val running = CountDownLatch(1)
        val release = CountDownLatch(1)
        worker.submit {
            running.countDown()
            release.await(5, TimeUnit.SECONDS)
        }
        assertTrue(running.await(5, TimeUnit.SECONDS))
        worker.shutdown()
        assertTrue(worker.isShutdown)
        var ran = false
        assertFalse(worker.submit { ran = true })
        release.countDown()
        Thread.sleep(50)
        assertFalse(ran)
    }
}
