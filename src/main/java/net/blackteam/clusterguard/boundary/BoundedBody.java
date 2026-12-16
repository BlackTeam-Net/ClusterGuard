package net.blackteam.clusterguard.boundary;

import java.io.InputStream;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class BoundedBody {
    static byte[] read(InputStream body, int limit, Duration timeout) throws IOException, InterruptedException {
        var executor = Executors.newVirtualThreadPerTaskExecutor();
        var task = executor.submit(() -> body.readNBytes(limit + 1));
        try {
            byte[] data = task.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (data.length > limit) throw new IllegalStateException("Response exceeds size limit");
            return data;
        } catch (TimeoutException e) {
            throw new IllegalStateException("Response body timed out");
        } catch (ExecutionException e) {
            throw new IllegalStateException("Could not read response body", e.getCause());
        } finally {
            task.cancel(true);
            body.close();
            executor.shutdownNow();
        }
    }
}
