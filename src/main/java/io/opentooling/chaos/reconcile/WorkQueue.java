package io.opentooling.chaos.reconcile;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.DelayQueue;
import java.util.concurrent.Delayed;
import java.util.concurrent.TimeUnit;

/**
 * Keys waiting to be reconciled. A key is queued at most once: adding it again only brings it
 * forward. Failures back off exponentially per key, from 1s to 5 minutes.
 */
public final class WorkQueue {

  private static final Duration MIN_BACKOFF = Duration.ofSeconds(1);
  private static final Duration MAX_BACKOFF = Duration.ofMinutes(5);

  private final DelayQueue<Item> queue = new DelayQueue<>();
  private final Map<String, Instant> due = new HashMap<>();
  private final Map<String, Integer> failures = new HashMap<>();
  private final Clock clock;

  public WorkQueue(Clock clock) {
    this.clock = clock;
  }

  public void add(String key) {
    addAfter(key, Duration.ZERO);
  }

  /** Queues a key to be handed out after {@code delay}, unless it is already due sooner. */
  public synchronized void addAfter(String key, Duration delay) {
    Instant at = clock.instant().plus(delay);
    Instant current = due.get(key);
    if (current != null && !current.isAfter(at)) {
      return;
    }
    due.put(key, at);
    queue.add(new Item(key, at, clock));
  }

  /** Queues a key again after its next backoff. */
  public synchronized void retry(String key) {
    int n = failures.merge(key, 1, Integer::sum);
    Duration backoff = MIN_BACKOFF.multipliedBy(1L << Math.min(n - 1, 20));
    addAfter(key, backoff.compareTo(MAX_BACKOFF) > 0 ? MAX_BACKOFF : backoff);
  }

  /** Clears a key's failure count after it reconciled cleanly. */
  public synchronized void forget(String key) {
    failures.remove(key);
  }

  /** Blocks until a key is due and returns it. */
  public String take() throws InterruptedException {
    while (true) {
      Item item = queue.take();
      synchronized (this) {
        // Skip entries superseded by an earlier addAfter of the same key.
        if (item.at.equals(due.get(item.key))) {
          due.remove(item.key);
          return item.key;
        }
      }
    }
  }

  /** Returns a due key without blocking, or null. For tests. */
  synchronized String poll() {
    Item item;
    while ((item = queue.poll()) != null) {
      if (item.at.equals(due.get(item.key))) {
        due.remove(item.key);
        return item.key;
      }
    }
    return null;
  }

  synchronized int size() {
    return due.size();
  }

  private record Item(String key, Instant at, Clock clock) implements Delayed {
    @Override
    public long getDelay(TimeUnit unit) {
      return unit.convert(Duration.between(clock.instant(), at).toNanos(), TimeUnit.NANOSECONDS);
    }

    @Override
    public int compareTo(Delayed o) {
      return at.compareTo(((Item) o).at);
    }
  }
}
