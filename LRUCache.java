package dns_resolver;
import java.util.HashMap;

/**
 * Manual LRU cache implementation using HashMap + Doubly Linked List.
 * Key = domain (String)
 * Value = ip (String)
 * expiry stored as epoch millis.
 */
public class LRUCache {
    private static class Node {
        String key;
        String value;
        long expiry; // epoch millis
        Node prev, next;

        Node(String key, String value, long ttlSeconds) {
            this.key = key;
            this.value = value;
            this.expiry = System.currentTimeMillis() + ttlSeconds * 1000L;
        }

        boolean isExpired() {
            return System.currentTimeMillis() > expiry;
        }
    }

    private final int capacity;
    private final HashMap<String, Node> map;
    private Node head; // most recent
    private Node tail; // least recent

    public LRUCache(int capacity) {
        if (capacity <= 0) throw new IllegalArgumentException("capacity > 0 required");
        this.capacity = capacity;
        this.map = new HashMap<>();
    }

    /**
     * Attempt to get value. If present and not expired, moves node to head.
     * Returns true and appends ip into outValue if found.
     */
    public synchronized boolean get(String key, StringBuilder outValue) {
        Node node = map.get(key);
        if (node == null) return false;

        if (node.isExpired()) {
            // cleanup expired node
            removeNode(node);
            map.remove(key);
            return false;
        }

        moveToHead(node);
        outValue.append(node.value);
        return true;
    }

    /**
     * Put key->value with TTL (seconds). Updates if present.
     */
    public synchronized void put(String key, String value, long ttlSeconds) {
        if (ttlSeconds <= 0) ttlSeconds = 60; // fallback
        Node node = map.get(key);
        if (node != null) {
            node.value = value;
            node.expiry = System.currentTimeMillis() + ttlSeconds * 1000L;
            moveToHead(node);
            return;
        }

        Node newNode = new Node(key, value, ttlSeconds);
        addToHead(newNode);
        map.put(key, newNode);

        if (map.size() > capacity) {
            // evict tail
            if (tail != null) {
                map.remove(tail.key);
                removeNode(tail);
            }
        }
    }

    private void moveToHead(Node node) {
        removeNode(node);
        addToHead(node);
    }

    private void addToHead(Node node) {
        node.prev = null;
        node.next = head;
        if (head != null) head.prev = node;
        head = node;
        if (tail == null) tail = node;
    }

    private void removeNode(Node node) {
        if (node == null) return;
        if (node.prev != null) node.prev.next = node.next;
        else head = node.next;

        if (node.next != null) node.next.prev = node.prev;
        else tail = node.prev;

        node.prev = null;
        node.next = null;
    }

    public synchronized void debugPrint() {
        StringBuilder sb = new StringBuilder();
        sb.append("Cache: ");
        Node cur = head;
        while (cur != null) {
            sb.append("[").append(cur.key).append(" -> ").append(cur.value)
              .append(" (exp=").append(cur.expiry).append(")] ");
            cur = cur.next;
        }
        System.out.println(sb.toString());
    }
}
