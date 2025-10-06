package dns_resolver;

import java.net.*;
import java.util.*;

/**
 * DNSResolver CLI:
 * Usage: java DNSResolver <domain> [resolver_ip] [cache_size]
 *
 * - Builds a DNS A query, sends via UDP, parses response, caches result in manual LRUCache.
 */
public class DNSResolver {

    public static boolean sendQueryAndRecv(String serverIp, int port, byte[] query, byte[] outBufHolder[]) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            socket.setSoTimeout(2000);

            InetAddress addr = InetAddress.getByName(serverIp);
            DatagramPacket packet = new DatagramPacket(query, query.length, addr, port);
            socket.send(packet);

            byte[] buf = new byte[4096];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);

            int len = resp.getLength();
            outBufHolder[0] = Arrays.copyOf(buf, len);
            return true;
        } catch (Exception e) {
            // silent failure; caller handles it
            return false;
        } finally {
            if (socket != null) socket.close();
        }
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.out.println("Usage: java DNSResolver <domain> [resolver_ip] [cache_size]");
            return;
        }

        String domain = args[0];
        String resolver = (args.length >= 2) ? args[1] : "8.8.8.8";
        int cacheSize = (args.length >= 3) ? Integer.parseInt(args[2]) : 100;

        LRUCache cache = new LRUCache(cacheSize);

        // Check cache
        StringBuilder out = new StringBuilder();
        if (cache.get(domain, out)) {
            System.out.println(domain + " -> " + out.toString() + " (cached)");
            return;
        }

        int txid = new Random().nextInt(0xFFFF);
        byte[] query = DNSProtocol.buildQueryPacket(txid, domain);

        byte[][] holder = new byte[1][];
        if (!sendQueryAndRecv(resolver, 53, query, holder)) {
            System.err.println("No response from resolver " + resolver);
            return;
        }

        byte[] resp = holder[0];
        List<Map.Entry<String, Long>> answers = DNSProtocol.parseResponse(resp, txid);
        if (answers.isEmpty()) {
            System.err.println("No A record found for " + domain);
            return;
        }

        String ip = answers.get(0).getKey();
        long ttl = answers.get(0).getValue();
        if (ttl <= 0) ttl = 60;
        cache.put(domain, ip, ttl);

        System.out.println(domain + " -> " + ip + " (TTL=" + ttl + "s)");
    }
}

