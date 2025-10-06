package dns_resolver;

import java.util.*;
import java.nio.charset.StandardCharsets;

/**
 * DNSProtocol: build query packet (A record), parse responses (A records).
 * Implements name encoding and decoding (with compression support) similar to RFC1035.
 */
public class DNSProtocol {

    public static byte[] buildQueryPacket(int id, String domain) {
        // Simple fixed-size buffer (512 is typical DNS UDP limit)
        byte[] buffer = new byte[512];
        int idx = 0;

        // Header (12 bytes)
        putShort(buffer, idx, (short) id); idx += 2;
        putShort(buffer, idx, (short) 0x0100); idx += 2; // flags: standard query, RD=1
        putShort(buffer, idx, (short) 1); idx += 2; // QDCOUNT
        putShort(buffer, idx, (short) 0); idx += 2; // ANCOUNT
        putShort(buffer, idx, (short) 0); idx += 2; // NSCOUNT
        putShort(buffer, idx, (short) 0); idx += 2; // ARCOUNT

        // QNAME: encode domain labels
        String[] labels = domain.split("\\.");
        for (String lab : labels) {
            byte[] lb = lab.getBytes(StandardCharsets.US_ASCII);
            if (lb.length > 63) throw new IllegalArgumentException("label too long");
            buffer[idx++] = (byte) lb.length;
            System.arraycopy(lb, 0, buffer, idx, lb.length);
            idx += lb.length;
        }
        buffer[idx++] = 0; // terminator

        // QTYPE = A (1)
        putShort(buffer, idx, (short) 1); idx += 2;
        // QCLASS = IN (1)
        putShort(buffer, idx, (short) 1); idx += 2;

        return Arrays.copyOf(buffer, idx);
    }

    /**
     * Parse response bytes and return list of (ipString, ttlSeconds) pairs for A records.
     */
    public static List<Map.Entry<String, Long>> parseResponse(byte[] resp, int txid) {
        List<Map.Entry<String, Long>> answers = new ArrayList<>();
        if (resp == null || resp.length < 12) return answers;

        int idx = 0;
        int id = readU16(resp, idx); idx += 2;
        if (id != (txid & 0xFFFF)) return answers; // txid mismatch

        int flags = readU16(resp, idx); idx += 2;
        int qdcount = readU16(resp, idx); idx += 2;
        int ancount = readU16(resp, idx); idx += 2;
        int nscount = readU16(resp, idx); idx += 2;
        int arcount = readU16(resp, idx); idx += 2;

        // Skip question section(s)
        for (int i = 0; i < qdcount; i++) {
            String qname = parseName(resp, idx);
            if (qname == null) return answers;
            // parseName updates idx indirectly via a wrapper; but parseName returns pair (name, newIdx)
            // We'll use the helper that returns an IntHolder
            IntHolder ih = parseNameWithIndex(resp, idx);
            if (ih == null) return answers;
            idx = ih.idx;
            // skip QTYPE + QCLASS (4 bytes)
            idx += 4;
            if (idx > resp.length) return answers;
        }

        // Parse answers
        for (int i = 0; i < ancount; i++) {
            IntHolder ih = parseNameWithIndex(resp, idx);
            if (ih == null) return answers;
            String name = ih.name;
            idx = ih.idx;

            if (idx + 10 > resp.length) return answers; // need TYPE(2) CLASS(2) TTL(4) RDLEN(2)
            int type = readU16(resp, idx); idx += 2;
            int cls  = readU16(resp, idx); idx += 2;
            long ttl = readU32(resp, idx); idx += 4;
            int rdlen = readU16(resp, idx); idx += 2;

            if (idx + rdlen > resp.length) return answers;

            if (type == 1 && cls == 1 && rdlen == 4) { // A record
                int b1 = resp[idx] & 0xFF;
                int b2 = resp[idx+1] & 0xFF;
                int b3 = resp[idx+2] & 0xFF;
                int b4 = resp[idx+3] & 0xFF;
                String ip = String.format("%d.%d.%d.%d", b1, b2, b3, b4);
                answers.add(new AbstractMap.SimpleEntry<>(ip, ttl));
            }
            idx += rdlen;
        }

        return answers;
    }

    // ===== helpers =====

    private static void putShort(byte[] buf, int idx, short v) {
        buf[idx] = (byte) ((v >> 8) & 0xFF);
        buf[idx+1] = (byte) (v & 0xFF);
    }

    private static int readU16(byte[] buf, int idx) {
        return ((buf[idx] & 0xFF) << 8) | (buf[idx+1] & 0xFF);
    }

    private static long readU32(byte[] buf, int idx) {
        return ((long)(buf[idx] & 0xFF) << 24) |
               ((long)(buf[idx+1] & 0xFF) << 16) |
               ((long)(buf[idx+2] & 0xFF) << 8) |
               ((long)(buf[idx+3] & 0xFF));
    }

    /**
     * Parse domain name from message bytes starting at offset idx.
     * This version returns only the name as String but does NOT return new index (not safe for compression).
     * We will not use this; instead use parseNameWithIndex below.
     */
    private static String parseName(byte[] msg, int idx) {
        IntHolder ih = parseNameWithIndex(msg, idx);
        return ih == null ? null : ih.name;
    }

    // Holder used to return both parsed name and updated index.
    private static class IntHolder {
        String name;
        int idx;
        IntHolder(String name, int idx) { this.name = name; this.idx = idx; }
    }

    /**
     * Parses a domain name that may use compression pointers.
     * Returns IntHolder with (parsedName, newIndexAfterName)
     */
    private static IntHolder parseNameWithIndex(byte[] msg, int startIdx) {
        if (startIdx >= msg.length) return null;
        StringBuilder name = new StringBuilder();
        int idx = startIdx;
        boolean jumped = false;
        int jumpTo = -1;
        int safety = 0;

        while (true) {
            if (idx >= msg.length) return null;
            int len = msg[idx] & 0xFF;
            // pointer?
            if ((len & 0xC0) == 0xC0) {
                if (idx + 1 >= msg.length) return null;
                int b2 = msg[idx+1] & 0xFF;
                int pointer = ((len & 0x3F) << 8) | b2;
                if (!jumped) {
                    jumpTo = idx + 2;
                    jumped = true;
                }
                idx = pointer;
                // continue parsing from pointer
                safety++;
                if (safety > 128) return null;
                continue;
            } else if (len == 0) {
                idx++;
                break;
            } else {
                idx++;
                if (idx + len > msg.length) return null;
                if (name.length() > 0) name.append('.');
                name.append(new String(msg, idx, len, StandardCharsets.US_ASCII));
                idx += len;
            }
            safety++;
            if (safety > 256) return null; // avoid infinite loops on malformed packets
        }

        if (jumped) return new IntHolder(name.toString(), jumpTo);
        else return new IntHolder(name.toString(), idx);
    }
}
