package com.demo.netguard.model;

import java.time.Instant;
import java.util.Objects;

/** Metadata for one proxied connection attempt; never page content or private request details.
 *
 * <p>The destination is a hostname only. Do not put a full URL, path, query, credentials,
 * headers, cookies, request/response bodies, or TLS data in this record. The source IP is
 * the address observed on the client-to-proxy socket; it is not a verified user or device
 * identity.
 *
 * <p>Supported methods are {@code GET}, {@code HEAD}, and {@code CONNECT}. Supported
 * protocols are {@code HTTP} and {@code HTTPS_TUNNEL}. Outcomes are {@code CONNECTED},
 * {@code FAILED}, and {@code DENIED}; {@code CONNECTED} means the upstream TCP connection
 * succeeded, not that an HTTP response was successful. A {@code DENIED} outcome represents
 * an operational safety-policy decision, not an intrusion verdict. The one exception is an
 * automatic rate-limit block: reason {@code RATE_LIMIT_EXCEEDED}, logged once per block, with
 * {@code "-"} for method, destination and protocol and port 0 because the request is never read.
 * A request that matches an attack signature is refused with reason
 * {@code MALICIOUS_PATTERN_DETECTED:<threat>}; the matched text itself is never logged.
 *
 * @param at UTC event timestamp
 * @param sourceIp IP address observed from the client socket connected to the proxy
 * @param method supported HTTP proxy method: {@code GET}, {@code HEAD}, or {@code CONNECT}
 * @param destination destination hostname only, without URL path or query
 * @param port destination TCP port
 * @param protocol {@code HTTP} or {@code HTTPS_TUNNEL}
 * @param outcome {@code CONNECTED}, {@code FAILED}, or {@code DENIED}
 * @param reason operational reason for the outcome
 */
public record FlowEvent(Instant at, String sourceIp, String method,
                        String destination, int port, String protocol,
                        String outcome, String reason) {
    /** Ensures the event has a timestamp before it can be stored or serialized.
     * @param at event time in UTC
     * @param sourceIp client address observed by the proxy
     * @param method proxied method or placeholder for a request rejected before parsing
     * @param destination hostname only, without path, query, headers, or body
     * @param port requested destination port
     * @param protocol HTTP, HTTPS_TUNNEL, or placeholder when unavailable
     * @param outcome connection result category
     * @param reason operational reason code for that result
     */
    public FlowEvent {
        Objects.requireNonNull(at, "at");
    }

    /** Escapes metadata text for safe insertion into one JSON string value.
     * @param s event field text that may contain quotes, slashes, or control characters
     * @return JSON-escaped text without surrounding quotation marks
     */
    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder escaped = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (c < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) c));
                    } else {
                        escaped.append(c);
                    }
                }
            }
        }
        return escaped.toString();
    }
    /** Serializes this connection metadata record as a single JSON object.
     * @return JSON text containing event time and metadata fields, with no request contents
     */
    public String json() {
        return "{\"at\":\"" + at + "\",\"sourceIp\":\"" + esc(sourceIp)
            + "\",\"method\":\"" + esc(method) + "\",\"destination\":\""
            + esc(destination) + "\",\"port\":" + port + ",\"protocol\":\""
            + esc(protocol) + "\",\"outcome\":\"" + esc(outcome)
            + "\",\"reason\":\"" + esc(reason) + "\"}";
    }
}
