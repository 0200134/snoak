package com.snoak.py;

import com.snoak.py.Interpreter.Native;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * Script-visible networking blocks that snap together:
 * {@code net.get(url).header(k, v).send().pipe(ch)}, {@code ch.pipe(other)}.
 * Every network call is checked against the {@link NetPolicy}; redirects are never followed.
 */
final class Net {
    private Net() {}

    private static final int MAX_REQUEST_BYTES = 1_048_576;
    private static final RateLimit REQUEST_RATE = new RateLimit(60, System::nanoTime);

    /** Shared across script runs loaded by this copy of Snoak, including runs on different threads. */
    static final class RateLimit {
        private static final long WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);
        private final int maximum;
        private final LongSupplier clock;
        private final ArrayDeque<Long> attempts = new ArrayDeque<>();

        RateLimit(int maximum, LongSupplier clock) {
            if (maximum < 1) throw new IllegalArgumentException("rate limit must be positive");
            this.maximum = maximum;
            this.clock = clock;
        }

        synchronized void acquire() {
            long now = clock.getAsLong();
            while (!attempts.isEmpty() && now - attempts.peekFirst() >= WINDOW_NANOS) attempts.removeFirst();
            if (attempts.size() >= maximum) throw new PyException("LimitError", "network request rate limit exceeded");
            attempts.addLast(now);
        }
    }

    /** Enforces the per-request deadline while a response body is streaming. */
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "snoak-net-watchdog");
        t.setDaemon(true);
        return t;
    });

    private static PyException netErr(String msg) { return new PyException("NetworkError", msg); }

    private static Object arg(List<Object> a, int i, String fn) {
        if (a.size() <= i) throw new PyException("TypeError", fn + "() missing required argument");
        return a.get(i);
    }

    private static String sarg(List<Object> a, int i, String fn) {
        if (!(arg(a, i, fn) instanceof String s)) throw new PyException("TypeError", fn + "() argument must be str");
        return s;
    }

    private static PyException noMethod(Native n, String m) {
        return new PyException("AttributeError", "'" + n.typeName() + "' object has no attribute '" + m + "'");
    }

    /** The {@code net} global. {@link #close()} it when the run ends: it owns an HTTP client and its threads. */
    static final class Namespace implements Native, AutoCloseable {
        private final NetPolicy policy;
        private final LongSupplier remainingMillis;
        private final RateLimit rateLimit;
        private final Map<String, Channel> named = new HashMap<>();
        private int channels;
        private int requests;
        private HttpClient client;

        Namespace(NetPolicy policy, LongSupplier remainingMillis) {
            this(policy, remainingMillis, REQUEST_RATE);
        }

        Namespace(NetPolicy policy, LongSupplier remainingMillis, RateLimit rateLimit) {
            this.policy = policy;
            this.remainingMillis = remainingMillis;
            this.rateLimit = rateLimit;
        }

        @Override public String typeName() { return "net"; }

        @Override public String toString() { return "<net>"; }

        /** Releases the HTTP client's selector thread now instead of whenever the GC finds it. */
        @Override public void close() {
            HttpClient c = client;
            client = null;
            if (c != null) c.shutdownNow();
        }

        @Override public Object call(String m, List<Object> a) {
            switch (m) {
                case "get": return new Request(this, "GET", validate(sarg(a, 0, m)), null);
                case "post": return new Request(this, "POST", validate(sarg(a, 0, m)), a.size() > 1 ? body(a.get(1)) : "");
                case "channel": {
                    if (a.isEmpty() || a.get(0) == null) return newChannel();
                    String name = sarg(a, 0, m);
                    Channel c = named.get(name);
                    if (c == null) { c = newChannel(); named.put(name, c); }
                    return c;
                }
                default: throw noMethod(this, m);
            }
        }

        private Channel newChannel() {
            if (++channels > policy.maxChannels()) throw new PyException("LimitError", "channel limit exceeded");
            return new Channel(policy.maxChannelSize());
        }

        private URI validate(String url) {
            if (policy.allowedHosts().isEmpty()) throw netErr("network access is not permitted");
            URI u;
            try { u = new URI(url); } catch (java.net.URISyntaxException e) { throw new PyException("ValueError", "invalid url"); }
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            if (!(scheme.equals("https") || (scheme.equals("http") && policy.allowHttp()))) {
                throw netErr("scheme not permitted: " + (scheme.isEmpty() ? "(none)" : scheme));
            }
            String host = u.getHost();
            if (host == null || u.getUserInfo() != null) throw new PyException("ValueError", "invalid url");
            host = host.toLowerCase(Locale.ROOT);
            if (!hostAllowed(host)) throw netErr("host not permitted: " + host);
            if (!policy.allowPrivateAddresses() && !policy.hasProxy()) checkPublic(host);
            return u;
        }

        private boolean hostAllowed(String host) {
            for (String p : policy.allowedHosts()) {
                String pat = p.toLowerCase(Locale.ROOT);
                if (pat.startsWith("*.") ? host.endsWith(pat.substring(1)) && host.length() > pat.length() - 1 : host.equals(pat)) return true;
            }
            return false;
        }

        private void checkPublic(String host) {
            InetAddress[] all;
            try { all = InetAddress.getAllByName(host); } catch (UnknownHostException e) { throw netErr("unknown host: " + host); }
            for (InetAddress ip : all) {
                if (policy.inVpn(ip)) continue;
                if (nonPublic(ip.getAddress())) throw netErr("host resolves to a non-public address: " + host);
            }
        }

        Response send(Request r) {
            if (++requests > policy.maxRequests()) throw new PyException("LimitError", "network request limit exceeded");
            if (!policy.hasProxy()) rejectImplicitProxy(r.uri);
            // Re-check right before connecting (DNS can change between validate() and here, e.g. DNS rebinding).
            if (!policy.allowPrivateAddresses() && !policy.hasProxy()) checkPublic(r.uri.getHost());
            long left = remainingMillis.getAsLong();
            if (left <= 0) throw new PyException("LimitError", "time limit exceeded");
            long timeout = Math.min(Math.min(policy.timeoutMillis(), left), r.timeoutMillis > 0 ? r.timeoutMillis : Long.MAX_VALUE);
            try {
                if (client == null) {
                    HttpClient.Builder cb = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                            .connectTimeout(Duration.ofMillis(Math.max(1, timeout)));
                    if (policy.hasProxy()) {
                        cb.proxy(java.net.ProxySelector.of(new java.net.InetSocketAddress(policy.proxyHost(), policy.proxyPort())));
                    } else {
                        cb.proxy(java.net.ProxySelector.of(null));
                    }
                    client = cb.build();
                }
                HttpRequest.Builder b = HttpRequest.newBuilder(r.uri).timeout(Duration.ofMillis(Math.max(1, timeout)));
                r.headers.forEach(b::header);
                b.method(r.method, r.body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(r.body, StandardCharsets.UTF_8));
                long deadline = System.nanoTime() + Duration.ofMillis(Math.max(1, timeout)).toNanos();
                HttpRequest request = b.build();
                rateLimit.acquire();
                HttpResponse<InputStream> resp = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
                // HttpRequest.timeout() only covers the wait for the response headers, so the body read gets its own
                // deadline: a watchdog closes the stream, which unblocks the reader and releases the connection.
                InputStream in = resp.body();
                AtomicBoolean timedOut = new AtomicBoolean();
                ScheduledFuture<?> watchdog = WATCHDOG.schedule(() -> {
                    timedOut.set(true);
                    try { in.close(); } catch (IOException ignored) { /* closing only aborts the read */ }
                }, Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                try (in) {
                    byte[] data;
                    try {
                        data = in.readNBytes((int) Math.min(policy.maxResponseBytes() + 1, Integer.MAX_VALUE - 8));
                    } catch (IOException e) {
                        if (timedOut.get()) throw new PyException("TimeoutError", "request timed out");
                        throw e;
                    } finally {
                        watchdog.cancel(false);
                    }
                    if (timedOut.get()) throw new PyException("TimeoutError", "request timed out");
                    if (data.length > policy.maxResponseBytes()) throw new PyException("LimitError", "response size limit exceeded");
                    Map<String, String> hs = new LinkedHashMap<>();
                    resp.headers().map().forEach((k, v) -> hs.put(k.toLowerCase(Locale.ROOT), String.join(", ", v)));
                    return new Response(resp.statusCode(), hs, new String(data, StandardCharsets.UTF_8));
                }
            } catch (IOException e) {
                // A timeout while the body is streaming arrives as an IOException wrapping the HttpTimeoutException.
                for (Throwable c = e; c != null; c = c.getCause()) {
                    if (c instanceof HttpTimeoutException) throw new PyException("TimeoutError", "request timed out");
                }
                throw netErr("request failed: " + e.getClass().getSimpleName());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new PyException("LimitError", "execution interrupted");
            } catch (IllegalArgumentException e) {
                // e.g. a restricted or malformed header; the JDK's message is host text, so it stays out of the script.
                throw new PyException("ValueError", "request rejected: invalid header or url");
            }
        }

        private void rejectImplicitProxy(URI uri) {
            java.net.ProxySelector selector = java.net.ProxySelector.getDefault();
            if (selector == null) return;
            List<java.net.Proxy> proxies = selector.select(uri);
            if (proxies == null || proxies.isEmpty()
                    || proxies.stream().anyMatch(p -> p == null || p.type() != java.net.Proxy.Type.DIRECT)) {
                throw netErr("JVM proxy requires explicit Snoak proxy configuration");
            }
        }
    }

    /** A request that has not been sent yet; configuration calls return the same block for chaining. */
    static final class Request implements Native {
        private final Namespace ns;
        final String method;
        final URI uri;
        String body;
        long timeoutMillis;
        final Map<String, String> headers = new LinkedHashMap<>();

        Request(Namespace ns, String method, URI uri, String body) {
            this.ns = ns; this.method = method; this.uri = uri; this.body = body;
        }

        @Override public String typeName() { return "request"; }

        @Override public String toString() { return "<request " + method + " " + uri.getHost() + ">"; }

        @Override public Object call(String m, List<Object> a) {
            switch (m) {
                case "header":
                    if (headers.size() >= 32) throw new PyException("LimitError", "too many headers");
                    headers.put(sarg(a, 0, m), sarg(a, 1, m));
                    return this;
                case "body": body = body(arg(a, 0, m)); return this;
                case "timeout":
                    if (!(arg(a, 0, m) instanceof Long t) || t <= 0) throw new PyException("ValueError", "timeout must be a positive int (ms)");
                    timeoutMillis = t;
                    return this;
                case "send": return ns.send(this);
                default: throw noMethod(this, m);
            }
        }
    }

    static final class Response implements Native {
        private final long status;
        private final Map<String, String> headers;
        private final String text;

        Response(long status, Map<String, String> headers, String text) {
            this.status = status; this.headers = headers; this.text = text;
        }

        @Override public String typeName() { return "response"; }

        @Override public String toString() { return "<response " + status + ">"; }

        @Override public Object call(String m, List<Object> a) {
            switch (m) {
                case "status": return status;
                case "ok": return status >= 200 && status < 300;
                case "text": return text;
                case "json": return Json.parse(text);
                case "header": return headers.get(sarg(a, 0, m).toLowerCase(Locale.ROOT));
                case "raise_for_status":
                    if (status >= 400) throw netErr("HTTP " + status);
                    return this;
                case "pipe": {
                    if (!(arg(a, 0, m) instanceof Channel c)) throw new PyException("TypeError", "pipe() expects a channel");
                    c.send(text);
                    return c;
                }
                default: throw noMethod(this, m);
            }
        }
    }

    /**
     * True for addresses a script must not reach without {@code allow-private-addresses}: private, loopback, link-local,
     * CGNAT, multicast, reserved and unspecified ranges, and IPv6 forms that carry an IPv4 address (IPv4-mapped,
     * IPv4-compatible, NAT64 {@code 64:ff9b::/96}, 6to4 {@code 2002::/16}) when that IPv4 address is non-public.
     * Local-use NAT64 ({@code 64:ff9b:1::/48}) and Teredo ({@code 2001::/32}) are refused outright.
     */
    static boolean nonPublic(byte[] b) {
        if (b.length == 4) return nonPublicV4(b[0] & 0xff, b[1] & 0xff, b[2] & 0xff, b[3] & 0xff);
        if (b.length != 16) return true;
        int w0 = ((b[0] & 0xff) << 8) | (b[1] & 0xff), w1 = ((b[2] & 0xff) << 8) | (b[3] & 0xff);
        boolean first80Zero = true;
        for (int i = 0; i < 10; i++) if (b[i] != 0) { first80Zero = false; break; }
        if (first80Zero) {
            int w5 = ((b[10] & 0xff) << 8) | (b[11] & 0xff);
            // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible, which also covers :: and ::1 as 0.0.0.0 and 0.0.0.1)
            if (w5 == 0xffff || w5 == 0) return nonPublicV4(b[12] & 0xff, b[13] & 0xff, b[14] & 0xff, b[15] & 0xff);
            return true; // the rest of ::/80 is not routable
        }
        if (w0 == 0x0064 && w1 == 0xff9b) {
            boolean wellKnown = true;
            for (int i = 4; i < 12; i++) if (b[i] != 0) { wellKnown = false; break; }
            if (wellKnown) return nonPublicV4(b[12] & 0xff, b[13] & 0xff, b[14] & 0xff, b[15] & 0xff);
            return true; // 64:ff9b:1::/48 is local-use NAT64
        }
        if (w0 == 0x2002) return nonPublicV4(b[2] & 0xff, b[3] & 0xff, b[4] & 0xff, b[5] & 0xff);
        if (w0 == 0x2001 && w1 == 0x0000) return true; // Teredo embeds an obfuscated client address
        if ((b[0] & 0xfe) == 0xfc) return true;                       // fc00::/7 unique local
        if ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0x80) return true; // fe80::/10 link-local
        if ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0xc0) return true; // fec0::/10 site-local (deprecated)
        if ((b[0] & 0xff) == 0xff) return true;                       // ff00::/8 multicast
        if (w0 == 0x0100 && w1 == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0) return true; // 100::/64 discard
        return false;
    }

    private static boolean nonPublicV4(int a, int b, int c, int d) {
        return a == 0                                  // 0.0.0.0/8 "this network"
                || a == 10                             // 10/8 private
                || a == 127                            // loopback
                || (a == 100 && (b & 0xc0) == 64)      // 100.64/10 CGNAT
                || (a == 169 && b == 254)              // link-local, cloud metadata
                || (a == 172 && (b & 0xf0) == 16)      // 172.16/12 private
                || (a == 192 && b == 0 && c == 0)      // 192.0.0/24 IETF protocol assignments
                || (a == 192 && b == 168)              // 192.168/16 private
                || (a == 198 && (b & 0xfe) == 18)      // 198.18/15 benchmarking
                || a >= 224;                           // multicast, 240/4 reserved, broadcast
    }

    /** Bounded in-process queue. Non-blocking: scripts are single-threaded, so waiting could never succeed. */
    static final class Channel implements Native {
        private final ArrayDeque<Object> queue = new ArrayDeque<>();
        private final int capacity;
        private boolean closed;

        Channel(int capacity) { this.capacity = capacity; }

        void send(Object v) {
            if (closed) throw netErr("send on closed channel");
            if (queue.size() >= capacity) throw netErr("channel is full");
            queue.add(v);
        }

        @Override public String typeName() { return "channel"; }

        @Override public String toString() { return "<channel size=" + queue.size() + (closed ? " closed" : "") + ">"; }

        @Override public Object call(String m, List<Object> a) {
            switch (m) {
                case "send": send(arg(a, 0, m)); return this;
                case "recv": return queue.isEmpty() ? (a.isEmpty() ? null : a.get(0)) : queue.poll();
                case "drain": { List<Object> r = new ArrayList<>(queue); queue.clear(); return r; }
                case "size": return (long) queue.size();
                case "close": closed = true; return this;
                case "closed": return closed;
                case "pipe": {
                    if (!(arg(a, 0, m) instanceof Channel dst)) throw new PyException("TypeError", "pipe() expects a channel");
                    if (dst != this) while (!queue.isEmpty()) dst.send(queue.poll());
                    return dst;
                }
                default: throw noMethod(this, m);
            }
        }
    }

    private static String body(Object v) {
        String result;
        if (v instanceof String s) {
            if (s.length() > MAX_REQUEST_BYTES) throw requestTooLarge();
            result = s;
        } else {
            BoundedBody sb = new BoundedBody();
            Json.write(v, sb, 0);
            result = sb.toString();
        }
        if (result.getBytes(StandardCharsets.UTF_8).length > MAX_REQUEST_BYTES) throw requestTooLarge();
        return result;
    }

    private static PyException requestTooLarge() { return new PyException("LimitError", "request size limit exceeded"); }

    private static final class BoundedBody {
        private final StringBuilder text = new StringBuilder();

        BoundedBody append(char c) {
            if (text.length() >= MAX_REQUEST_BYTES) throw requestTooLarge();
            text.append(c);
            return this;
        }

        BoundedBody append(String s) {
            if (s.length() > MAX_REQUEST_BYTES - text.length()) throw requestTooLarge();
            text.append(s);
            return this;
        }

        @Override public String toString() { return text.toString(); }
    }

    /** Minimal JSON reader/writer onto the interpreter's value model. */
    static final class Json {
        private static final int MAX_DEPTH = 64;
        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            Json j = new Json(text);
            Object v = j.value(0);
            j.ws();
            if (j.i != text.length()) throw j.bad();
            return v;
        }

        private PyException bad() { return new PyException("ValueError", "invalid JSON at position " + i); }

        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        private Object value(int depth) {
            if (depth > MAX_DEPTH) throw new PyException("ValueError", "JSON nested too deeply");
            ws();
            if (i >= s.length()) throw bad();
            char c = s.charAt(i);
            if (c == '{') {
                i++;
                Map<Object, Object> m = new LinkedHashMap<>();
                ws();
                if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
                while (true) {
                    ws();
                    if (i >= s.length() || s.charAt(i) != '"') throw bad();
                    String k = string();
                    ws();
                    if (i >= s.length() || s.charAt(i++) != ':') throw bad();
                    m.put(k, value(depth + 1));
                    ws();
                    if (i >= s.length()) throw bad();
                    char d = s.charAt(i++);
                    if (d == '}') return m;
                    if (d != ',') throw bad();
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new ArrayList<>();
                ws();
                if (i < s.length() && s.charAt(i) == ']') { i++; return l; }
                while (true) {
                    l.add(value(depth + 1));
                    ws();
                    if (i >= s.length()) throw bad();
                    char d = s.charAt(i++);
                    if (d == ']') return l;
                    if (d != ',') throw bad();
                }
            }
            if (c == '"') return string();
            if (s.startsWith("true", i)) { i += 4; return true; }
            if (s.startsWith("false", i)) { i += 5; return false; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int st = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (st == i) throw bad();
            String num = s.substring(st, i);
            try {
                return num.matches("-?\\d+") ? (Object) Long.parseLong(num) : (Object) Double.parseDouble(num);
            } catch (NumberFormatException e) {
                i = st;
                throw bad();
            }
        }

        private String string() {
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c != '\\') { sb.append(c); continue; }
                if (i >= s.length()) break;
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> sb.append('\n');
                    case 't' -> sb.append('\t');
                    case 'r' -> sb.append('\r');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case '/', '\\', '"' -> sb.append(e);
                    case 'u' -> {
                        if (i + 4 > s.length()) throw bad();
                        try { sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); } catch (NumberFormatException x) { throw bad(); }
                        i += 4;
                    }
                    default -> throw bad();
                }
            }
            throw bad();
        }

        @SuppressWarnings("unchecked")
        static void write(Object v, BoundedBody sb, int depth) {
            if (depth > MAX_DEPTH) throw new PyException("ValueError", "value nested too deeply");
            if (v == null) sb.append("null");
            else if (v instanceof Boolean || v instanceof Long) sb.append(v.toString());
            else if (v instanceof Double d) {
                if (d.isNaN() || d.isInfinite()) throw new PyException("ValueError", "cannot encode nan/inf as JSON");
                sb.append(Interpreter.fmtDouble(d));
            } else if (v instanceof String str) {
                sb.append('"');
                for (int i = 0; i < str.length(); i++) {
                    char c = str.charAt(i);
                    switch (c) {
                        case '"' -> sb.append("\\\"");
                        case '\\' -> sb.append("\\\\");
                        case '\n' -> sb.append("\\n");
                        case '\r' -> sb.append("\\r");
                        case '\t' -> sb.append("\\t");
                        default -> { if (c < 0x20) sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c)); else sb.append(c); }
                    }
                }
                sb.append('"');
            } else if (v instanceof List<?> l) {
                sb.append('[');
                for (int k = 0; k < l.size(); k++) { if (k > 0) sb.append(','); write(l.get(k), sb, depth + 1); }
                sb.append(']');
            } else if (v instanceof Map<?, ?> m) {
                sb.append('{');
                boolean first = true;
                for (Map.Entry<Object, Object> e : ((Map<Object, Object>) m).entrySet()) {
                    if (!(e.getKey() instanceof String)) throw new PyException("TypeError", "JSON object keys must be str");
                    if (!first) sb.append(',');
                    first = false;
                    write(e.getKey(), sb, depth + 1);
                    sb.append(':');
                    write(e.getValue(), sb, depth + 1);
                }
                sb.append('}');
            } else throw new PyException("TypeError", "object of type '" + Interpreter.typeName(v) + "' is not JSON serializable");
        }
    }
}
