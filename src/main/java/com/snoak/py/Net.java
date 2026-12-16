package com.snoak.py;

import com.snoak.py.Interpreter.Native;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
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
import java.util.function.LongSupplier;

/**
 * Script-visible networking blocks that snap together:
 * {@code net.get(url).header(k, v).send().pipe(ch)}, {@code ch.pipe(other)}.
 * Every network call is checked against the {@link NetPolicy}; redirects are never followed.
 */
final class Net {
    private Net() {}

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

    /** The {@code net} global. */
    static final class Namespace implements Native {
        private final NetPolicy policy;
        private final LongSupplier remainingMillis;
        private final Map<String, Channel> named = new HashMap<>();
        private int channels;
        private int requests;
        private HttpClient client;

        Namespace(NetPolicy policy, LongSupplier remainingMillis) {
            this.policy = policy;
            this.remainingMillis = remainingMillis;
        }

        @Override public String typeName() { return "net"; }

        @Override public String toString() { return "<net>"; }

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
                byte[] b = ip.getAddress();
                boolean uniqueLocal = b.length == 16 && (b[0] & 0xfe) == 0xfc;
                boolean cgnat = ip instanceof Inet4Address && (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64;
                if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress() || ip.isSiteLocalAddress()
                        || ip.isMulticastAddress() || uniqueLocal || cgnat) {
                    throw netErr("host resolves to a non-public address: " + host);
                }
            }
        }

        Response send(Request r) {
            if (++requests > policy.maxRequests()) throw new PyException("LimitError", "network request limit exceeded");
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
                    }
                    client = cb.build();
                }
                HttpRequest.Builder b = HttpRequest.newBuilder(r.uri).timeout(Duration.ofMillis(Math.max(1, timeout)));
                r.headers.forEach(b::header);
                b.method(r.method, r.body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(r.body, StandardCharsets.UTF_8));
                HttpResponse<InputStream> resp = client.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream in = resp.body()) {
                    byte[] data = in.readNBytes((int) Math.min(policy.maxResponseBytes() + 1, Integer.MAX_VALUE - 8));
                    if (data.length > policy.maxResponseBytes()) throw new PyException("LimitError", "response size limit exceeded");
                    Map<String, String> hs = new LinkedHashMap<>();
                    resp.headers().map().forEach((k, v) -> hs.put(k.toLowerCase(Locale.ROOT), String.join(", ", v)));
                    return new Response(resp.statusCode(), hs, new String(data, StandardCharsets.UTF_8));
                }
            } catch (HttpTimeoutException e) {
                throw new PyException("TimeoutError", "request timed out");
            } catch (IOException e) {
                throw netErr("request failed: " + e.getClass().getSimpleName());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new PyException("LimitError", "execution interrupted");
            } catch (IllegalArgumentException e) {
                throw new PyException("ValueError", String.valueOf(e.getMessage()));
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
        if (v instanceof String s) return s;
        StringBuilder sb = new StringBuilder();
        Json.write(v, sb, 0);
        return sb.toString();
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

        private void ws() {
            while (i < s.length() && (s.charAt(i) == ' ' || s.charAt(i) == '\t' || s.charAt(i) == '\n' || s.charAt(i) == '\r')) i++;
        }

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
            return number();
        }

        private Object number() {
            int st = i;
            if (i < s.length() && s.charAt(i) == '-') i++;
            if (i >= s.length()) { i = st; throw bad(); }
            if (s.charAt(i) == '0') {
                i++;
                if (i < s.length() && isDigit(s.charAt(i))) { i = st; throw bad(); }
            } else if (s.charAt(i) >= '1' && s.charAt(i) <= '9') {
                while (i < s.length() && isDigit(s.charAt(i))) i++;
            } else { i = st; throw bad(); }

            boolean floating = false;
            if (i < s.length() && s.charAt(i) == '.') {
                floating = true;
                i++;
                int fraction = i;
                while (i < s.length() && isDigit(s.charAt(i))) i++;
                if (i == fraction) { i = st; throw bad(); }
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                floating = true;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                int exponent = i;
                while (i < s.length() && isDigit(s.charAt(i))) i++;
                if (i == exponent) { i = st; throw bad(); }
            }

            try {
                String num = s.substring(st, i);
                if (!floating) return Long.parseLong(num);
                double value = Double.parseDouble(num);
                if (!Double.isFinite(value)) { i = st; throw bad(); }
                return value;
            } catch (NumberFormatException e) {
                i = st;
                throw bad();
            }
        }

        private static boolean isDigit(char c) { return c >= '0' && c <= '9'; }

        private String string() {
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c < 0x20) { i--; throw bad(); }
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
        static void write(Object v, StringBuilder sb, int depth) {
            if (depth > MAX_DEPTH) throw new PyException("ValueError", "value nested too deeply");
            if (v == null) sb.append("null");
            else if (v instanceof Boolean || v instanceof Long) sb.append(v);
            else if (v instanceof Double d) {
                if (d.isNaN() || d.isInfinite()) throw new PyException("ValueError", "cannot encode nan/inf as JSON");
                sb.append(Interpreter.fmtDouble(d));
            } else if (v instanceof String str) {
                sb.append('"');
                for (char c : str.toCharArray()) {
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
