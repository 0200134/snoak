package com.snoak.py;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Runs the network blocks against a real local HTTP server. */
class NetworkIntegrationTest {
    private HttpServer server;
    private String base;
    private final AtomicReference<String> lastBody = new AtomicReference<>();
    private final AtomicReference<String> lastHeader = new AtomicReference<>();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/json", ex -> reply(ex, 200, "{\"n\": 41, \"tags\": [\"a\", \"b\"]}"));
        server.createContext("/echo", ex -> {
            lastBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            lastHeader.set(ex.getRequestHeaders().getFirst("X-Test"));
            reply(ex, 201, "{\"ok\": true}");
        });
        server.createContext("/missing", ex -> reply(ex, 404, "nope"));
        server.createContext("/redirect", ex -> {
            ex.getResponseHeaders().add("Location", "/json");
            reply(ex, 302, "");
        });
        server.createContext("/big", ex -> reply(ex, 200, "x".repeat(10_000)));
        server.start();
        base = "http://localhost:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() { server.stop(0); }

    private static void reply(com.sun.net.httpserver.HttpExchange ex, int code, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(code, b.length == 0 ? -1 : b.length);
        if (b.length > 0) ex.getResponseBody().write(b);
        ex.close();
    }

    private PythonEngine engine(NetPolicy p) {
        return new PythonEngine(Limits.defaults().withMaxMillis(5000)).withNet(p);
    }

    private NetPolicy open() {
        return NetPolicy.allow("localhost").withAllowHttp(true).withAllowPrivateAddresses(true);
    }

    @Test
    void getParsesJsonAndChainsLikeBlocks() {
        String src = "r = net.get('" + base + "/json').timeout(2000).send()\n"
            + "d = r.json()\nprint(r.status(), r.ok(), d['n'] + 1, d['tags'])\n";
        assertEquals("200 True 42 ['a', 'b']\n", engine(open()).run(src).output());
    }

    @Test
    void postSendsJsonBodyAndHeaders() {
        String src = "r = net.post('" + base + "/echo', {'x': 1}).header('X-Test', 'yes').send()\n"
            + "print(r.status(), r.json()['ok'])\n";
        assertEquals("201 True\n", engine(open()).run(src).output());
        assertEquals("{\"x\":1}", lastBody.get().replace(" ", ""));
        assertEquals("yes", lastHeader.get());
    }

    @Test
    void httpErrorsAreCatchableAndRedirectsAreNotFollowed() {
        String src = "r = net.get('" + base + "/missing').send()\nprint(r.status(), r.ok())\n"
            + "try:\n    r.raise_for_status()\nexcept NetworkError:\n    print('raised')\n"
            + "print(net.get('" + base + "/redirect').send().status())\n";
        assertEquals("404 False\nraised\n302\n", engine(open()).run(src).output());
    }

    @Test
    void responseSizeAndRequestCountCapsAreEnforced() {
        PythonEngine.Outcome big = engine(open().withMaxResponseBytes(100))
            .runSafe("net.get('" + base + "/big').send().text()", null);
        assertFalse(big.ok());
        assertEquals("LimitError", big.errorKind());

        PythonEngine.Outcome many = engine(open().withMaxRequests(2))
            .runSafe("for i in range(5):\n    net.get('" + base + "/json').send()", null);
        assertEquals("LimitError", many.errorKind());
    }

    @Test
    void requestBodiesAreBoundedInUtf8ForPostsAndBodyOverrides() {
        PythonEngine e = engine(open());
        assertTrue(e.runSafe("net.post('" + base + "/echo', 'a' * 1048576).send()", null).ok());
        assertEquals(1_048_576, lastBody.get().length());
        assertEquals("LimitError", e.runSafe("net.post('" + base + "/echo', 'a' * 1048577).send()", null).errorKind());
        assertEquals("LimitError", e.runSafe("net.post('" + base + "/echo', 'é' * 524289).send()", null).errorKind());
        assertEquals("LimitError", e.runSafe("net.get('" + base + "/echo').body(['a' * 1048576]).send()", null).errorKind());
    }

    @Test
    void rateLimitIsSharedBetweenRunsAndCountsFailedAttempts() {
        var clock = new java.util.concurrent.atomic.AtomicLong();
        var rate = new Net.RateLimit(2, clock::get);
        try (var first = new Net.Namespace(open(), () -> 5000, rate);
             var second = new Net.Namespace(open(), () -> 5000, rate)) {
            ((Net.Request) first.call("get", java.util.List.of(base + "/json"))).call("send", java.util.List.of());
            PyException e = assertThrows(PyException.class,
                () -> ((Net.Request) second.call("get", java.util.List.of("http://localhost:0/"))).call("send", java.util.List.of()));
            assertEquals("NetworkError", e.kind());
        }
        try (var third = new Net.Namespace(open(), () -> 5000, rate)) {
            PyException e = assertThrows(PyException.class,
                () -> ((Net.Request) third.call("get", java.util.List.of(base + "/json"))).call("send", java.util.List.of()));
            assertEquals("LimitError", e.kind());
            clock.set(java.util.concurrent.TimeUnit.MINUTES.toNanos(1));
            ((Net.Request) third.call("get", java.util.List.of(base + "/json"))).call("send", java.util.List.of());
        }
    }

    @Test
    void rateLimitIsAtomicAcrossThreads() throws Exception {
        var rate = new Net.RateLimit(60, () -> 0);
        var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            var tasks = new java.util.ArrayList<java.util.concurrent.Callable<Boolean>>();
            for (int i = 0; i < 100; i++) tasks.add(() -> {
                try { rate.acquire(); return true; } catch (PyException e) {
                    assertEquals("LimitError", e.kind());
                    return false;
                }
            });
            int admitted = 0;
            for (var result : pool.invokeAll(tasks)) if (result.get()) admitted++;
            assertEquals(60, admitted);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void requestsGoThroughConfiguredProxyAndNeverResolveLocally() {
        server.createContext("/", ex -> {
            lastBody.set(ex.getRequestURI().toString());
            reply(ex, 200, "via-proxy");
        });
        NetPolicy p = NetPolicy.allow("intranet.invalid").withAllowHttp(true)
            .withProxy("127.0.0.1", server.getAddress().getPort());
        assertEquals("via-proxy\n", engine(p).run("print(net.get('http://intranet.invalid/data').send().text())").output());
        assertEquals("http://intranet.invalid/data", lastBody.get());
        PythonEngine.Outcome denied = engine(p).runSafe("net.get('http://other.invalid/').send()", null);
        assertEquals("NetworkError", denied.errorKind());
    }

    @Test
    void jvmDefaultProxyCannotBeBypassedWithoutExplicitConfiguration() throws Exception {
        HttpServer proxy = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        var proxyRequests = new java.util.concurrent.atomic.AtomicInteger();
        proxy.createContext("/", ex -> {
            proxyRequests.incrementAndGet();
            reply(ex, 200, "via proxy");
        });
        proxy.start();
        java.net.ProxySelector previous = java.net.ProxySelector.getDefault();
        try {
            java.net.ProxySelector.setDefault(java.net.ProxySelector.of(
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.getAddress().getPort())));
            PythonEngine.Outcome denied = engine(open()).runSafe("net.get('" + base + "/json').send()", null);
            assertEquals("NetworkError", denied.errorKind());
            assertTrue(denied.errorMessage().contains("JVM proxy requires explicit Snoak proxy configuration"));
            assertEquals(0, proxyRequests.get());
            NetPolicy configured = open().withProxy("127.0.0.1", proxy.getAddress().getPort());
            assertEquals("via proxy\n", engine(configured).run("print(net.get('" + base + "/json').send().text())").output());
            assertEquals(1, proxyRequests.get());
        } finally {
            java.net.ProxySelector.setDefault(previous);
            proxy.stop(0);
        }
    }

    @Test
    void vpnSubnetsUnlockOnlyTheirOwnPrivateAddresses() {
        NetPolicy base = NetPolicy.allow("127.0.0.1").withAllowHttp(true);
        String src = "print(net.get('http://127.0.0.1:" + 0 + "/json').send().status())";
        src = src.replace(":0/", ":" + server.getAddress().getPort() + "/");
        assertEquals("200\n", engine(base.withVpnNetworks(java.util.Set.of("127.0.0.0/8"))).run(src).output());
        assertEquals("NetworkError",
            engine(base.withVpnNetworks(java.util.Set.of("10.8.0.0/24"))).runSafe(src, null).errorKind());
        assertEquals("NetworkError", engine(base).runSafe(src, null).errorKind());
    }

    @Test
    void invalidVpnSettingsAreRejectedAtConfigurationTime() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
            () -> NetPolicy.disabled().withVpnNetworks(java.util.Set.of("not-a-cidr")));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
            () -> NetPolicy.disabled().withProxy("gw", 0));
    }

    @Test
    void loopbackIsBlockedWithoutExplicitPrivateAccessAndHostMustBeAllowListed() {
        PythonEngine.Outcome priv = engine(NetPolicy.allow("localhost").withAllowHttp(true))
            .runSafe("net.get('" + base + "/json').send()", null);
        assertEquals("NetworkError", priv.errorKind());
        PythonEngine.Outcome other = engine(open())
            .runSafe("net.get('http://127.0.0.1:" + server.getAddress().getPort() + "/json').send()", null);
        assertEquals("NetworkError", other.errorKind());
    }

    @Test
    void aTimeoutWhileTheBodyStreamsIsATimeoutError() throws Exception {
        HttpServer slow = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        slow.setExecutor(java.util.concurrent.Executors.newCachedThreadPool(r -> { Thread t = new Thread(r); t.setDaemon(true); return t; }));
        slow.createContext("/drip", ex -> {
            ex.sendResponseHeaders(200, 40);
            try (var os = ex.getResponseBody()) {
                for (int i = 0; i < 40; i++) { os.write('x'); os.flush(); Thread.sleep(100); }
            } catch (InterruptedException | java.io.IOException e) {
                // client gave up
            }
        });
        slow.start();
        try {
            var o = engine(open().withTimeoutMillis(600)).runSafe(
                    "net.get('http://localhost:" + slow.getAddress().getPort() + "/drip').send()", java.util.Map.of());
            assertEquals("TimeoutError", o.errorKind(), o.errorMessage());
        } finally {
            slow.stop(0);
        }
    }

    @Test
    void aStalledBodyTimesOutPromptlyAndTheConnectionIsClosed() throws Exception {
        var clientGone = new java.util.concurrent.CountDownLatch(1);
        HttpServer slow = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        slow.setExecutor(java.util.concurrent.Executors.newCachedThreadPool(r -> { Thread t = new Thread(r); t.setDaemon(true); return t; }));
        slow.createContext("/stall", ex -> {
            ex.sendResponseHeaders(200, 100_000);
            try (var os = ex.getResponseBody()) {
                os.write("hello".getBytes(StandardCharsets.UTF_8));
                os.flush();
                // Trickle forever; a write only fails once the client has dropped the connection.
                while (true) { Thread.sleep(50); os.write('x'); os.flush(); }
            } catch (InterruptedException | java.io.IOException e) {
                clientGone.countDown();
            }
        });
        slow.start();
        try {
            long start = System.nanoTime();
            var o = new PythonEngine(Limits.defaults().withMaxMillis(30_000)).withNet(open().withTimeoutMillis(500)).runSafe(
                    "net.get('http://localhost:" + slow.getAddress().getPort() + "/stall').send()", java.util.Map.of());
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertEquals("TimeoutError", o.errorKind(), o.errorMessage());
            org.junit.jupiter.api.Assertions.assertTrue(elapsedMs < 5_000, "timed out too late: " + elapsedMs + "ms");
            org.junit.jupiter.api.Assertions.assertTrue(clientGone.await(5, java.util.concurrent.TimeUnit.SECONDS),
                    "connection was not released after the timeout");
        } finally {
            slow.stop(0);
        }
    }

    @Test
    void eachRunReleasesItsHttpClient() throws Exception {
        long before = selectorThreads();
        PythonEngine e = engine(open());
        for (int i = 0; i < 5; i++) {
            var o = e.runSafe("net.get('" + base + "/json').send()", java.util.Map.of());
            org.junit.jupiter.api.Assertions.assertTrue(o.ok(), o.errorMessage());
        }
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (selectorThreads() > before && System.nanoTime() < deadline) Thread.sleep(50);
        org.junit.jupiter.api.Assertions.assertTrue(selectorThreads() <= before, "HttpClient selector threads left behind");
    }

    private static long selectorThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.isAlive() && t.getName().startsWith("HttpClient-") && t.getName().contains("SelectorManager")).count();
    }

    @Test
    void addressesThatEmbedANonPublicIpv4AreNotPublic() throws Exception {
        for (String a : new String[] {"64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "2002:7f00:1::1", "::7f00:1", "::ffff:10.0.0.1",
                "0.1.2.3", "198.18.0.1", "255.255.255.255", "240.0.0.1", "192.0.0.8", "64:ff9b:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
                "::", "::1", "fe80::1", "fec0::1", "fc00::1", "ff02::1", "100::1", "169.254.169.254", "100.64.0.1", "172.16.0.1",
                "192.168.1.1", "10.1.1.1", "127.0.0.1", "224.0.0.1"}) {
            org.junit.jupiter.api.Assertions.assertTrue(Net.nonPublic(InetAddress.getByName(a).getAddress()), a);
        }
        for (String a : new String[] {"8.8.8.8", "1.1.1.1", "64:ff9b::808:808", "2002:808:808::1", "2606:4700:4700::1111",
                "172.32.0.1", "100.128.0.1", "198.20.0.1", "193.0.0.1"}) {
            assertFalse(Net.nonPublic(InetAddress.getByName(a).getAddress()), a);
        }
    }
}
