<p align="center"><img src="docs/logo.png" alt="Snoak" width="240"></p>

# snoak
Sandboxed Python-syntax interpreter written in Java 21, with Spring Boot 3 auto-configuration.

## Quickstart (5 minutes)
Requires JDK 21+ and Maven.
```
git clone https://github.com/0200134/snoak.git
cd snoak
mvn -q compile
echo 'print(sum(range(10)))' | java -cp target/classes com.snoak.py.Main
# or: java -cp target/classes com.snoak.py.Main path/to/script.snk
```
Run the test suite with `mvn test` (or `mvn -f build/pom.xml test` to include the [Scala](#scala)
and [CLI](#cli-jar) modules), and the [benchmarks](#benchmarking) with
`java -cp target/classes com.snoak.py.Benchmark`.

## CLI jar
For a single file to hand to someone else (no Maven, no classpath setup):
```
mvn -q -f build/pom.xml -pl ../cli -am -DskipTests package
java -jar cli/target/snoak-cli.jar path/to/script.snk   # or pipe a script on stdin
```
`cli/` is a separate reactor module (like [`scala/`](#scala)) that bundles `com.snoak.py.Main` and
its dependencies into one runnable jar via `maven-shade-plugin`; the plain `snoak-py` library jar
used for embedding is never shaded, so consumers' classpaths are unaffected.

## Embedding
```java
var engine = new PythonEngine(Limits.defaults().withMaxMillis(2000));
System.out.print(engine.run("print(sum(range(10)))").output());
```
Supported: `def`/`lambda`, `if/elif/else`, `while`, `for`, `try/except/finally`, `raise`, f-strings,
list/dict/tuple, slicing, common builtins and str/list/dict methods. Error handling: multiple `except` clauses, `except (A, B) as e`, `else`, `finally`, bare `raise`, `raise X from Y`,
`assert`, and an exception hierarchy (`ArithmeticError`, `LookupError`, ...). `runSafe` never throws and keeps partial output.
Rust-style lifetimes are parsed and checked, then erased: `def f<'a>(x: &'a list, y: &'a list) -> &'a list:`
(undeclared, unbound or ambiguous elided return lifetimes are `SyntaxError`s).
Functional style: list/dict comprehensions with multiple `for`/`if` clauses (own scope, size-limited), plus the
higher-order builtins `map`, `filter` (`None` = truthiness), `reduce`, `partial`, `compose` (right-to-left) and `pipe(value, f, g, ...)`.
Networking (off by default; `engine.withNet(NetPolicy...)` or `snoak.python.net.*`) gives scripts a `net` object of
chainable blocks: `net.get(url).header(k, v).send().pipe(ch)`, `net.post(url, obj).send().json()`, and in-process
`net.channel([name])` with `send/recv/drain/size/close/pipe`. HTTP reaches only `allowed-hosts` (https unless
`allow-http`), never follows redirects, rejects private/loopback addresses unless `allow-private-addresses`, and is
capped by `max-requests`, `max-response-bytes` and `timeout-millis`. Failures raise catchable `NetworkError`/`TimeoutError`.
Each request body is limited to 1 MiB of UTF-8, and at most 60 HTTP request attempts per rolling minute are permitted
across all script runs sharing the Snoak class loader. The rate limit counts attempts even if the connection fails;
it is not shared between class loaders, processes or replicas. It counts HTTP sends, not TCP connections or
transport-level retries. The JVM's normal TLS certificate and hostname verification apply to HTTPS.
VPN is optional and external (Snoak never builds tunnels): `proxy-host`/`proxy-port` force every request through an HTTP
proxy/VPN gateway (no direct fallback; the host allow-list still applies, but the private-address check is skipped because
the proxy, not Snoak, resolves the host), and `vpn-networks` (CIDRs such as `10.8.0.0/24`) permit private addresses only
inside those subnets. Without an explicit Snoak proxy, requests that the JVM's default proxy selector would proxy
are rejected rather than bypassing that proxy; otherwise Snoak connects directly. Configure the Snoak proxy explicitly
when proxying is required, and block direct egress at the network layer.
Only allow hosts you are authorized to contact; an allow-list does not establish legal authorization. DNS checks cannot
pin the address used by the HTTP client, so DNS rebinding can bypass the private-address check. Use an egress firewall
or a trusted proxy that independently enforces destination restrictions when running untrusted scripts.
Math (always available, no import): constants `pi`, `tau`, `E`, `inf`, `nan`; `sqrt exp log log2 log10 sin cos tan asin acos atan atan2
hypot degrees radians floor ceil trunc sign clamp isnan isinf` and integer `gcd lcm isqrt factorial comb powmod`. Domain errors raise
`ValueError`; 64-bit overflow raises `OverflowError` (`factorial` caps at 20).
Macros (like Rust's `macro_rules!`, parse-time and token-level): `macro square($x) => $x * $x` on one top-level line, then
`square!(1 + 2)` expands to `((1 + 2) * (1 + 2))`. Arguments and results are parenthesised (no precedence leaks), arity is
checked, and expansion depth/size are capped so recursive macros raise `SyntaxError`.
Meta-programming: decorators (`@d` / `@factory(args)`, stacked, applied bottom-up) desugar to `f = d(f)`; they run
inside the same sandbox and limits, with no `eval`/`exec` or reflection.
Contracts: `requires`/`ensures` (with `result` and `old_<param>`) at the top of a `def`, `invariant`/`decreases` in a loop;
violations raise `PreconditionError`/`PostconditionError`/`InvariantError`/`VariantError` (all `ContractError`).
`engine.verify(src)` is a *bounded* model checker, not a proof: it runs each contract-bearing top-level function on
every int input in `[-bound, bound]` and reports `HOLDS_WITHIN_BOUND`/`VIOLATED`/`FAILS`/`UNKNOWN` with a counterexample.
`runVerified` refuses to run on `VIOLATED`/`FAILS`. Clauses read `requires x > 0` (an expression starting with `(` or `-` is not recognised).
Hardening: host exception text never reaches scripts or HTTP responses, and expression nesting is capped.
No `import`, file, network or reflection access.
`Limits` caps steps, call depth, wall time, output and collection size; `LimitError` cannot be caught by scripts.

## Spring Boot
Add the jar; a `PythonEngine` bean is auto-configured from `snoak.python.*` (`max-steps`, `max-call-depth`,
`max-millis`, `max-output-chars`, `max-source-chars`). Expose beans to scripts with `@PythonFunction`:
```java
@Service class Pricing { @PythonFunction("price_with_tax") public double tax(double net, int pct) { ... } }
```
`POST /python/run` (`{"source": "...", "variables": {...}}`) is off by default; enable with
`snoak.python.web.enabled=true` and put it behind authentication. Set `snoak.python.web.api-key` to require a matching
`X-Snoak-Key` header (401 otherwise); responses carry `no-store`/`nosniff` headers and `max-variables` (default 100) caps injected variables; this is a minimal guard, not a replacement for Spring Security/TLS.

Build/test: `mvn test`. Results do not depend on the OS, default locale or charset: line endings are normalised, string case
mapping/number formatting use `Locale.ROOT`, and math uses `StrictMath` (bit-identical across platforms).

## IDS / IPS / vaccine / firewall
The REST endpoint is guarded by `SecurityGuard` (`snoak.python.security.*`, on by default):
- **IPS**: per-client rate limit (`max-requests-per-minute`, 429 + `Retry-After`) and an automatic ban (403) after
  `max-strikes` failed auth attempts or vaccine hits within `strike-window-seconds`, for `ban-seconds`. Clients are
  identified by socket address (forwarded headers only via the firewall's `trusted-proxies`, below); state is bounded
  (`max-tracked-clients`) and fails closed.
- **Vaccine**: submitted source is scanned for known-bad signatures (`__import__`, `eval(`/`exec(`, `open(`,
  `import os`, `os.system`, path traversal, control characters; plus literal `extra-signatures`) and rejected with 400.
  It is a coarse tripwire, not a substitute for the sandbox. Disable with `vaccine=false`.
- **IDS**: every refusal, strike and ban is logged (never the script source) and kept in a bounded ring buffer
  exposed by `SecurityGuard.recentEvents()`.
- **Firewall** (`snoak.python.firewall.*`, on by default): the first filter on the endpoint, so it decides before the
  body is read. It drops `deny-cidrs` and anything outside a non-empty `allow-cidrs` (403; a bare address means one host,
  IPv4-mapped IPv6 matches IPv4 rules), drops IPS-banned clients before parsing (403), accepts only `POST` (405) with an
  `application/json` body (415, so cross-site form posts never reach the engine), refuses any `Origin` not in
  `allowed-origins` (403; empty refuses all browser origins), refuses requests carrying both `Content-Length` and
  `Transfer-Encoding` (400), and caps in-flight requests per client (`max-concurrent-per-client`, default 4; 429).
  `X-Forwarded-For` is believed only when the peer is in `trusted-proxies`: the rightmost hop that is not a trusted proxy
  becomes the client the firewall and IPS see; hostnames in the header are never resolved. Every drop is an IDS event;
  malformed rules fail at startup.

This is in-process and per-instance; it does not replace a network firewall or WAF.
Also: request bodies over `snoak.python.web.max-body-bytes` (default 1 MiB, enforced for chunked bodies too) are rejected with
413 before parsing, responses carry `Content-Security-Policy: default-src 'none'`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer`, the API-key comparison hashes both sides first (no length leak), and a startup warning is
logged when the endpoint is enabled without an `api-key`.

## Scala
`scala/` is a separate Scala 3 module with a never-throwing wrapper: `Snoak().run(src, Map("xs" -> List(1, 2)))` returns
`Either[ScriptError, ScriptResult]` (globals converted to Scala `Vector`/`Map`; `Option`/`Int` accepted as variables), plus `runVerified`.
Build and test both modules together without installing anything: `mvn -f build/pom.xml test`.

## Resilience
`ResilientPythonExecutor` (auto-configured bean, used by the REST endpoint) adds a Resilience4j bulkhead,
circuit breaker and optional retry around the engine; per-run timeouts come from `snoak.python.max-millis`.
Only infrastructure failures (`HostError`/`InternalError`/`IOError`) trip the breaker or retry; script errors do not.
Retries default to 0 since they re-run host-function side effects. Settings: `snoak.python.resilience.*`
(`max-concurrent`, `max-wait-millis`, `retry-attempts`, `failure-rate-threshold`, `sliding-window`, `open-seconds`).
The endpoint returns 503 + `Retry-After` when saturated or the circuit is open.

## Benchmarking

```
mvn -q compile && java -cp target/classes com.snoak.py.Benchmark 200
```

Runs five workloads (loop, fib, collections, strings, math) and prints runs/s, wall ms/run,
process CPU ms/run (an energy proxy), GC time and heap use, plus JVM/OS/CPU info so results from
different machines (e.g. Xeon vs. GCP) can be compared. CPU time is not energy: measure real
energy with an external meter (RAPL or a power meter) over the same workload.

## Safety hardening

`net` re-checks that the target host resolves to a public address immediately before connecting,
not only when the request is built (whenever that check applies, i.e. without `allow-private-addresses` or a proxy). This narrows the window for DNS-rebinding attacks, where a
hostname that passes the initial check resolves to a private/loopback address by the time the
request is actually sent.

## CI and CodeQL

`.github/workflows/ci.yml` runs on every pull request only (not on a schedule, not on
`pull_request_target`). `codeql.yml` runs on every pull request and also weekly on a fixed schedule
(`cron: '0 3 * * 1'`), so dependency/compiler changes get re-scanned even without a new PR; neither
workflow ever runs with write access or secrets against untrusted fork code, since the `GITHUB_TOKEN`
for a `pull_request` run from a fork is always read-only with no repository secrets, and a scheduled
run always uses the default branch, never a fork's code. Both workflows declare the minimum
permissions they need (`contents: read`, plus `security-events: write` for CodeQL to upload results)
rather than inheriting the repository default. CodeQL runs `security-extended` queries over the
Java/Kotlin build; results appear under the repository's Security tab. A workflow run showing as
`action_required` is waiting on a maintainer to approve it from the Actions tab, not a failure —
approve it there to see the actual result. Treat an `action_required`/pending run the same as a
failing one: don't merge until it has actually run and passed.
