package tab.aid.sdk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.ContextWrapper;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Uses the SDK the way a plain Java application does. No coroutine type appears
 * here; the published artifact must stay usable without them.
 */
public class AceIDJavaInteropTest {
    private static final String REDIRECT = "com.example.app:/oauth/callback";

    private static AceID.Builder builder(String issuer) {
        // Unit tests have no main looper, so deliver callbacks on the worker thread.
        return new AceID.Builder(issuer, "client-id", REDIRECT).callbackExecutor(Runnable::run);
    }

    private static AceID client() throws AidException {
        return builder("https://identity.example.com").build();
    }

    private static Context context() {
        return new ContextWrapper(null);
    }

    @Test
    public void builderAppliesEveryOption() throws Exception {
        AidNetworkPolicy policy = new AidNetworkPolicy.Builder()
            .connectTimeoutMs(1_000)
            .readTimeoutMs(2_000)
            .maxRetries(0)
            .baseDelayMs(10L)
            .maxDelayMs(20L)
            .build();
        AceID client = builder("https://identity.example.com")
            .scope("openid")
            .discoveryCacheTtlMs(5_000L)
            .accountCacheTtlMs(0L)
            .tokenLeewaySeconds(30L)
            .networkPolicy(policy)
            .build();

        assertEquals("openid", client.getScope());
        assertEquals(5_000L, client.getDiscoveryCacheTtlMs());
        assertEquals(0L, client.getAccountCacheTtlMs());
        assertEquals(30L, client.getTokenLeewaySeconds());
        assertEquals(policy, client.getNetworkPolicy());
        assertEquals(new AidNetworkPolicy(1_000, 2_000, 0, 10L, 20L), policy);
        assertNotNull(client.getAsync());
    }

    @Test
    public void builderDefaultsMatchTheConstructor() throws Exception {
        AceID built = client();
        AceID constructed = new AceID("https://identity.example.com", "client-id", REDIRECT);

        assertEquals(constructed.getScope(), built.getScope());
        assertEquals(constructed.getNetworkPolicy(), built.getNetworkPolicy());
        assertEquals(AceID.DEFAULT_DISCOVERY_CACHE_TTL_MS, built.getDiscoveryCacheTtlMs());
        assertEquals(AceID.DEFAULT_ACCOUNT_CACHE_TTL_MS, built.getAccountCacheTtlMs());
        assertEquals(AceID.DEFAULT_TOKEN_LEEWAY_SECONDS, built.getTokenLeewaySeconds());
    }

    @Test
    public void builderRejectsInvalidConfiguration() {
        assertThrows(AidConfigurationException.class,
            () -> new AceID.Builder("https://identity.example.com", " ", REDIRECT).build());
        assertThrows(AidDiscoveryException.class,
            () -> new AceID.Builder("http://identity.example.com", "client-id", REDIRECT).build());
    }

    @Test
    public void authorizationOptionsBuilderValidates() throws Exception {
        AidAuthorizationOptions options = new AidAuthorizationOptions.Builder()
            .prompt("login")
            .loginHint("alice@example.test")
            .maxAgeSeconds(0L)
            .acrValues("urn:ace:loa:2")
            .uiLocales("en-US", "fr-FR")
            .additionalParameter("organization", "acme")
            .build();

        assertEquals("login", options.getPrompt());
        assertEquals(Long.valueOf(0L), options.getMaxAgeSeconds());
        assertEquals(2, options.getUiLocales().size());
        assertEquals("acme", options.getAdditionalParameters().get("organization"));
        assertThrows(AidConfigurationException.class,
            () -> new AidAuthorizationOptions.Builder().additionalParameter("state", "forged").build());
    }

    @Test
    public void futureCompletesWithTheResult() throws Exception {
        try (StubIssuer issuer = new StubIssuer()) {
            AidConfigurationReport report = builder(issuer.url()).build()
                .validateConfigurationFuture().get(10, TimeUnit.SECONDS);

            assertTrue(report.getChecks().toString(), report.isValid());
            assertEquals(1, issuer.requests.get());
        }
    }

    @Test
    public void futureFailsWithTheSdkException() throws Exception {
        CompletableFuture<AidSession> future =
            client().handleCallbackFuture(context(), "https://attacker.example/cb?code=c&state=s");

        ExecutionException failure =
            assertThrows(ExecutionException.class, () -> future.get(10, TimeUnit.SECONDS));
        assertTrue(failure.getCause() instanceof AidException);
    }

    @Test
    public void callbackFiresExactlyOnce() throws Exception {
        try (StubIssuer issuer = new StubIssuer()) {
            AtomicInteger calls = new AtomicInteger();
            AtomicReference<AidConfigurationReport> result = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);
            ExecutorService executor = Executors.newSingleThreadExecutor(r -> new Thread(r, "app-callbacks"));
            AtomicReference<String> thread = new AtomicReference<>();

            builder(issuer.url()).callbackExecutor(executor).build()
                .validateConfiguration(new AidResultCallback<AidConfigurationReport>() {
                    @Override
                    public void onSuccess(AidConfigurationReport report) {
                        calls.incrementAndGet();
                        thread.set(Thread.currentThread().getName());
                        result.set(report);
                        done.countDown();
                    }

                    @Override
                    public void onError(Throwable error) {
                        calls.incrementAndGet();
                        done.countDown();
                    }
                });

            assertTrue(done.await(10, TimeUnit.SECONDS));
            executor.shutdown();
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS));
            assertEquals(1, calls.get());
            assertEquals("app-callbacks", thread.get());
            assertTrue(result.get().isValid());
        }
    }

    @Test
    public void anExceptionFromOnSuccessDoesNotReachOnError() throws Exception {
        try (StubIssuer issuer = new StubIssuer()) {
            AtomicInteger errors = new AtomicInteger();
            CountDownLatch delivered = new CountDownLatch(1);
            ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
                Thread thread = new Thread(r);
                thread.setUncaughtExceptionHandler((t, e) -> delivered.countDown());
                return thread;
            });

            builder(issuer.url()).callbackExecutor(executor).build()
                .validateConfiguration(new AidResultCallback<AidConfigurationReport>() {
                    @Override
                    public void onSuccess(AidConfigurationReport report) {
                        throw new IllegalStateException("application bug");
                    }

                    @Override
                    public void onError(Throwable error) {
                        errors.incrementAndGet();
                    }
                });

            assertTrue(delivered.await(10, TimeUnit.SECONDS));
            executor.shutdown();
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS));
            assertEquals(0, errors.get());
        }
    }

    @Test
    public void callbackReportsFailureAndLogsNoSecrets() throws Exception {
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        BlockingQueue<Throwable> errors = new LinkedBlockingQueue<>();
        AceID client = builder("https://identity.example.com")
            .logger((event, errorType) -> events.add(event + ":" + errorType))
            .build();

        client.handleCallback(context(), "https://attacker.example/cb?code=secret-code",
            new AidResultCallback<AidSession>() {
                @Override
                public void onSuccess(AidSession session) {
                    errors.add(new AssertionError("must not succeed"));
                }

                @Override
                public void onError(Throwable error) {
                    errors.add(error);
                }
            });

        Throwable error = errors.poll(10, TimeUnit.SECONDS);
        assertTrue(error instanceof AidException);
        assertFalse(error.getMessage().contains("secret-code"));
        assertEquals(Collections.singletonList("handleCallback.failed:AidException"), events);
    }

    @Test
    public void observerSeesUnauthenticatedThenAuthenticated() throws Exception {
        AceID client = client();
        BlockingQueue<AidSessionState> states = new LinkedBlockingQueue<>();
        BlockingQueue<String> accounts = new LinkedBlockingQueue<>();

        Closeable observation = client.observeSession(new AidSessionObserver() {
            @Override
            public void onState(AidSessionState state) {
                states.add(state);
            }

            @Override
            public void onAccount(AidUser account) {
                accounts.add(account == null ? "none" : account.getSubject());
            }
        });

        assertEquals(AidSessionStatus.UNAUTHENTICATED, states.poll(10, TimeUnit.SECONDS).getStatus());
        assertEquals("none", accounts.poll(10, TimeUnit.SECONDS));

        AidUser user = new AidUser("sub-1", Collections.singletonMap("email", "user@example.test"));
        AceIDTestHooks.publish(client, AidSessionState.authenticated(user));
        AidSessionState state = states.poll(10, TimeUnit.SECONDS);
        assertEquals(AidSessionStatus.AUTHENTICATED, state.getStatus());
        assertEquals("user@example.test", state.getAccountOrNull().getEmail());
        assertEquals("sub-1", accounts.poll(10, TimeUnit.SECONDS));

        observation.close();
        AceIDTestHooks.publish(client, AidSessionState.unauthenticated());
        assertNull(states.poll(200, TimeUnit.MILLISECONDS));
    }

    @Test
    public void observersAcceptLambdas() throws Exception {
        AceID client = client();
        BlockingQueue<AidSessionStatus> states = new LinkedBlockingQueue<>();
        CountDownLatch account = new CountDownLatch(1);

        try (Closeable state = client.observeSession(value -> states.add(value.getStatus()));
             Closeable user = client.observeAccount(value -> account.countDown())) {
            assertEquals(AidSessionStatus.UNAUTHENTICATED, states.poll(10, TimeUnit.SECONDS));
            assertTrue(account.await(10, TimeUnit.SECONDS));
        }
        AidSessionCallback callback = session -> { };
        assertNotNull(callback);
    }

    @Test
    public void stateAccessorsReplaceInstanceofChains() {
        AidUser user = new AidUser("sub-1", Collections.emptyMap());
        AidException cause = new AidException("offline", null);

        assertTrue(AidSessionState.authenticated(user).isAuthenticated());
        assertSame(user, AidSessionState.authenticated(user).getAccountOrNull());
        assertNull(AidSessionState.authenticated(user).getErrorOrNull());
        assertFalse(AidSessionState.expired().isAuthenticated());
        assertEquals(AidSessionStatus.EXPIRED, AidSessionState.expired().getStatus());
        assertSame(cause, AidSessionState.refreshFailed(cause).getErrorOrNull());
        assertEquals(AidSessionStatus.REFRESH_FAILED, AidSessionState.refreshFailed(cause).getStatus());
        assertNull(AidSessionState.unauthenticated().getAccountOrNull());
    }

    @Test
    public void textCallbackMustTargetTheRedirectUri() {
        String[] rejected = {
            "",
            "com.example.app:/oauth/other?code=c&state=s",
            "com.attacker.app:/oauth/callback?code=c&state=s",
            "com.example.app://evil/oauth/callback?code=c&state=s",
            "com.example.app:/oauth/callback?code=a&code=b&state=s",
            "com.example.app:/oauth/callback?code=a&%63ode=b&state=s",
            "com.example.app:/oauth/callback?code=a\n&state=s",
        };
        for (String url : rejected) {
            assertThrows(url, AidException.class, () -> client().handleCallback(context(), url));
        }
        AidCallbackUrl.INSTANCE.requireMatches("com.example.app:/oauth/callback/?code=a|b&state=s", REDIRECT);
    }

    /** One-document discovery endpoint on the loopback interface. */
    private static final class StubIssuer implements Closeable {
        final AtomicInteger requests = new AtomicInteger();
        private final ServerSocket socket = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));

        StubIssuer() throws IOException {
            Thread server = new Thread(this::serve, "stub-issuer");
            server.setDaemon(true);
            server.start();
        }

        String url() {
            return "http://127.0.0.1:" + socket.getLocalPort();
        }

        private void serve() {
            while (!socket.isClosed()) {
                try (Socket connection = socket.accept()) {
                    BufferedReader reader = new BufferedReader(
                        new InputStreamReader(connection.getInputStream(), StandardCharsets.US_ASCII));
                    String line = reader.readLine();
                    while (line != null && !line.isEmpty()) line = reader.readLine();
                    requests.incrementAndGet();
                    byte[] body = ("{\"issuer\":\"" + url() + "\","
                        + "\"authorization_endpoint\":\"" + url() + "/authorize\","
                        + "\"token_endpoint\":\"" + url() + "/token\","
                        + "\"userinfo_endpoint\":\"" + url() + "/userinfo\","
                        + "\"jwks_uri\":\"" + url() + "/jwks\","
                        + "\"code_challenge_methods_supported\":[\"S256\"]}").getBytes(StandardCharsets.UTF_8);
                    connection.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + "Connection: close\r\nContent-Length: " + body.length + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                    connection.getOutputStream().write(body);
                } catch (IOException ignored) {
                    // The socket was closed by the test.
                }
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
