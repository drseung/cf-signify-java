package id.veridian.signify.app;

import com.goterl.lazysodium.LazySodiumJava;
import com.goterl.lazysodium.utils.Key;
import id.veridian.signify.app.clienting.KeriaVersionCheck;
import id.veridian.signify.app.clienting.SignifyClient;
import id.veridian.signify.cesr.Cigar;
import id.veridian.signify.cesr.Codex.MatterCodex;
import id.veridian.signify.cesr.Diger;
import id.veridian.signify.cesr.LazySodiumInstance;
import id.veridian.signify.cesr.Matter;
import id.veridian.signify.cesr.Signer;
import id.veridian.signify.cesr.Verfer;
import id.veridian.signify.cesr.args.RawArgs;
import id.veridian.signify.cesr.util.Utils;
import id.veridian.signify.core.AuthMode;
import id.veridian.signify.core.EssrAuthenticater;
import id.veridian.signify.end.Signage;
import id.veridian.signify.exception.HeaderVerificationException;
import id.veridian.signify.exception.KeriaVersionException;
import id.veridian.signify.exception.SignifyAgentException;
import id.veridian.signify.generated.keria.model.Tier;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okio.Buffer;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static id.veridian.signify.cesr.util.Utils.CRYPTO_BOX_SEAL_BYTES;
import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end MockWebServer tests for {@link SignifyClient} in {@link AuthMode#ESSR},
 * where the mock server implements KERIA's {@code ESSRAuthenticator} inbound/outbound protocol.
 */
class EssrClientingTest {

    private static final String BRAN = "0123456789abcdefghijk";
    private static final String CONTROLLER_PRE = "ELI7pg979AdhmvrjDeam2eAO2SR5niCgnjAJXJHtJose";
    private static final String AGENT_PRE = "EEXekkGu9IAzav6pZVJhkLnjtjM5v3AcyA-pdKUcaGei";
    private static final String CONTROLLER_VERKEY = "DAbWjobbaLqRB94KiAutAHb_qzPpOHm3LURA_ksxetVc";

    private final LazySodiumJava lazySodium = LazySodiumInstance.getInstance();
    private MockWebServer server;
    private String baseUrl;
    private Signer agentSigner;
    private byte[] agentX25519SecKey;
    private byte[] agentX25519PubKey;
    private Verfer controllerVerfer;
    private byte[] controllerX25519PubKey;

    @BeforeEach
    void setUp() throws IOException {
        agentSigner = new Signer();
        agentX25519SecKey = RawArgs.generateDecrypterRaw(
                RawArgs.builder().build(),
                agentSigner.getQb64b()
        ).getRaw();
        agentX25519PubKey = lazySodium
                .cryptoScalarMultBase(Key.fromBytes(agentX25519SecKey))
                .getAsBytes();

        controllerVerfer = new Verfer(CONTROLLER_VERKEY);
        controllerX25519PubKey = RawArgs.generateEncrypterRaw(
                RawArgs.builder().build(),
                controllerVerfer.getQb64b()
        ).getRaw();

        server = new MockWebServer();
        server.setDispatcher(new MockEssrKeriaDispatcher());
        server.start();
        baseUrl = "http://localhost:" + server.getPort();
    }

    @AfterEach
    void tearDown() throws IOException {
        server.shutdown();
    }

    @Test
    @DisplayName("SignifyClient in AuthMode.ESSR sends all authenticated requests encrypted via POST /")
    void testEssrFetchEndToEnd() throws Exception {
        SignifyClient client = new SignifyClient(baseUrl, BRAN, Tier.LOW, baseUrl, null, AuthMode.ESSR);
        assertEquals(AuthMode.ESSR, client.getAuthMode());

        // Calling fetch before connect must fail fast
        assertThrows(IllegalStateException.class, () -> client.fetch("/contacts", "GET", null));

        // boot() and connect() use cleartext /boot and /agent/{caid}
        client.boot();
        RecordedRequest bootReq = server.takeRequest();
        assertEquals("POST", bootReq.getMethod());
        assertEquals("/boot", bootReq.getPath());

        client.connect();
        RecordedRequest stateReq = server.takeRequest();
        assertEquals("GET", stateReq.getMethod());
        assertEquals("/agent/" + CONTROLLER_PRE, stateReq.getPath());

        RecordedRequest approveReq = server.takeRequest();
        assertEquals("PUT", approveReq.getMethod());
        assertTrue(approveReq.getPath().startsWith("/agent/" + CONTROLLER_PRE));

        // Authenticated GET /contacts?group=friends must go over POST / with binary ESSR body
        HttpResponse<String> contactsRes = client.fetch("/contacts?group=friends", "GET", null);
        assertEquals(200, contactsRes.statusCode());
        assertEquals("[{\"alias\":\"alice\",\"group\":\"friends\"}]", contactsRes.body());

        RecordedRequest essrReq = server.takeRequest();
        assertEquals("POST", essrReq.getMethod());
        assertEquals("/", essrReq.getPath());
        assertEquals("application/octet-stream", essrReq.getHeader("Content-Type"));
        assertEquals(CONTROLLER_PRE, essrReq.getHeader("Signify-Resource"));
        assertEquals(AGENT_PRE, essrReq.getHeader("Signify-Receiver"));
        assertNotNull(essrReq.getHeader("Signify-Timestamp"));
        assertNotNull(essrReq.getHeader("Signature"));

        // Authenticated POST with JSON body
        HttpResponse<String> echoRes = client.fetch("/echo", "POST", Map.of("msg", "secret-payload"));
        assertEquals(200, echoRes.statusCode());
        assertEquals("{\"msg\":\"secret-payload\"}", echoRes.body());
        RecordedRequest postReq = server.takeRequest();
        assertEquals("POST", postReq.getMethod());
        assertEquals("/", postReq.getPath());
        // Verify plaintext secret is NOT visible in raw wire bytes
        assertFalse(postReq.getBody().readUtf8().contains("secret-payload"));

        // Inner GET 404 returns unmapped (consistent with SIGNED_HEADERS fetch contract)
        HttpResponse<String> notFound = client.fetch("/missing", "GET", null);
        assertEquals(404, notFound.statusCode());
        server.takeRequest();

        // Inner 204 No Content succeeds cleanly (no JDK HttpClient 204 Transfer-Encoding issue)
        HttpResponse<String> noContent = client.fetch("/notifications/n1", "DELETE", null);
        assertNotNull(noContent);
        assertEquals(204, noContent.statusCode());
        assertEquals("", noContent.body());
        server.takeRequest();

        // Inner 500 maps to SignifyAgentException
        SignifyAgentException err500 = assertThrows(
                SignifyAgentException.class,
                () -> client.fetch("/boom", "GET", null)
        );
        assertEquals(500, err500.getStatusCode());
        server.takeRequest();

        // Spoofed inner sender is rejected with HeaderVerificationException
        HeaderVerificationException badSender = assertThrows(
                HeaderVerificationException.class,
                () -> client.fetch("/spoof-inner-sender", "GET", null)
        );
        assertEquals("ESSR response missing or incorrect encrypted sender", badSender.getMessage());
        server.takeRequest();
    }

    @Test
    @DisplayName("SignifyClient in AuthMode.ESSR handles outer 401 and inner/outer 426 version refusals")
    void testEssrOuterErrorAndVersionRefusal() {
        SignifyClient client = new SignifyClient(
                baseUrl,
                BRAN,
                Tier.LOW,
                baseUrl,
                null,
                KeriaVersionCheck.atLeast("1.2.0"),
                AuthMode.ESSR
        );
        client.connect();

        // Outer 401 from KERIA middleware maps to SignifyAgentException(401)
        SignifyAgentException ex401 = assertThrows(
                SignifyAgentException.class,
                () -> client.fetch("/outer-401", "GET", null)
        );
        assertEquals(401, ex401.getStatusCode());

        // Inner encrypted 426 with KERIA version maps to KeriaVersionException
        assertThrows(
                KeriaVersionException.class,
                () -> client.fetch("/inner-426", "GET", null)
        );
    }

    private final class MockEssrKeriaDispatcher extends Dispatcher {
        @Override
        public @NotNull MockResponse dispatch(@NotNull RecordedRequest request) {
            String path = request.getPath();
            if ("/boot".equals(path)) {
                return new MockResponse().setResponseCode(202);
            }
            if ("/version".equals(path)) {
                return new MockResponse()
                        .setResponseCode(200)
                        .setHeader("Content-Type", "application/json")
                        .setBody("{\"version\":\"1.2.0\"}");
            }
            if (path != null && path.startsWith("/agent/")) {
                if ("GET".equals(request.getMethod())) {
                    return new MockResponse()
                            .setResponseCode(200)
                            .setHeader("Content-Type", "application/json")
                            .setBody(agentStateJson());
                }
                return new MockResponse().setResponseCode(204);
            }
            if ("/".equals(path) && "POST".equals(request.getMethod())) {
                return handleEssr(request);
            }
            return new MockResponse().setResponseCode(404);
        }

        private MockResponse handleEssr(RecordedRequest request) {
            String resource = request.getHeader("Signify-Resource");
            String receiver = request.getHeader("Signify-Receiver");
            String dt = request.getHeader("Signify-Timestamp");
            String signature = request.getHeader("Signature");
            byte[] cipher = request.getBody().readByteArray();

            if (!CONTROLLER_PRE.equals(resource) || !AGENT_PRE.equals(receiver) || dt == null || signature == null) {
                return new MockResponse().setResponseCode(401).setBody("Missing or invalid ESSR headers");
            }

            // Verify client's Ed25519 signature over compact JSON {src,dest,d,dt}
            String digest = new Diger(MatterCodex.Blake3_256.getValue(), cipher).getQb64();
            Map<String, String> payload = new LinkedHashMap<>();
            payload.put("src", resource);
            payload.put("dest", receiver);
            payload.put("d", digest);
            payload.put("dt", dt);
            byte[] payloadBytes = Utils.jsonStringify(payload).getBytes(StandardCharsets.UTF_8);

            List<Signage> signages = Signage.designature(signature);
            @SuppressWarnings("unchecked")
            Map<String, Object> markers = (Map<String, Object>) signages.get(0).getMarkers();
            Matter cig = (Matter) markers.get("signify");
            if (!controllerVerfer.verify(cig.getRaw(), payloadBytes)) {
                return new MockResponse().setResponseCode(401).setBody("Signature invalid");
            }

            // Decrypt inner HTTP request as KERIA agent
            byte[] plain = new byte[cipher.length - CRYPTO_BOX_SEAL_BYTES];
            if (!lazySodium.cryptoBoxSealOpen(plain, cipher, cipher.length, agentX25519PubKey, agentX25519SecKey)) {
                return new MockResponse().setResponseCode(401).setBody("Decryption failed");
            }

            String innerRaw = new String(plain, StandardCharsets.UTF_8);
            int sep = innerRaw.indexOf("\r\n\r\n");
            assertTrue(sep > 0, "Inner ESSR HTTP request must separate head and body with CRLFCRLF");
            String head = innerRaw.substring(0, sep);
            String body = innerRaw.substring(sep + 4);
            String[] lines = head.split("\r\n");
            String[] reqLine = lines[0].split(" ");
            String innerMethod = reqLine[0];
            String innerUrl = reqLine[1];

            // Verify ESSR Encrypt Sender
            boolean foundSender = false;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].equalsIgnoreCase("signify-resource: " + CONTROLLER_PRE)) {
                    foundSender = true;
                }
            }
            if (!foundSender) {
                return new MockResponse().setResponseCode(401).setBody("ESSR payload missing or incorrect encrypted sender");
            }

            if (innerUrl.endsWith("/outer-401")) {
                return new MockResponse().setResponseCode(401).setBody("Unauthorized");
            }
            if (innerUrl.endsWith("/contacts?group=friends") && "GET".equals(innerMethod)) {
                return buildEssrResponse("200 OK", AGENT_PRE, "[{\"alias\":\"alice\",\"group\":\"friends\"}]");
            }
            if (innerUrl.endsWith("/echo") && "POST".equals(innerMethod)) {
                return buildEssrResponse("200 OK", AGENT_PRE, body);
            }
            if (innerUrl.endsWith("/missing") && "GET".equals(innerMethod)) {
                return buildEssrResponse("404 Not Found", AGENT_PRE, "{\"title\":\"not found\"}");
            }
            if (innerUrl.endsWith("/notifications/n1") && "DELETE".equals(innerMethod)) {
                return buildEssrResponse("204 No Content", AGENT_PRE, "");
            }
            if (innerUrl.endsWith("/boom") && "GET".equals(innerMethod)) {
                return buildEssrResponse("500 Internal Server Error", AGENT_PRE, "{\"title\":\"boom\"}");
            }
            if (innerUrl.endsWith("/spoof-inner-sender")) {
                return buildEssrResponse("200 OK", "E_SPOOFED_INNER_AGENT", "{}");
            }
            if (innerUrl.endsWith("/inner-426")) {
                return buildEssrResponse("426 Upgrade Required", AGENT_PRE, "{\"version\":\"1.0.0\"}");
            }

            return buildEssrResponse("404 Not Found", AGENT_PRE, "");
        }

        private MockResponse buildEssrResponse(String status, String innerSender, String body) {
            String innerHttp = "HTTP/1.1 " + status + "\r\n"
                    + "content-type: application/json\r\n"
                    + "signify-resource: " + innerSender + "\r\n"
                    + "\r\n"
                    + body;
            byte[] innerBytes = innerHttp.getBytes(StandardCharsets.UTF_8);
            byte[] cipher = new byte[innerBytes.length + CRYPTO_BOX_SEAL_BYTES];
            assertTrue(lazySodium.cryptoBoxSeal(cipher, innerBytes, innerBytes.length, controllerX25519PubKey));

            String dt = Utils.currentDateTimeString();
            String digest = new Diger(MatterCodex.Blake3_256.getValue(), cipher).getQb64();
            Map<String, String> payload = new LinkedHashMap<>();
            payload.put("src", AGENT_PRE);
            payload.put("dest", CONTROLLER_PRE);
            payload.put("d", digest);
            payload.put("dt", dt);
            byte[] payloadBytes = Utils.jsonStringify(payload).getBytes(StandardCharsets.UTF_8);

            Cigar cigar = (Cigar) agentSigner.sign(payloadBytes);
            Map<String, Object> markers = new LinkedHashMap<>();
            markers.put("signify", cigar);
            String sigHeader = Signage.signature(List.of(new Signage(markers, false))).get("signature");

            return new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Signify-Resource", AGENT_PRE)
                    .setHeader("Signify-Receiver", CONTROLLER_PRE)
                    .setHeader("Signify-Timestamp", dt)
                    .setHeader("Signature", sigHeader)
                    .setHeader("Content-Type", "application/octet-stream")
                    .setBody(new Buffer().write(cipher));
        }

        private String agentStateJson() {
            return "{"
                    + "\"agent\":{"
                    + "\"vn\":[1,0],"
                    + "\"i\":\"" + AGENT_PRE + "\","
                    + "\"s\":\"0\","
                    + "\"p\":\"\","
                    + "\"d\":\"" + AGENT_PRE + "\","
                    + "\"f\":\"0\","
                    + "\"dt\":\"2023-08-19T21:04:57.948863+00:00\","
                    + "\"et\":\"dip\","
                    + "\"kt\":\"1\","
                    + "\"k\":[\"" + agentSigner.getVerfer().getQb64() + "\"],"
                    + "\"nt\":\"1\","
                    + "\"n\":[\"EAXfDjKvqM3v2AcyA-pdKUcaGei9IAzav6pZVJhkLnjt\"],"
                    + "\"bt\":\"0\","
                    + "\"b\":[],"
                    + "\"c\":[\"DND\"],"
                    + "\"ee\":{"
                    + "\"s\":\"0\","
                    + "\"d\":\"" + AGENT_PRE + "\","
                    + "\"br\":[],"
                    + "\"ba\":[]"
                    + "},"
                    + "\"di\":\"" + CONTROLLER_PRE + "\""
                    + "},"
                    + "\"controller\":{"
                    + "\"state\":{"
                    + "\"vn\":[1,0],"
                    + "\"i\":\"" + CONTROLLER_PRE + "\","
                    + "\"s\":\"0\","
                    + "\"p\":\"\","
                    + "\"d\":\"" + CONTROLLER_PRE + "\","
                    + "\"f\":\"0\","
                    + "\"dt\":\"2023-08-19T21:04:57.959047+00:00\","
                    + "\"et\":\"icp\","
                    + "\"kt\":\"1\","
                    + "\"k\":[\"" + CONTROLLER_VERKEY + "\"],"
                    + "\"nt\":\"1\","
                    + "\"n\":[\"EIFG_uqfr1yN560LoHYHfvPAhxQ5sN6xZZT_E3h7d2tL\"],"
                    + "\"bt\":\"0\","
                    + "\"b\":[],"
                    + "\"c\":[],"
                    + "\"ee\":{"
                    + "\"v\":\"KERI10JSON00012b_\","
                    + "\"t\":\"icp\","
                    + "\"d\":\"" + CONTROLLER_PRE + "\","
                    + "\"i\":\"" + CONTROLLER_PRE + "\","
                    + "\"s\":\"0\","
                    + "\"kt\":\"1\","
                    + "\"k\":[\"" + CONTROLLER_VERKEY + "\"],"
                    + "\"nt\":\"1\","
                    + "\"n\":[\"EIFG_uqfr1yN560LoHYHfvPAhxQ5sN6xZZT_E3h7d2tL\"],"
                    + "\"bt\":\"0\","
                    + "\"b\":[],"
                    + "\"c\":[],"
                    + "\"a\":[]"
                    + "},"
                    + "\"di\":\"\""
                    + "},"
                    + "\"ee\":{"
                    + "\"v\":\"KERI10JSON00012b_\","
                    + "\"t\":\"icp\","
                    + "\"d\":\"" + CONTROLLER_PRE + "\","
                    + "\"i\":\"" + CONTROLLER_PRE + "\","
                    + "\"s\":\"0\","
                    + "\"kt\":\"1\","
                    + "\"k\":[\"" + CONTROLLER_VERKEY + "\"],"
                    + "\"nt\":\"1\","
                    + "\"n\":[\"EIFG_uqfr1yN560LoHYHfvPAhxQ5sN6xZZT_E3h7d2tL\"],"
                    + "\"bt\":\"0\","
                    + "\"b\":[],"
                    + "\"c\":[],"
                    + "\"a\":[]"
                    + "}"
                    + "},"
                    + "\"ridx\":0,"
                    + "\"pidx\":0"
                    + "}";
        }
    }
}
