package id.veridian.signify.core;

import com.goterl.lazysodium.LazySodiumJava;
import com.goterl.lazysodium.utils.Key;
import id.veridian.signify.cesr.Cigar;
import id.veridian.signify.cesr.Codex.MatterCodex;
import id.veridian.signify.cesr.Diger;
import id.veridian.signify.cesr.LazySodiumInstance;
import id.veridian.signify.cesr.Signer;
import id.veridian.signify.cesr.args.RawArgs;
import id.veridian.signify.exception.HeaderVerificationException;
import id.veridian.signify.exception.SignifyCryptoException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static id.veridian.signify.cesr.util.Utils.CRYPTO_BOX_SEAL_BYTES;
import static org.junit.jupiter.api.Assertions.*;

class EssrAuthenticaterTest {

    private static final String CONTROLLER_PRE = "ELI7pg979AdhmvrjDeam2eAO2SR5niCgnjAJXJHtJose";
    private static final String AGENT_PRE = "EEXekkGu9IAzav6pZVJhkLnjtjM5v3AcyA-pdKUcaGei";
    private static final String TIMESTAMP = "2022-09-24T00:05:48.196795+00:00";

    private LazySodiumJava lazySodium;
    private Signer controllerSigner;
    private Signer agentSigner;
    private byte[] agentX25519SecKey;
    private byte[] agentX25519PubKey;
    private byte[] controllerX25519PubKey;
    private EssrAuthenticater authn;

    @BeforeEach
    void setUp() {
        lazySodium = LazySodiumInstance.getInstance();
        controllerSigner = new Signer();
        agentSigner = new Signer();

        agentX25519SecKey = RawArgs.generateDecrypterRaw(
                RawArgs.builder().build(),
                agentSigner.getQb64b()
        ).getRaw();
        agentX25519PubKey = lazySodium
                .cryptoScalarMultBase(Key.fromBytes(agentX25519SecKey))
                .getAsBytes();
        controllerX25519PubKey = RawArgs.generateEncrypterRaw(
                RawArgs.builder().build(),
                controllerSigner.getVerfer().getQb64b()
        ).getRaw();

        authn = new EssrAuthenticater(
                CONTROLLER_PRE,
                AGENT_PRE,
                controllerSigner,
                agentSigner.getVerfer()
        );
    }

    @Test
    @DisplayName("wrapRequest encrypts CRLF inner HTTP request and signs compact {src,dest,d,dt} payload")
    void testWrapRequestRoundTripAsKeria() {
        byte[] jsonBody = "{\"name\":\"aid1\",\"note\":\"café\"}".getBytes(StandardCharsets.UTF_8);
        Map<String, String> extraHeaders = new LinkedHashMap<>();
        extraHeaders.put("X-Custom-Header", "hello");
        // Attempt to spoof signify-resource via extraHeaders must be ignored
        extraHeaders.put("Signify-Resource", "E_SPOOFED_RESOURCE");

        EssrAuthenticater.EssrRequest wrapped = authn.wrapRequest(
                "http://127.0.0.1:3901/",
                "/identifiers/aid1?x=y",
                "POST",
                jsonBody,
                extraHeaders,
                TIMESTAMP
        );

        // 1. Verify outer headers match KERIA ESSRAuthenticator.inbound expectations
        Map<String, String> outerHeaders = wrapped.headers();
        assertEquals(CONTROLLER_PRE, outerHeaders.get(EssrAuthenticater.HEADER_RESOURCE));
        assertEquals(AGENT_PRE, outerHeaders.get(EssrAuthenticater.HEADER_RECEIVER));
        assertEquals(TIMESTAMP, outerHeaders.get(EssrAuthenticater.HEADER_TIMESTAMP));
        assertEquals(EssrAuthenticater.CONTENT_TYPE_OCTET_STREAM, outerHeaders.get("Content-Type"));
        assertNotNull(outerHeaders.get(EssrAuthenticater.HEADER_SIGNATURE));

        // 2. Verify outer Ed25519 signature over compact JSON {src,dest,d,dt}
        byte[] cipher = wrapped.body();
        String expectedDigest = new Diger(MatterCodex.Blake3_256.getValue(), cipher).getQb64();
        String expectedJson = "{\"src\":\"" + CONTROLLER_PRE
                + "\",\"dest\":\"" + AGENT_PRE
                + "\",\"d\":\"" + expectedDigest
                + "\",\"dt\":\"" + TIMESTAMP + "\"}";
        byte[] expectedPayload = expectedJson.getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(
                expectedPayload,
                EssrAuthenticater.buildSigningPayload(CONTROLLER_PRE, AGENT_PRE, cipher, TIMESTAMP)
        );
        assertDoesNotThrow(() -> EssrAuthenticater.verifySignature(
                outerHeaders.get(EssrAuthenticater.HEADER_SIGNATURE),
                expectedPayload,
                controllerSigner.getVerfer()
        ));

        // 3. Decrypt as KERIA agent and verify strict CRLF byte-transparent framing
        byte[] decrypted = new byte[cipher.length - CRYPTO_BOX_SEAL_BYTES];
        assertTrue(lazySodium.cryptoBoxSealOpen(
                decrypted,
                cipher,
                cipher.length,
                agentX25519PubKey,
                agentX25519SecKey
        ));

        String decryptedText = new String(decrypted, StandardCharsets.UTF_8);
        assertTrue(decryptedText.startsWith("POST http://127.0.0.1:3901/identifiers/aid1?x=y HTTP/1.1\r\n"));
        assertTrue(decryptedText.contains("content-type: application/json\r\n"));
        assertTrue(decryptedText.contains("x-custom-header: hello\r\n"));
        assertTrue(decryptedText.contains("signify-resource: " + CONTROLLER_PRE + "\r\n"));
        assertFalse(decryptedText.contains("E_SPOOFED_RESOURCE"));
        assertTrue(decryptedText.endsWith("\r\n\r\n{\"name\":\"aid1\",\"note\":\"café\"}"));
    }

    @Test
    @DisplayName("unwrapResponse verifies outer sig, decrypts inner HTTP response, and verifies encrypted sender")
    void testUnwrapResponseSuccess() {
        String innerHttp = "HTTP/1.1 200 OK\r\n"
                + "content-type: application/json\r\n"
                + "signify-resource: " + AGENT_PRE + "\r\n"
                + "x-multi: a\r\n"
                + "x-multi: b\r\n"
                + "\r\n"
                + "{\"status\":\"ok\",\"emoji\":\"✓\"}";

        HttpResponse<byte[]> outer = buildSignedEssrResponse(
                innerHttp.getBytes(StandardCharsets.UTF_8),
                AGENT_PRE,
                CONTROLLER_PRE,
                TIMESTAMP,
                agentSigner
        );
        HttpRequest logical = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:3901/identifiers"))
                .GET()
                .build();

        HttpResponse<String> unwrapped = authn.unwrapResponse(outer, logical);

        assertEquals(200, unwrapped.statusCode());
        assertEquals("{\"status\":\"ok\",\"emoji\":\"✓\"}", unwrapped.body());
        assertEquals("application/json", unwrapped.headers().firstValue("content-type").orElse(null));
        assertEquals(AGENT_PRE, unwrapped.headers().firstValue("signify-resource").orElse(null));
        assertEquals(List.of("a", "b"), unwrapped.headers().allValues("x-multi"));
        assertEquals(URI.create("http://127.0.0.1:3901/identifiers"), unwrapped.uri());
    }

    @Test
    @DisplayName("unwrapResponse handles 204 No Content and 400 Bad Request inner statuses")
    void testUnwrapResponseStatusCodes() {
        String inner204 = "HTTP/1.1 204 No Content\r\n"
                + "signify-resource: " + AGENT_PRE + "\r\n"
                + "\r\n";
        HttpResponse<String> res204 = authn.unwrapResponse(
                buildSignedEssrResponse(inner204.getBytes(StandardCharsets.UTF_8), AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner),
                null
        );
        assertEquals(204, res204.statusCode());
        assertEquals("", res204.body());

        String inner400 = "HTTP/1.1 400 Bad Request\r\n"
                + "content-type: application/json\r\n"
                + "signify-resource: " + AGENT_PRE + "\r\n"
                + "\r\n"
                + "{\"title\":\"bad request\"}";
        HttpResponse<String> res400 = authn.unwrapResponse(
                buildSignedEssrResponse(inner400.getBytes(StandardCharsets.UTF_8), AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner),
                null
        );
        assertEquals(400, res400.statusCode());
        assertEquals("{\"title\":\"bad request\"}", res400.body());
    }

    @Test
    @DisplayName("unwrapResponse rejects wrong outer Signify-Resource, receiver, or missing headers")
    void testUnwrapRejectsInvalidOuterMetadata() {
        String innerHttp = "HTTP/1.1 200 OK\r\nsignify-resource: " + AGENT_PRE + "\r\n\r\n{}";
        byte[] innerBytes = innerHttp.getBytes(StandardCharsets.UTF_8);

        // Wrong remote agent in outer Signify-Resource
        HttpResponse<byte[]> wrongAgent = buildSignedEssrResponse(
                innerBytes, "E_WRONG_AGENT_PRE", CONTROLLER_PRE, TIMESTAMP, agentSigner
        );
        HeaderVerificationException ex1 = assertThrows(
                HeaderVerificationException.class,
                () -> authn.unwrapResponse(wrongAgent, null)
        );
        assertEquals("Message from a different remote agent", ex1.getMessage());

        // Wrong receiver in outer Signify-Receiver
        HttpResponse<byte[]> wrongReceiver = buildSignedEssrResponse(
                innerBytes, AGENT_PRE, "E_WRONG_CONTROLLER_PRE", TIMESTAMP, agentSigner
        );
        assertThrows(HeaderVerificationException.class, () -> authn.unwrapResponse(wrongReceiver, null));

        // Missing Signature header
        Map<String, List<String>> missingSigHeaders = new LinkedHashMap<>();
        missingSigHeaders.put("signify-resource", List.of(AGENT_PRE));
        missingSigHeaders.put("signify-receiver", List.of(CONTROLLER_PRE));
        missingSigHeaders.put("signify-timestamp", List.of(TIMESTAMP));
        HttpResponse<byte[]> missingSig = stubByteResponse(200, missingSigHeaders, new byte[64]);
        assertThrows(HeaderVerificationException.class, () -> authn.unwrapResponse(missingSig, null));
    }

    @Test
    @DisplayName("unwrapResponse rejects tampered ciphertext or forged Ed25519 signature")
    void testUnwrapRejectsTamperedCipherAndForgedSignature() {
        String innerHttp = "HTTP/1.1 200 OK\r\nsignify-resource: " + AGENT_PRE + "\r\n\r\n{}";
        byte[] innerBytes = innerHttp.getBytes(StandardCharsets.UTF_8);

        // Tampered ciphertext (Blake3-256 digest changes, signature fails)
        HttpResponse<byte[]> valid = buildSignedEssrResponse(innerBytes, AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner);
        byte[] tamperedBody = valid.body().clone();
        tamperedBody[tamperedBody.length - 1] ^= 0x01;
        HttpResponse<byte[]> tampered = stubByteResponse(200, valid.headers().map(), tamperedBody);
        assertThrows(HeaderVerificationException.class, () -> authn.unwrapResponse(tampered, null));

        // Signed with an attacker's Ed25519 key
        Signer attackerSigner = new Signer();
        HttpResponse<byte[]> forged = buildSignedEssrResponse(innerBytes, AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, attackerSigner);
        assertThrows(HeaderVerificationException.class, () -> authn.unwrapResponse(forged, null));
    }

    @Test
    @DisplayName("unwrapResponse enforces ESSR Encrypt Sender check on inner Signify-Resource")
    void testUnwrapRejectsMissingOrMismatchedEncryptedSender() {
        // Missing inner signify-resource
        String missingInnerSender = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{}";
        HttpResponse<byte[]> res1 = buildSignedEssrResponse(
                missingInnerSender.getBytes(StandardCharsets.UTF_8), AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner
        );
        HeaderVerificationException ex1 = assertThrows(
                HeaderVerificationException.class,
                () -> authn.unwrapResponse(res1, null)
        );
        assertEquals("ESSR response missing or incorrect encrypted sender", ex1.getMessage());

        // Mismatched inner signify-resource
        String wrongInnerSender = "HTTP/1.1 200 OK\r\nsignify-resource: E_DIFFERENT_AGENT\r\n\r\n{}";
        HttpResponse<byte[]> res2 = buildSignedEssrResponse(
                wrongInnerSender.getBytes(StandardCharsets.UTF_8), AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner
        );
        HeaderVerificationException ex2 = assertThrows(
                HeaderVerificationException.class,
                () -> authn.unwrapResponse(res2, null)
        );
        assertEquals("ESSR response missing or incorrect encrypted sender", ex2.getMessage());
    }

    @Test
    @DisplayName("unwrapResponse throws SignifyCryptoException on undecryptable ciphertext and HeaderVerificationException on malformed HTTP")
    void testUnwrapRejectsCorruptCipherAndMalformedInnerHttp() {
        // Valid outer signature over random garbage bytes that cannot be opened by controller's X25519 key
        byte[] garbage = lazySodium.randomBytesBuf(80);
        byte[] payload = EssrAuthenticater.buildSigningPayload(AGENT_PRE, CONTROLLER_PRE, garbage, TIMESTAMP);
        Cigar cig = (Cigar) agentSigner.sign(payload);
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("signify-resource", List.of(AGENT_PRE));
        headers.put("signify-receiver", List.of(CONTROLLER_PRE));
        headers.put("signify-timestamp", List.of(TIMESTAMP));
        headers.put("signature", List.of(EssrAuthenticater.formatSignatureHeader(cig)));
        HttpResponse<byte[]> corrupt = stubByteResponse(200, headers, garbage);
        assertThrows(SignifyCryptoException.class, () -> authn.unwrapResponse(corrupt, null));

        // Valid signature & encryption over malformed inner HTTP head
        String malformed = "NOT_HTTP_STATUS\r\nsignify-resource: " + AGENT_PRE + "\r\n\r\n";
        HttpResponse<byte[]> malformedRes = buildSignedEssrResponse(
                malformed.getBytes(StandardCharsets.UTF_8), AGENT_PRE, CONTROLLER_PRE, TIMESTAMP, agentSigner
        );
        assertThrows(HeaderVerificationException.class, () -> authn.unwrapResponse(malformedRes, null));
    }

    private HttpResponse<byte[]> buildSignedEssrResponse(
            byte[] innerPlaintext,
            String src,
            String dest,
            String dt,
            Signer signer
    ) {
        byte[] cipher = new byte[innerPlaintext.length + CRYPTO_BOX_SEAL_BYTES];
        assertTrue(lazySodium.cryptoBoxSeal(cipher, innerPlaintext, innerPlaintext.length, controllerX25519PubKey));

        byte[] payload = EssrAuthenticater.buildSigningPayload(src, dest, cipher, dt);
        Cigar cigar = (Cigar) signer.sign(payload);
        String sigHeader = EssrAuthenticater.formatSignatureHeader(cigar);

        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("signify-resource", List.of(src));
        headers.put("signify-receiver", List.of(dest));
        headers.put("signify-timestamp", List.of(dt));
        headers.put("signature", List.of(sigHeader));
        headers.put("content-type", List.of(EssrAuthenticater.CONTENT_TYPE_OCTET_STREAM));

        return stubByteResponse(200, headers, cipher);
    }

    private static HttpResponse<byte[]> stubByteResponse(int statusCode, Map<String, List<String>> headers, byte[] body) {
        HttpHeaders httpHeaders = HttpHeaders.of(headers, (k, v) -> true);
        return new HttpResponse<>() {
            @Override public int statusCode() { return statusCode; }
            @Override public HttpRequest request() { return null; }
            @Override public Optional<HttpResponse<byte[]>> previousResponse() { return Optional.empty(); }
            @Override public HttpHeaders headers() { return httpHeaders; }
            @Override public byte[] body() { return body; }
            @Override public Optional<SSLSession> sslSession() { return Optional.empty(); }
            @Override public URI uri() { return URI.create("http://127.0.0.1:3901/"); }
            @Override public HttpClient.Version version() { return HttpClient.Version.HTTP_1_1; }
        };
    }
}
