package id.veridian.signify.core;

import com.goterl.lazysodium.LazySodiumJava;
import com.goterl.lazysodium.utils.Key;
import id.veridian.signify.cesr.Cigar;
import id.veridian.signify.cesr.Codex.MatterCodex;
import id.veridian.signify.cesr.Diger;
import id.veridian.signify.cesr.LazySodiumInstance;
import id.veridian.signify.cesr.Matter;
import id.veridian.signify.cesr.Signer;
import id.veridian.signify.cesr.Verfer;
import id.veridian.signify.cesr.args.RawArgs;
import id.veridian.signify.cesr.util.Utils;
import id.veridian.signify.end.Signage;
import id.veridian.signify.exception.HeaderVerificationException;
import id.veridian.signify.exception.SignifyCryptoException;
import lombok.Getter;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import static id.veridian.signify.cesr.util.Utils.CRYPTO_BOX_SEAL_BYTES;

/**
 * Client-side KERI ESSR (Encrypt-Sender Sign-Receiver) authenticator compatible with
 * KERIA's {@code keria.core.authing.ESSRAuthenticator} (both vanilla KERIA 0.4.1+
 * byte-transparent framing and Cardano/Veridian {@code keria-v1.3-idw}).
 *
 * <p>Outbound requests serialize the logical HTTP/1.1 request (including the encrypted
 * sender header {@code signify-resource}), seal the raw bytes using X25519
 * {@code crypto_box_seal} to the agent's public key, and sign
 * {@code {"src":controllerPre,"dest":agentPre,"d":blake3(cipher),"dt":timestamp}}
 * with the controller's Ed25519 key for delivery to {@code POST /}.
 *
 * <p>Inbound responses verify the agent's outer metadata and Ed25519 signature over the
 * raw ciphertext digest, open the sealed box with the controller's X25519 keypair,
 * parse the inner HTTP/1.1 response, and verify the inner {@code signify-resource}
 * matches {@code agentPre} ("Encrypt Sender").
 */
@Getter
public class EssrAuthenticater {

    public static final String HEADER_RESOURCE = "Signify-Resource";
    public static final String HEADER_RECEIVER = "Signify-Receiver";
    public static final String HEADER_TIMESTAMP = "Signify-Timestamp";
    public static final String HEADER_SIGNATURE = "Signature";
    public static final String CONTENT_TYPE_OCTET_STREAM = "application/octet-stream";

    private static final byte[] CRLF_CRLF = "\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LF_LF = "\n\n".getBytes(StandardCharsets.US_ASCII);

    private final LazySodiumJava lazySodium = LazySodiumInstance.getInstance();
    private final String controllerPre;
    private final String agentPre;
    private final Signer controllerSigner;
    private final Verfer agentVerfer;
    private final byte[] agentX25519PubKey;
    private final byte[] controllerX25519SecKey;
    private final byte[] controllerX25519PubKey;

    public EssrAuthenticater(
            String controllerPre,
            String agentPre,
            Signer controllerSigner,
            Verfer agentVerfer
    ) {
        this.controllerPre = Objects.requireNonNull(controllerPre, "controllerPre must not be null");
        this.agentPre = Objects.requireNonNull(agentPre, "agentPre must not be null");
        this.controllerSigner = Objects.requireNonNull(controllerSigner, "controllerSigner must not be null");
        this.agentVerfer = Objects.requireNonNull(agentVerfer, "agentVerfer must not be null");

        this.agentX25519PubKey = RawArgs.generateEncrypterRaw(
                RawArgs.builder().build(),
                agentVerfer.getQb64b()
        ).getRaw();
        this.controllerX25519SecKey = RawArgs.generateDecrypterRaw(
                RawArgs.builder().build(),
                controllerSigner.getQb64b()
        ).getRaw();
        this.controllerX25519PubKey = lazySodium
                .cryptoScalarMultBase(Key.fromBytes(this.controllerX25519SecKey))
                .getAsBytes();
    }

    /**
     * Sealed and signed outer ESSR request payload ready to send via {@code POST /}.
     *
     * @param headers outer HTTP headers ({@code Signify-Resource}, {@code Signify-Receiver},
     *                {@code Signify-Timestamp}, {@code Signature}, {@code Content-Type})
     * @param body    libsodium {@code crypto_box_seal} ciphertext of the serialized inner HTTP/1.1 request
     */
    public record EssrRequest(Map<String, String> headers, byte[] body) {}

    /**
     * Serializes the logical HTTP/1.1 request, seals it to the agent's X25519 key,
     * and returns outer headers + binary ciphertext for {@code POST /}.
     */
    public EssrRequest wrapRequest(
            String baseUrl,
            String path,
            String method,
            byte[] body,
            Map<String, String> extraHeaders
    ) {
        return wrapRequest(baseUrl, path, method, body, extraHeaders, Utils.currentDateTimeString());
    }

    /**
     * Package-private overload allowing deterministic timestamp injection in unit tests.
     */
    EssrRequest wrapRequest(
            String baseUrl,
            String path,
            String method,
            byte[] body,
            Map<String, String> extraHeaders,
            String timestamp
    ) {
        byte[] innerHttp = serializeHttpRequest(baseUrl, path, method, body, extraHeaders, controllerPre);
        byte[] cipher = seal(innerHttp, agentX25519PubKey);
        byte[] signingPayload = buildSigningPayload(controllerPre, agentPre, cipher, timestamp);

        Cigar cigar = (Cigar) controllerSigner.sign(signingPayload);
        String signatureHeader = formatSignatureHeader(cigar);

        Map<String, String> outerHeaders = new LinkedHashMap<>();
        outerHeaders.put(HEADER_RESOURCE, controllerPre);
        outerHeaders.put(HEADER_RECEIVER, agentPre);
        outerHeaders.put(HEADER_TIMESTAMP, timestamp);
        outerHeaders.put(HEADER_SIGNATURE, signatureHeader);
        outerHeaders.put("Content-Type", CONTENT_TYPE_OCTET_STREAM);

        return new EssrRequest(outerHeaders, cipher);
    }

    /**
     * Verifies the outer ESSR response headers and Ed25519 signature over the ciphertext
     * Blake3-256 digest, decrypts the inner HTTP/1.1 response, verifies the encrypted sender
     * ({@code signify-resource == agentPre}), and returns an {@link EssrHttpResponse}.
     */
    public HttpResponse<String> unwrapResponse(
            HttpResponse<byte[]> outerResponse,
            HttpRequest logicalRequest
    ) {
        Objects.requireNonNull(outerResponse, "outerResponse must not be null");
        HttpHeaders outerHeaders = outerResponse.headers();

        String resource = requireHeader(outerHeaders, HEADER_RESOURCE);
        if (!agentPre.equals(resource)) {
            throw new HeaderVerificationException("Message from a different remote agent");
        }

        String receiver = requireHeader(outerHeaders, HEADER_RECEIVER);
        if (!controllerPre.equals(receiver)) {
            throw new HeaderVerificationException("ESSR response receiver does not match controller");
        }

        String dt = requireHeader(outerHeaders, HEADER_TIMESTAMP);
        String signature = requireHeader(outerHeaders, HEADER_SIGNATURE);

        byte[] cipher = outerResponse.body();
        if (cipher == null || cipher.length <= CRYPTO_BOX_SEAL_BYTES) {
            throw new HeaderVerificationException("ESSR response ciphertext is missing or truncated");
        }

        byte[] signingPayload = buildSigningPayload(agentPre, controllerPre, cipher, dt);
        verifySignature(signature, signingPayload, agentVerfer);

        byte[] decrypted = open(cipher, controllerX25519PubKey, controllerX25519SecKey);
        ParsedHttpResponse parsed = parseHttpResponse(decrypted);

        String innerSender = parsed.headers().firstValue("signify-resource").orElse(null);
        if (!agentPre.equals(innerSender)) {
            throw new HeaderVerificationException("ESSR response missing or incorrect encrypted sender");
        }

        URI uri = logicalRequest != null ? logicalRequest.uri() : outerResponse.uri();
        HttpClient.Version version = parsed.version() != null ? parsed.version() : outerResponse.version();
        return new EssrHttpResponse(
                parsed.statusCode(),
                parsed.headers(),
                parsed.body(),
                logicalRequest,
                uri,
                outerResponse.sslSession().orElse(null),
                version
        );
    }

    /**
     * Serializes a logical HTTP/1.1 request in strict CRLF byte-transparent format:
     * {@code <METHOD> <baseUrl><path> HTTP/1.1\r\n<lowercase-headers>\r\n\r\n<raw-body>}.
     */
    static byte[] serializeHttpRequest(
            String baseUrl,
            String path,
            String method,
            byte[] body,
            Map<String, String> extraHeaders,
            String senderPre
    ) {
        String normalizedBase = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        String normalizedPath = path.startsWith("/") ? path : "/" + path;
        String fullUrl = normalizedBase + normalizedPath;

        Map<String, String> innerHeaders = new LinkedHashMap<>();
        innerHeaders.put("content-type", "application/json");
        if (extraHeaders != null) {
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null) {
                    continue;
                }
                String keyLower = entry.getKey().trim().toLowerCase(Locale.ROOT);
                if (!keyLower.isEmpty() && !"signify-resource".equals(keyLower)) {
                    innerHeaders.put(keyLower, entry.getValue());
                }
            }
        }
        // Always pin inner encrypted sender to controllerPre (ESSR "Encrypt Sender")
        innerHeaders.put("signify-resource", senderPre);

        StringBuilder head = new StringBuilder();
        head.append(method).append(' ').append(fullUrl).append(" HTTP/1.1\r\n");
        for (Map.Entry<String, String> entry : innerHeaders.entrySet()) {
            head.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
        }
        head.append("\r\n");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            out.write(head.toString().getBytes(StandardCharsets.UTF_8));
            if (body != null && body.length > 0) {
                out.write(body);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected error serializing ESSR HTTP request", e);
        }
        return out.toByteArray();
    }

    /**
     * Parses a serialized HTTP/1.1 response (head separated from raw body by {@code \r\n\r\n}).
     */
    static ParsedHttpResponse parseHttpResponse(byte[] raw) {
        if (raw == null || raw.length == 0) {
            throw new HeaderVerificationException("Empty decrypted ESSR HTTP response");
        }

        int sepIdx = indexOf(raw, CRLF_CRLF);
        int sepLen = CRLF_CRLF.length;
        String lineDelimiter = "\r\n";
        if (sepIdx < 0) {
            sepIdx = indexOf(raw, LF_LF);
            sepLen = LF_LF.length;
            lineDelimiter = "\n";
        }

        byte[] headBytes;
        byte[] bodyBytes;
        if (sepIdx >= 0) {
            headBytes = new byte[sepIdx];
            System.arraycopy(raw, 0, headBytes, 0, sepIdx);
            int bodyStart = sepIdx + sepLen;
            int bodyLen = raw.length - bodyStart;
            bodyBytes = new byte[bodyLen];
            if (bodyLen > 0) {
                System.arraycopy(raw, bodyStart, bodyBytes, 0, bodyLen);
            }
        } else {
            headBytes = raw;
            bodyBytes = new byte[0];
        }

        String headStr = new String(headBytes, StandardCharsets.UTF_8);
        String[] lines = headStr.split(lineDelimiter, -1);
        if (lines.length == 0 || lines[0].isBlank()) {
            throw new HeaderVerificationException("Malformed ESSR HTTP response status line");
        }

        String[] statusParts = lines[0].trim().split("\\s+", 3);
        if (statusParts.length < 2 || !statusParts[0].startsWith("HTTP/")) {
            throw new HeaderVerificationException("Invalid ESSR HTTP status line: " + lines[0]);
        }

        int statusCode;
        try {
            statusCode = Integer.parseInt(statusParts[1]);
        } catch (NumberFormatException e) {
            throw new HeaderVerificationException("Invalid ESSR HTTP status code in: " + lines[0]);
        }

        HttpClient.Version version = statusParts[0].equalsIgnoreCase("HTTP/2")
                || statusParts[0].equalsIgnoreCase("HTTP/2.0")
                ? HttpClient.Version.HTTP_2
                : HttpClient.Version.HTTP_1_1;

        Map<String, List<String>> headerMap = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new HeaderVerificationException("Invalid ESSR HTTP header line: " + line);
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            headerMap.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }

        HttpHeaders headers = HttpHeaders.of(headerMap, (k, v) -> true);
        String body = new String(bodyBytes, StandardCharsets.UTF_8);
        return new ParsedHttpResponse(statusCode, version, headers, body);
    }

    /**
     * Builds the compact UTF-8 JSON signing payload matching KERIA's
     * {@code json.dumps(dict(src=..., dest=..., d=..., dt=...), separators=(",", ":"))}.
     */
    static byte[] buildSigningPayload(String src, String dest, byte[] cipherBytes, String dt) {
        String digest = new Diger(MatterCodex.Blake3_256.getValue(), cipherBytes).getQb64();
        Map<String, String> payload = new LinkedHashMap<>(4);
        payload.put("src", src);
        payload.put("dest", dest);
        payload.put("d", digest);
        payload.put("dt", dt);
        return Utils.jsonStringify(payload).getBytes(StandardCharsets.UTF_8);
    }

    static String formatSignatureHeader(Cigar cigar) {
        Map<String, Object> markers = new LinkedHashMap<>();
        markers.put("signify", cigar);
        Map<String, String> formatted = Signage.signature(List.of(new Signage(markers, false)));
        return formatted.get("signature");
    }

    static void verifySignature(String signatureHeader, byte[] payloadBytes, Verfer verfer) {
        List<Signage> signages;
        try {
            signages = Signage.designature(signatureHeader);
        } catch (RuntimeException e) {
            throw new HeaderVerificationException("Malformed ESSR Signature header: " + e.getMessage());
        }
        if (signages == null || signages.isEmpty()) {
            throw new HeaderVerificationException("Missing signify signature in ESSR Signature header");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> markers = (Map<String, Object>) signages.get(0).getMarkers();
        Object cig = markers != null ? markers.get("signify") : null;
        if (!(cig instanceof Matter matter) || !verfer.verify(matter.getRaw(), payloadBytes)) {
            throw new HeaderVerificationException("ESSR response signature verification failed");
        }
    }

    byte[] seal(byte[] plaintext, byte[] recipientX25519PubKey) {
        byte[] cipher = new byte[plaintext.length + CRYPTO_BOX_SEAL_BYTES];
        boolean ok = lazySodium.cryptoBoxSeal(cipher, plaintext, plaintext.length, recipientX25519PubKey);
        if (!ok) {
            throw new SignifyCryptoException("Failed to seal ESSR payload with crypto_box_seal");
        }
        return cipher;
    }

    byte[] open(byte[] ciphertext, byte[] recipientX25519PubKey, byte[] recipientX25519SecKey) {
        if (ciphertext.length < CRYPTO_BOX_SEAL_BYTES) {
            throw new SignifyCryptoException("ESSR ciphertext shorter than crypto_box_seal overhead");
        }
        byte[] plaintext = new byte[ciphertext.length - CRYPTO_BOX_SEAL_BYTES];
        boolean ok = lazySodium.cryptoBoxSealOpen(
                plaintext,
                ciphertext,
                ciphertext.length,
                recipientX25519PubKey,
                recipientX25519SecKey
        );
        if (!ok) {
            throw new SignifyCryptoException("Failed to decrypt ESSR payload with crypto_box_seal_open");
        }
        return plaintext;
    }

    private static String requireHeader(HttpHeaders headers, String name) {
        return headers.firstValue(name)
                .filter(v -> !v.isBlank())
                .orElseThrow(() -> new HeaderVerificationException("Missing required ESSR header: " + name));
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    record ParsedHttpResponse(int statusCode, HttpClient.Version version, HttpHeaders headers, String body) {}
}
