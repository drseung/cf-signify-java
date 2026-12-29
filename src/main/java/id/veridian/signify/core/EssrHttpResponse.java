package id.veridian.signify.core;

import javax.net.ssl.SSLSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

/**
 * Immutable {@link HttpResponse} representing the decrypted inner HTTP response
 * returned from a KERIA ESSR exchange.
 */
public final class EssrHttpResponse implements HttpResponse<String> {

    private final int statusCode;
    private final HttpHeaders headers;
    private final String body;
    private final HttpRequest request;
    private final URI uri;
    private final SSLSession sslSession;
    private final HttpClient.Version version;

    public EssrHttpResponse(
            int statusCode,
            HttpHeaders headers,
            String body,
            HttpRequest request,
            URI uri,
            SSLSession sslSession,
            HttpClient.Version version
    ) {
        this.statusCode = statusCode;
        this.headers = headers;
        this.body = body != null ? body : "";
        this.request = request;
        this.uri = uri != null ? uri : (request != null ? request.uri() : null);
        this.sslSession = sslSession;
        this.version = version != null ? version : HttpClient.Version.HTTP_1_1;
    }

    @Override
    public int statusCode() {
        return statusCode;
    }

    @Override
    public HttpRequest request() {
        return request;
    }

    @Override
    public Optional<HttpResponse<String>> previousResponse() {
        return Optional.empty();
    }

    @Override
    public HttpHeaders headers() {
        return headers;
    }

    @Override
    public String body() {
        return body;
    }

    @Override
    public Optional<SSLSession> sslSession() {
        return Optional.ofNullable(sslSession);
    }

    @Override
    public URI uri() {
        return uri;
    }

    @Override
    public HttpClient.Version version() {
        return version;
    }
}
