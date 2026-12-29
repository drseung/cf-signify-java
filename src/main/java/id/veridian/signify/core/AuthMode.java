package id.veridian.signify.core;

/**
 * Authentication mode used between {@code SignifyClient} and a KERIA cloud agent.
 */
public enum AuthMode {
    /**
     * Standard RFC-9421 signed HTTP headers ({@code Signature-Input} + {@code Signature}).
     */
    SIGNED_HEADERS,

    /**
     * KERI ESSR (Encrypt-Sender Sign-Receiver): wraps the inner HTTP request inside an
     * X25519 sealed-box ciphertext sent via {@code POST /}, authenticated with an Ed25519
     * signature over {@code {src, dest, d, dt}} and verified symmetrically on responses.
     */
    ESSR
}
