package id.veridian.signify.e2e;

import id.veridian.signify.app.aiding.CreateIdentifierArgs;
import id.veridian.signify.app.clienting.SignifyClient;
import id.veridian.signify.app.coring.Coring;
import id.veridian.signify.core.AuthMode;
import id.veridian.signify.generated.keria.model.HabState;
import id.veridian.signify.generated.keria.model.Tier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.util.List;
import java.util.Optional;

import static id.veridian.signify.e2e.utils.TestUtils.waitForCompleted;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Live end-to-end test verifying {@link SignifyClient} in {@link AuthMode#ESSR} against an
 * ESSR-capable KERIA instance (vanilla KERIA 0.4.1+ or Cardano/Veridian {@code keria-v1.3-idw}).
 *
 * <p>Opt-in via {@code ESSR_E2E_ENABLED=true} so default CI runs against older KERIA images
 * ({@code 0.2.0-dev6}) remain unaffected:
 * <pre>
 *   KERIA_IMAGE_TAG=0.4.1 docker compose up -d
 *   ESSR_E2E_ENABLED=true ./gradlew testE2E --tests id.veridian.signify.e2e.EssrE2ETest
 * </pre>
 */
@EnabledIfEnvironmentVariable(named = "ESSR_E2E_ENABLED", matches = "true")
public class EssrE2ETest {

    private final String url = System.getenv().getOrDefault("KERIA_URL", "http://127.0.0.1:3901");
    private final String bootUrl = System.getenv().getOrDefault("KERIA_BOOT_URL", "http://127.0.0.1:3903");

    @Test
    @DisplayName("Full SignifyClient lifecycle over encrypted ESSR (POST /) against live KERIA")
    void testEssrLifecycleAgainstLiveKeria() {
        String bran = Coring.randomPasscode();
        SignifyClient client = new SignifyClient(url, bran, Tier.LOW, bootUrl, null, AuthMode.ESSR);

        client.boot();
        client.connect();

        // Create AID over ESSR
        var icpResult = client.identifiers().create("essr-aid1", new CreateIdentifierArgs());
        waitForCompleted(client, icpResult.op());

        Optional<HabState> created = client.identifiers().get("essr-aid1");
        assertTrue(created.isPresent());
        assertEquals("essr-aid1", created.get().getName());
        assertEquals("0", created.get().getState().getS());

        // Rotate AID over ESSR
        var rotResult = client.identifiers().rotate("essr-aid1");
        waitForCompleted(client, rotResult.op());

        Optional<HabState> rotated = client.identifiers().get("essr-aid1");
        assertTrue(rotated.isPresent());
        assertEquals("1", rotated.get().getState().getS());

        // Missing identifier returns Optional.empty() (inner GET 404 over ESSR)
        assertTrue(client.identifiers().get("does-not-exist").isEmpty());

        // List contacts & identifiers over ESSR
        List<?> contacts = client.contacts().list();
        assertNotNull(contacts);
        assertEquals(1, client.identifiers().list().aids().size());
    }
}
