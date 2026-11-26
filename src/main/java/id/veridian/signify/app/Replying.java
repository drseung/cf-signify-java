package id.veridian.signify.app;

import id.veridian.signify.app.clienting.SignifyClient;
import id.veridian.signify.cesr.Cigar;
import id.veridian.signify.cesr.util.CoreUtil.Serials;
import id.veridian.signify.cesr.Serder;
import id.veridian.signify.cesr.Signer;
import id.veridian.signify.cesr.args.RawArgs;
import id.veridian.signify.core.Eventing;
import lombok.Getter;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public class Replying {

    @Getter
    public static class Replies {
        private final SignifyClient client;

        /**
         * Replies
         * @param client {SignifyClient}
         */
        public Replies(SignifyClient client) {
            this.client = client;
        }

        /**
         * Submit a signed reply (rpy) message to the given recipient AID.
         *
         * @param recipientAid qb64 identifier prefix of the recipient to send the reply to
         * @param ims          UTF-8 encoded CESR serder + attachment of the reply message
         * @return The HTTP response from KERIA
         */
        public HttpResponse<String> submitRpy(String recipientAid, String ims) {
            if (recipientAid == null || recipientAid.isBlank()) {
                throw new IllegalArgumentException("recipientAid cannot be null or blank");
            }
            if (ims == null || ims.isBlank()) {
                throw new IllegalArgumentException("ims cannot be null or blank");
            }

            String path = "/replies";
            String method = "POST";
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("rec", recipientAid);
            data.put("rpy", ims);

            return this.client.fetch(path, method, data);
        }

        /**
         * Build, sign, and submit a KERI `/introduce` reply message sharing a local OOBI
         * with the target recipient AID. Matches the Veridian Wallet `shareIdentifier` protocol.
         *
         * @param recipientAid qb64 identifier prefix of the recipient to introduce to
         * @param localOobi    Local OOBI URL to share with the recipient
         * @return The HTTP response from KERIA
         */
        public HttpResponse<String> introduce(String recipientAid, String localOobi) {
            if (recipientAid == null || recipientAid.isBlank()) {
                throw new IllegalArgumentException("recipientAid cannot be null or blank");
            }
            if (localOobi == null || localOobi.isBlank()) {
                throw new IllegalArgumentException("localOobi cannot be null or blank");
            }

            Signer signer = new Signer(RawArgs.builder().build(), false);
            Map<String, Object> rpyData = new LinkedHashMap<>();
            rpyData.put("cid", signer.getVerfer().getQb64());
            rpyData.put("oobi", localOobi);

            Serder rpy = Eventing.reply("/introduce", rpyData, null, null, Serials.JSON);
            Cigar sig = (Cigar) signer.sign(rpy.getRaw().getBytes(StandardCharsets.UTF_8));
            byte[] imsBytes = Eventing.messagize(
                rpy,
                null,
                null,
                null,
                Collections.singletonList(sig),
                false
            );
            String ims = new String(imsBytes, StandardCharsets.UTF_8);

            return submitRpy(recipientAid, ims);
        }
    }
}
