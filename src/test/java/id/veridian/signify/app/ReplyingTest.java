package id.veridian.signify.app;

import id.veridian.signify.app.clienting.SignifyClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.net.http.HttpResponse;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

public class ReplyingTest {

    @Mock
    private SignifyClient client;
    private Replying.Replies replies;
    @Captor
    private ArgumentCaptor<String> pathCaptor;
    @Captor
    private ArgumentCaptor<String> methodCaptor;
    @Captor
    private ArgumentCaptor<Map<String, Object>> bodyCaptor;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        replies = new Replying.Replies(client);
    }

    @Test
    void testSubmitRpy() {
        String recipientAid = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
        String ims = "{\"v\":\"KERI10JSON000000_\",\"t\":\"rpy\"}";

        HttpResponse<String> httpResponse = mock(HttpResponse.class);
        when(httpResponse.statusCode()).thenReturn(202);
        when(client.fetch(anyString(), anyString(), any())).thenReturn(httpResponse);

        replies.submitRpy(recipientAid, ims);

        verify(client).fetch(pathCaptor.capture(), methodCaptor.capture(), bodyCaptor.capture());
        assertEquals("/replies", pathCaptor.getValue());
        assertEquals("POST", methodCaptor.getValue());
        assertEquals(recipientAid, bodyCaptor.getValue().get("rec"));
        assertEquals(ims, bodyCaptor.getValue().get("rpy"));
    }

    @Test
    void testIntroduce() {
        String recipientAid = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
        String localOobi = "https://keria.tekwaro.io/oobi/ELocalAid/agent/EAgentEid?name=ViNode";

        HttpResponse<String> httpResponse = mock(HttpResponse.class);
        when(httpResponse.statusCode()).thenReturn(202);
        when(client.fetch(anyString(), anyString(), any())).thenReturn(httpResponse);

        replies.introduce(recipientAid, localOobi);

        verify(client).fetch(pathCaptor.capture(), methodCaptor.capture(), bodyCaptor.capture());
        assertEquals("/replies", pathCaptor.getValue());
        assertEquals("POST", methodCaptor.getValue());
        assertEquals(recipientAid, bodyCaptor.getValue().get("rec"));

        String rpyIms = (String) bodyCaptor.getValue().get("rpy");
        assertNotNull(rpyIms);
        assertTrue(rpyIms.contains("\"t\":\"rpy\""));
        assertTrue(rpyIms.contains("\"r\":\"/introduce\""));
        assertTrue(rpyIms.contains(localOobi));
        assertTrue(rpyIms.contains("-CAB")); // NonTransReceiptCouples counter for Cigar attachment
    }
}
