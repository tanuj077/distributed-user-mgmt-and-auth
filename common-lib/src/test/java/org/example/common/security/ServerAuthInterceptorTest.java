package org.example.common.security;

import com.nimbusds.jwt.JWTClaimsSet;
import io.grpc.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class ServerAuthInterceptorTest {

    private ServerAuthInterceptor interceptor;
    private JwtUtil jwtUtil;

    @BeforeEach
    void setup() {
        jwtUtil = new JwtUtil();
        interceptor = new ServerAuthInterceptor(jwtUtil);
    }

    @Test
    void testMissingAuthorizationHeader() {
        // given
        NoopServerCall<Void, Void> call = new NoopServerCall<>();
        Metadata headers = new Metadata();

        // when
        ServerCall.Listener<Void> listener =
                interceptor.interceptCall(call, headers, new NoopServerCallHandler<>());

        // then
        assertTrue(call.isClosedWithStatus(Status.UNAUTHENTICATED));
    }

    @Test
    void testValidTokenAllowsProceeding() {
        // given
        String userId = "testUser";
        List<String> roles = List.of("USER");
        String token = jwtUtil.generateToken(userId, roles);

        NoopServerCall<Void, Void> call = new NoopServerCall<>();
        Metadata headers = new Metadata();
        headers.put(ServerAuthInterceptor.AUTHORIZATION_METADATA_KEY, "Bearer " + token);

        // when
        ServerCall.Listener<Void> listener =
                interceptor.interceptCall(call, headers, new NoopServerCallHandler<>());

        // then
        assertFalse(call.isClosedWithStatus(Status.UNAUTHENTICATED));
    }

    @Test
    void testInvalidSignatureIsRejected() {
        // given
        String userId = "sigUser";
        String token = jwtUtil.generateToken(userId, List.of("USER"));

        String[] parts = token.split("\\.");
        assertEquals(3, parts.length);

        String tamperedSignature = parts[2].substring(1) + "a";
        String tamperedToken = parts[0] + "." + parts[1] + "." + tamperedSignature;

        NoopServerCall<Void, Void> call = new NoopServerCall<>();
        Metadata headers = new Metadata();
        headers.put(ServerAuthInterceptor.AUTHORIZATION_METADATA_KEY, "Bearer " + tamperedToken);

        // when
        ServerCall.Listener<Void> listener =
                interceptor.interceptCall(call, headers, new NoopServerCallHandler<>());

        // then
        assertTrue(call.isClosedWithStatus(Status.UNAUTHENTICATED));
    }

    // --- test helpers ---

    static class NoopServerCall<ReqT, RespT> extends ServerCall<ReqT, RespT> {
        private Status closedStatus;

        @Override public void request(int numMessages) {}
        @Override public void sendHeaders(Metadata headers) {}
        @Override public void sendMessage(RespT message) {}
        @Override public void close(Status status, Metadata trailers) { this.closedStatus = status; }
        @Override public boolean isCancelled() { return false; }
        @Override public MethodDescriptor<ReqT, RespT> getMethodDescriptor() { return null; }

        boolean isClosedWithStatus(Status status) {
            return closedStatus != null && closedStatus.getCode() == status.getCode();
        }
    }

    static class NoopServerCallHandler<ReqT, RespT> implements ServerCallHandler<ReqT, RespT> {
        @Override
        public ServerCall.Listener<ReqT> startCall(ServerCall<ReqT, RespT> call, Metadata headers) {
            // Validate that context contains claims (optional)
            JWTClaimsSet claims = ServerAuthInterceptor.CLAIMS_CTX_KEY.get();
            if (claims != null) {
                // For demonstration: the handler could read claims here
            }
            return new ServerCall.Listener<>() {};
        }
    }
}
