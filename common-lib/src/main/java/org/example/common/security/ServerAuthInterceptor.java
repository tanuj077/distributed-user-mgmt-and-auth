package org.example.common.security;

import com.nimbusds.jwt.JWTClaimsSet;
import io.grpc.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class ServerAuthInterceptor implements ServerInterceptor {
    private static final Logger log = LoggerFactory.getLogger(ServerAuthInterceptor.class);

    public static final Metadata.Key<String> AUTHORIZATION_METADATA_KEY =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    public static final Context.Key<JWTClaimsSet> CLAIMS_CTX_KEY = Context.key("jwt.claims");

    private final JwtUtil jwtUtil;

    public ServerAuthInterceptor(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers,
            ServerCallHandler<ReqT, RespT> next) {

        String authHeader = headers.get(AUTHORIZATION_METADATA_KEY);

        if(authHeader == null || !authHeader.startsWith("Bearer ")) {
            log.warn("Missing or malformed Authorization Header");
            call.close(Status.UNAUTHENTICATED.withDescription("Missing or malformed Authorization Header"),
                    new Metadata());
            return new ServerCall.Listener<>() {
            };
        }

        String token = authHeader.substring("Bearer ".length()).trim();
        try {
            JWTClaimsSet claims = jwtUtil.validateToken(token);
            log.info("Authenticated subject={} exp={}", claims.getSubject(), claims.getExpirationTime());

            Context ctxWithClaims = Context.current().withValue(CLAIMS_CTX_KEY, claims);

            return Contexts.interceptCall(ctxWithClaims, call, headers, next);
        } catch (Exception e) {
            log.warn("Authentication failed: {}", e.getMessage());
            call.close(Status.UNAUTHENTICATED.withDescription("Invalid or expired token"), new Metadata());
            return new ServerCall.Listener<>() {};
        }
    }
}
