package org.example.common.security;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class JwtUtilTest {

    private static JwtUtil jwtUtil;

    @BeforeAll
    static void setup() {
        jwtUtil = new JwtUtil();
    }

    @Test
    void testGenerateAndValidateToken() {
        //given
        String userId = "user123";
        List<String> roles = List.of("USER", "ADMIN");

        //when
        String token = jwtUtil.generateToken(userId, roles);

        //then
        assertNotNull(token, "Token should not be null");

        JWTClaimsSet claims = jwtUtil.validateToken(token);
        assertEquals(userId, claims.getSubject(), "Subject should match userId");
        try {
            assertEquals(roles, claims.getStringListClaim("roles"), "Roles should match");
        } catch (ParseException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void testExpiredToken() throws ParseException, JOSEException {
        //given
        String userId = "tempUser";
        List<String> roles = List.of("TEMP");
        String token = jwtUtil.generateToken(userId, roles);

        //when
        SignedJWT signedJWT = SignedJWT.parse(token);
        JWTClaimsSet oldClaims = new JWTClaimsSet.Builder(signedJWT.getJWTClaimsSet())
                .expirationTime(new Date(System.currentTimeMillis() - 1000)) // 1 sec in past
                .build();

        SignedJWT expiredJWT = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
                oldClaims
        );

        // Sign again with private key
        JWSSigner signer = new RSASSASigner(jwtUtil.privateKeyForTest());
        expiredJWT.sign(signer);

        String expiredToken = expiredJWT.serialize();

        //then
        RuntimeException ex = assertThrows(RuntimeException.class,
                () -> jwtUtil.validateToken(expiredToken));
        assertTrue(ex.getMessage().toLowerCase().contains("invalid"));
    }

    @Test
    void testInvalidSignature() {
        //given
        String userId = "sigUser";
        List<String> roles = List.of("USER");
        String token = jwtUtil.generateToken(userId, roles);

        //when
        String[] parts = token.split("\\.");
        assertEquals(3, parts.length, "JWT should have 3 parts");
        String tamperedPayload = parts[2].substring(1) + "a";
        String tamperedToken = parts[0] + "." + parts[1] + "." + tamperedPayload;

        //then
        RuntimeException ex = assertThrows(RuntimeException.class,
                () -> jwtUtil.validateToken(tamperedToken));

        assertTrue(ex.getMessage().toLowerCase().contains("invalid"));
    }
}
