package org.example.common.security;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

public class JwtUtil {

    private static final Logger log = LoggerFactory.getLogger(JwtUtil.class);
    private static final String PRIVATE_KEY_PATH = "keys/private.pem";
    private static final String PUBLIC_KEY_PATH = "keys/public.pem";

    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;

    public JwtUtil() {
        try {
            this.privateKey = loadPrivateKey();
            this.publicKey = loadPublicKey();
            log.info("Loaded RSA keys successfully");
        } catch (Exception e) {
            log.error("Failed to load RSA keys", e);
            throw new RuntimeException("Failed to load RSA Keys", e);
        }
    }

    public String generateToken(String userId, List<String> roles) {
        try {

            log.debug("Generating token for userId={} with roles={}", userId, roles);

            JWSSigner signer = new RSASSASigner(privateKey);
            Instant now = Instant.now();

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject(userId)
                    .claim("roles", roles)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(900)))
                    .build();

            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
                    claims
            );

            signedJWT.sign(signer);

            String token =  signedJWT.serialize();
            log.info("Generated JWT token for userId={} expiring at {} ", userId, claims.getExpirationTime());
            return token;
        } catch (Exception e) {
            log.error("Failed to generate JWT for userId={}", userId, e);
            throw new RuntimeException("Failed to generate JWT", e);
        }
    }

    public JWTClaimsSet validateToken(String token) {
        try {

            log.debug("Validating JWT: {}", token);

            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new RSASSAVerifier(publicKey);

            if(!signedJWT.verify(verifier)) {
                log.warn("Invalid JWT signature");
                throw new RuntimeException("Invalid Signature");
            }

            Date expiration = signedJWT.getJWTClaimsSet().getExpirationTime();
            if(expiration.before(new Date())) {
                log.warn("Expired JWT, expired at {}", expiration);
                throw new RuntimeException("Token Expired");
            }

            log.info("Valid JWT for subject={} and exp={}",
                    signedJWT.getJWTClaimsSet().getSubject(), expiration);
            return signedJWT.getJWTClaimsSet();
        } catch(Exception e) {
            log.error("JWT validation failed", e);
            throw new RuntimeException("Invalid token", e);
        }
    }

    private RSAPrivateKey loadPrivateKey() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream(PRIVATE_KEY_PATH);
        String key = new String(is.readAllBytes())
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");

        byte[] decoded = Base64.getDecoder().decode(key);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(decoded);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(keySpec);
    }

    private RSAPublicKey loadPublicKey() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream(PUBLIC_KEY_PATH);
        String key = new String(is.readAllBytes())
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");

        byte[] decoded = Base64.getDecoder().decode(key);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(decoded);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(keySpec);
    }

    RSAPrivateKey privateKeyForTest() {
        return this.privateKey;
    }
}
