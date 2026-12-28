package net.sqrll.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** Stands in for Google and Microsoft: gives out ID tokens for codes and serves the keys they are signed with. */
final class FakeOidcProvider {
    static final String CLIENT_ID = "test-client";
    static final String CLIENT_SECRET = "test-secret";

    private record Answer(String idToken, String challenge) { }

    private final HttpServer server;
    private final RSAKey key = newKey("provider-key");
    private final Map<String, Answer> answers = new ConcurrentHashMap<>();
    private final AtomicInteger codeExchanges = new AtomicInteger();
    private volatile Duration wait = Duration.ZERO;

    FakeOidcProvider() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/keys", exchange -> send(exchange, 200, new JWKSet(key.toPublicJWK()).toString()));
        server.createContext("/token", this::exchangeCode);
        // Many threads: a slow answer of one test must not hold the request of the next
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
    }

    String url() {
        return "http://localhost:" + server.getAddress().getPort();
    }

    /** The issuer of a provider: each has its own, as the real ones do. */
    String issuer(String provider) {
        return url() + "/" + provider;
    }

    /** From now on the code is exchanged for this ID token, if the request proves it knows the PKCE verifier. */
    void answer(String code, String idToken, String challenge) {
        answers.put(code, new Answer(idToken, challenge));
    }

    int codeExchanges() {
        return codeExchanges.get();
    }

    String idToken(JWTClaimsSet claims) {
        return sign(claims, key);
    }

    /** Signed with a key the provider does not serve, as a forged token would be. */
    String forgedIdToken(JWTClaimsSet claims) {
        return sign(claims, newKey(key.getKeyID()));
    }

    /** Without a signature: the algorithm "none". */
    String unsignedIdToken(JWTClaimsSet claims) {
        return new PlainJWT(claims).serialize();
    }

    /** Signed with HS256 and the public key as the secret, which everyone can read at the keys address. */
    String idTokenSignedWithThePublicKey(JWTClaimsSet claims) {
        try {
            var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(key.getKeyID()).build(), claims);
            token.sign(new MACSigner(key.toRSAPublicKey().getEncoded()));
            return token.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** From now on the provider takes this long to answer a code. */
    void answerAfter(Duration wait) {
        this.wait = wait;
    }

    private void exchangeCode(HttpExchange exchange) throws IOException {
        codeExchanges.incrementAndGet();
        try {
            Thread.sleep(wait);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Map<String, String> form = new HashMap<>();
        for (String field : new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).split("&", -1)) {
            String[] pair = field.split("=", 2);
            form.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                    pair.length == 2 ? URLDecoder.decode(pair[1], StandardCharsets.UTF_8) : "");
        }
        Answer answer = answers.get(form.getOrDefault("code", ""));
        boolean right = answer != null
                && "authorization_code".equals(form.get("grant_type"))
                && CLIENT_ID.equals(form.get("client_id"))
                && CLIENT_SECRET.equals(form.get("client_secret"))
                && answer.challenge().equals(challengeOf(form.getOrDefault("code_verifier", "")));
        if (!right) {
            send(exchange, 400, "{\"error\":\"invalid_grant\"}");
            return;
        }
        send(exchange, 200, "{\"access_token\":\"not-used\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
                + "\"id_token\":\"" + answer.idToken() + "\"}");
    }

    static String challengeOf(String verifier) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void send(HttpExchange exchange, int status, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static String sign(JWTClaimsSet claims, RSAKey key) {
        try {
            var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
            token.sign(new RSASSASigner(key));
            return token.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAKey newKey(String id) {
        try {
            return new RSAKeyGenerator(2048).keyID(id).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
