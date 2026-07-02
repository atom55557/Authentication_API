package com.example.auth.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JwtService {
    // Properties dosyasından değerleri okuyoruz
    @Value("${application.security.jwt.secret-key}")
    private String secretKey;

    @Value("${application.security.jwt.expiration}")
    private long jwtExpiration;

    // 1. Token içerisinden kullanıcı adını (Email) çıkarma metodu
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    // Token içerisinden belirli bir bilgiyi (Claim) çekmek için jenerik metot
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // 2. Sadece UserDetails ile token üretmek için kolaylık metodu
    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    // Ekstra claim'ler (roller vb.) ekleyerek token üreten asıl metot
    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return Jwts
                .builder()
                .setClaims(extraClaims)
                .setSubject(userDetails.getUsername()) // Subject kısmına email koyuyoruz
                .setIssuedAt(new Date(System.currentTimeMillis())) // Üretim tarihi
                .setExpiration(new Date(System.currentTimeMillis() + jwtExpiration)) // Son kullanma tarihi
                .signWith(getSignInKey(), SignatureAlgorithm.HS256) // HS256 algoritmasıyla imzalama
                .compact();
    }

    // 3. Token'ın geçerli olup olmadığını doğrulama metodu
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        // Token'daki kullanıcı adı doğru mu ve token'ın süresi dolmuş mu kontrolü
        return (username.equals(userDetails.getUsername())) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    // Token'ın içini açıp tüm verileri (Claims) okuyan metot
    private Claims extractAllClaims(String token) {
        return Jwts
                .parserBuilder()
                .setSigningKey(getSignInKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    // Şifreleme anahtarını (Secret Key) Base64'ten çözüp crypt key haline getiren metot
    private Key getSignInKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
