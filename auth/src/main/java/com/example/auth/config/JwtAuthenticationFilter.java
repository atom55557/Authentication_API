package com.example.auth.config;


import com.example.auth.service.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        // 1. İstekteki Authorization başlığını (Header) alıyoruz
        final String authHeader = request.getHeader("Authorization");
        final String jwt;
        final String userEmail;

        // 2. Başlık boşsa veya "Bearer " ile başlamıyorsa filtreyi geç, istek devam etsin (Örn: Register veya Login istekleri)
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        // 3. "Bearer " kelimesinden sonrasını kesip direkt Token'ı alıyoruz (7 karakter sonrasıdır)
        jwt = authHeader.substring(7);

        // 4. JwtService kullanarak token içinden kullanıcının email'ini çıkarıyoruz
        userEmail = jwtService.extractUsername(jwt);

        // 5. Eğer email varsa ve kullanıcı sisteme halihazırda giriş yapmadıysa (Authentication Context boşsa) işlemleri başlat
        if (userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            // Veritabanından kullanıcı detaylarını yükle
            UserDetails userDetails = this.userDetailsService.loadUserByUsername(userEmail);

            // Token'ın bu kullanıcı için hala geçerli olup olmadığını doğrula
            if (jwtService.isTokenValid(jwt, userDetails)) {

                // Spring Security'nin bizi tanıması için Authentication nesnesini oluşturuyoruz
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );

                // İstek detaylarını (IP, Session vb.) token nesnesine bağlıyoruz
                authToken.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // Kullanıcıyı Spring Security Context'ine "Giriş Yaptı" olarak kaydediyoruz
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }

        // 6. İsteği bir sonraki filtreye (veya Controller'a) gönder
        filterChain.doFilter(request, response);
    }
}
