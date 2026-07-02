package com.example.auth.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;
    private final AuthenticationProvider authenticationProvider;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception{
        http
                // 1. REST API yaptığımız ve token kullandığımız için CSRF korumasını kapatıyoruz
                .csrf(AbstractHttpConfigurer::disable)

                // 2. Endpoint erişim kurallarını tanımlıyoruz
                .authorizeHttpRequests(auth -> auth
                        // Kayıt olma ve giriş yapma endpoint'lerine HERKES erişebilir (Şifresiz)
                        .requestMatchers("/api/v1/auth/**").permitAll()
                        // Geri kalan tüm isteklere sadece giriş yapmış (Token'lı) kişiler erişebilir
                        .anyRequest().authenticated()
                )

                // 3. JWT kullandığımız için session (oturum) tutmuyoruz, STATELESS (durumsuz) yapıyoruz
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                // 4. Yukarıda hazırladığımız veritabanı doğrulama mekanizmasını entegre ediyoruz
                .authenticationProvider(authenticationProvider)

                // 5. EN ÖNEMLİ KISIM: Yazdığımız JWT filtresini, Spring'in standart kullanıcı adı/şifre kontrol filtresinden ÖNCEYE koyuyoruz
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

}
