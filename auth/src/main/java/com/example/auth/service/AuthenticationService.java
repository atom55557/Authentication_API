package com.example.auth.service;

import com.example.auth.dto.AuthenticationRequest;
import com.example.auth.dto.AuthenticationResponse;
import com.example.auth.dto.RegisterRequest;
import com.example.auth.entity.User;
import com.example.auth.enums.Role;
import com.example.auth.mapper.UserMapper;
import com.example.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    public AuthenticationResponse register(RegisterRequest request){
        User user = UserMapper.registerRequestToUser(request);
        if (user != null) {
            user.setPassword(passwordEncoder.encode(request.getPassword()));
            user.setRole(Role.USER);

            // 3. Veritabanına kaydetme
            userRepository.save(user);

            // 4. Token üretimi
            var jwtToken = jwtService.generateToken(user);
            return AuthenticationResponse.builder().token(jwtToken).build();
        }

        throw new RuntimeException("Kayıt işlemi sırasında kullanıcı oluşturulamadı.");
    }

    // KULLANICI GİRİŞ MANTIĞI
    public AuthenticationResponse authenticate(AuthenticationRequest request) {
        // Spring Security şifre ve e-postayı arkada otomatik eşleştirip doğrular
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // Eğer yukarıdaki satır hata fırlatmadıysa şifre doğrudur, kullanıcıyı çekiyoruz
        var user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("Kullanıcı bulunamadı."));

        // Kullanıcıya özel token'ını üretip dönüyoruz
        var jwtToken = jwtService.generateToken(user);
        return AuthenticationResponse.builder().token(jwtToken).build();
    }
}
