package com.authmanage;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin("*")
public class AuthController {

  @Autowired
  private AuthenticationManager authenticationManager;

  @Autowired
  private JwtUtils jwtUtils;

  @Autowired
  private UserRepository userRepository;

  @Autowired
  private PasswordEncoder passwordEncoder;

  // ---------------- Login ----------------
  @PostMapping("/login")
  public ResponseEntity<?> login(@RequestBody AuthRequest request, HttpServletResponse response) {
    Authentication authentication = authenticationManager.authenticate(
        new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));

    org.springframework.security.core.userdetails.User userDetails =
        (org.springframework.security.core.userdetails.User) authentication.getPrincipal();

    String token = jwtUtils.generateToken(userDetails);

    // Create HTTP-only cookie
    Cookie cookie = new Cookie("jwt", token);
    cookie.setHttpOnly(true); // cannot be accessed by JavaScript
    cookie.setSecure(true); // only over HTTPS (set false if testing on localhost)
    cookie.setPath("/");
    cookie.setMaxAge(24 * 60 * 60); // 1 day
    response.addCookie(cookie);

    // Return only role info to frontend
    return ResponseEntity
        .ok(Map.of("role", userDetails.getAuthorities().iterator().next().getAuthority()));
  }

  // ---------------- Register ----------------
  @PostMapping("/register")
  public ResponseEntity<?> register(@RequestBody AuthRequest request, @RequestParam String role) {

    System.out.println(request);
    if (userRepository.findByUsername(request.getUsername()).isPresent()) {
      return ResponseEntity.badRequest().body("Username already exists");
    }

    com.authmanage.User user = new com.authmanage.User();
    user.setUsername(request.getUsername());
    user.setPassword(passwordEncoder.encode(request.getPassword()));
    user.setRole("ROLE_" + role.toUpperCase());

    userRepository.save(user);
    return ResponseEntity.ok("User registered successfully with role " + role.toUpperCase());
  }

  @PostMapping("/logout")
  public ResponseEntity<?> logout(HttpServletResponse response) {
    Cookie cookie = new Cookie("jwt", null);
    cookie.setHttpOnly(true);
    cookie.setSecure(true);
    cookie.setPath("/");
    cookie.setMaxAge(0); // delete cookie
    response.addCookie(cookie);
    return ResponseEntity.ok("Logged out successfully");
  }
}
