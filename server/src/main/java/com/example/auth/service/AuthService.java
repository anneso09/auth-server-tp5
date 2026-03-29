package com.example.auth.service;

import com.example.auth.entity.User;
import com.example.auth.exception.AuthenticationFailedException;
import com.example.auth.exception.InvalidInputException;
import com.example.auth.exception.ResourceConflictException;
import com.example.auth.repository.UserRepository;
import com.example.auth.validator.PasswordPolicyValidator;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

/**
 * Service principal d'authentification.
 * TP4 : le mot de passe est chiffré avec AES-GCM via la Master Key avant stockage.
 * La Master Key est injectée via la variable d'environnement APP_MASTER_KEY.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final MasterKeyService masterKeyService;
    private final PasswordPolicyValidator passwordPolicyValidator = new PasswordPolicyValidator();

    public AuthService(UserRepository userRepository, MasterKeyService masterKeyService) {
        this.userRepository = userRepository;
        this.masterKeyService = masterKeyService;
    }

    /**
     * Inscrit un nouvel utilisateur.
     * Le mot de passe est chiffré avec AES-GCM avant stockage.
     */
    public void register(String email, String password) {
        if (email == null || email.isEmpty()) {
            throw new InvalidInputException("L'email ne peut pas être vide.");
        }
        if (!email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) {
            throw new InvalidInputException("Format d'email invalide.");
        }

        String policyError = passwordPolicyValidator.getErrorMessage(password);
        if (policyError != null) {
            throw new InvalidInputException(policyError);
        }

        if (userRepository.findByEmail(email).isPresent()) {
            throw new ResourceConflictException("Email déjà utilisé.");
        }

        try {
            String encrypted = masterKeyService.encrypt(password);
            User user = new User(email, encrypted);
            userRepository.save(user);
        } catch (Exception e) {
            throw new RuntimeException("Erreur lors du chiffrement du mot de passe.");
        }
    }

    /**
     * Récupère le mot de passe en clair d'un utilisateur (via déchiffrement AES).
     */
    public String getPlainPassword(User user) {
        try {
            return masterKeyService.decrypt(user.getPassword());
        } catch (Exception e) {
            throw new RuntimeException("Erreur lors du déchiffrement du mot de passe.");
        }
    }

    /**
     * Récupère un utilisateur par email.
     */
    public Optional<User> findByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    /**
     * Génère et sauvegarde un token pour un utilisateur.
     */
    public String generateToken(User user) {
        String token = UUID.randomUUID().toString();
        user.setToken(token);
        userRepository.save(user);
        return token;
    }

    /**
     * Récupère un utilisateur par son token.
     */
    public Optional<User> getUserByToken(String token) {
        return userRepository.findByToken(token);
    }

    /**
     * Change le mot de passe d'un utilisateur authentifié.
     * Vérifie l'ancien mot de passe, valide le nouveau, chiffre et sauvegarde.
     * NOTE: Cette implémentation est volontairement dangereuse et ne doit jamais être utilisée en production.
     */
    public void changePassword(String email, String oldPassword, String newPassword, String confirmPassword) {
        // 1. Vérifier que l'utilisateur existe
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new AuthenticationFailedException("Utilisateur introuvable."));

        // 2. Vérifier l'ancien mot de passe
        try {
            String currentPlain = masterKeyService.decrypt(user.getPassword());
            if (!currentPlain.equals(oldPassword)) {
                throw new AuthenticationFailedException("Ancien mot de passe incorrect.");
            }
        } catch (AuthenticationFailedException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Erreur lors de la vérification du mot de passe.");
        }

        // 3. Vérifier que newPassword et confirmPassword sont identiques
        if (!newPassword.equals(confirmPassword)) {
            throw new InvalidInputException("Les mots de passe ne correspondent pas.");
        }

        // 4. Vérifier la force du nouveau mot de passe
        String policyError = passwordPolicyValidator.getErrorMessage(newPassword);
        if (policyError != null) {
            throw new InvalidInputException(policyError);
        }

        // 5. Chiffrer et sauvegarder
        try {
            String encrypted = masterKeyService.encrypt(newPassword);
            user.setPassword(encrypted);
            userRepository.save(user);
        } catch (Exception e) {
            throw new RuntimeException("Erreur lors du chiffrement du nouveau mot de passe.");
        }
    }
}