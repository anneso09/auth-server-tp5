package com.example.auth;

import com.example.auth.exception.AuthenticationFailedException;
import com.example.auth.exception.InvalidInputException;
import com.example.auth.exception.ResourceConflictException;
import com.example.auth.service.AuthService;
import com.example.auth.service.HmacService;
import com.example.auth.service.LoginService;
import com.example.auth.service.MasterKeyService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

import org.springframework.test.context.TestPropertySource;

import static org.junit.jupiter.api.Assertions.*;
@TestPropertySource(locations = "classpath:application.properties")
@SpringBootTest
@Transactional
class AuthApplicationTests {

	@Autowired
	private AuthService authService;

	@Autowired
	private LoginService loginService;

	@Autowired
	private HmacService hmacService;

	@Autowired
	private MasterKeyService masterKeyService;

	private static final String BON_MOT_DE_PASSE = "Bonjour@123456";

	private String buildHmac(String email, String nonce, long timestamp, String password) throws Exception {
		String message = email + ":" + nonce + ":" + timestamp;
		return hmacService.compute(password, message);
	}

	// Test 1 - Inscription OK
	@Test
	void testInscriptionOK() {
		assertDoesNotThrow(() -> authService.register("nouveau@example.com", BON_MOT_DE_PASSE));
	}

	// Test 2 - Email vide
	@Test
	void testEmailVide() {
		assertThrows(InvalidInputException.class, () ->
				authService.register("", BON_MOT_DE_PASSE));
	}

	// Test 3 - Format email incorrect
	@Test
	void testEmailFormatIncorrect() {
		assertThrows(InvalidInputException.class, () ->
				authService.register("pasunemail", BON_MOT_DE_PASSE));
	}

	// Test 4 - Mot de passe trop court
	@Test
	void testMotDePasseTropCourt() {
		assertThrows(InvalidInputException.class, () ->
				authService.register("test@example.com", "ab"));
	}

	// Test 5 - Email déjà existant
	@Test
	void testEmailDejaExistant() {
		authService.register("doublon@example.com", BON_MOT_DE_PASSE);
		assertThrows(ResourceConflictException.class, () ->
				authService.register("doublon@example.com", BON_MOT_DE_PASSE));
	}

	// Test 6 - Login OK avec HMAC valide
	@Test
	void testLoginOK() throws Exception {
		authService.register("login@example.com", BON_MOT_DE_PASSE);
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond();
		String hmac = buildHmac("login@example.com", nonce, timestamp, BON_MOT_DE_PASSE);
		String token = loginService.login("login@example.com", nonce, timestamp, hmac);
		assertNotNull(token);
	}

	// Test 7 - Login KO HMAC invalide
	@Test
	void testLoginHmacInvalide() {
		authService.register("test2@example.com", BON_MOT_DE_PASSE);
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond();
		assertThrows(AuthenticationFailedException.class, () ->
				loginService.login("test2@example.com", nonce, timestamp, "hmac-faux"));
	}

	// Test 8 - Login KO email inconnu
	@Test
	void testLoginEmailInconnu() {
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond();
		assertThrows(AuthenticationFailedException.class, () ->
				loginService.login("inconnu@example.com", nonce, timestamp, "hmac"));
	}

	// Test 9 - Login KO timestamp expiré
	@Test
	void testLoginTimestampExpire() throws Exception {
		authService.register("expire@example.com", BON_MOT_DE_PASSE);
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond() - 120;
		String hmac = buildHmac("expire@example.com", nonce, timestamp, BON_MOT_DE_PASSE);
		assertThrows(AuthenticationFailedException.class, () ->
				loginService.login("expire@example.com", nonce, timestamp, hmac));
	}

	// Test 10 - Login KO nonce déjà utilisé
	@Test
	void testLoginNonceDejaUtilise() throws Exception {
		authService.register("nonce@example.com", BON_MOT_DE_PASSE);
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond();
		String hmac = buildHmac("nonce@example.com", nonce, timestamp, BON_MOT_DE_PASSE);
		loginService.login("nonce@example.com", nonce, timestamp, hmac);
		assertThrows(AuthenticationFailedException.class, () ->
				loginService.login("nonce@example.com", nonce, timestamp, hmac));
	}

	// Test 11 - Accès /api/me sans token
	@Test
	void testAccesMeSansToken() {
		assertTrue(authService.getUserByToken("token-invalide").isEmpty());
	}

	// Test 12 - Accès /api/me après login OK
	@Test
	void testAccesMeApresLogin() throws Exception {
		authService.register("me@example.com", BON_MOT_DE_PASSE);
		String nonce = UUID.randomUUID().toString();
		long timestamp = Instant.now().getEpochSecond();
		String hmac = buildHmac("me@example.com", nonce, timestamp, BON_MOT_DE_PASSE);
		String token = loginService.login("me@example.com", nonce, timestamp, hmac);
		assertTrue(authService.getUserByToken(token).isPresent());
	}

	// Test 13 - Chiffrement et déchiffrement OK
	@Test
	void testEncryptionDecryptionOK() throws Exception {
		String encrypted = masterKeyService.encrypt(BON_MOT_DE_PASSE);
		String decrypted = masterKeyService.decrypt(encrypted);
		assertEquals(BON_MOT_DE_PASSE, decrypted);
	}

	// Test 14 - Mot de passe chiffré différent du mot de passe en clair
	@Test
	void testMotDePasseChiffreEstDifferent() throws Exception {
		String encrypted = masterKeyService.encrypt(BON_MOT_DE_PASSE);
		assertNotEquals(BON_MOT_DE_PASSE, encrypted);
	}

	// Test 15 - Déchiffrement KO si ciphertext modifié
	@Test
	void testDechiffrementKOSiModifie() {
		assertThrows(Exception.class, () ->
				masterKeyService.decrypt("v1:invalide:invalide"));
	}

	// Test 16 - Comparaison temps constant OK
	@Test
	void testComparaisonTempsConstantOK() {
		assertTrue(hmacService.compareConstantTime("abc123", "abc123"));
	}

	// Test 17 - Comparaison temps constant KO
	@Test
	void testComparaisonTempsConstantKO() {
		assertFalse(hmacService.compareConstantTime("abc123", "xyz999"));
	}

	// Test 18 - Changement de mot de passe OK
	@Test
	void testChangementMotDePasseOK() {
		authService.register("change@example.com", BON_MOT_DE_PASSE);
		assertDoesNotThrow(() -> authService.changePassword(
				"change@example.com",
				BON_MOT_DE_PASSE,
				"NewPassword123!",
				"NewPassword123!"
		));
	}

	// Test 19 - Ancien mot de passe incorrect
	@Test
	void testAncienMotDePasseIncorrect() {
		authService.register("change2@example.com", BON_MOT_DE_PASSE);
		assertThrows(AuthenticationFailedException.class, () ->
				authService.changePassword(
						"change2@example.com",
						"MauvaisAncien123!",
						"NewPassword123!",
						"NewPassword123!"
				));
	}

	// Test 20 - Confirmation différente du nouveau mot de passe
	@Test
	void testConfirmationDifferente() {
		authService.register("change3@example.com", BON_MOT_DE_PASSE);
		assertThrows(InvalidInputException.class, () ->
				authService.changePassword(
						"change3@example.com",
						BON_MOT_DE_PASSE,
						"NewPassword123!",
						"AutrePassword123!"
				));
	}

	// Test 21 - Nouveau mot de passe trop faible
	@Test
	void testNouveauMotDePasseTropFaible() {
		authService.register("change4@example.com", BON_MOT_DE_PASSE);
		assertThrows(InvalidInputException.class, () ->
				authService.changePassword(
						"change4@example.com",
						BON_MOT_DE_PASSE,
						"faible",
						"faible"
				));
	}

	// Test 22 - Utilisateur inexistant
	@Test
	void testChangementMotDePasseUtilisateurInexistant() {
		assertThrows(AuthenticationFailedException.class, () ->
				authService.changePassword(
						"inexistant@example.com",
						BON_MOT_DE_PASSE,
						"NewPassword123!",
						"NewPassword123!"
				));
	}
}