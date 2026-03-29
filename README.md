# Auth Server — TP4 Master Key & CI/CD

## Objectif TP4
Industrialiser le projet TP3 en ajoutant :
- Chiffrement AES-GCM des mots de passe via une Master Key
- Pipeline GitHub Actions CI/CD automatique

## Comment ça marche

### Chiffrement AES-GCM
- À l'inscription, le mot de passe est chiffré avec AES-GCM avant stockage
- La Master Key est injectée via la variable d'environnement `APP_MASTER_KEY`
- Format de stockage : `v1:Base64(iv):Base64(ciphertext)`
- Au login, le mot de passe est déchiffré pour recalculer le HMAC
- Si `APP_MASTER_KEY` est absente, l'application refuse de démarrer

### Protocole HMAC (inchangé depuis TP3)
- Le client calcule `hmac = HMAC_SHA256(password, email:nonce:timestamp)`
- Le mot de passe ne circule jamais sur le réseau
- Le nonce empêche le rejeu, le timestamp limite la fenêtre à 60 secondes

## Lancer le projet

### Prérequis
- Java 21
- Maven
- IntelliJ IDEA

### Configurer la Master Key
Avant de lancer, définir la variable d'environnement dans IntelliJ :
**Edit Configurations → Environment variables :**
```
APP_MASTER_KEY=ma_cle_secrete_tp4_dev
```

### Lancer le serveur
Ouvrir `server/pom.xml` dans IntelliJ → Run `AuthApplication`

L'API démarre sur `http://localhost:8080`

### Lancer le client
Ouvrir `client/pom.xml` dans IntelliJ → Run `HelloApplication`

### Compte de test
- Email : `toto@example.com`
- Mot de passe : `Bonjour@123456`

## Endpoints

### POST /api/auth/register
```json
{
  "email": "user@example.com",
  "password": "Bonjour@123456"
}
```

### POST /api/auth/login
```json
{
  "email": "user@example.com",
  "nonce": "uuid-aleatoire",
  "timestamp": "1234567890",
  "hmac": "abc123..."
}
```

### GET /api/auth/me?token=xxx
Retourne les infos de l'utilisateur connecté.

## Pipeline CI/CD GitHub Actions

La pipeline se déclenche automatiquement sur chaque push vers `main` et effectue :
1. Build du projet Maven
2. Exécution des tests JUnit
3. Analyse SonarCloud

La pipeline échoue si un test échoue ou si le Quality Gate SonarCloud est rouge.

### Secrets GitHub configurés
- `SONAR_TOKEN`
- `SONAR_PROJECT_KEY`
- `SONAR_ORGANIZATION`

### Master Key en CI
Une clé fictive est injectée automatiquement pour les tests :
```
APP_MASTER_KEY=test_master_key_for_ci_only
```

## Analyse de sécurité TP4

### Ce qui est amélioré
- Les mots de passe ne sont plus stockés en clair en base
- AES-GCM fournit chiffrement ET intégrité
- IV aléatoire à chaque chiffrement (pas d'IV fixe)
- La Master Key n'est jamais dans le code source
- CI/CD bloque les merges si la qualité est insuffisante

### Ce qui reste pédagogique
- Le chiffrement est réversible (nécessaire pour recalculer le HMAC)
- En production on préférerait un hash non réversible avec un protocole différent
- TLS est supposé actif mais non configuré ici

## Qualité
- 17 tests JUnit passent
- SonarCloud Quality Gate vert
- Pipeline GitHub Actions opérationnelle
- Tags Git : v4.0-start → v4.1-master-key → v4.2-cicd → v4-tp4