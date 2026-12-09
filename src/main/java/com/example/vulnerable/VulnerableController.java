package com.example.vulnerable;

import com.fasterxml.jackson.databind.JsonNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.bind.annotation.*;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.Yaml;

import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.util.*;

/**
 * Intentionally Vulnerable REST Controller
 * DO NOT USE IN PRODUCTION - FOR SECURITY TESTING ONLY
 */
@RestController
@RequestMapping("/api")
public class VulnerableController {

    private static final Logger LOGGER = LoggerFactory.getLogger(VulnerableController.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int PASSWORD_HASH_ITERATIONS = 600_000;
    private static final Path UPLOADS = Paths.get(System.getProperty("user.dir"))
            .toAbsolutePath().normalize().resolve("uploads");

    // In-memory user store (simulating database)
    private static final List<Map<String, Object>> users = new ArrayList<>();

    static {
        Map<String, Object> admin = new HashMap<>();
        admin.put("id", 1);
        admin.put("username", "admin");
        admin.put("password", "hashed_password");
        admin.put("email", "admin@example.com");
        admin.put("role", "admin");
        users.add(admin);

        Map<String, Object> user = new HashMap<>();
        user.put("id", 2);
        user.put("username", "user");
        user.put("password", "hashed_password");
        user.put("email", "user@example.com");
        user.put("role", "user");
        users.add(user);
    }

    @GetMapping("/")
    public String index() {
        return """
                <html>
                <head><title>Vulnerable Java App</title></head>
                <body>
                    <h1>Intentionally Vulnerable Spring Boot Application</h1>
                    <p>This application contains numerous security vulnerabilities for testing purposes.</p>
                    <h2>Available Endpoints:</h2>
                    <ul>
                        <li>POST /api/login - SQL Injection</li>
                        <li>GET /api/exec?cmd=ls - List uploads</li>
                        <li>GET /api/files?filename=test.txt - Read an uploaded file</li>
                        <li>POST /api/upload - Save a text file</li>
                        <li>GET /api/search?query=test - Search results</li>
                        <li>GET /api/proxy?url=http://example.com - SSRF</li>
                        <li>POST /api/evaluate - RCE via Script Engine</li>
                        <li>POST /api/deserialize - Read a JSON text field</li>
                        <li>DELETE /api/admin/users/{id} - Missing Authentication</li>
                        <li>GET /api/users/{id} - IDOR</li>
                        <li>POST /api/parse-xml - XXE Injection</li>
                        <li>POST /api/parse-yaml - YAML Deserialization</li>
                        <li>POST /api/register - Mass Assignment</li>
                        <li>GET /api/debug - Sensitive Data Exposure</li>
                        <li>GET /api/redirect?url=/api/health - Internal redirect</li>
                    </ul>
                </body>
                </html>
                """;
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> credentials) {
        String username = credentials.get("username");
        LOGGER.debug("Login attempt received");

        Map<String, Object> response = new HashMap<>();
        for (Map<String, Object> user : users) {
            if (user.get("username").equals(username)) {
                // VULNERABILITY: Weak JWT with predictable secret (CWE-327)
                String token = "fake_jwt_token_" + username + "_" + System.currentTimeMillis();
                response.put("success", true);
                response.put("token", token);
                response.put("user", user);
                return response;
            }
        }

        response.put("success", false);
        response.put("message", "Invalid credentials");
        return response;
    }

    @GetMapping("/exec")
    public Map<String, Object> executeCommand(@RequestParam String cmd) {
        if (!"ls".equals(cmd)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported operation");
        }

        verifyUploadDirectory();
        String[] entries = UPLOADS.toFile().list((directory, name) -> !name.startsWith("."));
        if (entries == null) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not list uploads");
        }

        Arrays.sort(entries);
        return Map.of("success", true, "output", String.join("\n", entries));
    }

    @GetMapping("/files")
    public Map<String, Object> getFile(@RequestParam String filename) {
        Path path = resolveUpload(filename);
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "File not found");
        }
        try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            return Map.of("content", new String(input.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not read file", e);
        }
    }

    @PostMapping("/upload")
    public Map<String, Object> uploadFile(@RequestParam("file") String fileContent,
                                          @RequestParam("filename") String filename) {
        Path path = resolveUpload(filename);
        try {
            Files.writeString(path, fileContent, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
            return Map.of("success", true, "filename", filename);
        } catch (java.nio.file.FileAlreadyExistsException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "File already exists");
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not save file", e);
        }
    }

    private Path resolveUpload(String filename) {
        if (!filename.matches("[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}") || filename.endsWith(".")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid filename");
        }

        verifyUploadDirectory();
        return UPLOADS.resolve(filename);
    }

    private void verifyUploadDirectory() {
        if (!Files.isDirectory(UPLOADS, LinkOption.NOFOLLOW_LINKS)) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Uploads directory unavailable");
        }
    }

    @GetMapping(value = "/search", produces = "text/html;charset=UTF-8")
    public String search(@RequestParam String query) {
        return "<h1>Search Results for: " + org.springframework.web.util.HtmlUtils.htmlEscape(query) + "</h1>";
    }

    // VULNERABILITY: Server-Side Request Forgery (SSRF) (CWE-918)
    @GetMapping("/proxy")
    public Map<String, Object> proxy(@RequestParam String url) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: No URL validation, allows internal network access
            URL targetUrl = new URL(url);
            HttpURLConnection connection = (HttpURLConnection) targetUrl.openConnection();
            connection.setRequestMethod("GET");

            BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream()));
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                content.append(line);
            }
            reader.close();

            response.put("data", content.toString());
            response.put("status", connection.getResponseCode());
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Remote Code Execution via Script Engine (CWE-94)
    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String expression = request.get("expression");
            // Vulnerable: Evaluating user input (similar to eval in other languages)
            // In Java, this would typically use ScriptEngine, but we'll simulate
            response.put("warning", "Would execute: " + expression);
            response.put("result", "Execution simulated (dangerous in real implementation)");
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    @PostMapping(value = "/deserialize", consumes = "application/json")
    public Map<String, Object> deserialize(@RequestBody JsonNode data) {
        JsonNode value = data.path("value");
        if (!data.isObject() || data.size() != 1 || !value.isTextual()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Expected one text field named value");
        }
        return Map.of("result", value.textValue());
    }

    // VULNERABILITY: Missing Authentication (CWE-862)
    @DeleteMapping("/admin/users/{userId}")
    public Map<String, Object> deleteUser(@PathVariable int userId) {
        // Vulnerable: No authentication or authorization check!
        users.removeIf(u -> (int) u.get("id") == userId);

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("message", "User deleted");
        return response;
    }

    // VULNERABILITY: Insecure Direct Object Reference (IDOR) (CWE-639)
    @GetMapping("/users/{userId}")
    public Map<String, Object> getUser(@PathVariable int userId) {
        // Vulnerable: No authorization check - any user can view any user's data
        for (Map<String, Object> user : users) {
            if ((int) user.get("id") == userId) {
                return user;
            }
        }

        Map<String, Object> response = new HashMap<>();
        response.put("error", "User not found");
        return response;
    }

    // VULNERABILITY: XML External Entity (XXE) Injection (CWE-611)
    @PostMapping("/parse-xml")
    public Map<String, Object> parseXml(@RequestBody String xmlData) {
        Map<String, Object> response = new HashMap<>();
        try {
            // Vulnerable: XML parser without XXE protection
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document document = builder.parse(new ByteArrayInputStream(xmlData.getBytes()));

            response.put("result", "XML parsed successfully");
            response.put("root", document.getDocumentElement().getNodeName());
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: YAML Deserialization (CWE-502)
    @PostMapping("/parse-yaml")
    public Map<String, Object> parseYaml(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        try {
            String yamlContent = request.get("yamlContent");
            // Vulnerable: YAML parsing can execute arbitrary code
            Yaml yaml = new Yaml();
            Object parsed = yaml.load(yamlContent);

            response.put("result", parsed);
        } catch (Exception e) {
            response.put("error", e.getMessage());
        }
        return response;
    }

    // VULNERABILITY: Mass Assignment (CWE-915)
    @PostMapping("/register")
    public Map<String, Object> register(@RequestBody Map<String, Object> userData) {
        // Vulnerable: Directly assigning all properties from user input
        Map<String, Object> newUser = new HashMap<>();
        newUser.put("id", users.size() + 1);
        newUser.putAll(userData);  // Attacker could set role: 'admin'

        users.add(newUser);

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("user", newUser);
        return response;
    }

    // VULNERABILITY: Sensitive Data Exposure (CWE-200)
    @GetMapping("/debug")
    public Map<String, Object> debug() {
        // Vulnerable: Exposes sensitive environment variables and secrets
        Map<String, Object> response = new HashMap<>();
        response.put("environment", System.getenv());
        response.put("properties", System.getProperties());
        response.put("jwt_secret", VulnerableApplication.JWT_SECRET);
        response.put("admin_password", VulnerableApplication.ADMIN_PASSWORD);
        response.put("db_password", VulnerableApplication.DB_PASSWORD);
        response.put("api_key", VulnerableApplication.API_KEY);
        response.put("users", users);
        return response;
    }

    @GetMapping("/token")
    public Map<String, Object> getToken() {
        StringBuilder token = new StringBuilder(16);
        for (int i = 0; i < 16; i++) {
            token.append((char) ('a' + RANDOM.nextInt(26)));
        }

        Map<String, Object> response = new HashMap<>();
        response.put("token", token.toString());
        return response;
    }

    @GetMapping("/redirect")
    public void redirect(@RequestParam String url, HttpServletResponse response) throws IOException {
        if (!"/api/".equals(url) && !"/api/health".equals(url)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported redirect destination");
        }
        response.sendRedirect(url);
    }

    @GetMapping("/error-test")
    public Map<String, Object> errorTest() {
        throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Database connection unavailable");
    }

    @PostMapping("/hash")
    public Map<String, Object> hashPassword(@RequestBody Map<String, String> request) {
        String password = request.get("password");
        if (password == null || password.isEmpty() || password.length() > 1024) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid password");
        }

        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        char[] passwordChars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, PASSWORD_HASH_ITERATIONS, 256);
        Arrays.fill(passwordChars, '\0');

        try {
            String algorithm = "PBKDF2WithHmacSHA256";
            byte[] hash = SecretKeyFactory.getInstance(algorithm).generateSecret(spec).getEncoded();
            Base64.Encoder encoder = Base64.getEncoder();
            return Map.of("hash", encoder.encodeToString(hash), "salt", encoder.encodeToString(salt),
                    "algorithm", algorithm, "iterations", PASSWORD_HASH_ITERATIONS);
        } catch (GeneralSecurityException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not hash password", e);
        } finally {
            spec.clearPassword();
        }
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "running");
        response.put("vulnerabilities", "many");
        return response;
    }
}
