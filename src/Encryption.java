import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// Utility class containing the cryptographic operations shared by sender and receiver
public class Encryption {

    // Requirement 1: generate a 2048-bit RSA key pair
    public static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    // Encrypt the AES key using the receiver's RSA public key
    public static byte[] encryptRSA(
            SecretKey aesKey,
            PublicKey publicKey) throws Exception {

        // Cipher transformation and padding scheme
        Cipher cipher = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        );

        cipher.init(Cipher.WRAP_MODE, publicKey);

        return cipher.wrap(aesKey);
    }

    // Requirement 5: decrypt the AES key using the receiver's RSA private key
    public static SecretKey decryptRSA(
            byte[] encryptedKey,
            PrivateKey privateKey) throws Exception {

        // Cipher transformation and padding scheme
        Cipher cipher = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        );

        cipher.init(Cipher.UNWRAP_MODE, privateKey);

        // Reconstruct the decrypted key as AES secret key
        Key unwrappedKey = cipher.unwrap(
                encryptedKey,
                "AES",
                Cipher.SECRET_KEY
        );

        return (SecretKey) unwrappedKey;
    }

    // Requirement 3: generate a 256-bit AES key
    public static SecretKey generateAESKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }

    // Requirement 2: encrypt the message using AES-256-CBC
    public static byte[] encryptAES(
            String message,
            SecretKey aesKey,
            byte[] iv) throws Exception {

        // Generate an unpredictable IV
        SecureRandom secureRandom = new SecureRandom();
        
        // Fill IV array to transmit with the ciphertext
        secureRandom.nextBytes(iv);

        // Cipher transformation and padding scheme
        Cipher cipher = Cipher.getInstance(
                "AES/CBC/PKCS5Padding"
        );

        // Supply IV for CBC mode
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        cipher.init(
                Cipher.ENCRYPT_MODE,
                aesKey,
                ivSpec
        );

        // Convert plaintext to UTF-8 bytes, encrypt, and return the ciphertext
        return cipher.doFinal(
                message.getBytes(StandardCharsets.UTF_8)
        );
    }

    // Requirement 5: decrypt the message using AES-256-CBC
    public static String decryptAES(
            byte[] encryptedMessage,
            SecretKey aesKey,
            byte[] iv) throws Exception {

        // Cipher transformation and padding scheme
        Cipher cipher = Cipher.getInstance(
                "AES/CBC/PKCS5Padding"
        );

        // Supply IV required by CBC mode
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        cipher.init(
                Cipher.DECRYPT_MODE,
                aesKey,
                ivSpec
        );

        byte[] decryptedBytes = cipher.doFinal(encryptedMessage);

        return new String(
                decryptedBytes,
                StandardCharsets.UTF_8
        );
    }

    // Requirement 4: create an HMAC-SHA-256 over the transmitted data
    public static byte[] generateHMAC(
            byte[] iv,
            byte[] encryptedKey,
            byte[] encryptedMessage,
            SecretKey aesKey) throws Exception {

        ByteArrayOutputStream data =
                new ByteArrayOutputStream();

        // Include the IV, wrapped AES key, and ciphertext in integrity check
        data.write(iv);
        data.write(encryptedKey);
        data.write(encryptedMessage);

        // Select HMAC-SHA-256, which produces a 32-byte authentication tag
        Mac mac = Mac.getInstance("HmacSHA256");

        SecretKeySpec macKey = new SecretKeySpec(
                aesKey.getEncoded(),
                "HmacSHA256"
        );

        // Initialize HMAC with the secret key
        mac.init(macKey);

        // Calculate the tag over the combined data so sender can append it to the packet
        return mac.doFinal(data.toByteArray());
    }
}