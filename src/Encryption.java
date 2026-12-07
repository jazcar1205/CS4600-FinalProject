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

public class Encryption {

    // Generate a 2048-bit RSA key pair
    public static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    // Encrypt the AES key using the receiver's RSA public key
    public static byte[] encryptRSA(
            SecretKey aesKey,
            PublicKey publicKey) throws Exception {

        Cipher cipher = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        );

        cipher.init(Cipher.WRAP_MODE, publicKey);

        return cipher.wrap(aesKey);
    }

    // Decrypt the AES key using the receiver's RSA private key - Requirement 5
    public static SecretKey decryptRSA(
            byte[] encryptedKey,
            PrivateKey privateKey) throws Exception {

        Cipher cipher = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        );

        cipher.init(Cipher.UNWRAP_MODE, privateKey);

        Key unwrappedKey = cipher.unwrap(
                encryptedKey,
                "AES",
                Cipher.SECRET_KEY
        );

        return (SecretKey) unwrappedKey;
    }

    // Generate a 256-bit AES key - Requirement 3
    public static SecretKey generateAESKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }

    // Encrypt the message using AES-256-CBC - Requirement 2
    public static byte[] encryptAES(
            String message,
            SecretKey aesKey,
            byte[] iv) throws Exception {

        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(
                "AES/CBC/PKCS5Padding"
        );

        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        cipher.init(
                Cipher.ENCRYPT_MODE,
                aesKey,
                ivSpec
        );

        return cipher.doFinal(
                message.getBytes(StandardCharsets.UTF_8)
        );
    }

    // Decrypt the message using AES-256-CBC - Requirement 5
    public static String decryptAES(
            byte[] encryptedMessage,
            SecretKey aesKey,
            byte[] iv) throws Exception {

        Cipher cipher = Cipher.getInstance(
                "AES/CBC/PKCS5Padding"
        );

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

    // Create an HMAC-SHA-256 over the transmitted data - Requirement 4
    public static byte[] generateHMAC(
            byte[] iv,
            byte[] encryptedKey,
            byte[] encryptedMessage,
            SecretKey aesKey) throws Exception {

        ByteArrayOutputStream data =
                new ByteArrayOutputStream();

        data.write(iv);
        data.write(encryptedKey);
        data.write(encryptedMessage);

        Mac mac = Mac.getInstance("HmacSHA256");

        SecretKeySpec macKey = new SecretKeySpec(
                aesKey.getEncoded(),
                "HmacSHA256"
        );

        mac.init(macKey);

        return mac.doFinal(data.toByteArray());
    }
}