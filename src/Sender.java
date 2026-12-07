import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import javax.crypto.SecretKey;

public class Sender {

    private PublicKey publicKey;
    private PrivateKey privateKey;
    private KeyPair senderKeyPair;

    private String message;
    private SecretKey aesKey;

    private byte[] encryptedMessage;
    private byte[] encryptedAESKey;
    private byte[] mac;

    private byte[] iv = new byte[16];

    // Generate and save the sender's RSA key pair - Requirement One
    public void getRSAKeyPair() throws Exception {
        System.out.println(
                "First creating Sender's key pair..."
        );

        senderKeyPair = Encryption.generateKeyPair();

        System.out.println(
                "Sender's Key Pair Created... Now saving Key pair"
        );

        Files.write(
                Paths.get("sender_public.key"),
                senderKeyPair.getPublic().getEncoded()
        );

        privateKey = senderKeyPair.getPrivate();

        Files.write(
                Paths.get("sender_private.key"),
                privateKey.getEncoded()
        );

        System.out.println(
                "Sender's Key Pair Saved..."
        );
    }

    // Read the receiver's public RSA key - Requirement One
    public void getPublicKey() throws Exception {
        System.out.println(
                "Getting Receiver's Public Key..."
        );

        byte[] keyBytes = Files.readAllBytes(
                Path.of("receiver_public.key")
        );

        KeyFactory keyFactory =
                KeyFactory.getInstance("RSA");

        publicKey = keyFactory.generatePublic(
                new X509EncodedKeySpec(keyBytes)
        );

        System.out.println(
                "Receiver's Public Key Obtained..."
        );
    }

    // Read the plaintext message from message.txt - Requirement 2
    public void getMessage() throws Exception {
        System.out.println(
                "Getting Message..."
        );

        message = Files.readString(
                Path.of("message.txt")
        );

        System.out.println(
                "Message Obtained: " + message
        );
    }

    // Generate the AES encryption key - Requirement 3
    public void getAESKey() throws Exception {
        System.out.println(
                "Generating AES Key..."
        );

        aesKey = Encryption.generateAESKey();
    }

    // Encrypt the message using AES - Requirement Two
    public void encryptMessage() throws Exception {
        System.out.println(
                "Encrypting Message..."
        );

        encryptedMessage = Encryption.encryptAES(
                message,
                aesKey,
                iv
        );

    }

    // Encrypt the AES key using the receiver's RSA public key - Requirement 3
    public void encryptAESKey() throws Exception {
        System.out.println(
                "Encrypting AES Key..."
        );

        encryptedAESKey = Encryption.encryptRSA(
                aesKey,
                publicKey
        );
    }

    // Generate the MAC - Requirement 4
    public void genMAC() throws Exception {
        System.out.println(
                "Generating MAC..."
        );

        mac = Encryption.generateHMAC(
                iv,
                encryptedAESKey,
                encryptedMessage,
                aesKey
        );
    }

    // Save all transmitted data into one file
    public void combineData() throws Exception {
        System.out.println(
                "Saving data to Transmitted_Data..."
        );

        String transmittedData =
                Base64.getEncoder().encodeToString(iv) + "\n"
                + Base64.getEncoder().encodeToString(encryptedAESKey) + "\n"
                + Base64.getEncoder().encodeToString(encryptedMessage) + "\n"
                + Base64.getEncoder().encodeToString(mac) + "\n";

        Files.writeString(
                Path.of("Transmitted_Data"),
                transmittedData
        );

        System.out.println(
                "Transmitted_Data created."
        );
    }

    // Complete sender process
    public void send() throws Exception {
        getPublicKey();
        getMessage();
        getAESKey();
        encryptMessage();
        encryptAESKey();
        genMAC();
        combineData();
    }
}