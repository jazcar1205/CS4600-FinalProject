import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKey;

public class Receiver {

    private PrivateKey privateKey;

    private byte[] iv;
    private byte[] encryptedMessage;
    private byte[] encryptedAESKey;
    private byte[] receivedMAC;

    private SecretKey decryptedAESKey;
    private String decryptedMessage;

    // Generate and save the receiver's RSA key pair - Requirement 1
    public void getRSAKeyPair() throws Exception {
        System.out.println(
                "First creating Receiver's key pair..."
        );

        KeyPair keyPair =
                Encryption.generateKeyPair();

        System.out.println(
                "Receiver's Key Pair Created... Now saving Key pair"
        );

        Files.write(
                Paths.get("receiver_public.key"),
                keyPair.getPublic().getEncoded()
        );

        privateKey = keyPair.getPrivate();

        Files.write(
                Paths.get("receiver_private.key"),
                privateKey.getEncoded()
        );

        System.out.println(
                "Receiver's Key Pair Saved..."
        );
    }

    // Read the receiver's private RSA key - Requirement 1
    public void getPrivateKey() throws Exception {
        System.out.println(
                "Getting Receiver's Private Key..."
        );

        byte[] keyBytes = Files.readAllBytes(
                Path.of("receiver_private.key")
        );

        KeyFactory keyFactory =
                KeyFactory.getInstance("RSA");

        privateKey = keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(keyBytes)
        );

        System.out.println(
                "Private Key Obtained!"
        );
    }

    // Read and separate the transmitted data - Requirement 5
    public boolean getTransmittedData() throws Exception {
        System.out.println(
                "Reading Transmitted_Data..."
        );

        List<String> lines = Files.readAllLines(
                Path.of("Transmitted_Data")
        );

        if (lines.size() < 4) {
            return false;
        }

        iv = Base64.getDecoder().decode(
                lines.get(0)
        );

        encryptedAESKey = Base64.getDecoder().decode(
                lines.get(1)
        );

        encryptedMessage = Base64.getDecoder().decode(
                lines.get(2)
        );

        receivedMAC = Base64.getDecoder().decode(
                lines.get(3)
        );

        return true;
    }

    // Decrypt the AES key using the receiver's RSA private key - Requirement 5
    public void decryptAESKey() throws Exception {
        System.out.println(
                "Decrypting the AES Key..."
        );

        decryptedAESKey = Encryption.decryptRSA(
                encryptedAESKey,
                privateKey
        );
    }

    // Verify the MAC - Requirement 5
    public boolean authenticate() throws Exception {
        System.out.println(
                "Authenticating message..."
        );

        byte[] calculatedMAC =
                Encryption.generateHMAC(
                        iv,
                        encryptedAESKey,
                        encryptedMessage,
                        decryptedAESKey
                );

        boolean valid = MessageDigest.isEqual(
                receivedMAC,
                calculatedMAC
        );

        if (valid) {
            System.out.println(
                    "Message authenticated."
            );
        } else {
            System.out.println(
                    "Authentication failed."
            );
        }

        return valid;
    }

    // Decrypt and save the message - Requirement 5
    public void decryptMessage() throws Exception {
        System.out.println(
                "Decrypting the message..."
        );

        decryptedMessage = Encryption.decryptAES(
                encryptedMessage,
                decryptedAESKey,
                iv
        );

        Files.writeString(
                Path.of("received_message.txt"),
                decryptedMessage
        );

        System.out.println(
                "Decrypted Message Obtained: " + decryptedMessage
        );
    }

    // Complete receiver process
    public void receive() throws Exception {
        getPrivateKey();

        if (getTransmittedData()) {
            decryptAESKey();

            if (authenticate()) {
                decryptMessage();

                System.out.println(
                        "Message was authenticated and decrypted!"
                );
            } else {
                System.out.println(
                        "Message was not authenticated."
                );
            }
        } else {
            System.out.println(
                    "Transmitted data could not be read."
            );
        }
    }
}