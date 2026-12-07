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

// Handles key storage, incoming data, integrity verification, and message recovery
public class Receiver {

    // Receiver's own RSA private key
    private PrivateKey privateKey;

    // Fields decoded from the four lines of the transmitted file
    private byte[] iv;
    private byte[] encryptedMessage;
    private byte[] encryptedAESKey;
    private byte[] receivedMAC;

    // Recovered AES key and plaintext used during message processing
    private SecretKey decryptedAESKey;
    private String decryptedMessage;

    // Requirement 1: generate and save the receiver's RSA key pair
    public void getRSAKeyPair() throws Exception {
        System.out.println(
                "First creating Receiver's key pair..."
        );

        KeyPair keyPair =
                Encryption.generateKeyPair();

        System.out.println(
                "Receiver's Key Pair Created... Now saving Key pair"
        );

        // Save the encoded key bytes to file
        Files.write(
                Paths.get("receiver_public.key"),
                keyPair.getPublic().getEncoded()
        );

        // Keep the private key local, share public key
        privateKey = keyPair.getPrivate();

        // Save the encoded key bytes to file
        Files.write(
                Paths.get("receiver_private.key"),
                privateKey.getEncoded()
        );

        System.out.println(
                "Receiver's Key Pair Saved..."
        );
    }

    // Requirement 1: read the receiver's private RSA key
    public void getPrivateKey() throws Exception {
        System.out.println(
                "Getting Receiver's Private Key..."
        );

        // Load the saved private key bytes from file
        byte[] keyBytes = Files.readAllBytes(
                Path.of("receiver_private.key")
        );

        // Create RSA key factory to reconstruct private key
        KeyFactory keyFactory =
                KeyFactory.getInstance("RSA");

        // Decode representation into usable private key object
        privateKey = keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(keyBytes)
        );

        System.out.println(
                "Private Key Obtained!"
        );
    }

    // Requirement 5: read and separate the transmitted data
    public boolean getTransmittedData() throws Exception {
        System.out.println(
                "Reading Transmitted_Data..."
        );

        List<String> lines = Files.readAllLines(
                Path.of("Transmitted_Data")
        );

        // Reject files missing any of the four required fields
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

    // Requirement 5: decrypt the AES key using the receiver's RSA private key
    public void decryptAESKey() throws Exception {
        System.out.println(
                "Decrypting the AES Key..."
        );

        decryptedAESKey = Encryption.decryptRSA(
                encryptedAESKey,
                privateKey
        );
    }

    // Requirement 5: verify the MAC
    public boolean authenticate() throws Exception {
        System.out.println(
                "Authenticating message..."
        );

        // Recompute HMAC over same fields using recovered AES key
        byte[] calculatedMAC =
                Encryption.generateHMAC(
                        iv,
                        encryptedAESKey,
                        encryptedMessage,
                        decryptedAESKey
                );

        // Compare tags using a timing-resistant comparison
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

        // Report if integrity check passed
        return valid;
    }

    // Requirement 5: decrypt and save the message
    public void decryptMessage() throws Exception {
        System.out.println(
                "Decrypting the message..."
        );

        // Decrypt ciphertext using recovered AES key and transmitted IV
        decryptedMessage = Encryption.decryptAES(
                encryptedMessage,
                decryptedAESKey,
                iv
        );

        // Save recovered plaintext to text file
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
        
        // Load receiver's existing private key before processing
        getPrivateKey();

        // Continue only if required transmitted fields were read
        if (getTransmittedData()) {
            
            // Recover the AES key first to verify HMAC
            decryptAESKey();

            // Verify integrity before decrypting the actual message
            if (authenticate()) {
                
                // Only recover and save plaintext after MAC check succeeds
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