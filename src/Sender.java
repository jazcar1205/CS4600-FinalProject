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

// Handles key storage, message encryption, MAC generation, and outgoing data
public class Sender {

    // Receiver's public RSA key and sender's own RSA key pair
    private PublicKey publicKey;
    private PrivateKey privateKey;
    private KeyPair senderKeyPair;

    // Original plaintext and AES key used during encryption
    private String message;
    private SecretKey aesKey;

    // Encrypted fields and MAC included in transmitted file
    private byte[] encryptedMessage;
    private byte[] encryptedAESKey;
    private byte[] mac;

    // 16-byte IV randomized during AES encryption
    private byte[] iv = new byte[16];

    // Requirement 1: generate and save the sender's RSA key pair
    public void getRSAKeyPair() throws Exception {
        System.out.println(
                "First creating Sender's key pair..."
        );

        senderKeyPair = Encryption.generateKeyPair();

        System.out.println(
                "Sender's Key Pair Created... Now saving Key pair"
        );

        // Save the encoded key bytes to file
        Files.write(
                Paths.get("sender_public.key"),
                senderKeyPair.getPublic().getEncoded()
        );

        // Keep the private key local, share public key
        privateKey = senderKeyPair.getPrivate();

        // Save the encoded key bytes to file
        Files.write(
                Paths.get("sender_private.key"),
                privateKey.getEncoded()
        );

        System.out.println(
                "Sender's Key Pair Saved..."
        );
    }

    // Requirement 1: read the receiver's public RSA key
    public void getPublicKey() throws Exception {
        System.out.println(
                "Getting Receiver's Public Key..."
        );

        // Load the saved public key bytes from file
        byte[] keyBytes = Files.readAllBytes(
                Path.of("receiver_public.key")
        );

        // Create RSA key factory to reconstruct public key
        KeyFactory keyFactory =
                KeyFactory.getInstance("RSA");

        // Decode representation into usable public key object
        publicKey = keyFactory.generatePublic(
                new X509EncodedKeySpec(keyBytes)
        );

        System.out.println(
                "Receiver's Public Key Obtained..."
        );
    }

    // Requirement 2: read the plaintext message from message.txt
    public void getMessage() throws Exception {
        System.out.println(
                "Getting Message..."
        );

        // Load original plaintext from text file
        message = Files.readString(
                Path.of("message.txt")
        );

        System.out.println(
                "Message Obtained: " + message
        );
    }

    // Requirement 2: generate the AES encryption key
    public void getAESKey() throws Exception {
        System.out.println(
                "Generating AES Key..."
        );

        // Generate a 256-bit AES key for message encryption
        aesKey = Encryption.generateAESKey();
    }

    // Requirement 2: encrypt the message using AES
    public void encryptMessage() throws Exception {
        System.out.println(
                "Encrypting Message..."
        );

        // Encrypt plaintext using AES key and random IV
        encryptedMessage = Encryption.encryptAES(
                message,
                aesKey,
                iv
        );

    }

    // Requirement 3: encrypt the AES key using the receiver's RSA public key
    public void encryptAESKey() throws Exception {
        System.out.println(
                "Encrypting AES Key..."
        );

        // Protect AES key using receiver's public key
        encryptedAESKey = Encryption.encryptRSA(
                aesKey,
                publicKey
        );
    }

    // Requirement 4: generate the MAC
    public void genMAC() throws Exception {
        System.out.println(
                "Generating MAC..."
        );

        // Compute HMAC over transmitted fields using AES key
        mac = Encryption.generateHMAC(
                iv,
                encryptedAESKey,
                encryptedMessage,
                aesKey
        );
    }

    // Requirements 3 and 4: save encrypted data and append MAC
    public void combineData() throws Exception {
        System.out.println(
                "Saving data to Transmitted_Data..."
        );

        // Encode each binary field in Base64 and append MAC as fourth line
        String transmittedData =
                Base64.getEncoder().encodeToString(iv) + "\n"
                + Base64.getEncoder().encodeToString(encryptedAESKey) + "\n"
                + Base64.getEncoder().encodeToString(encryptedMessage) + "\n"
                + Base64.getEncoder().encodeToString(mac) + "\n";

        // Save all fields to the transmitted file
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
        
        // Load receiver's public key before processing
        getPublicKey();

        // Read original plaintext message
        getMessage();

        // Generate AES key before encrypting message
        getAESKey();
        
        // Encrypt plaintext before generating MAC
        encryptMessage();
       
        // Encrypt AES key before transmission
        encryptAESKey();

        // Generate MAC over encrypted data and IV
        genMAC();

        // Save encrypted data and MAC for receiver
        combineData();
    }
}