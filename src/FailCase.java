import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKey;

public class FailCase {

    private PrivateKey privateKey;

    private byte[] iv;
    private byte[] encryptedMessage;
    private byte[] encryptedAESKey;
    private byte[] receivedMAC;

    private SecretKey decryptedAESKey;
    private String decryptedMessage;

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
}
