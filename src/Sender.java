import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import javax.crypto.SecretKey;

import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.KeyPair;
import java.security.spec.X509EncodedKeySpec;
import java.security.KeyFactory;

public class Sender {
    PublicKey publicKey;
    PrivateKey privateKey;
    KeyPair senderKeyPair;

    String mes;

    SecretKey aesKey;

    byte[] enMes;
    byte[] enAesKey;
    byte[] MAC;
    byte[] payload;
    byte[] iv = new byte[16];

    // get private key
    public void getRSAKeyPair() throws Exception {
        System.out.println("First creating Sender's key pair...");
        senderKeyPair = Encryption.generateKeyPair();

        System.out.println("Sender's Key Pair Created... Now saving Key pair");

        Files.write(Paths.get("sender_public.key"), senderKeyPair.getPublic().getEncoded());

        // Save private key
        privateKey = senderKeyPair.getPrivate();
        Files.write(Paths.get("sender_private.key"), senderKeyPair.getPrivate().getEncoded());

        System.out.println("Sender's Key Pair Saved...");
    }

    // read public key
    public void getPublicKey() throws Exception {
        System.out.println("Getting Receiver's Public Key..... ");
        byte[] keyBytes = Files.readAllBytes(Path.of("receiver_public.key"));

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyBytes));

        System.out.println("Receiver's Public Key Obtained...Hehehehe.. ");
    }

    // read message
    public void getMessage() throws IOException{
        System.out.println("Getting Message..... ");
            mes = Files.readString(Path.of("message.txt"));
        System.out.print("Message Obtained:");
        System.out.println(mes);
    }

    // get AES Key
    public void getAESKey() throws Exception {
        System.out.println("Generating  AES Key ");
        aesKey = Encryption.generateAESKey();
    }

    // Encrypt message using AES
    public void encryptMessage() throws Exception {
        System.out.println("Encrypting Message");
        enMes = Encryption.encryptAES(mes, aesKey, iv);
    }

    // Encrypt AES key using RSA
    public void encryptAESKey() throws Exception {
        System.out.println("Encrypting AES Key");
        enAesKey = Encryption.encryptRSA(aesKey, publicKey);
    }

    // Generate MAC
    public void genMAC() throws Exception {
        System.out.println("Time to get the MAC.. ");
    }

    // Combine encrypted AES key, message and MAC; Send/Save
    public void combineData() throws Exception {
        System.out.println(" SO much space..... \n Oooo lets add the encrypted AES key ...\n there is still space... let do the MAC now \n... I think the encrypted message fits...\n .. \n It fit... \n .. Barely  ");
    }

    public void send() throws Exception {
        getPublicKey();
        getMessage();
        getAESKey();
        System.out.println("Encryption Time...Hehehehe.. ");
        encryptMessage();
        encryptAESKey();
        genMAC();
        combineData();
    }
}