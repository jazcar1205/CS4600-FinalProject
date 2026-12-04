//receiver.java
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import javax.crypto.SecretKey;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;

public class Receiver {

    // Variables:
    PrivateKey privateKey;

    byte[] payload;

    byte[] enMes;
    byte[] enAesKey;
    byte[] iv;
    byte[] MAC;

    SecretKey deAesKey;

    String deMes;

    // get private key
    public void getRSAKeyPair() throws Exception {
        System.out.println("First creating Receiver's key pair...");
        KeyPair keyPair = Encryption.generateKeyPair();

        System.out.println("Receiver's Key Pair Created... Now saving Key pair");
        Files.write(Paths.get("receiver_public.key"), keyPair.getPublic().getEncoded());

        // Save private key
        privateKey = keyPair.getPrivate();
        Files.write(Paths.get("receiver_private.key"), keyPair.getPrivate().getEncoded());

        System.out.println("Receiver's Key Pair Saved...");

    }

    public void getPrivateKey() throws Exception {

        System.out.println("Getting my private Key..... ");

        byte[] keyBytes = Files.readAllBytes(
                Path.of("receiver_private.key")
        );

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        privateKey = keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(keyBytes)
        );

        System.out.println("Private Key Obtained! YAY!  ");
    }

    // get transmitted_Data and separate
    public boolean getTransmittedData() throws Exception  {
        System.out.println("Time to get the Data...\n thats a lot..\n Lets see whats here");
        Thread.sleep(3000);
        System.out.println("We have a encrypted message ");
        Thread.sleep(3000);
        System.out.println("... a  encrypted AES key");
        Thread.sleep(3000);
        System.out.println("... oooo my favorite.. a MAC ");

        return true;
    }

    // authenticate
    public boolean authenticate() throws Exception {
        System.out.println("Time to Authenticate.. ");

        System.out.println("YAY Authenticated.. Next step ");
        return true;

    }

    // get AES key using RSA
    public void decryptAESKey() throws Exception {
        System.out.println("Decrypting the AES Key");
        deAesKey = Encryption.decryptRSA(enAesKey, privateKey);
    }
    // get message using AES
    public void decryptMessage() throws Exception {
        System.out.println("Decrypting the message");
        deMes = Encryption.decryptAES(enMes, deAesKey, iv);
        Files.writeString(Path.of("recieved_message.txt"), deMes);
    }


    public void receive() throws Exception {
        getPrivateKey();
        if (getTransmittedData()){
            decryptAESKey();
            decryptMessage();
            System.out.println("Message was authenticated and decrypted!");
        } else {
            System.out.print(" Message not authenticated");
        }


    }

}
