import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.Cipher;

import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.spec.IvParameterSpec;


public class Encryption {

    // RSA
    public static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);

        return keyGen.generateKeyPair();
    }

    public static byte[] encryptRSA (SecretKey secKey, PublicKey pubKey )throws Exception{
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, pubKey);
        return cipher.wrap(secKey);
    }

    public  static SecretKey decryptRSA (byte[] encKey, PrivateKey priKey )throws Exception{
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.UNWRAP_MODE, priKey);
        Key unwrapped = cipher.unwrap(encKey, "AES", Cipher.SECRET_KEY);
        return (SecretKey) unwrapped;
    }

    // AES
    public static SecretKey generateAESKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);

        return keyGen.generateKey();
    }

    public static byte[] encryptAES(String mes, SecretKey secKey, byte[] iv) throws Exception{
        new SecureRandom().nextBytes(iv);

        Cipher cipherAES = Cipher.getInstance("AES/CBC/PKCS5Padding");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipherAES.init(Cipher.ENCRYPT_MODE, secKey, ivSpec);

        return cipherAES.doFinal(mes.getBytes(StandardCharsets.UTF_8));
    }
  public static String decryptAES(byte[] enMes, SecretKey secKey, byte[] iv) throws Exception{
      Cipher cipherAES = Cipher.getInstance("AES/CBC/PKCS5Padding");
      IvParameterSpec ivSpec = new IvParameterSpec(iv);
      cipherAES.init(Cipher.DECRYPT_MODE, secKey, ivSpec);
      byte[] deMesBytes = cipherAES.doFinal(enMes);

      return new String(deMesBytes, StandardCharsets.UTF_8);
    }

    // MAC
    // Generate MAC
    // Verify MAC

}
