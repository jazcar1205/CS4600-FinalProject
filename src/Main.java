import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
public class Main {

    public static void main(String[] args)
            throws Exception {

        Sender sender = new Sender();
        Receiver receiver = new Receiver();

        System.out.println(
                "First things first... Let's make these keys..."
        );

        sender.getRSAKeyPair();
        receiver.getRSAKeyPair();

        System.out.println(
                "Sender Starting!"
        );

        System.out.println(
                "_____________________________________"
        );

        sender.send();

        System.out.println("__________________________________________________________________________" );

        // Section below is commented out; When comments removed, code will alter the transmitted message; Providing a Failed HMAC case
        /*
        System.out.println("Simulating message tampering...");
        List<String> lines = Files.readAllLines(Path.of("Transmitted_Data"));

        byte[] tamperedCiphertext = Base64.getDecoder().decode(lines.get(2));

        // Flip 1 bit in the first byte of the ciphertext
        tamperedCiphertext[0] ^= 0x01;

        lines.set(2, Base64.getEncoder().encodeToString(tamperedCiphertext));

        Files.write(Path.of("Transmitted_Data"), lines);

        System.out.println("Ciphertext modified.");

        System.out.println( "__________________________________________________________________________" );
        */

        System.out.println(
                "Receiver's Turn!"
        );

        System.out.println(
                "_____________________________________"
        );

        receiver.receive();
    }
}