//TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or
// click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
public class Main {
    public static void main(String[] args) throws Exception {
        Sender sender = new Sender();
        Receiver receiver = new Receiver();

        System.out.println("First things first.. Lets make these keys...");
        sender.getRSAKeyPair();
        receiver.getRSAKeyPair();

        // Run Sender
        System.out.println("Sender Starting!");
        System.out.println("_____________________________________");
        sender.send();

        // Run Receiver
        System.out.println("Reciever's Turn!");
        System.out.println("_____________________________________");
        receiver.receive();
    }
}