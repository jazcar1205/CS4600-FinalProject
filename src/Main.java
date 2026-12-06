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

        System.out.println(
                "Receiver's Turn!"
        );

        System.out.println(
                "_____________________________________"
        );

        receiver.receive();
    }
}