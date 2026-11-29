import java.io.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Black-box TCP/TLS tests. Run against a fresh demo store. */
public final class SessionTest {
    private static String host;
    private static int port;
    private static Path keys, files;
    private static SSLContext alice, bob;
    private static Client open(SSLContext tls) throws Exception {
        return new Client(tls, host, port, msg -> System.err.println("Heartbeat: " + msg));
    }
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }
    private static void pass(String text) { System.out.println("PASS  " + text); }
    private static Path sample(String name, int size, int seed) throws IOException {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return Files.write(files.resolve(name), data);
    }
    private static void same(Path a, Path b) throws IOException {
        check(Arrays.equals(Files.readAllBytes(a), Files.readAllBytes(b)), "File contents differ");
    }
    private static void roundTrip(Client client, Path input, Path output, String remote,
                                  CyclicBarrier start) throws Exception {
        start.await(5, TimeUnit.SECONDS);
        client.put(input, remote);
        client.get(remote, output);
        same(input, output);
    }

    private static void files() throws Exception {
        String shared = "样本 01.bin";
        Path first = sample("alice.bin", 1048613, 41), second = sample("bob.bin", 524307, 16);
        try (Client a = open(alice); Client b = open(bob)) {
            check(a.user.equals("alice") && b.user.equals("bob"), "Certificate to account mapping");
            CyclicBarrier start = new CyclicBarrier(2);
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                Future<Void> one = pool.submit(() -> { roundTrip(a, first, files.resolve("alice.out"), shared, start); return null; });
                Future<Void> two = pool.submit(() -> { roundTrip(b, second, files.resolve("bob.out"), shared, start); return null; });
                one.get(30, TimeUnit.SECONDS);
                two.get(30, TimeUnit.SECONDS);
            } finally { pool.shutdownNow(); }
            pass("Concurrent users | same remote filename | 1048613 / 524307 bytes match");
            Path empty = sample("empty", 0, 0);
            a.put(empty, "empty.bin");
            a.get("empty.bin", files.resolve("empty.out"));
            same(empty, files.resolve("empty.out"));
            check(a.list().contains("empty.bin") && !b.list().contains("empty.bin"), "Private list");
            try { b.get("empty.bin", files.resolve("missing")); throw new AssertionError("Cross-user file"); }
            catch (Client.Rejected e) { check(e.getMessage().equals("File not found"), "Expected missing file"); }
            b.ping();
            pass("Empty file | private listing and download | same session survives rejection");

            try (SSLSocket interrupted = Tls.connect(alice, host, port)) {
                Wire wire = new Wire(interrupted);
                check(wire.read().op == Wire.OK, "Welcome");
                wire.send(Wire.PUT, shared, 4096);
                check(wire.read().op == Wire.READY, "Ready");
                wire.out.write(new byte[57]);
                wire.out.flush();
            }
            a.get(shared, files.resolve("previous.out"));
            same(first, files.resolve("previous.out"));
            pass("Interrupted replacement | previous complete file still downloadable");

            Path limit = sample("limit.bin", (int) Wire.FILE_LIMIT, 11);
            a.put(limit, "limit.bin");
            a.get("limit.bin", files.resolve("limit.out"));
            same(limit, files.resolve("limit.out"));
            pass("16 MiB boundary | exact byte comparison");

            for (int i = a.list().size(); i < Wire.FILE_COUNT; i++) a.put(empty, "item-" + i);
            try { a.put(empty, "overflow"); throw new AssertionError("Quota bypass"); }
            catch (Client.Rejected e) { check(e.getMessage().equals("Account file limit reached"), "Quota error"); }
            a.put(empty, "limit.bin");
            check(a.list().size() == Wire.FILE_COUNT, "Unexpected quota count");
            pass("64-file quota | rejected new name | existing file can be replaced");
        }
    }

    private static void limits() throws Exception {
        try (SSLSocket socket = Tls.connect(alice, host, port)) {
            Wire wire = new Wire(socket);
            check(wire.read().op == Wire.OK, "Welcome");
            wire.send(Wire.PUT, "large.bin", Wire.FILE_LIMIT + 1);
            check(wire.read().op == Wire.ERROR, "Oversized PUT accepted");
            wire.send(Wire.GET, "dir/file", 0);
            check(wire.read().op == Wire.ERROR, "Multi-component name accepted");
            wire.control(Wire.PING);
            check(wire.read().op == Wire.OK, "Session lost");
            wire.control(Wire.BYE);
            check(wire.read().op == Wire.OK, "Logout");
        }
        pass("Size and filename refused by server | connection remains synchronized");
        List<Client> sessions = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) sessions.add(open(alice));
            try (Client extra = open(bob)) { throw new AssertionError("Fifth session admitted"); }
            catch (IOException expected) { /* TLS transport is closed at admission. */ }
            for (Client c : sessions) c.ping();
        } finally {
            for (Client c : sessions) c.close();
        }
        try (Client c = open(bob)) { c.ping(); }
        pass("4 connections per address | fifth refused | slot reusable after logout");
    }

    private static void trust() throws Exception {
        // Empty client keystore gives JSSE no identity to present to the server.
        char[] pw = System.getenv("UFT_PASSWORD").toCharArray();
        KeyStore empty = KeyStore.getInstance("PKCS12");
        empty.load(null, pw);
        try (OutputStream out = Files.newOutputStream(files.resolve("empty.p12"))) { empty.store(out, pw); }
        SSLContext anonymous = Tls.context(files.resolve("empty.p12"), keys.resolve("trust.p12"));
        try (Client c = open(anonymous)) { throw new AssertionError("Anonymous access"); }
        catch (SSLException expected) { pass("Missing client certificate rejected"); }
        try (Client c = open(SSLContext.getDefault())) { throw new AssertionError("Unexpected trusted issuer"); }
        catch (SSLHandshakeException e) {
            check(e.getMessage().contains("PKIX"), "Expected trust-chain rejection: " + e);
            pass("Server CA outside client trust store rejected");
        }
        try (Client c = new Client(alice, "wrong.lab", port, msg -> {})) {
            throw new AssertionError("Wrong hostname accepted");
        } catch (SSLHandshakeException e) {
            check(e.getMessage().contains("wrong.lab"), "Expected hostname rejection: " + e);
            pass("Trusted CA, mismatched server hostname rejected");
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 4) throw new IllegalArgumentException("SessionTest <host> <port> <keys> <empty work dir>");
        host = args[0]; port = Integer.parseInt(args[1]); keys = Path.of(args[2]); files = Path.of(args[3]);
        alice = Tls.context(keys.resolve("alice.p12"), keys.resolve("trust.p12"));
        bob = Tls.context(keys.resolve("bob.p12"), keys.resolve("trust.p12"));
        files();
        limits();
        trust();
        try (Client idle = open(alice)) {
            System.out.println("Idle test: leaving the client open for 70 s (server read timeout 65 s)...");
            Thread.sleep(70000);
            idle.ping();
            pass("Same idle session alive after 70 s through background PING");
        }
        System.out.println("All session tests passed.");
    }
}
