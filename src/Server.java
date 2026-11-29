import java.io.*;
import java.net.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.*;
import javax.net.ssl.*;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.*;

public final class Server {
    private static final int TOTAL = 16, PER_IP = 4;
    private final ExecutorService workers = Executors.newFixedThreadPool(TOTAL);
    private final ScheduledThreadPoolExecutor timers = new ScheduledThreadPoolExecutor(1);
    private final Map<InetAddress, Integer> counts = new HashMap<>();
    private int active;
    private long lastRefill = System.nanoTime();
    private double tokens = TOTAL;
    private final Map<String, Path> homes = new HashMap<>();
    private final SSLContext tls;

    Server(SSLContext tls, Path root) throws IOException {
        this.tls = tls;
        timers.setRemoveOnCancelPolicy(true);
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(root)) {
            for (Path dir : dirs) {
                String user = dir.getFileName().toString();
                if (user.matches("[a-z][a-z0-9_-]{0,31}") && Files.isDirectory(dir, NOFOLLOW_LINKS)) {
                    homes.put(user, dir);
                    try (DirectoryStream<Path> parts = Files.newDirectoryStream(dir, ".upload-*.part")) {
                        for (Path part : parts) Files.delete(part);
                    }
                }
            }
        }
    }

    private synchronized boolean admit(InetAddress ip) {
        int used = counts.getOrDefault(ip, 0);
        if (active == TOTAL || used == PER_IP) return false;
        long now = System.nanoTime();
        tokens = Math.min(TOTAL, tokens + (now - lastRefill) * 8.0 / 1_000_000_000);
        lastRefill = now;
        if (tokens < 1) return false;
        tokens--;
        active++;
        counts.put(ip, used + 1);
        return true;
    }

    private synchronized void release(InetAddress ip) {
        active--;
        if (counts.get(ip) == 1) counts.remove(ip);
        else counts.put(ip, counts.get(ip) - 1);
    }

    private ScheduledFuture<?> deadline(Socket tcp, int seconds) {
        return timers.schedule(() -> {
            try { tcp.close(); }
            catch (IOException e) { System.err.println("Closing expired socket: " + e.getMessage()); }
        }, seconds, TimeUnit.SECONDS);
    }

    void listen(InetAddress address, int port) throws IOException {
        try (ServerSocket listener = new ServerSocket(port, 32, address)) {
            System.out.printf("Listening %s:%d | TLS 1.3 / client certificate required%n",
                              address.getHostAddress(), listener.getLocalPort());
            while (true) {
                Socket tcp = listener.accept();
                InetAddress ip = tcp.getInetAddress();
                if (admit(ip)) workers.execute(() -> serve(tcp, ip));
                else tcp.close();
            }
        } finally {
            workers.shutdown();
            timers.shutdown();
        }
    }

    private void serve(Socket tcp, InetAddress ip) {
        try (Socket transport = tcp) {
            ScheduledFuture<?> alarm = deadline(transport, 8);
            try {
                transport.setKeepAlive(true);
                SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket(
                        transport, ip.getHostAddress(), transport.getPort(), true);
                socket.setUseClientMode(false);
                socket.setEnabledProtocols(new String[] {"TLSv1.3"});
                socket.setNeedClientAuth(true);
                socket.startHandshake();
                String user = Tls.user(socket.getSession());
                Path home = homes.get(user);
                Wire wire = new Wire(socket);
                if (home == null) {
                    wire.send(Wire.ERROR, "Account disabled", 0);
                    return;
                }
                wire.send(Wire.OK, user, 0);
                System.out.printf("Session opened | %s | peer port %d%n", user, transport.getPort());
                socket.setSoTimeout(65000);
                boolean again;
                do {
                    alarm.cancel(false);
                    alarm = deadline(transport, 120);
                    again = dispatch(wire, home, wire.read());
                } while (again);
                socket.close();
            } finally {
                alarm.cancel(false);
            }
        } catch (IOException | java.security.cert.CertificateException e) {
            System.err.println("Session ended: " + e.getMessage());
        } finally {
            release(ip);
        }
    }

    private static List<String> names(Path home) throws IOException {
        try (Stream<Path> files = Files.list(home)) {
            return files.filter(f -> Files.isRegularFile(f, NOFOLLOW_LINKS))
                        .map(f -> f.getFileName().toString()).filter(Wire::validName)
                        .sorted().collect(Collectors.toList());
        }
    }

    private static boolean dispatch(Wire wire, Path home, Wire.Header h) throws IOException {
        switch (h.op) {
            case Wire.PING:
            case Wire.BYE:
                h.empty();
                wire.control(Wire.OK);
                return h.op != Wire.BYE;
            case Wire.LIST:
                h.empty();
                byte[] listing = String.join("\n", names(home)).getBytes(StandardCharsets.UTF_8);
                wire.send(Wire.DATA, "", listing.length);
                wire.out.write(listing);
                wire.out.flush();
                return true;
            case Wire.GET:
            case Wire.PUT:
                if (h.op == Wire.GET && h.length != 0) throw new IOException("GET has a body");
                if (!Wire.validName(h.text)) wire.send(Wire.ERROR, "Invalid filename", 0);
                else if (h.op == Wire.PUT && h.length > Wire.FILE_LIMIT)
                    wire.send(Wire.ERROR, "File exceeds 16 MiB", 0);
                else if (h.op == Wire.PUT) upload(wire, home, h);
                else download(wire, home.resolve(h.text));
                return true;
            default:
                throw new IOException("Unknown request");
        }
    }

    private static void upload(Wire wire, Path home, Wire.Header h) throws IOException {
        Path part = Files.createTempFile(home, ".upload-", ".part");
        Path target = home.resolve(h.text);
        try {
            try (OutputStream file = Files.newOutputStream(part)) {
                wire.control(Wire.READY);
                Wire.copy(wire.in, file, h.length);
            }
            // All sessions for this account share the Path instance from homes.
            boolean full;
            synchronized (home) {
                full = !Files.exists(target, NOFOLLOW_LINKS) && names(home).size() >= Wire.FILE_COUNT;
                if (!full) Files.move(part, target, ATOMIC_MOVE, REPLACE_EXISTING);
            }
            if (full) wire.send(Wire.ERROR, "Account file limit reached", 0);
            else wire.control(Wire.OK);
        } finally {
            Files.deleteIfExists(part);
        }
    }

    private static void download(Wire wire, Path path) throws IOException {
        if (!Files.isRegularFile(path, NOFOLLOW_LINKS)) {
            wire.send(Wire.ERROR, "File not found", 0);
            return;
        }
        try (FileChannel file = FileChannel.open(path, StandardOpenOption.READ, NOFOLLOW_LINKS)) {
            long length = file.size();
            wire.send(Wire.DATA, "", length);
            Wire.copy(Channels.newInputStream(file), wire.out, length);
            wire.out.flush();
        }
        Wire.Header ack = wire.read();
        if (ack.op != Wire.OK) throw new IOException("Missing download receipt");
        ack.empty();
        wire.control(Wire.OK);
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 5) throw new IllegalArgumentException("Server <bind> <port> <server.p12> <trust.p12> <store>");
        Path root = Path.of(args[4]).toRealPath();
        try (FileChannel lockFile = FileChannel.open(root.resolve(".service-lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock lock = lockFile.tryLock()) {
            if (lock == null) throw new IOException("Another server owns this store");
            new Server(Tls.context(Path.of(args[2]), Path.of(args[3])), root)
                    .listen(InetAddress.getByName(args[0]), Integer.parseInt(args[1]));
        }
    }
}
