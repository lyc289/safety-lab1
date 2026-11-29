import java.io.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import javax.net.ssl.*;
import static java.nio.file.StandardCopyOption.*;

final class Client implements AutoCloseable {
    static final class Rejected extends IOException {
        Rejected(String message) { super(message); }
    }
    private final SSLSocket socket;
    private final Wire wire;
    final String user;
    private final ScheduledExecutorService heartbeat = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "uft-keep-alive");
        thread.setDaemon(true);
        return thread;
    });

    Client(SSLContext context, String host, int port, Consumer<String> connectionLost) throws Exception {
        socket = Tls.connect(context, host, port);
        try {
            wire = new Wire(socket);
            user = expect(Wire.OK).text;
        } catch (IOException e) {
            socket.close();
            throw e;
        }
        heartbeat.scheduleWithFixedDelay(() -> {
            try { ping(); }
            catch (IOException e) { connectionLost.accept(e.toString()); }
        }, 20, 20, TimeUnit.SECONDS);
    }

    private Wire.Header expect(int op) throws IOException {
        Wire.Header h = wire.read();
        if (h.op == Wire.ERROR && h.length == 0) throw new Rejected(h.text);
        if (h.op != op || (op == Wire.OK && h.length != 0)) throw new IOException("Unexpected reply");
        return h;
    }

    private interface Exchange<T> { T run() throws IOException; }

    private synchronized <T> T exchange(Exchange<T> transfer) throws IOException {
        if (socket.isClosed()) throw new IOException("Connection closed");
        try { return transfer.run(); }
        catch (Rejected e) { throw e; }
        catch (IOException e) {
            disconnect();
            throw e;
        }
    }

    void ping() throws IOException {
        exchange(() -> { wire.control(Wire.PING); expect(Wire.OK).empty(); return null; });
    }

    List<String> list() throws IOException {
        return exchange(() -> {
            wire.control(Wire.LIST);
            Wire.Header h = expect(Wire.DATA);
            if (!h.text.isEmpty() || h.length > Wire.LIST_LIMIT) throw new IOException("Invalid listing");
            byte[] bytes = new byte[(int) h.length];
            wire.in.readFully(bytes);
            if (bytes.length == 0) return Collections.emptyList();
            return Arrays.asList(new String(bytes, StandardCharsets.UTF_8).split("\n"));
        });
    }

    void put(Path source, String name) throws IOException {
        if (!Wire.validName(name)) throw new Rejected("Invalid filename");
        try (FileChannel file = FileChannel.open(source)) {
            long length = file.size();
            if (length > Wire.FILE_LIMIT) throw new Rejected("File exceeds 16 MiB");
            exchange(() -> {
                wire.send(Wire.PUT, name, length);
                expect(Wire.READY).empty();
                Wire.copy(Channels.newInputStream(file), wire.out, length);
                wire.out.flush();
                expect(Wire.OK).empty();
                return null;
            });
        }
    }

    void get(String name, Path target) throws IOException {
        if (!Wire.validName(name)) throw new Rejected("Invalid filename");
        Path part = Files.createTempFile(target.toAbsolutePath().getParent(), ".download-", ".part");
        try {
            exchange(() -> {
                wire.send(Wire.GET, name, 0);
                Wire.Header h = expect(Wire.DATA);
                if (!h.text.isEmpty() || h.length > Wire.FILE_LIMIT) throw new IOException("Invalid file frame");
                try (OutputStream file = Files.newOutputStream(part)) {
                    Wire.copy(wire.in, file, h.length);
                }
                Files.move(part, target, ATOMIC_MOVE, REPLACE_EXISTING);
                wire.control(Wire.OK);
                expect(Wire.OK).empty();
                return null;
            });
        } finally {
            Files.deleteIfExists(part);
        }
    }

    boolean isClosed() { return socket.isClosed(); }

    private void disconnect() throws IOException {
        heartbeat.shutdownNow();
        socket.close();
    }

    @Override public synchronized void close() throws IOException {
        if (socket.isClosed()) return;
        try { wire.control(Wire.BYE); expect(Wire.OK).empty(); }
        finally { disconnect(); }
    }
}
