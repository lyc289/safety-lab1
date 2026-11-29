import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;
import javax.net.ssl.SSLSocket;

/** UFT1, a sequential request/reply protocol over an authenticated TLS stream. */
final class Wire {
    static final int MAGIC = 0x55465431;
    static final int LIST = 1, PUT = 2, GET = 3, PING = 4, BYE = 5;
    static final int OK = 16, READY = 17, DATA = 18, ERROR = 19;
    static final long FILE_LIMIT = 16L * 1024 * 1024;
    static final int FILE_COUNT = 64, NAME_BYTES = 160;
    static final int LIST_LIMIT = FILE_COUNT * (NAME_BYTES + 1);
    private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N}][\\p{L}\\p{M}\\p{N} ._()-]*");
    final DataInputStream in;
    final DataOutputStream out;

    Wire(SSLSocket socket) throws IOException {
        in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
    }

    static final class Header {
        final int op;
        final String text;
        final long length;
        Header(int op, String text, long length) {
            this.op = op;
            this.text = text;
            this.length = length;
        }
        void empty() throws IOException {
            if (!text.isEmpty() || length != 0) throw new IOException("Expected an empty frame");
        }
    }

    static boolean validName(String name) {
        return name.getBytes(StandardCharsets.UTF_8).length <= NAME_BYTES && NAME.matcher(name).matches();
    }

    Header read() throws IOException {
        if (in.readInt() != MAGIC) throw new IOException("Invalid UFT1 signature");
        int op = in.readUnsignedByte();
        if (in.readUnsignedByte() != 0) throw new IOException("Unsupported flags");
        int bytes = in.readUnsignedShort();
        long length = in.readLong();
        if (bytes > 512 || length < 0) throw new IOException("Invalid frame length");
        byte[] text = new byte[bytes];
        in.readFully(text);
        return new Header(op, StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(text)).toString(), length);
    }

    void send(int op, String text, long length) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        out.writeInt(MAGIC);
        out.writeByte(op);
        out.writeByte(0);
        out.writeShort(bytes.length);
        out.writeLong(length);
        out.write(bytes);
        out.flush();
    }

    void control(int op) throws IOException { send(op, "", 0); }

    static void copy(InputStream from, OutputStream to, long length) throws IOException {
        byte[] buffer = new byte[32768];
        while (length > 0) {
            int n = from.read(buffer, 0, (int) Math.min(length, buffer.length));
            if (n < 0) throw new EOFException("Transfer ended before declared length");
            to.write(buffer, 0, n);
            length -= n;
        }
    }
}
