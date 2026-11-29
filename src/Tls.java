import java.io.InputStream;
import java.net.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Collection;
import javax.net.ssl.*;

final class Tls {
    static SSLContext context(Path keys, Path trust) throws Exception {
        String password = System.getenv("UFT_PASSWORD");
        if (password == null || password.isEmpty()) throw new IllegalArgumentException("Set UFT_PASSWORD first");
        char[] pass = password.toCharArray();
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(load(keys, pass), pass);
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(load(trust, pass));
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(km.getKeyManagers(), tm.getTrustManagers(), null);
        return context;
    }

    private static KeyStore load(Path file, char[] pass) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) { store.load(in, pass); }
        return store;
    }

    static SSLSocket connect(SSLContext context, String host, int port) throws Exception {
        Socket tcp = new Socket();
        try {
            tcp.connect(new InetSocketAddress(host, port), 5000);
            tcp.setKeepAlive(true);
            tcp.setSoTimeout(150000);
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(tcp, host, port, true);
            SSLParameters params = tls.getSSLParameters();
            params.setProtocols(new String[] {"TLSv1.3"});
            params.setEndpointIdentificationAlgorithm("HTTPS");
            tls.setSSLParameters(params);
            tls.startHandshake();
            return tls;
        } catch (Exception e) {
            tcp.close();
            throw e;
        }
    }

    static String user(SSLSession session) throws java.security.cert.CertificateParsingException,
                                                 SSLPeerUnverifiedException {
        X509Certificate cert = (X509Certificate) session.getPeerCertificates()[0];
        Collection<List<?>> names = cert.getSubjectAlternativeNames();
        if (names != null) {
            for (List<?> entry : names) {
                if (entry.get(0).equals(6)) {
                    String uri = (String) entry.get(1);
                    if (uri.matches("urn:uft:user:[a-z][a-z0-9_-]{0,31}"))
                        return uri.substring("urn:uft:user:".length());
                }
            }
        }
        throw new SSLPeerUnverifiedException("Client certificate has no UFT user identity");
    }
}
