import java.awt.*;
import java.awt.event.*;
import java.io.File;
import java.nio.file.*;
import java.util.concurrent.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.net.ssl.SSLContext;

/** java -cp build Desktop localhost 8443 runtime/keys/alice.p12 runtime/keys/trust.p12 */
public final class Desktop {
    private final JFrame frame = new JFrame("UFT  /  Secure file transfer");
    private final DefaultListModel<String> model = new DefaultListModel<>();
    private final JList<String> files = new JList<>(model);
    private final JLabel status = new JLabel("Connecting…");
    private final JLabel identity = new JLabel();
    private final JButton refresh = new JButton("Refresh"), put = new JButton("Upload…"), get = new JButton("Download…");
    private final ExecutorService queue = Executors.newSingleThreadExecutor();
    private Client client;
    private boolean busy = true, online;

    private Desktop(String[] args) {
        JPanel page = new JPanel(new BorderLayout(0, 16));
        page.setBorder(new EmptyBorder(20, 24, 18, 24));
        JPanel top = new JPanel(new BorderLayout(0, 4));
        JLabel heading = new JLabel("Remote files");
        heading.setFont(heading.getFont().deriveFont(Font.BOLD, 25f));
        top.add(heading, BorderLayout.NORTH);
        top.add(identity, BorderLayout.SOUTH);
        page.add(top, BorderLayout.NORTH);
        files.setFixedCellHeight(30);
        files.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        files.addListSelectionListener(e -> buttons());
        page.add(new JScrollPane(files), BorderLayout.CENTER);
        JPanel foot = new JPanel(new BorderLayout(0, 10));
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        for (JButton b : new JButton[]{refresh, put, get}) actions.add(b);
        foot.add(actions, BorderLayout.NORTH);
        foot.add(status, BorderLayout.SOUTH);
        page.add(foot, BorderLayout.SOUTH);
        frame.setContentPane(page);
        frame.setSize(660, 415);
        frame.setLocationRelativeTo(null);
        frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) {
                frame.setEnabled(false);
                queue.execute(() -> {
                    try { if (client != null) client.close(); }
                    catch (Exception ex) { System.err.println(ex.getMessage()); }
                    finally { SwingUtilities.invokeLater(frame::dispose); }
                });
                queue.shutdown();
            }
        });
        refresh.addActionListener(e -> work("Reading file list…", () -> { reload(); return "File list refreshed"; }));
        put.addActionListener(e -> upload());
        get.addActionListener(e -> download());
        buttons();
        frame.setVisible(true);
        work("Connecting…", () -> {
            SSLContext tls = Tls.context(Path.of(args[2]), Path.of(args[3]));
            client = new Client(tls, args[0], Integer.parseInt(args[1]), reason ->
                SwingUtilities.invokeLater(() -> { online = false; buttons(); status.setText(reason); }));
            SwingUtilities.invokeLater(() -> {
                online = true;
                identity.setText(client.user + "    /    " + args[0] + ":" + args[1] + "    /    TLS 1.3 · mutual authentication");
            });
            reload();
            return "Connected";
        });
    }

    private void buttons() {
        boolean ready = online && !busy;
        refresh.setEnabled(ready);
        put.setEnabled(ready);
        get.setEnabled(ready && !files.isSelectionEmpty());
    }

    private void work(String message, Callable<String> task) {
        busy = true;
        buttons();
        status.setText(message);
        queue.execute(() -> {
            String result;
            try { result = task.call(); }
            catch (Exception ex) { result = "Error · " + ex; }
            String label = result;
            SwingUtilities.invokeLater(() -> {
                if (client != null && client.isClosed()) online = false;
                busy = false;
                buttons();
                status.setText(label);
            });
        });
    }

    private void reload() throws Exception {
        java.util.List<String> names = client.list();
        SwingUtilities.invokeLater(() -> { model.clear(); names.forEach(model::addElement); });
    }

    private void upload() {
        JFileChooser picker = new JFileChooser();
        if (picker.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        File source = picker.getSelectedFile();
        if (model.contains(source.getName()) && !replace(source.getName())) return;
        work("Uploading…", () -> {
            client.put(source.toPath(), source.getName());
            reload();
            return "Upload complete · " + source.getName();
        });
    }

    private boolean replace(String name) {
        return JOptionPane.showConfirmDialog(frame, "Replace " + name + "?", "Confirm replacement",
                JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION;
    }

    private void download() {
        String remote = files.getSelectedValue();
        JFileChooser picker = new JFileChooser();
        picker.setSelectedFile(new File(remote));
        if (picker.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        Path target = picker.getSelectedFile().toPath();
        if (Files.exists(target) && !replace(target.getFileName().toString())) return;
        work("Downloading…", () -> {
            client.get(remote, target);
            return "Download complete · " + target.getFileName();
        });
    }

    public static void main(String[] args) {
        if (args.length != 4) throw new IllegalArgumentException("Desktop <host> <port> <identity.p12> <trust.p12>");
        SwingUtilities.invokeLater(() -> new Desktop(args));
    }
}
