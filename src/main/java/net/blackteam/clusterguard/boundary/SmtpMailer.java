package net.blackteam.clusterguard.boundary;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import net.blackteam.clusterguard.entity.ReportConfig;

public final class SmtpMailer implements MailPort {
    @Override
    public void send(ReportConfig config, List<String> recipients, String subject, String markdown, String html) throws IOException {
        byte[] body = markdown.getBytes(StandardCharsets.UTF_8);
        byte[] htmlBody = html.getBytes(StandardCharsets.UTF_8);
        if (body.length > config.reportMaxBytes() || htmlBody.length > config.reportMaxBytes())
            throw new IOException("Report exceeds configured email size limit");
        if (subject.length() > 200 || subject.indexOf('\r') >= 0 || subject.indexOf('\n') >= 0)
            throw new IOException("Invalid email subject");
        for (String recipient : recipients) {
            if (recipient.indexOf('\r') >= 0 || recipient.indexOf('\n') >= 0)
                throw new IOException("Invalid email recipient");
        }

        Socket socket = null;
        try {
            var factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            if (config.smtpTlsMode().equals("implicit")) {
                var tls = (SSLSocket) factory.createSocket();
                tls.connect(new InetSocketAddress(config.smtpHost(), config.smtpPort()), config.smtpTimeoutSeconds() * 1000);
                tls.setSoTimeout(config.smtpTimeoutSeconds() * 1000);
                secure(tls);
                socket = tls;
            } else {
                socket = new Socket();
                socket.connect(new InetSocketAddress(config.smtpHost(), config.smtpPort()),
                        config.smtpTimeoutSeconds() * 1000);
                socket.setSoTimeout(config.smtpTimeoutSeconds() * 1000);
            }

            var session = new Session(socket);
            session.expect(220);
            var hello = session.command("EHLO clusterguard.invalid");
            session.expect(hello, 250);
            if (config.smtpTlsMode().equals("starttls")) {
                boolean supported = hello.lines().stream().flatMap(line -> java.util.Arrays.stream(line.split("\\s+")))
                        .anyMatch(word -> word.equalsIgnoreCase("STARTTLS"));
                if (!supported) throw new IOException("SMTP server does not advertise STARTTLS");
                session.expect(session.command("STARTTLS"), 220);
                var tls = (SSLSocket) factory.createSocket(socket, config.smtpHost(), config.smtpPort(), true);
                tls.setSoTimeout(config.smtpTimeoutSeconds() * 1000);
                secure(tls);
                socket = tls;
                session = new Session(tls);
                session.expect(session.command("EHLO clusterguard.invalid"), 250);
            }

            if (!config.smtpUsername().isEmpty()) {
                String auth = "\0" + config.smtpUsername() + "\0" + config.smtpPassword();
                String encoded = Base64.getEncoder().encodeToString(auth.getBytes(StandardCharsets.UTF_8));
                session.expect(session.command("AUTH PLAIN " + encoded), 235);
            }
            session.expect(session.command("MAIL FROM:<" + config.smtpFrom() + ">"), 250);
            for (String recipient : recipients) {
                var reply = session.command("RCPT TO:<" + recipient + ">");
                if (reply.code() != 250 && reply.code() != 251)
                    throw new SmtpStatusException(reply.code());
            }
            session.expect(session.command("DATA"), 354);
            String boundary = "clusterguard-" + UUID.randomUUID();
            String header = "From: <" + config.smtpFrom() + ">\r\n"
                    + foldedRecipients(recipients)
                    + "Subject: " + subject + "\r\n"
                    + "Date: " + DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC)) + "\r\n"
                    + "MIME-Version: 1.0\r\n"
                    + "Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n";
            session.write(header);
            writePart(session, boundary, "text/plain", body);
            writePart(session, boundary, "text/html", htmlBody);
            session.write("--" + boundary + "--\r\n.\r\n");
            session.expect(session.read(), 250);
            session.expect(session.command("QUIT"), 221);
        } catch (SmtpStatusException e) {
            throw e;
        } catch (IOException e) {
            throw new IOException("SMTP delivery failed (" + e.getClass().getSimpleName() + ")");
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Closing a completed or failed SMTP connection is best-effort.
                }
            }
        }
    }

    private static void writePart(Session session, String boundary, String type, byte[] body) throws IOException {
        session.write("--" + boundary + "\r\nContent-Type: " + type + "; charset=UTF-8\r\n"
                + "Content-Transfer-Encoding: base64\r\n\r\n");
        session.write(new String(Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.US_ASCII))
                .encode(body), StandardCharsets.US_ASCII));
        session.write("\r\n");
    }

    private static void secure(SSLSocket socket) throws IOException {
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(parameters);
        socket.startHandshake();
    }

    private static String foldedRecipients(List<String> recipients) {
        StringBuilder header = new StringBuilder("To:");
        int lineLength = 3;
        for (String recipient : recipients) {
            String part = (lineLength == 3 ? " " : ", ") + "<" + recipient + ">";
            if (lineLength + part.length() > 900) {
                header.append("\r\n ");
                lineLength = 1;
                part = "<" + recipient + ">";
            }
            header.append(part);
            lineLength += part.length();
        }
        return header.append("\r\n").toString();
    }

    private static final class SmtpStatusException extends IOException {
        private static final long serialVersionUID = 1L;
        SmtpStatusException(int status) {
            super("SMTP server rejected request (status " + status + ")");
        }
    }

    private static final class Session {
        private final BufferedReader reader;
        private final OutputStream output;

        Session(Socket socket) throws IOException {
            reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            output = socket.getOutputStream();
        }

        Reply command(String command) throws IOException {
            if (command.length() > 900 || command.indexOf('\r') >= 0 || command.indexOf('\n') >= 0)
                throw new IOException("Invalid SMTP command");
            write(command + "\r\n");
            return read();
        }

        Reply read() throws IOException {
            String line = reader.readLine();
            if (line == null || line.length() > 2048 || line.length() < 3)
                throw new IOException("Invalid SMTP response");
            int code;
            try {
                code = Integer.parseInt(line.substring(0, 3));
            } catch (NumberFormatException e) {
                throw new IOException("Invalid SMTP response");
            }
            var lines = new java.util.ArrayList<String>();
            lines.add(line.length() > 4 ? line.substring(4) : "");
            int count = 1;
            while (line.length() > 3 && line.charAt(3) == '-') {
                if (++count > 100) throw new IOException("SMTP response line limit exceeded");
                line = reader.readLine();
                if (line == null || line.length() > 2048 || line.length() < 3)
                    throw new IOException("Invalid SMTP response");
                lines.add(line.length() > 4 ? line.substring(4) : "");
                if (!line.startsWith(Integer.toString(code))) throw new IOException("Invalid SMTP response");
            }
            return new Reply(code, List.copyOf(lines));
        }

        void expect(int code) throws IOException {
            expect(read(), code);
        }

        void expect(Reply reply, int code) throws IOException {
            if (reply.code() != code) throw new SmtpStatusException(reply.code());
        }

        void write(String text) throws IOException {
            output.write(text.getBytes(StandardCharsets.US_ASCII));
            output.flush();
        }
    }

    private record Reply(int code, List<String> lines) {}
}
