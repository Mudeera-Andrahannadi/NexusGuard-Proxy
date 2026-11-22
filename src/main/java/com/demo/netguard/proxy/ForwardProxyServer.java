package com.demo.netguard.proxy;

import com.demo.netguard.model.FlowEvent;
import com.demo.netguard.monitor.EventLog;
import com.demo.netguard.security.ClientGuard;
import com.demo.netguard.security.SignatureScanner;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/** Explicit outbound forward proxy for an authorized training lab, NOT production-grade.
 *  Supports HTTP GET/HEAD and HTTPS CONNECT with blind tunneling, NOT TLS interception.
 *  By default listens on 127.0.0.1; non-loopback binding requires a specified private LAN IP
 *  and allowlisted client IPs. Internal network destinations are denied except mock website.
 */
public final class ForwardProxyServer implements AutoCloseable {
    private static final int MAX_LINE = 8192, MAX_HEADERS = 48;
    private static final int SOCKET_TIMEOUT_MS = 9000;
    private final ServerSocket listener;
    private final Thread acceptor;
    private final ThreadPoolExecutor workers = new ThreadPoolExecutor(16, 16, 0L,
        TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(64), r -> {
        Thread t = new Thread(r,"proxy-worker");t.setDaemon(true);return t;
    });
    private final boolean lan;
    private final boolean enforceClientAllowlist;
    private final Set<String> clientAllowlist;
    private final EventLog log;
    private final int demoPort;
    private final ClientGuard guard; // null means no rate limiting
    private final SignatureScanner scanner; // null means no signature checks
    private volatile boolean running;
    private volatile boolean closed;
    private final Set<Socket> clients = ConcurrentHashMap.newKeySet();
    private final Set<Socket> upstreams = ConcurrentHashMap.newKeySet();

    /** Creates the proxy listener with forwarding and destination checks, without optional request guards.
     * @param port TCP port for client proxy connections; zero selects an ephemeral port
     * @param bindIp loopback or private IPv4 address on which to accept clients
     * @param clients approved client IPv4 addresses when binding to a LAN interface
     * @param log destination for metadata about accepted, denied, and failed requests
     * @param demoPort loopback port exempted for the built-in demo destination
     */
    public ForwardProxyServer(int port, String bindIp, Set<String> clients,
                              EventLog log, int demoPort) throws IOException {
        this(port, bindIp, clients, log, demoPort, false);
    }

    /** Creates the proxy with per-client request limiting.
     * @param port listener port; zero selects an ephemeral port
     * @param bindIp loopback or private IPv4 listener address
     * @param clients approved LAN client IPv4 addresses
     * @param log connection outcome log
     * @param demoPort permitted local demo destination port
     * @param guard rate-limit state keyed by the connecting client's IP address
     */
    public ForwardProxyServer(int port, String bindIp, Set<String> clients,
                              EventLog log, int demoPort, ClientGuard guard) throws IOException {
        this(port, bindIp, clients, log, demoPort, guard, null);
    }

    /** Creates the proxy with optional rate limiting and request signature scanning.
     * @param port listener port; zero selects an ephemeral port
     * @param bindIp loopback or private IPv4 listener address
     * @param clients approved LAN client IPv4 addresses
     * @param log connection outcome log
     * @param demoPort permitted local demo destination port
     * @param guard rate-limit state for source client IPs, or null to disable it
     * @param scanner checks request targets and User-Agent values, or null to disable scanning
     */
    public ForwardProxyServer(int port, String bindIp, Set<String> clients, EventLog log, int demoPort,
                              ClientGuard guard, SignatureScanner scanner) throws IOException {
        this(port, bindIp, clients, log, demoPort, false, guard, scanner);
    }

    /** Test constructor that enables the client allowlist for loopback source IPs.
     * @param port listener port; zero selects an ephemeral port
     * @param bindIp loopback or private IPv4 listener address
     * @param clients approved source IP strings
     * @param log connection outcome log
     * @param demoPort permitted local demo destination port
     * @param enforceClientAllowlistOnLoopback whether to apply the supplied allowlist on loopback
     */
    ForwardProxyServer(int port, String bindIp, Set<String> clients,
                       EventLog log, int demoPort, boolean enforceClientAllowlistOnLoopback) throws IOException {
        this(port, bindIp, clients, log, demoPort, enforceClientAllowlistOnLoopback, null, null);
    }

    /** Validates listener and allowlist settings, then opens the TCP server socket.
     * @param port TCP listener port
     * @param bindIp literal IPv4 listener address
     * @param clients client IP allowlist
     * @param log event destination
     * @param demoPort local demo server port
     * @param enforceClientAllowlistOnLoopback test-only loopback allowlist switch
     * @param guard per-client rate limiter, or null
     * @param scanner request-target and User-Agent scanner, or null
     */
    private ForwardProxyServer(int port, String bindIp, Set<String> clients, EventLog log, int demoPort,
                               boolean enforceClientAllowlistOnLoopback, ClientGuard guard,
                               SignatureScanner scanner) throws IOException {
        if (clients == null) throw new IllegalArgumentException("Client allowlist is required");
        InetAddress bind = parseIpv4Literal(bindIp);
        if (bind == null || !(bind.isLoopbackAddress() || isPrivateIpv4(bind)))
            throw new IllegalArgumentException("Bind must be an explicit loopback or private IPv4 literal");
        this.lan = !bind.isLoopbackAddress();
        this.enforceClientAllowlist = lan || enforceClientAllowlistOnLoopback;
        Set<String> approvedClients = new HashSet<>();
        if (lan) {
            for (String client : clients) {
                InetAddress address = parseIpv4Literal(client);
                if (address == null || !isPrivateIpv4(address))
                    throw new IllegalArgumentException("Allowlist entries must be private IPv4 literals");
                approvedClients.add(address.getHostAddress());
            }
        } else {
            approvedClients.addAll(clients);
        }
        this.clientAllowlist = Set.copyOf(approvedClients);
        if (lan && this.clientAllowlist.isEmpty()) throw new IllegalArgumentException("LAN proxy requires approved client IPs");
        if (port < 0 || port > 65535) throw new IllegalArgumentException("Proxy port must be between 0 and 65535");
        if (demoPort < 1 || demoPort > 65535) throw new IllegalArgumentException("Demo port must be between 1 and 65535");
        this.log = log;this.demoPort = demoPort;this.guard = guard;this.scanner = scanner;
        listener = new ServerSocket();listener.bind(new InetSocketAddress(bind,port),50);
        acceptor = new Thread(this::accept,"proxy-accept");acceptor.setDaemon(true);
    }

    /** Parses a dotted-decimal IPv4 literal without performing DNS resolution.
     * @param value address text from bind or allowlist configuration
     * @return parsed address, or null when the text is not a valid canonical IPv4 literal
     */
    private static InetAddress parseIpv4Literal(String value) {
        if (value == null) return null;
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) return null;
        byte[] address = new byte[4];
        for (int i = 0; i < octets.length; i++) {
            String octet = octets[i];
            if (octet.isEmpty() || octet.length() > 3 || !octet.matches("[0-9]+")
                || (octet.length() > 1 && octet.charAt(0) == '0')) return null;
            int number;
            try { number = Integer.parseInt(octet); }
            catch (NumberFormatException ex) { return null; }
            if (number > 255) return null;
            address[i] = (byte) number;
        }
        try { return InetAddress.getByAddress(address); }
        catch (UnknownHostException impossible) { throw new AssertionError(impossible); }
    }

    /** Checks whether an address belongs to one of the RFC 1918 private IPv4 ranges.
     * @param address IPv4 address under consideration
     * @return true for 10/8, 172.16/12, or 192.168/16
     */
    private static boolean isPrivateIpv4(InetAddress address) {
        byte[] bytes = address.getAddress();
        int first = Byte.toUnsignedInt(bytes[0]);
        int second = Byte.toUnsignedInt(bytes[1]);
        return first == 10 || (first == 172 && second >= 16 && second <= 31)
            || (first == 192 && second == 168);
    }
    /** Starts the background thread that accepts incoming client TCP sockets. */
    public synchronized void start(){
        if(closed)throw new IllegalStateException("Proxy is already closed");
        if(running)return;
        running=true;
        acceptor.start();
    }
    /** Returns the bound TCP port, including the selected port when configured with zero. */
    public int port(){return listener.getLocalPort();}
    /** Accepts client sockets and dispatches each one to the bounded proxy worker pool. */
    private void accept() {
        while(running) {
            try {
                Socket client = listener.accept();
                client.setSoTimeout(SOCKET_TIMEOUT_MS);
                clients.add(client);
                try { workers.execute(() -> serve(client)); }
                catch (RejectedExecutionException ex) {
                    clients.remove(client);
                    try { send(client.getOutputStream(),503,"Service Unavailable","Proxy is at capacity"); }
                    catch(IOException ignored){}
                    try { client.close(); } catch(IOException ignored){}
                }
            } catch(IOException ex) { if(running) System.err.println("Proxy accept: " + ex.getMessage()); }
        }
    }
    /** Reads one bounded HTTP request/header line as ISO-8859-1 bytes.
     * @param in client socket input stream
     * @return line text without CR/LF
     * @throws IOException if the client disconnects or the line exceeds MAX_LINE
     */
    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream buf=new ByteArrayOutputStream();int b;
        while((b=in.read())!=-1) {
            if(b=='\n')break;
            if(b!='\r')buf.write(b);
            if(buf.size()>MAX_LINE)throw new IOException("Header line too long");
        }
        if(b==-1 && buf.size()==0)throw new EOFException();
        return buf.toString(StandardCharsets.ISO_8859_1);
    }
    /** Writes a small UTF-8 HTTP error response to a client socket.
     * @param out client socket output stream
     * @param code HTTP response status code
     * @param phrase status text placed on the response line
     * @param message plain-text response body
     */
    private static void send(OutputStream out,int code,String phrase,String message) throws IOException {
        byte[] body=message.getBytes(StandardCharsets.UTF_8);
        String headers="HTTP/1.1 "+code+" "+phrase+"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "+body.length+"\r\nConnection: close\r\n\r\n";
        out.write(headers.getBytes(StandardCharsets.ISO_8859_1));out.write(body);out.flush();
    }
    /** Lowercases and validates a DNS-style destination hostname without resolving it.
     * @param host hostname received from a request line or Host header
     * @return normalized hostname, or null when it contains invalid syntax
     */
    private static String normalizedHost(String host) {
        String h=host==null?"":host.toLowerCase(Locale.ROOT);
        if(h.length()>253 || !h.matches("[a-z0-9][a-z0-9.-]*[a-z0-9]|[a-z0-9]") || h.contains(".."))return null;
        return h;
    }
    /** Parsed destination fields extracted from one HTTP proxy request line. */
    private record Destination(String host,int port,String path,String method) {
        /** Maps CONNECT to a tunnel protocol and ordinary supported methods to HTTP. */
        String protocol(){return method.equals("CONNECT")?"HTTPS_TUNNEL":"HTTP";}
    }
    /** Validates a request line and converts its method and target into normalized destination fields.
     * @param first method, target, and HTTP version tokens from the client request line
     * @return destination hostname, port, path, and method
     * @throws IllegalArgumentException for malformed or unsupported methods and targets
     */
    private static Destination parse(String[] first) {
        if(first.length!=3 || !(first[2].equals("HTTP/1.0") || first[2].equals("HTTP/1.1")))
            throw new IllegalArgumentException("Invalid request line");
        String method=first[0],target=first[1];
        if(method.equals("CONNECT")) {
            if(!target.matches("[A-Za-z0-9.-]+:[0-9]{1,5}"))throw new IllegalArgumentException("Invalid CONNECT authority");
            int ix=target.lastIndexOf(':');
            String host=normalizedHost(target.substring(0,ix));int port=Integer.parseInt(target.substring(ix+1));
            if(host==null || port<1 || port>65535)throw new IllegalArgumentException("Invalid CONNECT target");
            return new Destination(host,port,"",method);
        }
        if(!method.equals("GET") && !method.equals("HEAD"))
            throw new IllegalArgumentException("Only GET, HEAD, CONNECT supported in starter");
        URI uri=URI.create(target);
        if(!"http".equalsIgnoreCase(uri.getScheme()) || uri.getUserInfo()!=null || uri.getRawFragment()!=null)
            throw new IllegalArgumentException("Expected absolute http:// URL");
        String host=normalizedHost(uri.getHost());int port=uri.getPort()<0?80:uri.getPort();
        if(host==null || port<1 || port>65535)throw new IllegalArgumentException("Invalid HTTP host/port");
        String path=uri.getRawPath();if(path==null || path.isEmpty())path="/";
        if(uri.getRawQuery()!=null)path+="?"+uri.getRawQuery();
        return new Destination(host,port,path,method);
    }
    /** Appends metadata for one proxy connection decision without recording paths or payloads.
     * @param source client IP observed on the proxy socket
     * @param d parsed destination hostname, port, method, and protocol
     * @param outcome connection result such as CONNECTED, FAILED, or DENIED
     * @param reason short operational reason code
     */
    private void record(String source,Destination d,String outcome,String reason) {
        log.append(new FlowEvent(Instant.now(),source,d.method(),d.host(),d.port(),d.protocol(),outcome,reason));
    }
    /** Resolves a requested host and rejects disallowed ports or non-public destination addresses.
     * @param d parsed destination requested by the client
     * @param loopbackClient whether the requesting socket originated on loopback
     * @return an allowed resolved IP address to use for the upstream socket
     */
    private InetAddress safeResolve(Destination d,boolean loopbackClient) throws IOException {
        if(d.host().equals("127.0.0.1") && d.port()==demoPort && loopbackClient)
            return InetAddress.getByName("127.0.0.1");
        if(d.method().equals("CONNECT") && d.port()!=443)throw new IOException("Only CONNECT 443 allowed");
        if(!d.method().equals("CONNECT") && d.port()!=80)throw new IOException("Only HTTP 80 allowed");
        for(InetAddress ip : InetAddress.getAllByName(d.host())) {
            if(isPublicDestinationAddress(ip)) return ip;
        }
        throw new IOException("Restricted destination");
    }

    /** Classifies an IP resolved for an upstream request against public and reserved ranges.
     * @param address IPv4 or IPv6 address returned by DNS
     * @return true when the address is globally routable under this proxy's destination checks
     */
    static boolean isPublicDestinationAddress(InetAddress address) {
        byte[] bytes = address.getAddress();
        if (address instanceof Inet4Address) {
            int first = Byte.toUnsignedInt(bytes[0]);
            int second = Byte.toUnsignedInt(bytes[1]);
            int third = Byte.toUnsignedInt(bytes[2]);
            return first != 0 && first != 10 && first != 127 && first < 224
                && !(first == 100 && second >= 64 && second <= 127)
                && !(first == 169 && second == 254)
                && !(first == 172 && second >= 16 && second <= 31)
                && !(first == 192 && second == 168)
                && !(first == 192 && second == 0 && third == 0)
                && !(first == 192 && second == 88 && third == 99)
                && !(first == 192 && second == 0 && third == 2)
                && !(first == 198 && (second == 18 || second == 19))
                && !(first == 198 && second == 51 && third == 100)
                && !(first == 203 && second == 0 && third == 113);
        }
        if (!(address instanceof Inet6Address)) return false;

        // IPv6 global unicast is in 2000::/3. Exclude special-purpose and
        // documentation blocks within that range as well.
        boolean globalUnicast = (bytes[0] & 0xe0) == 0x20;
        boolean protocolAssignment = Byte.toUnsignedInt(bytes[0]) == 0x20
            && Byte.toUnsignedInt(bytes[1]) == 0x01 && bytes[2] == 0;
        boolean sixToFour = Byte.toUnsignedInt(bytes[0]) == 0x20
            && Byte.toUnsignedInt(bytes[1]) == 0x02;
        boolean documentation = Byte.toUnsignedInt(bytes[0]) == 0x20
            && Byte.toUnsignedInt(bytes[1]) == 0x01
            && Byte.toUnsignedInt(bytes[2]) == 0x0d && (bytes[3] & 0xff) == 0xb8;
        boolean expandedDocumentation = Byte.toUnsignedInt(bytes[0]) == 0x3f
            && Byte.toUnsignedInt(bytes[1]) == 0xff && (bytes[2] & 0xf0) == 0;
        return globalUnicast && !protocolAssignment && !sixToFour && !documentation && !expandedDocumentation;
    }
    /** Reads, validates, scans, and relays one client proxy connection.
     * Client request data includes the source IP, request line, bounded headers, and destination.
     * For HTTP, it forwards the supported request and response bytes. For CONNECT, it relays an
     * encrypted tunnel without reading TLS contents. Decisions are recorded as metadata events.
     * @param client accepted client TCP socket
     */
    private void serve(Socket client) {
        try(client) {
            InputStream in=new BufferedInputStream(client.getInputStream());
            OutputStream out=client.getOutputStream();
            String source=client.getInetAddress().getHostAddress();
            if(enforceClientAllowlist && !clientAllowlist.contains(source)) {
                send(out,403,"Forbidden","Client IP not on authorized lab allowlist");return;
            }
            if(guard!=null) {
                ClientGuard.Verdict verdict=guard.check(source);
                if(verdict!=ClientGuard.Verdict.ALLOWED) {
                    // Log the block once; logging every refused connection would let a flood push real events out.
                    if(verdict==ClientGuard.Verdict.JUST_BLOCKED)
                        log.append(new FlowEvent(Instant.now(),source,"-","-",0,"-","DENIED","RATE_LIMIT_EXCEEDED"));
                    send(out,429,"Too Many Requests","Too many requests from this address; it is blocked for a while");
                    // Closing with the request unread would send a TCP reset that can wipe out the reply.
                    client.setSoTimeout(200);
                    try {in.read(new byte[MAX_LINE]);} catch(IOException ignored){}
                    return;
                }
            }
            String requestLine;
            try {requestLine=line(in);}
            catch(SocketTimeoutException e){send(out,408,"Request Timeout","Timed out waiting for request");return;}
            catch(EOFException e){return;}
            catch(IOException e){send(out,400,"Bad Request","Invalid request line");return;}
            String[] parts=requestLine.split(" ",3);
            if(parts.length!=3){send(out,400,"Bad Request","Invalid request line");return;}
            Map<String,String> headers=new LinkedHashMap<>();int bytes=0;
            try {
            for(int i=0;i<MAX_HEADERS;i++){
                String h=line(in);bytes+=h.length();
                if(bytes>32*1024)throw new IOException("Headers too large");
                if(h.isBlank())break;
                int colon=h.indexOf(':');if(colon<=0)throw new IOException("Malformed header");
                String name=h.substring(0,colon).toLowerCase(Locale.ROOT).trim();
                if(!name.matches("[!#$%&'*+.^_`|~0-9a-z-]+") || headers.containsKey(name))
                    throw new IOException("Malformed or duplicate header");
                headers.put(name,h.substring(colon+1).trim());
                if(i==MAX_HEADERS-1)throw new IOException("Too many headers");
            }
            } catch(SocketTimeoutException e){send(out,408,"Request Timeout","Timed out waiting for headers");return;}
            catch(EOFException e){send(out,400,"Bad Request","Incomplete request headers");return;}
            catch(IOException e){send(out,400,"Bad Request","Malformed request headers");return;}
            if(scanner!=null) {
                // Scan the raw target first: tools send unencoded characters that parse() would reject as a bare 400.
                SignatureScanner.Threat threat=scanner.scan(parts[1],headers.get("user-agent"));
                if(threat!=SignatureScanner.Threat.NONE) {
                    Destination seen;
                    try {seen=parse(parts);} catch(RuntimeException e){seen=new Destination("-",0,"","-");}
                    record(source,seen,"DENIED","MALICIOUS_PATTERN_DETECTED:"+threat);
                    send(out,403,"Forbidden","Request blocked: suspicious pattern detected");return;
                }
            }
            Destination d;
            try {d=parse(parts);} catch(RuntimeException e){send(out,400,"Bad Request","Invalid or unsupported method/target");return;}
            if(!hostHeaderMatches(headers.get("host"),d,demoPort)) {
                send(out,400,"Bad Request","Host header does not match request target");return;
            }
            if(headers.containsKey("transfer-encoding") || (headers.containsKey("content-length") && !headers.get("content-length").equals("0"))) {
                record(source,d,"DENIED","REQUEST_BODY_UNSUPPORTED");
                send(out,400,"Bad Request","Request body not supported by phase 1 starter");return;
            }
            InetAddress ip;
            try {ip=safeResolve(d,client.getInetAddress().isLoopbackAddress());}
            catch(IOException ex){record(source,d,"DENIED","DESTINATION_POLICY");
                send(out,403,"Forbidden","Destination not permitted in this lab proxy");return;}
            if(closed){send(out,503,"Service Unavailable","Proxy is shutting down");return;}
            Socket upstream = new Socket();
            upstreams.add(upstream);
            if(closed){upstreams.remove(upstream);upstream.close();send(out,503,"Service Unavailable","Proxy is shutting down");return;}
            try {
                upstream.connect(new InetSocketAddress(ip,d.port()),3500);
            } catch(IOException e) {
                upstreams.remove(upstream);
                try { upstream.close(); } catch(IOException ignored){}
                record(source,d,"FAILED","UPSTREAM_CONNECTION_FAILURE");
                try{send(out,502,"Bad Gateway","Upstream connection failed");}catch(IOException ignored){}
                return;
            }
            try(upstream) {
                upstream.setSoTimeout(SOCKET_TIMEOUT_MS);
                // CONNECTED means the upstream TCP socket opened; relay results do not change it.
                record(source,d,"CONNECTED","UPSTREAM_TCP_CONNECTED");
                if(d.method().equals("CONNECT")) {
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));out.flush();
                    relayTunnel(client, upstream, in);
                } else {
                    OutputStream remoteOut=upstream.getOutputStream();
                    String opening=d.method()+" "+d.path()+" HTTP/1.1\r\nHost: "+d.host()+(d.port()==80?"":":"+d.port())+"\r\nConnection: close\r\n";
                    remoteOut.write(opening.getBytes(StandardCharsets.ISO_8859_1));
                    for(String name:List.of("accept","accept-language","user-agent")) {
                        String val=headers.get(name);
                        if(val!=null && !val.contains("\r") && !val.contains("\n"))
                            remoteOut.write((name+": "+val+"\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    }
                    remoteOut.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));remoteOut.flush();
                    copy(upstream.getInputStream(),out);
                }
            } catch(IOException ignored) { /* Upstream was connected; never send a second response. */ }
            finally {upstreams.remove(upstream);}
        } catch(Exception ex) {
            // Malformed/closed client connections are not logged with secrets.
        } finally {
            clients.remove(client);
        }
    }
    /** Checks that an HTTP Host header names the same host and effective port as the request line.
     * @param header raw Host value supplied by the client
     * @param destination parsed request-line destination
     * @param demoPort permitted local demonstration-site port
     * @return true when the host and port agree
     */
    private static boolean hostHeaderMatches(String header,Destination destination,int demoPort) {
        if(header==null || header.isBlank())return false;
        String value=header.trim();
        int colon=value.lastIndexOf(':');
        String host=value;int port=-1;
        if(colon>=0) {
            if(value.indexOf(':')!=colon)return false;
            host=value.substring(0,colon);
            String portText=value.substring(colon+1);
            if(portText.isEmpty() || !portText.matches("[0-9]{1,5}"))return false;
            try {port=Integer.parseInt(portText);} catch(NumberFormatException e){return false;}
            if(port<1 || port>65535)return false;
        }
        String normalized=normalizedHost(host);
        if(normalized==null || !normalized.equals(destination.host()))return false;
        if(port>=0)return port==destination.port();
        boolean loopbackDemo=destination.host().equals("127.0.0.1") && destination.port()==demoPort;
        return destination.port()==80 || loopbackDemo
            || (destination.method().equals("CONNECT") && destination.port()==443);
    }
    /** Copies upstream HTTP response bytes to the client until EOF or an I/O failure.
     * @param from upstream response socket input
     * @param to client socket output
     */
    private static void copy(InputStream from,OutputStream to) {
        try {byte[] buf=new byte[8192];int n;while((n=from.read(buf))!=-1){to.write(buf,0,n);to.flush();}}
        catch(IOException ignored){}
    }

    /** Relays encrypted tunnel bytes concurrently in both client-to-server and server-to-client directions.
     * @param client client-side TCP socket carrying HTTPS tunnel bytes
     * @param upstream destination-side TCP socket carrying the same encrypted bytes
     * @param clientIn buffered client input stream, including bytes already read after CONNECT
     */
    private static void relayTunnel(Socket client, Socket upstream, InputStream clientIn) {
        CountDownLatch completedDirections = new CountDownLatch(2);
        Thread upload = new Thread(() -> tunnelCopy(clientIn, client, upstream,
            completedDirections), "tunnel-upload");
        upload.setDaemon(true);
        upload.start();

        try {
            tunnelCopy(upstream.getInputStream(), upstream, client, completedDirections);
            completedDirections.await();
        } catch (IOException e) {
            closeTunnelSockets(client, upstream);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            closeTunnelSockets(client, upstream);
        } finally {
            if (upload.isAlive()) {
                closeTunnelSockets(client, upstream);
                upload.interrupt();
                try { upload.join(250); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
        }
    }

    /** Starts one tunnel-copy direction using a socket's output stream.
     * @param from input carrying encrypted tunnel bytes
     * @param source socket whose input direction ended
     * @param destination socket receiving those bytes
     * @param completedDirections latch tracking both relay directions
     */
    private static void tunnelCopy(InputStream from, Socket source, Socket destination,
                                   CountDownLatch completedDirections) {
        try {
            tunnelCopy(from, destination.getOutputStream(), source, destination, completedDirections);
        } catch (IOException e) {
            closeTunnelSockets(source, destination);
            completedDirections.countDown();
        }
    }

    /** Copies one tunnel direction and propagates EOF or errors to the opposite socket.
     * @param from source stream of encrypted tunnel bytes
     * @param to destination stream receiving those bytes
     * @param source socket associated with the input stream
     * @param destination socket associated with the output stream
     * @param completedDirections latch decremented when this relay direction ends
     */
    private static void tunnelCopy(InputStream from, OutputStream to, Socket source,
                                   Socket destination, CountDownLatch completedDirections) {
        boolean reachedEndOfStream = false;
        try {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = from.read(buffer)) != -1) to.write(buffer, 0, count);
            reachedEndOfStream = true;
        } catch (IOException ignored) {
            // A failed direction closes both sockets below so the other pump cannot linger.
        } finally {
            if (reachedEndOfStream) {
                try { destination.shutdownOutput(); }
                catch (IOException ignored) { closeTunnelSockets(source, destination); }
            } else {
                closeTunnelSockets(source, destination);
            }
            completedDirections.countDown();
        }
    }

    /** Closes both ends of a tunnel after a relay error or proxy shutdown.
     * @param client client-side TCP socket
     * @param upstream destination-side TCP socket
     */
    private static void closeTunnelSockets(Socket client, Socket upstream) {
        try { client.close(); } catch (IOException ignored) { }
        try { upstream.close(); } catch (IOException ignored) { }
    }
    /** Stops accepting connections and closes active client and upstream sockets. */
    @Override public void close() {
        closed=true;running=false;
        try{listener.close();}catch(IOException ignored){}
        workers.shutdownNow();
        for(Socket client:clients)try{client.close();}catch(IOException ignored){}
        for(Socket upstream:upstreams)try{upstream.close();}catch(IOException ignored){}
        try{workers.awaitTermination(1,TimeUnit.SECONDS);}
        catch(InterruptedException e){Thread.currentThread().interrupt();}
    }
}
